package frontend

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/route"
)

// proxyFail is a login_proxy_failure_type of Dovecot's login proxy.
type proxyFail int

const (
	failConnect proxyFail = iota + 1
	failRemote
	failRemoteConfig
	failInternalConfig
	failProtocol
	failAuthReplied
	failAuthTempfail
	failAuthRedirect
)

// reconnects is login_proxy_failed's try_reconnect.
func (f proxyFail) reconnects() bool {
	switch f {
	case failConnect, failRemote, failProtocol, failAuthTempfail:
		return true
	}
	return false
}

// proxyError is a backend login that failed the way the login process's proxy sorts
// failures. reply is what the proxy forwards to the client, without the command's tag,
// or empty when it sends its own text. close is a reply after which the client's
// connection ends.
type proxyError struct {
	kind  proxyFail
	reply string
	close bool
	limit bool
	// host and port are a redirect's target; port is empty when the target names none.
	host, port string
	// deadline is when the timer of the try that got the redirect runs out, zero for
	// none.
	deadline time.Time
	// noReconnect is login_proxy_connect's disable_reconnect, for a direct host
	// login_proxy_state holds as down.
	noReconnect bool
	err         error
}

func (e *proxyError) Error() string { return e.err.Error() }

func (e *proxyError) Unwrap() error { return e.err }

const (
	// PROXY_CONNECT_RETRY_MSECS and PROXY_CONNECT_RETRY_MIN_MSECS in login-proxy.c.
	proxyRetry    = time.Second
	proxyRetryMin = proxyRetry + 100*time.Millisecond
)

// loginTarget is where one backend login goes: a backend, or a host outside the
// backends that a redirect named, which no route covers.
type loginTarget struct {
	b    route.Backend
	addr string
	// ap is addr as an IP address, invalid for a backend configured by host name.
	ap     netip.AddrPort
	port   uint16
	direct bool
}

// redirectHop is a login_proxy_redirect: an address a redirect led away from, and
// how often.
type redirectHop struct {
	ap    netip.AddrPort
	count int
}

// reconnect runs attempt again after a failure as proxy_try_reconnect does: for a
// failure login_proxy_failed retries, at most max times, while more than
// proxyRetryMin of timeout is left since the first attempt began, each after
// proxyRetry. A redirect goes to its target at once, as proxy_redirect does, and
// counts as no retry. It returns the last attempt's result and target.
func (s *Session) reconnect(ctx context.Context, timeout time.Duration, max uint64, t loginTarget, attempt func(loginTarget) (*backend.Result, error)) (*backend.Result, loginTarget, error) {
	start := time.Now()
	var path []redirectHop
	for n := uint64(1); ; n++ {
		res, err := attempt(t)
		var pe *proxyError
		for err != nil && errors.As(err, &pe) && pe.kind == failAuthRedirect {
			next, rerr := s.redirect(ctx, t, pe, &path)
			if rerr != nil {
				return nil, t, rerr
			}
			t = next
			res, err = attempt(t)
		}
		if err == nil || !errors.As(err, &pe) || !pe.kind.reconnects() || pe.noReconnect || n > max || timeout-time.Since(start) <= proxyRetryMin {
			return res, t, err
		}
		s.log.Warn("backend login failed, reconnecting", "attempt", n, "err", err)
		tm := time.NewTimer(proxyRetry)
		select {
		case <-ctx.Done():
			tm.Stop()
			return nil, t, err
		case <-tm.C:
		}
		if s.bye.Load() {
			return nil, t, err
		}
	}
}

// redirect follows a backend's redirect as proxy_try_redirect and
// login_proxy_redirect_finish do, without proxy_redirect_reauth: the target must be an
// IP address, neither the host the login is on nor one the redirects already left
// twice. dovproxy follows it only to a host outside the backends, since a backend
// there would bypass the user's route. A redirect it does not follow is an
// INTERNAL_CONFIG failure.
func (s *Session) redirect(ctx context.Context, cur loginTarget, pe *proxyError, path *[]redirectHop) (loginTarget, error) {
	dest := pe.host
	if pe.port != "" {
		dest = net.JoinHostPort(pe.host, pe.port)
	}
	fail := func(f string, a ...any) (loginTarget, error) {
		return cur, &proxyError{kind: failInternalConfig, err: textError(fmt.Sprintf("Redirect to %s: %s", dest, fmt.Sprintf(f, a...)))}
	}
	port := cur.port
	if pe.port != "" {
		n, err := strconv.ParseUint(pe.port, 10, 16)
		if err != nil || n == 0 {
			return fail("Failed to parse host:port '%s'", dest)
		}
		port = uint16(n)
	}
	if pe.host == "" {
		return fail("Failed to parse host:port '%s'", dest)
	}
	ip, ok := doveconf.NetAddr2IP(pe.host)
	if !ok {
		return fail("Failed to parse IP '%s' (DNS lookups not supported)", pe.host)
	}
	ip = ip.Unmap()
	if !pe.deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, pe.deadline)
		defer cancel()
	}
	if b, ok, err := s.backendAt(ctx, ip); ok {
		return fail("%s is backend %s, which the user's route decides", ip, b.ID)
	} else if err != nil {
		return fail("%v", err)
	}
	ap := netip.AddrPortFrom(ip, port)
	var hop *redirectHop
	looping := cur.ap == ap
	if !looping {
		for i := range *path {
			if (*path)[i].ap == ap {
				hop = &(*path)[i]
				break
			}
		}
		looping = hop != nil && hop.count >= 2
	}
	if looping {
		return fail("Proxying loops - already connected to %s", ap)
	}
	s.proxyTTL--
	if hop == nil {
		*path = append(*path, redirectHop{ap: cur.ap})
		hop = &(*path)[len(*path)-1]
	}
	hop.count++
	if s.proxyTTL <= 1 {
		return cur, errProxyLoop
	}
	return loginTarget{b: route.Backend{Address: doveconf.IPString(ip)}, addr: ap.String(), ap: ap, port: port, direct: true}, nil
}

var lookupNetIP = net.DefaultResolver.LookupNetIP

// backendAt finds the backend at ip. Backends configured by host name are looked up
// at the same time under ctx; err is a lookup that failed or ran out when no backend
// matched.
func (s *Session) backendAt(ctx context.Context, ip netip.Addr) (route.Backend, bool, error) {
	if s.d.Backends == nil {
		return route.Backend{}, false, nil
	}
	var named []route.Backend
	for _, b := range s.d.Backends() {
		if a, ok := doveconf.NetAddr2IP(b.Address); ok {
			if a.Unmap() == ip {
				return b, true, nil
			}
			continue
		}
		named = append(named, b)
	}
	if len(named) == 0 {
		return route.Backend{}, false, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type lookup struct {
		b   route.Backend
		hit bool
		err error
	}
	done := make(chan lookup, len(named))
	look := lookupNetIP
	for _, b := range named {
		go func() {
			as, err := look(ctx, "ip", b.Address)
			hit := false
			for _, a := range as {
				hit = hit || a.Unmap() == ip
			}
			done <- lookup{b, hit, err}
		}()
	}
	var failed error
	for range named {
		l := <-done
		if l.hit {
			return l.b, true, nil
		}
		if l.err != nil && failed == nil {
			failed = fmt.Errorf("DNS lookup for backend %s at %s failed: %w", l.b.ID, l.b.Address, l.err)
		}
	}
	return route.Backend{}, false, failed
}

// proxyFailure sorts a failed backend login as the login processes' proxies do:
// imap_proxy_parse_line, pop3_proxy_parse_line, managesieve-login's and
// submission_proxy_parse_line, with login-proxy.c for a lost connection.
func proxyFailure(proto string, err error) *proxyError {
	pe := &proxyError{kind: failConnect, err: err}
	be := (*backend.Error)(nil)
	if !errors.As(err, &be) {
		return pe
	}
	switch {
	case errors.Is(be.Err, backend.ErrNoAuth), errors.Is(be.Err, backend.ErrNoSASL), errors.Is(be.Err, backend.ErrNoStartTLS):
		pe.kind = failRemoteConfig
	case errors.Is(be.Err, backend.ErrBadInput):
		pe.kind = failProtocol
	case errors.Is(be.Err, backend.ErrBadReply):
		pe.kind = failProtocol
		if be.Stage == stageXCLIENT && !errors.Is(be.Err, backend.ErrInconsistent) {
			pe.kind = failRemoteConfig
		}
	case be.Err != nil:
	case be.Stage == stageXCLIENT, be.Stage == "ID":
		pe.kind = failRemoteConfig
	case be.Stage == stageStartTLS:
		pe.kind = failRemote
	case be.Stage != "login":
		pe.kind = failProtocol
	default:
		switch proto {
		case protoIMAP:
			imapRefusal(pe, be.Line)
		case protoPOP3:
			pop3Refusal(pe, be.Line)
		case protoSieve:
			sieveRefusal(pe, be.Line)
		case protoSubmission:
			smtpRefusal(pe, be)
		}
	}
	return pe
}

func hasPrefixFold(s, p string) bool { return len(s) >= len(p) && strings.EqualFold(s[:len(p)], p) }

// imapRefusal follows imap_proxy_parse_line for the reply to the login command.
func imapRefusal(pe *proxyError, line string) {
	if strings.HasPrefix(line, "+") {
		pe.kind = failProtocol
		return
	}
	_, rest, _ := strings.Cut(line, " ")
	pe.kind, pe.reply = failAuthReplied, "NO [AUTHENTICATIONFAILED] Authentication failed."
	switch {
	case hasPrefixFold(rest, "NO [AUTHENTICATIONFAILED]"):
	case hasPrefixFold(rest, "NO ["):
		code := rest[4:]
		switch {
		case hasPrefixFold(code, "UNAVAILABLE]"):
			pe.kind, pe.reply = failAuthTempfail, "NO "+rest[3:]
		case hasPrefixFold(code, "REFERRAL "):
			if host, port, ok := imapReferral(code[9:]); ok {
				pe.kind, pe.reply, pe.host, pe.port = failAuthRedirect, "", host, port
				return
			}
			pe.reply = rest
		case hasPrefixFold(code, "SERVERBUG]"):
			pe.kind, pe.reply = failRemoteConfig, ""
		default:
			pe.reply = rest
		}
	}
}

// pop3Refusal follows pop3_proxy_parse_line for the reply to AUTH.
func pop3Refusal(pe *proxyError, line string) {
	pe.kind, pe.reply = failAuthReplied, line
	switch {
	case line == "+" || strings.HasPrefix(line, "+ "):
		pe.kind, pe.reply = failProtocol, ""
	case strings.HasPrefix(line, "-ERR [SYS/TEMP]"):
		pe.kind = failAuthTempfail
	case strings.HasPrefix(line, "-ERR [REFERRAL/"):
		if host, port, ok := pop3Referral(line[len("-ERR [REFERRAL/"):]); ok {
			pe.kind, pe.reply, pe.host, pe.port = failAuthRedirect, "", host, port
		}
	case strings.HasPrefix(line, "-ERR "):
	default:
		pe.reply = "-ERR Authentication failed."
	}
}

// sieveRefusal follows managesieve_proxy_parse_line for the reply to AUTHENTICATE, on
// the line up to its first NUL, as a C string ends: a quoted challenge is a protocol
// failure; a NO whose main code is TRYLATER is a temporary failure, which the client
// gets as NO, the whole code and the text, or a remote failure with the sub code
// NORETRY; a REFERRAL whose detail is a sieve URL is a redirect. Everything else gets
// NO "Authentication failed.".
func sieveRefusal(pe *proxyError, line string) {
	if i := strings.IndexByte(line, 0); i >= 0 {
		line = line[:i]
	}
	pe.kind = failAuthReplied
	if strings.HasPrefix(line, `"`) {
		pe.kind = failProtocol
		return
	}
	code, main, sub, detail, text := sieveAuthReply(line)
	switch {
	case asciiUpper(main) == "TRYLATER" && asciiUpper(sub) == "NORETRY":
		pe.kind = failRemote
	case asciiUpper(main) == "TRYLATER":
		pe.kind, pe.reply = failAuthTempfail, strings.TrimSuffix(sieveReply("NO", code, text), "\r\n")
	case asciiUpper(main) == "REFERRAL":
		if host, port, ok := sieveReferral(detail); ok {
			pe.kind, pe.host, pe.port = failAuthRedirect, host, port
		}
	}
}

// sieveAuthReply is managesieve_proxy_parse_auth_reply for a NO with a response code:
// the code up to the first ") ", split into its main code, the sub code after a '/' and
// the detail after a space, and the text after the ") ", which is the value of the one
// string it holds or else the text as it stands. All are empty for other lines.
func sieveAuthReply(line string) (code, main, sub, detail, text string) {
	if !hasPrefixFold(line, "NO (") {
		return
	}
	rest := line[3:]
	end := strings.Index(rest, ") ")
	if end < 0 {
		return
	}
	code, main, text = rest[1:end], rest[1:end], rest[end+2:]
	if i := strings.IndexAny(code, "/ "); i >= 0 {
		main = code[:i]
		if code[i] == ' ' {
			detail = code[i+1:]
		} else {
			sub, detail, _ = strings.Cut(code[i+1:], " ")
		}
	}
	if args := sieveFinishLine(text); len(args) == 1 && args[0].kind == argString {
		text = args[0].s
	}
	return
}

// sieveGreetingArgs is managesieve_parser_read_args with a count of 2 on line and a
// CRLF, as proxy_input_capability reads a backend's greeting. A line that ends inside a
// literal, where managesieve-login dies, is an error too.
func sieveGreetingArgs(line string) ([]backend.SieveArg, error) {
	s := line + "\r\n"
	r := bufio.NewReaderSize(strings.NewReader(s), len(s)+16)
	if _, err := r.Peek(len(s)); err != nil {
		return nil, err
	}
	p := &sieveParser{in: input{r}}
	switch _, done := p.readArgs(2, false); {
	case p.err != "":
		return nil, errors.New(p.err)
	case !done:
		return nil, errors.New("line ends inside a literal")
	}
	args := make([]backend.SieveArg, len(p.args))
	for i, a := range p.args {
		args[i] = backend.SieveArg{Atom: a.kind == argAtom, S: a.s}
	}
	return args, nil
}

// smtpRefusal follows submission_proxy_parse_line for the reply to AUTH: a 421 is
// forwarded and ends the connection, the user's connection limit when its last line
// has 4.7.0; another 4xx is a temporary failure; a 550 with 5.2.900 is a redirect, or a
// temporary failure that forwards the reply when its target does not parse; a 334
// after the whole response and a code alone are protocol failures.
func smtpRefusal(pe *proxyError, be *backend.Error) {
	code, _, text, _ := backend.SMTPLine(be.Line)
	pe.reply = be.Reply
	switch {
	case code == 334:
		pe.kind = failProtocol
	case code == 421:
		pe.kind, pe.close, pe.limit = failAuthReplied, true, be.LastEnh == "4.7.0"
	case code/100 == 4:
		pe.kind = failAuthTempfail
	case code == 550 && be.LastEnh == "5.2.900":
		pe.kind = failAuthTempfail
		if host, port, ok := smtpRedirect(text[len(be.LastEnh)+1:]); ok {
			pe.kind, pe.reply, pe.host, pe.port = failAuthRedirect, "", host, port
		}
	default:
		pe.kind = failAuthReplied
	}
}

const loginProxyFailureMsg = "Account is temporarily unavailable."

// proxyFailReply is imap_proxy_send_failure_reply, pop3_proxy_send_failure_reply and
// managesieve-login's for a failed backend login: the reply without a tag, and whether
// it counts as a temporary failure. A failure of dovproxy's own, such as no route,
// gets the reply for a connect failure.
func (s *Session) proxyFailReply(err error) (string, bool) {
	kind := failConnect
	pe := (*proxyError)(nil)
	switch {
	case errors.Is(err, errProxyLoop), errors.As(err, new(*configError)):
		kind = failRemoteConfig
	case errors.As(err, &pe):
		kind = pe.kind
	}
	switch s.ln.Proto {
	case protoIMAP:
		switch kind {
		case failRemoteConfig, failInternalConfig:
			return "NO [SERVERBUG] " + loginProxyFailureMsg, false
		case failAuthReplied:
			return pe.reply, false
		case failAuthTempfail:
			return pe.reply, true
		}
		return "NO [UNAVAILABLE] " + loginProxyFailureMsg, true
	case protoPOP3:
		switch kind {
		case failRemoteConfig, failInternalConfig:
			return "-ERR " + loginProxyFailureMsg, false
		case failAuthReplied:
			return pe.reply, false
		case failAuthTempfail:
			return pe.reply, true
		}
		return "-ERR [SYS/TEMP] " + loginProxyFailureMsg, true
	}
	switch kind {
	case failRemoteConfig, failInternalConfig:
		return strings.TrimSuffix(sieveReply("NO", "TRYLATER/NORETRY", loginProxyFailureMsg), "\r\n"), false
	case failAuthReplied:
		return strings.TrimSuffix(sieveReply("NO", "", "Authentication failed."), "\r\n"), false
	case failAuthTempfail:
		return pe.reply, true
	}
	return strings.TrimSuffix(sieveReply("NO", "TRYLATER", loginProxyFailureMsg), "\r\n"), true
}
