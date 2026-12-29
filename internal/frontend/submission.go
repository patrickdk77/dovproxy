package frontend

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/proxyproto"
	"dovproxy/internal/route"
)

// SubmissionConfig is what submission sessions need besides the login settings.
type SubmissionConfig struct {
	// Mode is backend, dovecot or own. Hostname is the submission service's host
	// name, and LoginHostname submission-login's.
	Mode          string
	Hostname      string
	LoginHostname string

	// LoginMaxMailSize, LoginCaps, LoginUTF8 and Exotic shape the EHLO reply before
	// login, as submission-login's settings do. A size of 0 is no limit. LoginUTF8 is
	// mail_utf8_extensions.
	LoginMaxMailSize uint64
	LoginCaps        smtpCaps
	LoginUTF8        bool
	Exotic           bool

	// The rest is for dovecot and own mode.
	MaxMailSize   uint64
	MaxRecipients uint64
	// Dovecot is dovecot mode: the Received header when AddReceived is set, and the
	// SUBMISSION_MAX_ADDITIONAL_MAIL_SIZE room in the sizes.
	Dovecot     bool
	AddReceived bool
	// BackendCaps replace the relay's EHLO capabilities when BackendCapsSet.
	BackendCaps    smtpCaps
	BackendCapsSet bool
	Relay          RelayConfig
	// idle replaces smtpClientIdle when set.
	idle time.Duration
}

type RelayConfig struct {
	Host string
	Port int
	// TLS is none, starttls or implicit.
	TLS     string
	Verify  bool
	Trusted bool
	// User, MasterUser and Password may hold variables, expanded for the user who
	// logged in. PasswordFile, when set, holds the password.
	User, MasterUser, Password string
	PasswordFile               string
	ConnectTimeout             time.Duration
	CommandTimeout             time.Duration
}

// smtpState is a submission connection before login.
type smtpState struct {
	helo      string
	heloValid bool
	oldSMTP   bool
	heloSeen  bool
	// proxyHelo, proxyLogin and proxyProto are what a trusted client's XCLIENT gave.
	proxyHelo  string
	proxyLogin string
	proxyProto string
	bad        int
	// user is who logged in, and relayID the session ID of the relay connection.
	// postHelo is an EHLO or HELO after login.
	user     string
	relayID  string
	postHelo bool
}

// smtpXclientFields are smtp_server_reply_ehlo_add_xclient's fields and
// submission-login's FORWARD.
const smtpXclientFields = "ADDR PORT PROTO HELO LOGIN SESSION CLIENT-TRANSPORT TTL TIMEOUT DESTNAME DESTADDR DESTPORT FORWARD"

// smtpHost is submission-login's host name, and after a login in dovecot and own mode
// the submission service's.
func (s *Session) smtpHost() string {
	sc := s.cfg.Submission
	if s.smtp != nil && s.smtp.user != "" {
		return cmp.Or(sc.Hostname, hostname)
	}
	return cmp.Or(sc.LoginHostname, sc.Hostname, hostname)
}

// smtpBye is smtp_server_connection_terminate: 421, the host name and the reason.
func (s *Session) smtpBye(enh, text string) string {
	return smtpReply(421, enh, s.smtpHost()+" "+text)
}

// smtpEHLO follows cmd_helo_reply in submission-login. Only backend mode offers BURL.
func (s *Session) smtpEHLO(ctx context.Context) string {
	sc := s.cfg.Submission
	caps := sc.LoginCaps
	ex := sc.Exotic
	lines := []string{s.smtpHost()}
	if caps&cap8BitMIME != 0 {
		lines = append(lines, "8BITMIME")
	}
	if s.secured() || s.st.SSL != sslModeRequired {
		mechs := s.mechs(ctx)
		names := make([]string, 0, len(mechs))
		for _, m := range mechs {
			names = append(names, m.Name)
		}
		lines = append(lines, "AUTH "+strings.Join(names, " "))
	}
	if caps&capSMTPUTF8 != 0 && sc.LoginUTF8 {
		lines = append(lines, "SMTPUTF8")
	}
	if caps&capBinaryMIME != 0 && caps&capChunking != 0 {
		lines = append(lines, "BINARYMIME")
	}
	if sc.Mode == modeBackend && (!ex || caps&capBURL != 0) {
		lines = append(lines, "BURL imap")
	}
	if !ex || caps&capChunking != 0 {
		lines = append(lines, "CHUNKING")
	}
	if caps&capDSN != 0 {
		lines = append(lines, "DSN")
	}
	if !ex || caps&capEnhanced != 0 {
		lines = append(lines, "ENHANCEDSTATUSCODES")
	}
	if sc.LoginMaxMailSize > 0 {
		lines = append(lines, "SIZE "+strconv.FormatUint(sc.LoginMaxMailSize, 10))
	} else if !ex || caps&capSize != 0 {
		lines = append(lines, "SIZE")
	}
	if s.tlsAvailable() {
		lines = append(lines, "STARTTLS")
	}
	if !ex || caps&capPipelining != 0 {
		lines = append(lines, "PIPELINING")
	}
	if caps&capVRFY != 0 {
		lines = append(lines, "VRFY")
	}
	if s.trusted {
		lines = append(lines, "XCLIENT "+smtpXclientFields)
	}
	return smtpMultiReply(250, lines)
}

// smtpFailLine follows submission_client_auth_result.
func smtpFailLine(f *authFail) string {
	switch f.res {
	case resTempFail, resBanned:
		return smtpReply(454, "4.7.0", f.text)
	case resAborted:
		if f.text == badAuth || f.text == badTooLong {
			return smtpReply(500, "5.5.2", f.text)
		}
		return smtpReply(501, "5.5.2", f.text)
	case resInvalidBase64:
		return smtpReply(501, "5.5.2", f.text)
	case resSSLRequired:
		return smtpReply(530, "5.7.0", f.text)
	case resMechSSLRequired:
		return smtpReply(523, "5.7.10", f.text)
	case resMechInvalid:
		return smtpReply(504, "5.5.4", f.text)
	case resLoginDisabled, resAnonymousDenied:
		return smtpReply(525, "5.7.13", f.text)
	}
	return smtpReply(535, "5.7.8", f.text)
}

type smtpSASL struct{ s *Session }

func (x smtpSASL) challenge(data string) error { return x.s.write("334 " + data + "\r\n") }

func (x smtpSASL) response() (string, *authFail, error) {
	x.s.readDeadline()
	resp, bad, err := smtpAuthResponse(x.s.r)
	if err != nil {
		x.s.inactive(err, true)
		return "", nil, err
	}
	if bad != "" {
		return "", &authFail{res: resAborted, text: bad}, nil
	}
	return resp, nil, nil
}

// smtpPreTLS are the commands smtp_server_command_execute takes before TLS when
// ssl = required, and smtpPreAuth those it takes before login.
var (
	smtpPreTLS  = map[string]bool{kwEHLO: true, kwSTARTTLS: true, kwNOOP: true, kwQUIT: true}
	smtpPreAuth = map[string]bool{kwEHLO: true, kwHELO: true, kwAUTH: true, kwSTARTTLS: true, kwRSET: true, kwNOOP: true, kwQUIT: true, kwXCLIENT: true, kwMAIL: true}
	smtpKnown   = map[string]bool{kwEHLO: true, kwHELO: true, kwAUTH: true, kwSTARTTLS: true, kwMAIL: true, "RCPT": true,
		kwDATA: true, kwBDAT: true, kwRSET: true, kwVRFY: true, kwNOOP: true, kwQUIT: true, kwXCLIENT: true}
)

func (s *Session) submission(ctx context.Context) {
	if s.cfg.Submission == nil {
		s.log.Error("submission is not configured")
		return
	}
	if s.write("220 "+s.smtpHost()+" "+s.greeting+"\r\n") != nil {
		return
	}
	st := &smtpState{}
	s.mu.Lock()
	s.smtp = st
	s.mu.Unlock()
	for {
		s.readDeadline()
		if !s.authGate(ctx) {
			return
		}
		cmd, err := smtpParseCommand(s.r, loginInbufSize)
		if err != nil {
			s.inputError(err)
			return
		}
		reply, over := s.smtpCommand(ctx, st, cmd)
		if over {
			return
		}
		code := 0
		if len(reply) >= 3 {
			code, _ = strconv.Atoi(reply[:3])
		}
		// smtp_server_command_submit_reply counts 500, 501 and 503 as bad.
		if code == 500 || code == 501 || code == 503 {
			if st.bad++; st.bad > smtpMaxBadCommands {
				_ = s.write(s.smtpBye("4.7.0", "Too many invalid commands."))
				return
			}
		} else if reply != "" {
			st.bad = 0
		}
		if reply != "" && s.write(reply) != nil {
			return
		}
	}
}

// smtpCommand runs one command before login. It returns the reply to send, or over
// when the session ended.
func (s *Session) smtpCommand(ctx context.Context, st *smtpState, cmd smtpCmd) (string, bool) {
	if cmd.bad != "" {
		return smtpReply(500, "5.5.2", cmd.bad), false
	}
	switch {
	case !smtpKnown[cmd.name]:
		return smtpReply(500, "5.5.1", "Unknown command"), false
	case !s.secured() && s.st.SSL == sslModeRequired && !smtpPreTLS[cmd.name]:
		return smtpReply(530, "5.7.0", "TLS required."), false
	case !smtpPreAuth[cmd.name]:
		return smtpReply(530, "5.7.0", "Authentication required."), false
	}
	switch cmd.name {
	case kwEHLO, kwHELO:
		if cmd.params == "" {
			return "501 Missing hostname\r\n", false
		}
		st.helo, st.heloValid = smtpHelo(cmd.params, cmd.name == kwEHLO)
		st.oldSMTP, st.heloSeen = cmd.name == kwHELO, true
		if cmd.name == kwHELO {
			return "250 " + s.smtpHost() + "\r\n", false
		}
		return s.smtpEHLO(ctx), false
	case kwNOOP:
		return smtpReply(250, "2.0.0", "OK"), false
	case kwRSET:
		if cmd.params != "" {
			return smtpReply(501, "5.5.4", "Invalid parameters"), false
		}
		return smtpReply(250, "2.0.0", "OK"), false
	case kwQUIT:
		if cmd.params != "" {
			return smtpReply(501, "5.5.4", "Invalid parameters"), false
		}
		_ = s.write(smtpReply(221, "2.0.0", "Bye"))
		return "", true
	case kwMAIL:
		return smtpReply(530, "5.7.0", "Authentication required."), false
	case kwSTARTTLS:
		switch {
		case s.tls != nil || s.proxyTLS:
			return smtpReply(502, "5.5.1", "TLS is already active."), false
		case !s.tlsAvailable():
			return smtpReply(502, "5.5.1", "TLS support is not enabled."), false
		case cmd.params != "":
			return smtpReply(501, "5.5.4", "Invalid parameters"), false
		}
		if s.write(smtpReply(220, "2.0.0", "Begin TLS negotiation now.")) != nil {
			return "", true
		}
		s.usedStartTLS = true
		b := s.tlsBuilt()
		if b == nil || b.Err != nil {
			s.log.Error("Failed to initialize SSL connection: " + tlsErr(b))
			_ = s.write(s.smtpBye("4.0.0", "TLS initialization failed."))
			return "", true
		}
		if err := s.startTLS(ctx, b); err != nil {
			s.log.Info("STARTTLS handshake failed", "err", err)
			return "", true
		}
		// RFC 3207: the session starts over after the handshake. The 220 was a reply
		// that is no bad command.
		*st = smtpState{proxyHelo: st.proxyHelo, proxyLogin: st.proxyLogin, proxyProto: st.proxyProto}
		return "", false
	case kwXCLIENT:
		return s.smtpXclient(st, cmd.params)
	case kwAUTH:
		return s.smtpAuth(ctx, st, cmd.params)
	}
	return smtpReply(500, "5.5.1", "Unknown command"), false
}

// smtpHelo follows smtp_helo_domain_parse: a domain whose labels may hold '-' and '_'
// anywhere, or with literal an address literal, then the end or a space. ok false is
// a name that is not valid, which still gets its 250.
func smtpHelo(v string, literal bool) (string, bool) {
	dom := func(c byte) bool { return isAlnum(c) || c == '-' || c == '_' }
	end := func(i int) bool { return i == len(v) || v[i] == ' ' }
	if v != "" && dom(v[0]) {
		i := 0
		for {
			if i == len(v) || !dom(v[i]) {
				return "", false
			}
			for i < len(v) && dom(v[i]) {
				i++
			}
			if i < len(v) && v[i] == '.' {
				i++
				continue
			}
			break
		}
		return v[:i], end(i)
	}
	if literal && strings.HasPrefix(v, "[") {
		n, ok := smtpAddressLiteral(v)
		if !ok {
			return "", false
		}
		return v[:n], end(n)
	}
	return "", false
}

// smtpXclient follows smtp_server_cmd_xclient and client_connection_cmd_xclient.
func (s *Session) smtpXclient(st *smtpState, params string) (string, bool) {
	if !s.trusted {
		return smtpReply(550, "5.7.14", "You are not from trusted IP"), false
	}
	client, local := s.client, s.local
	id, ttl, localName := s.id, s.proxyTTL, s.localName
	endSet, end, forward := s.endTLSSet, s.endTLS, s.forward
	helo, login, proto := st.proxyHelo, st.proxyLogin, st.proxyProto
	fail := func(text string) (string, bool) {
		s.client, s.local, s.id, s.proxyTTL, s.localName = client, local, id, ttl, localName
		s.endTLSSet, s.endTLS, s.forward = endSet, end, forward
		return smtpReply(501, "5.5.4", text), false
	}
	var fields []string
	if params != "" {
		fields = strings.Split(params, " ")
	}
	for _, a := range fields {
		k, raw, _, bad := smtpParam(a)
		if bad != "" {
			return fail("Invalid parameter: " + bad)
		}
		key := asciiUpper(k)
		v, bad := xtextDecode(raw)
		if bad != "" {
			return fail("Invalid " + key + " parameter: " + bad)
		}
		unavailable := asciiUpper(v) == "[UNAVAILABLE]"
		switch key {
		case xclientADDR, "DESTADDR":
			if unavailable {
				continue
			}
			rest, v6 := cutPrefixFold(v, "IPV6:")
			ip, ok := doveconf.NetAddr2IP(rest)
			if !ok || v6 && !ip.Is6() {
				return fail("Invalid " + key + " parameter")
			}
			if key == xclientADDR {
				s.client = netip.AddrPortFrom(ip, s.client.Port())
			} else {
				s.local = netip.AddrPortFrom(ip, s.local.Port())
			}
		case xclientPORT, "DESTPORT":
			if unavailable {
				continue
			}
			p, ok := parsePort(v)
			if !ok {
				return fail("Invalid " + key + " parameter")
			}
			if key == xclientPORT {
				s.client = netip.AddrPortFrom(s.client.Addr(), p)
			} else {
				s.local = netip.AddrPortFrom(s.local.Addr(), p)
			}
		case xclientHELO:
			if unavailable {
				continue
			}
			d, ok := smtpHelo(v, true)
			if !ok {
				return fail("Invalid HELO parameter")
			}
			helo = d
		case xclientLOGIN:
			if !unavailable {
				login = v
			}
		case "PROTO":
			switch p := asciiUpper(v); p {
			case "SMTP", "ESMTP", "LMTP":
				proto = p
			default:
				return fail("Invalid PROTO parameter")
			}
		case "SESSION":
			if !unavailable {
				s.id = v
			}
		case "CLIENT-TRANSPORT":
			if !unavailable {
				s.endTLSSet, s.endTLS = true, strings.HasPrefix(v, "TLS")
			}
		case "DESTNAME":
			if !proxyproto.ValidDNSName(v) {
				return fail("Invalid DESTNAME parameter")
			}
			s.localName = v
		case "TIMEOUT":
			if _, err := strconv.ParseUint(v, 10, 32); err != nil {
				return fail("Invalid TIMEOUT parameter")
			}
		case "TTL":
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return fail("Invalid TTL parameter")
			}
			s.proxyTTL = n
		case "FORWARD":
			f, ok := decodeForward(v)
			if !ok {
				// client_connection_cmd_xclient replies and still takes the rest.
				_ = s.write(smtpReply(501, "5.5.4", "Invalid FORWARD parameter"))
				continue
			}
			s.forward = f
		}
	}
	if !s.addressesChanged() {
		_ = s.write(s.smtpBye("4.0.0", "Failed to reload configuration"))
		return "", true
	}
	// cmd_xclient_completed keeps the client's HELO unless XCLIENT sent one.
	*st = smtpState{bad: st.bad, helo: st.helo, heloValid: st.heloValid, oldSMTP: st.oldSMTP, heloSeen: st.heloSeen,
		proxyHelo: helo, proxyLogin: login, proxyProto: proto}
	return smtpReply(220, "", s.smtpHost()+" "+s.greeting), false
}

func isAlnum(c byte) bool { return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z' }

func cutPrefixFold(s, p string) (string, bool) {
	if len(s) >= len(p) && strings.EqualFold(s[:len(p)], p) {
		return s[len(p):], true
	}
	return s, false
}

// smtpAuth follows smtp_server_cmd_auth and cmd_auth in submission-login.
func (s *Session) smtpAuth(ctx context.Context, st *smtpState, params string) (string, bool) {
	if params == "" {
		return smtpReply(501, "5.5.4", "Missing SASL mechanism parameter"), false
	}
	args := strings.Split(params, " ")
	if len(args) > 2 {
		return smtpReply(501, "5.5.4", "Invalid parameters"), false
	}
	var ir *string
	if len(args) == 2 {
		v := args[1]
		if v == "=" {
			v = ""
		}
		ir = &v
	}
	s.authTried = true
	mech, f := s.authBegin(ctx, args[0], false)
	if f != nil {
		s.failed(f)
		return smtpFailLine(f), false
	}
	user, f, err := s.authenticate(ctx, mech, ir, smtpSASL{s})
	if err != nil {
		return "", true
	}
	if f != nil {
		s.failed(f)
		s.log.Info("authentication failed", "mech", mech, "user", f.user, "reason", f.reason())
		return smtpFailLine(f), false
	}
	if s.cfg.Submission.Mode != modeBackend {
		s.relaySession(ctx, st, user)
		return "", true
	}
	t, err := s.afterAuth(ctx, user)
	if line, end, ok := s.afterAuthLine("", err); ok {
		if end {
			_ = s.write(line)
			return "", true
		}
		return line, false
	}
	var res *backend.Result
	var b route.Backend
	if err == nil {
		res, b, err = s.connectBackend(ctx, user, t)
	}
	if err != nil {
		s.d.Metrics.SubmissionLogin("backend", "backend_failed")
		if pe := (*proxyError)(nil); errors.As(err, &pe) && pe.reply != "" && (pe.kind == failAuthReplied || pe.kind == failAuthTempfail) {
			if pe.reply[0] == '4' && !pe.limit {
				s.d.Metrics.TempFailure(s.ln.Proto, "backend")
			}
			if pe.close {
				_ = s.write(pe.reply)
				return "", true
			}
			return pe.reply, false
		}
		if !errors.Is(err, errProxyLoop) && !errors.As(err, new(*configError)) {
			s.d.Metrics.TempFailure(s.ln.Proto, "backend")
		}
		return smtpReply(454, "4.7.0", loginProxyFailureMsg), false
	}
	if err := s.write(res.Reply + "\r\n"); err != nil {
		_ = res.Conn.Close()
		return "", true
	}
	s.d.Metrics.SubmissionLogin("backend", "ok")
	s.splice(res, b, user, newSMTPTracker())
	return "", true
}

// smtpLogin is what the backend login sends for the client: the client's EHLO name, or
// what a trusted client's XCLIENT gave, and dovproxy's host name for its own EHLO.
func (s *Session) smtpLogin() backend.SMTPInfo {
	st := s.smtp
	if st == nil {
		return backend.SMTPInfo{}
	}
	helo := st.proxyHelo
	if helo == "" && st.heloValid {
		helo = st.helo
	}
	return backend.SMTPInfo{Hostname: s.smtpHost(), Helo: helo, Proto: st.proxyProto, OldSMTP: st.oldSMTP && st.heloSeen}
}

// noAnonymous is a login binary without anonymous_login_acceptable.
func (s *Session) noAnonymous() bool {
	return s.ln.Proto == protoSieve || s.ln.Proto == protoSubmission
}

// byeLine is the drain notice; submission's names the host.
func (s *Session) byeLine(spliced bool) string {
	if s.ln.Proto == protoSubmission {
		return s.smtpBye("4.3.2", "Server shutting down")
	}
	return byeLine(s.ln.Proto, spliced)
}
