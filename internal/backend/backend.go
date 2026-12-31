package backend

import (
	"bufio"
	"context"
	"dovproxy/internal/doveconf"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const tcpUserTimeout = 0x12

const (
	stageGreeting = "greeting"
	stageStartTLS = "starttls"
	stageLogin    = "login"
	stageXCLIENT  = "XCLIENT"
	stageEHLO     = "EHLO"
	xclientVerb   = "XCLIENT"
)

type Keepalive struct {
	Idle        time.Duration
	Interval    time.Duration
	Count       int
	UserTimeout time.Duration
}

type Dialer struct {
	Connect   time.Duration
	Keepalive Keepalive
	// Source is the address to connect from; the zero Addr lets the kernel pick.
	Source netip.Addr
	// TLS holds backend.tls, which each dial reads; nil connects in plaintext.
	TLS *TLSHolder
}

// Dial connects to addr, the address of backend id, and starts TLS there when the TLS
// d.TLS holds covers id. An empty id is a host outside the backends, which gets
// plaintext.
func (d *Dialer) Dial(ctx context.Context, id, addr string) (net.Conn, error) {
	ut := int(d.Keepalive.UserTimeout / time.Millisecond)
	var local net.Addr
	if d.Source.IsValid() {
		local = net.TCPAddrFromAddrPort(netip.AddrPortFrom(d.Source, 0))
	}
	nd := net.Dialer{
		LocalAddr: local,
		Timeout:   d.Connect,
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     d.Keepalive.Idle,
			Interval: d.Keepalive.Interval,
			Count:    d.Keepalive.Count,
		},
		Control: func(network, address string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeout, ut)
			})
			if err != nil {
				return err
			}
			return serr
		},
	}
	return d.TLS.Load().dial(ctx, &nd, id, addr, func(c net.Conn) net.Conn { return &pacedConn{Conn: c, d: d.Keepalive.UserTimeout} })
}

type ClientInfo struct {
	Client    netip.AddrPort
	Local     netip.AddrPort
	Session   string
	LocalName string
	TLS       bool
	// ClientID is imap-login's client_id, the client's ID pairs imap_id_retain keeps,
	// already quoted; proxy_write_id sends it first.
	ClientID string
	// ProxyTTL is the TTL the backend gets: the login process's proxy_ttl less one.
	ProxyTTL uint64
	// IgnoresCapResp is imap-login's client_ignores_capability_resp_code: the client
	// sent CAPABILITY before login.
	IgnoresCapResp bool
}

func (ci ClientInfo) transport() string {
	if ci.TLS {
		return "TLS"
	}
	return "insecure"
}

type Result struct {
	Conn    net.Conn
	Reader  *bufio.Reader
	Reply   string
	Trusted bool
	// Caps is imap-login's proxy_backend_capability at the end of an IMAP login, empty
	// when the backend listed none.
	Caps string
	// Untagged are the untagged lines imap-login forwards to the client during the
	// login.
	Untagged []string
}

type Error struct {
	Stage string
	Line  string
	Err   error
	// Reply is the backend's refusal of a submission login as submission-login's
	// proxy forwards it to the client, empty when it forwards none. LastEnh is the
	// enhanced code of its last line, read when the backend lists
	// ENHANCEDSTATUSCODES.
	Reply   string
	LastEnh string
	// Untagged are the untagged lines imap-login forwards to the client during the
	// login.
	Untagged []string
}

// ErrBadInput is a line the login process's proxy takes as invalid input from the
// backend, a protocol failure.
var ErrBadInput = errors.New("remote server sent invalid input")

// ErrNoSASL is a ManageSieve backend that lists no SASL mechanism: managesieve-login
// sends no credentials.
var ErrNoSASL = errors.New("server has disabled authentication (TLS required?)")

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("backend %s: %v", e.Stage, e.Err)
	}
	return fmt.Sprintf("backend %s: %q", e.Stage, e.Line)
}

func (e *Error) Unwrap() error { return e.Err }

type Login struct {
	Proto      string
	User       string
	MasterUser string
	MasterPass string
	Info       ClientInfo
	// NotTrusted sends no ID or XCLIENT with the client's details.
	NotTrusted bool
	// StartTLS, when set, makes the login send STARTTLS, STLS in POP3, after the
	// greeting and go on over the connection StartTLS returns, which reads the rest of
	// the stream from r.
	StartTLS func(c net.Conn, r io.Reader) (net.Conn, error)
	// SMTP is for a submission login.
	SMTP SMTPInfo
	// SieveArgs reads a ManageSieve backend line, with a CRLF after it, as
	// managesieve_parser_read_args does with a count of 2: the arguments it read, or
	// the parser's error. A ManageSieve login needs it.
	SieveArgs func(line string) ([]SieveArg, error)
}

// ErrNoStartTLS is a server whose capabilities lack STARTTLS, a failure of its
// configuration for Dovecot's login proxy.
var ErrNoStartTLS = errors.New("STARTTLS not supported")

// SieveArg is an argument a ManageSieve parser read: an atom, or a string.
type SieveArg struct {
	Atom bool
	S    string
}

// Every read and write in Do runs under ctx's deadline.
func (l *Login) Do(ctx context.Context, c net.Conn) (*Result, error) {
	d, _ := ctx.Deadline()
	if err := c.SetDeadline(d); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	bc := &bconn{c: c, r: bufio.NewReaderSize(c, 16*1024)}
	var res *Result
	var err error
	switch l.Proto {
	case "imap":
		res, err = l.imap(bc)
	case "pop3":
		res, err = l.pop3(bc)
	case "sieve":
		res, err = l.sieve(bc)
	case "submission":
		res, err = l.submission(bc)
	default:
		err = fmt.Errorf("unknown protocol %q", l.Proto)
	}
	if err != nil {
		return nil, err
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	res.Conn = bc.c
	res.Reader = bc.r
	return res, nil
}

// startTLS switches b to the connection l.StartTLS makes after the server accepted
// STARTTLS.
func (l *Login) startTLS(b *bconn) error {
	c, err := l.StartTLS(b.c, b.r)
	if err != nil {
		return &Error{Stage: stageStartTLS, Err: err}
	}
	b.c, b.r = c, bufio.NewReaderSize(c, 16*1024)
	return nil
}

func (l *Login) plain() string {
	return base64.StdEncoding.EncodeToString([]byte(l.User + "\x00" + l.MasterUser + "\x00" + l.MasterPass))
}

type bconn struct {
	c net.Conn
	r *bufio.Reader
}

// maxLine is MAX_PROXY_INPUT_SIZE in Dovecot 2.4.5 login-proxy.c.
const maxLine = 4096

// line reads a backend line as the login processes' proxies get it: without the LF and
// one CR before it, as i_stream_next_line strips them, and up to its first NUL, where
// the C string ends.
func (b *bconn) line(stage string) (string, error) {
	var buf []byte
	for {
		chunk, err := b.r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > maxLine {
			return "", &Error{Stage: stage, Err: fmt.Errorf("%w: Too long input line", ErrBadInput)}
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return "", &Error{Stage: stage, Err: err}
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(buf), "\n"), "\r")
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	return s, nil
}

func (b *bconn) send(stage, s string) error {
	if _, err := io.WriteString(b.c, s+"\r\n"); err != nil {
		return &Error{Stage: stage, Err: err}
	}
	return nil
}

func imapQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// imapBegins is imap_reply_begins: prefix in any case, then a space or the end.
func imapBegins(line, prefix string) (string, bool) {
	rest, ok := cutFold(line, prefix)
	switch {
	case !ok:
		return "", false
	case rest == "":
		return rest, true
	case rest[0] == ' ':
		return rest[1:], true
	}
	return "", false
}

// cutFold is str_begins_icase.
func cutFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return "", false
	}
	return s[len(prefix):], true
}

// hasCap is str_array_icase_find over a capability list split at each space.
func hasCap(caps, c string) bool {
	for _, x := range strings.Split(caps, " ") {
		if equalFold(x, c) {
			return true
		}
	}
	return false
}

var errNoIMAP4rev1 = fmt.Errorf("%w: Remote server doesn't support IMAP4rev1", ErrBadInput)

// imap follows imap-login's proxy: the banner's capabilities decide whether ID goes
// out, whether a CAPABILITY command asks for them, and whether AUTHENTICATE carries
// the initial response; the three go out together, and the replies are read as
// imap_proxy_parse_line reads them. dovproxy asks for no MULTIPLEX.
func (l *Login) imap(b *bconn) (_ *Result, err error) {
	res := &Result{}
	defer func() {
		if e := (*Error)(nil); errors.As(err, &e) {
			e.Untagged = res.Untagged
		}
	}()
	g, err := b.line(stageGreeting)
	if err != nil {
		return nil, err
	}
	rest, ok := cutFold(g, "* OK ")
	if !ok {
		return nil, &Error{Stage: stageGreeting, Line: g}
	}
	sasl, sendID, known := false, false, false
	if c, ok := cutFold(rest, "[CAPABILITY "); ok {
		c, _, _ = strings.Cut(c, "]")
		if !hasCap(c, "IMAP4rev1") {
			return nil, &Error{Stage: stageGreeting, Err: errNoIMAP4rev1}
		}
		sasl, sendID, known = hasCap(c, "SASL-IR"), hasCap(c, "ID") && !l.NotTrusted, true
		res.Caps = c
	}
	var out []string
	if sendID {
		out = append(out, l.imapID())
	}
	if l.StartTLS != nil {
		// proxy_write_starttls: capabilities from the banner must list STARTTLS.
		if known && !hasCap(res.Caps, "STARTTLS") {
			return nil, &Error{Stage: stageStartTLS, Err: ErrNoStartTLS}
		}
		if err := b.send(stageStartTLS, strings.Join(append(out, "S STARTTLS"), "\r\n")); err != nil {
			return nil, err
		}
		out = nil
		for {
			s, err := b.line(stageStartTLS)
			if err != nil {
				return nil, err
			}
			if rest, ok := strings.CutPrefix(s, "S "); ok {
				if _, ok := imapBegins(rest, "OK"); !ok {
					return nil, &Error{Stage: stageStartTLS, Line: s}
				}
				break
			}
			if _, err := imapLine(s, res); err != nil {
				return nil, err
			}
		}
		if err := l.startTLS(b); err != nil {
			return nil, err
		}
	}
	if !known || l.Info.IgnoresCapResp {
		out = append(out, "P3 CAPABILITY")
	}
	auth := "P2 AUTHENTICATE PLAIN"
	if sasl {
		auth += " " + l.plain()
	}
	if err := b.send(stageLogin, strings.Join(append(out, auth), "\r\n")); err != nil {
		return nil, err
	}
	sent := sasl
	for {
		s, err := b.line(stageLogin)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(s, "+") {
			// dsasl PLAIN takes one empty challenge before it has sent its response,
			// and base64_decode skips space, tab, CR and LF.
			if sent || strings.Trim(s[1:], " \t\r\n") != "" {
				return nil, &Error{Stage: stageLogin, Line: s}
			}
			if err := b.send(stageLogin, l.plain()); err != nil {
				return nil, err
			}
			sent = true
			continue
		}
		if ok, err := imapLine(s, res); err != nil {
			return nil, err
		} else if ok {
			return res, nil
		}
	}
}

// imapLine takes one line after the banner as imap_proxy_parse_line does; ok is the
// end of the login.
func imapLine(s string, res *Result) (bool, error) {
	if rest, ok := imapBegins(s, "P2 OK"); ok {
		res.Reply = "OK " + rest
		return true, nil
	}
	if strings.HasPrefix(s, "P2 ") {
		return false, &Error{Stage: stageLogin, Line: s}
	}
	if c, ok := cutFold(s, "* CAPABILITY "); ok {
		if !hasCap(c, "IMAP4rev1") {
			return false, &Error{Stage: stageLogin, Err: errNoIMAP4rev1}
		}
		res.Caps = c
		return false, nil
	}
	if strings.HasPrefix(s, "P3 ") {
		return false, nil
	}
	if rest, ok := cutFold(s, "P1 "); ok {
		if _, ok := imapBegins(rest, "NO [SERVERBUG]"); ok {
			return false, &Error{Stage: "ID", Line: s}
		}
		res.Trusted = strings.HasPrefix(rest, "OK") && strings.Contains(s, "Trusted")
		return false, nil
	}
	if _, ok := cutFold(s, "* ID "); ok {
		return false, nil
	}
	if _, ok := cutFold(s, "* MULTIPLEX "); ok {
		return false, &Error{Stage: stageLogin, Err: fmt.Errorf("%w: MULTIPLEX started without being requested", ErrBadInput)}
	}
	if _, ok := imapBegins(s, "* BYE"); ok {
		return false, nil
	}
	if strings.HasPrefix(s, "* ") {
		res.Untagged = append(res.Untagged, s)
	}
	return false, nil
}

// imapID is proxy_write_id's ID command with dovproxy's fields.
func (l *Login) imapID() string {
	fields := []string{
		"x-originating-ip", doveconf.IPString(l.Info.Client.Addr()),
		"x-originating-port", strconv.Itoa(int(l.Info.Client.Port())),
		"x-connected-ip", doveconf.IPString(l.Info.Local.Addr()),
		"x-connected-port", strconv.Itoa(int(l.Info.Local.Port())),
		"x-session-ext-id", l.Info.Session,
		"x-proxy-ttl", strconv.FormatUint(l.Info.ProxyTTL, 10),
	}
	if l.Info.LocalName != "" {
		fields = append(fields, "x-connected-name", l.Info.LocalName)
	}
	fields = append(fields, "x-client-transport", l.Info.transport())
	q := make([]string, len(fields))
	for i, f := range fields {
		q[i] = imapQuote(f)
	}
	if l.Info.ClientID != "" {
		q = append([]string{l.Info.ClientID}, q...)
	}
	return "P1 ID (" + strings.Join(q, " ") + ")"
}

func (l *Login) xclient() string {
	parts := []string{
		xclientVerb,
		"ADDR=" + doveconf.IPString(l.Info.Client.Addr()),
		"PORT=" + strconv.Itoa(int(l.Info.Client.Port())),
		"DESTADDR=" + doveconf.IPString(l.Info.Local.Addr()),
		"DESTPORT=" + strconv.Itoa(int(l.Info.Local.Port())),
		"SESSION=" + l.Info.Session,
		"TTL=" + strconv.FormatUint(l.Info.ProxyTTL, 10),
	}
	if l.Info.LocalName != "" {
		parts = append(parts, "DESTNAME="+l.Info.LocalName)
	}
	parts = append(parts, "CLIENT-TRANSPORT="+l.Info.transport())
	return strings.Join(parts, " ")
}

func (l *Login) pop3(b *bconn) (*Result, error) {
	g, err := b.line(stageGreeting)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(g, "+OK") {
		return nil, &Error{Stage: stageGreeting, Line: g}
	}
	res := &Result{}
	var s string
	if l.StartTLS != nil {
		if err = b.send(stageStartTLS, "STLS"); err != nil {
			return nil, err
		}
		if s, err = b.line(stageStartTLS); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(s, "+OK") {
			return nil, &Error{Stage: stageStartTLS, Line: s}
		}
		if err = l.startTLS(b); err != nil {
			return nil, err
		}
	}
	if strings.HasPrefix(g, "+OK [XCLIENT]") && !l.NotTrusted {
		if err = b.send(stageXCLIENT, l.xclient()); err != nil {
			return nil, err
		}
		if s, err = b.line(stageXCLIENT); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(s, "+OK") {
			return nil, &Error{Stage: stageXCLIENT, Line: s}
		}
		res.Trusted = true
	}
	if err = b.send(stageLogin, "AUTH PLAIN "+l.plain()); err != nil {
		return nil, err
	}
	s, err = b.line(stageLogin)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(s, "+OK") {
		return nil, &Error{Stage: stageLogin, Line: s}
	}
	res.Reply = s
	return res, nil
}

func sieveStatus(s string) string {
	for _, p := range []string{"OK", "NO", "BYE"} {
		if _, ok := imapBegins(s, p); ok {
			return p
		}
	}
	return ""
}

// equalFold is strcasecmp for an ASCII p.
func equalFold(s, p string) bool {
	rest, ok := cutFold(s, p)
	return ok && rest == ""
}

// sieveGreeting reads one line of the greeting, or of the capabilities after STARTTLS,
// as proxy_input_capability does: ok at the OK that ends it, an error for a line
// managesieve-login fails, and SASL, XCLIENT and STARTTLS noted from their capability
// lines.
func (l *Login) sieveGreeting(stage, s string, sasl, xclient, starttls *bool) (bool, error) {
	bad := func(why string) (bool, error) {
		return false, &Error{Stage: stage, Err: fmt.Errorf("%w: %s: %q", ErrBadInput, why, s)}
	}
	args, err := l.SieveArgs(s)
	switch {
	case err != nil:
		return bad("Protocol parse error in capability/greeting line: " + err.Error())
	case len(args) == 0:
		return bad("Remote returned with invalid capability/greeting line")
	case args[0].Atom:
		switch sieveStatus(args[0].S) {
		case "OK":
			return true, nil
		case "":
			return bad("Remote sent invalid response")
		}
		return false, &Error{Stage: stage, Line: s}
	case equalFold(args[0].S, "SASL"):
		if len(args) < 2 || args[1].Atom {
			return bad("Server returned erroneous SASL capability")
		}
		*sasl = *sasl || args[1].S != ""
	case equalFold(args[0].S, "STARTTLS"):
		*starttls = true
	case equalFold(args[0].S, "XCLIENT"):
		*xclient = true
	}
	return false, nil
}

// sieveCaps reads capability lines up to the OK that ends them.
func (l *Login) sieveCaps(b *bconn, stage string, sasl, xclient, starttls *bool) error {
	for {
		s, err := b.line(stage)
		if err != nil {
			return err
		}
		if ok, err := l.sieveGreeting(stage, s, sasl, xclient, starttls); err != nil {
			return err
		} else if ok {
			return nil
		}
	}
}

func (l *Login) sieve(b *bconn) (*Result, error) {
	res := &Result{}
	sasl, xclient, starttls := false, false, false
	if err := l.sieveCaps(b, stageGreeting, &sasl, &xclient, &starttls); err != nil {
		return nil, err
	}
	if l.StartTLS != nil {
		// RFC 5804 2.2: the server sends its capabilities again after the handshake.
		if !starttls {
			return nil, &Error{Stage: stageStartTLS, Err: ErrNoStartTLS}
		}
		if err := b.send(stageStartTLS, "STARTTLS"); err != nil {
			return nil, err
		}
		s, err := b.line(stageStartTLS)
		if err != nil {
			return nil, err
		}
		if sieveStatus(s) != "OK" {
			return nil, &Error{Stage: stageStartTLS, Line: s}
		}
		if err := l.startTLS(b); err != nil {
			return nil, err
		}
		sasl, xclient = false, false
		if err := l.sieveCaps(b, stageStartTLS, &sasl, &xclient, &starttls); err != nil {
			return nil, err
		}
	}
	if xclient && !l.NotTrusted {
		if err := b.send(stageXCLIENT, l.xclient()); err != nil {
			return nil, err
		}
		s, err := b.line(stageXCLIENT)
		if err != nil {
			return nil, err
		}
		if sieveStatus(s) != "OK" {
			return nil, &Error{Stage: stageXCLIENT, Line: s}
		}
		res.Trusted = true
	}
	if !sasl {
		return nil, &Error{Stage: "capability", Err: ErrNoSASL}
	}
	if err := b.send(stageLogin, `AUTHENTICATE "PLAIN" "`+l.plain()+`"`); err != nil {
		return nil, err
	}
	s, err := b.line(stageLogin)
	if err != nil {
		return nil, err
	}
	if sieveStatus(s) == "OK" {
		res.Reply = s
		return res, nil
	}
	return nil, &Error{Stage: stageLogin, Line: s}
}
