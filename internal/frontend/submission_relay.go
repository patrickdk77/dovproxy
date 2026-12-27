package frontend

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/textproto"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/config"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/ossl"
	"dovproxy/internal/route"
)

const (
	// CLIENT_IDLE_TIMEOUT_MSECS in the submission service.
	smtpClientIdle = 10 * time.Minute
	// The submission_relay_connect_timeout and submission_relay_command_timeout
	// defaults, which own mode uses.
	relayConnectDefault = 30 * time.Second
	relayCommandDefault = 5 * time.Minute
	// SUBMISSION_MAX_WAIT_QUIT_REPLY_MSECS: how long QUIT waits for the relay's reply.
	relayQuitWait = 2 * time.Second
)

// relayError is a relay that could not take the session, with the text the client's
// 421 gets and its enhanced code, 4.4.0 when empty, as backend_relay_handle_relay_reply
// words it.
type relayError struct {
	text string
	err  error
	enh  string
}

func (e *relayError) Error() string { return fmt.Sprintf("%s: %v", e.text, e.err) }

func (e *relayError) Unwrap() error { return e.err }

// relayRefusal is a relay reply that ends the session.
type relayRefusal struct{ rr relayReply }

func (e *relayRefusal) Error() string {
	return fmt.Sprintf("%d %s", e.rr.code, strings.Join(e.rr.lines, " / "))
}

const (
	relayConnectFailed = "Failed to connect to relay server (connect)"
	relayDNSFailed     = "Failed to connect to relay server (DNS lookup)"
	relayLost          = "Lost connection to relay server (connection lost)"
	relayTimedOut      = "Lost connection to relay server (timed out)"
	relayBadReply      = "Lost connection to relay server (bad reply)"
	relayNotEstablish  = "Failed to establish relay connection"
	relayInternal      = "Internal error occurred. Refer to server log for more information."
)

// relayRefused is backend_relay_handle_relay_reply and backend_relay_ready_cb for a
// reply that fails the relay connection: a 530 is an internal error, any other the
// relay connection that could not be set up.
func relayRefused(stage string, rr relayReply) error {
	err := fmt.Errorf("%s: %d %s", stage, rr.code, strings.Join(rr.lines, " / "))
	if rr.code == 530 {
		return &relayError{relayInternal, err, "4.3.5"}
	}
	return &relayError{text: relayNotEstablish, err: err}
}

// relay is the SMTP connection to the relay.
type relay struct {
	raw     net.Conn
	conn    net.Conn
	r       *textproto.Reader
	w       *textproto.Writer
	caps    smtpCaps
	size    uint64
	xclient []string
	cmdWait time.Duration
	// xclientDue is a trusted relay's XCLIENT, which goes before the first MAIL.
	xclientDue bool
	// oldSMTP is a relay that refused EHLO as unknown, which gets HELO from then on.
	oldSMTP bool
	// quitSent is set once QUIT went out. sending is set from a 354 or the first
	// byte of a BDAT command until the next reply is read: the relay is inside a
	// message.
	quitSent, sending bool
}

func (rl *relay) close() {
	if rl != nil {
		_ = rl.conn.Close()
		_ = rl.raw.Close()
	}
}

// drop closes the connection as smtp_client_connection_disconnect does: it writes
// QUIT first and reads no reply, unless QUIT went out already, the relay is inside a
// message, or a TLS handshake started and has not finished. When the TLS client
// can't be built, QUIT goes out in the clear on the plain connection.
func (rl *relay) drop() {
	if rl == nil {
		return
	}
	if rl.w != nil && !rl.quitSent && !rl.sending && rl.conn.SetWriteDeadline(time.Now().Add(relayQuitWait)) == nil {
		rl.quitSent = rl.w.PrintfLine("QUIT") == nil
	}
	rl.close()
}

// relayReply is one reply as smtp-client reads it from the relay: the code, the
// enhanced code, empty when it has none, and the text of each line, without its
// enhanced code.
type relayReply struct {
	code  int
	lines []string
	enh   string
}

func (rr relayReply) ok() bool { return rr.code/100 == 2 }

// cmd sends a command line and reads its reply.
func (rl *relay) cmd(line string) (relayReply, error) {
	if err := rl.conn.SetDeadline(time.Now().Add(rl.cmdWait)); err != nil {
		return relayReply{}, &relayError{text: relayLost, err: err}
	}
	if err := rl.w.PrintfLine("%s", line); err != nil {
		return relayReply{}, &relayError{text: relayLost, err: err}
	}
	return rl.readBy(time.Now().Add(rl.cmdWait), strings.HasPrefix(line, "EHLO "))
}

// quit sends QUIT and waits SUBMISSION_MAX_WAIT_QUIT_REPLY_MSECS for the reply.
func (rl *relay) quit() {
	rl.quitSent = true
	if rl.conn.SetDeadline(time.Now().Add(relayQuitWait)) == nil && rl.w.PrintfLine("QUIT") == nil {
		_, _ = rl.readBy(time.Now().Add(relayQuitWait), false)
	}
}

func (rl *relay) read() (relayReply, error) { return rl.readBy(time.Now().Add(rl.cmdWait), false) }

// readBy reads one reply, to EHLO when ehlo is set, as smtp-client's reply parser does:
// each line through relayLine, no limit on the reply's size, and enhanced codes read
// once the relay listed ENHANCEDSTATUSCODES, but never in a reply to EHLO.
func (rl *relay) readBy(deadline time.Time, ehlo bool) (relayReply, error) {
	rl.sending = false
	if err := rl.conn.SetReadDeadline(deadline); err != nil {
		return relayReply{}, &relayError{text: relayLost, err: err}
	}
	var rr relayReply
	for {
		l, err := rl.r.ReadLine()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return relayReply{}, &relayError{text: relayTimedOut, err: err}
			}
			return relayReply{}, &relayError{text: relayLost, err: err}
		}
		code, more, text, ok := relayLine(l, ehlo && len(rr.lines) == 0)
		if !ok || rr.code != 0 && code != rr.code {
			return relayReply{}, &relayError{text: relayBadReply, err: fmt.Errorf("bad reply line %q", l)}
		}
		rr.code = code
		rr.lines = append(rr.lines, text)
		if !more {
			if rl.caps&capEnhanced != 0 && !ehlo {
				rr.enh = replyEnhanced(&rr)
			}
			return rr, nil
		}
	}
}

// relayLine is one reply line as smtp_reply_parse_more takes it: a code of 2 to 5, 0 to
// 5 and a digit, and text of tab and printable ASCII. In the first line of a 250 reply
// to EHLO, a domain of those bytes but space may be followed by a space and any byte
// below 128 but CR and LF. net/textproto's ReadResponse refuses a code without text,
// which RFC 5321 allows, so the line goes through backend.SMTPLine first.
func relayLine(l string, ehloFirst bool) (code int, more bool, text string, ok bool) {
	code, more, text, ok = backend.SMTPLine(l)
	if !ok || l[0] < '2' || l[1] > '5' {
		return 0, false, "", false
	}
	if !ehloFirst || code != 250 {
		return code, more, text, allTextstr(text)
	}
	i := 0
	for i < len(text) && text[i] != ' ' && isTextstr(text[i]) {
		i++
	}
	if i < len(text) && text[i] == ' ' {
		for i++; i < len(text) && text[i] < 0x80 && text[i] != '\r' && text[i] != '\n'; i++ {
		}
	}
	return code, more, text, i == len(text)
}

// replyEnhanced follows smtp_reply_parser_parse_enhanced_code over the lines of rr:
// each line of more than five bytes, up to one without a valid code, loses a valid
// code at its start. The reply's code is the first line's when its class is the
// reply's. A later line with another valid code leaves it; a later line of more than
// five bytes without a valid code drops it.
func replyEnhanced(rr *relayReply) string {
	var cur [3]int
	for i, t := range rr.lines {
		if len(t) <= 5 {
			continue
		}
		code, pos, ok := parseEnhCode(t)
		if !ok {
			return ""
		}
		rr.lines[i] = t[pos:]
		if pos < len(t) && t[pos] == ' ' {
			rr.lines[i] = t[pos+1:]
		} else {
			continue
		}
		if code[0] != rr.code/100 || i > 0 && code != cur {
			continue
		}
		cur = code
	}
	if cur[0] == 0 {
		return ""
	}
	return strconv.Itoa(cur[0]) + "." + strconv.Itoa(cur[1]) + "." + strconv.Itoa(cur[2])
}

// parseEnhCode is smtp_reply_parse_enhanced_code: class, subject and detail of one to
// three digits each, and where the code ends.
func parseEnhCode(t string) ([3]int, int, bool) {
	var code [3]int
	if len(t) < 2 || t[1] != '.' || t[0] != '2' && t[0] != '4' && t[0] != '5' {
		return code, 0, false
	}
	code[0] = int(t[0] - '0')
	p := 2
	for part := 1; part <= 2; part++ {
		digits := 0
		for p < len(t) && isDigit(t[p]) && digits < 3 {
			code[part] = code[part]*10 + int(t[p]-'0')
			p++
			digits++
		}
		if digits == 0 {
			return code, 0, false
		}
		if part == 1 {
			if p >= len(t) || t[p] != '.' {
				return code, 0, false
			}
			p++
		}
	}
	return code, p, true
}

// ehlo sends EHLO and reads the capabilities smtp_client_connection reads from it. A
// 500 or 502 makes it try HELO, as smtp_client_connection_handshake_cb does, which
// leaves no capabilities.
func (rl *relay) ehlo(host string) error {
	verb := kwEHLO
	if rl.oldSMTP {
		verb = kwHELO
	}
	rr, err := rl.cmd(verb + " " + host)
	if err != nil {
		return err
	}
	if !rr.ok() {
		if !rl.oldSMTP && (rr.code == 500 || rr.code == 502) {
			rl.oldSMTP = true
			return rl.ehlo(host)
		}
		return relayRefused(verb, rr)
	}
	rl.parseCaps(rr)
	return nil
}

// parseCaps reads the capability lines as smtp_client_connection_handshake_cb does: it
// skips a line ehloLine refuses, takes SIZE from the first parameter and leaves SIZE
// out when that is no number, and takes XCLIENT's names from the parameters.
func (rl *relay) parseCaps(rr relayReply) {
	rl.caps, rl.size, rl.xclient = 0, 0, nil
	for _, l := range rr.lines[1:] {
		kw, params, ok := ehloLine(l)
		if !ok {
			continue
		}
		c := smtpCapByName(kw)
		switch c {
		case capSize:
			if len(params) > 0 {
				n, err := strconv.ParseUint(params[0], 10, 64)
				if err != nil {
					continue
				}
				rl.size = n
			}
		case capXCLIENT:
			rl.xclient = params
		}
		rl.caps |= c
	}
}

// ehloLine reads a capability line's parameters as smtp_ehlo_line_parse does: after
// the keyword, the end of the line, or one space and parameters of '!' to '~' one
// space apart, of which only the first may be empty. The keyword needs no check,
// since every name smtpCapByName knows is one smtp_ehlo_line_parse takes.
func ehloLine(l string) (key string, params []string, ok bool) {
	key, rest, more := strings.Cut(l, " ")
	if !more {
		return key, nil, true
	}
	params = strings.Split(rest, " ")
	for j, p := range params {
		if p == "" && j > 0 {
			return "", nil, false
		}
		for k := 0; k < len(p); k++ {
			if p[k] < '!' || p[k] > '~' {
				return "", nil, false
			}
		}
	}
	return key, params, true
}

// osslConn runs a TLS client through internal/ossl over a socket.
type osslConn struct {
	net.Conn
	c   *ossl.Client
	buf []byte
}

func (o *osslConn) flush() error {
	if out := o.c.Output(); len(out) > 0 {
		if _, err := o.Conn.Write(out); err != nil {
			return err
		}
	}
	return nil
}

func (o *osslConn) more() error {
	n, err := o.Conn.Read(o.buf)
	if n > 0 {
		if ferr := o.c.Feed(o.buf[:n]); ferr != nil {
			return ferr
		}
	}
	if n > 0 {
		return nil
	}
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	return err
}

func (o *osslConn) handshake() error {
	for {
		done, err := o.c.Handshake()
		if ferr := o.flush(); ferr != nil && err == nil {
			err = ferr
		}
		if err != nil || done {
			return err
		}
		if err := o.more(); err != nil {
			return err
		}
	}
}

func (o *osslConn) Read(b []byte) (int, error) {
	for {
		n, err := o.c.Read(b)
		if ferr := o.flush(); ferr != nil && err == nil {
			err = ferr
		}
		if n > 0 || err != nil {
			return n, err
		}
		if err := o.more(); err != nil {
			return 0, err
		}
	}
}

func (o *osslConn) Write(b []byte) (int, error) {
	done := 0
	for done < len(b) {
		n, err := o.c.Write(b[done:])
		if ferr := o.flush(); ferr != nil && err == nil {
			err = ferr
		}
		if err != nil {
			return done, err
		}
		done += n
		if n == 0 {
			if err := o.more(); err != nil {
				return done, err
			}
		}
	}
	return done, nil
}

func (o *osslConn) Close() error {
	o.c.Shutdown()
	_ = o.SetWriteDeadline(time.Now().Add(noticeWait))
	_ = o.flush()
	o.c.Free()
	return o.Conn.Close()
}

// relayTLS makes the TLS client for the relay from the settings an SMTP client of
// Dovecot's takes, reading the files they name now. The caller runs the handshake.
func (s *Session) relayTLS(raw net.Conn) (*osslConn, error) {
	sc := s.cfg.Submission
	v := s.cfg.Snap.RelayTLS
	set := ossl.ClientSettings{Host: sc.Relay.Host, Tickets: true,
		Verify:      v["ssl_client_require_valid_cert"] == "yes" && sc.Relay.Verify,
		CADir:       v["ssl_client_ca_dir"],
		KeyPassword: v["ssl_client_key_password"], MinProtocol: v["ssl_min_protocol"], CipherList: v["ssl_cipher_list"],
		CipherSuites: v["ssl_cipher_suites"], CurveList: v["ssl_curve_list"], CertHashAlgo: v["ssl_peer_certificate_fingerprint_hash"],
		CryptoDevice: v["ssl_crypto_device"]}
	if !sc.Dovecot {
		set.Verify = true
	}
	for _, opt := range strings.FieldsFunc(v["ssl_options"], func(c rune) bool { return c == ' ' || c == ',' }) {
		switch strings.ToLower(opt) {
		case "compression":
			set.Compression = true
		case "no_ticket":
			set.Tickets = false
		}
	}
	for _, f := range []struct {
		key string
		to  *string
	}{{setSSLClientCAFile, &set.CA}, {setSSLClientCertFile, &set.Cert}, {setSSLClientKeyFile, &set.Key}} {
		p := v[f.key]
		if p == "" {
			continue
		}
		if c, ok := strings.CutPrefix(p, "inline:"); ok {
			*f.to = c
			continue
		}
		data, err := os.ReadFile(p) // #nosec G304 -- the operator's path, opened as written, as Dovecot does; filepath.Clean would open another file after a symlink
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.key, err)
		}
		*f.to = string(data)
	}
	c, err := ossl.NewClientNoALPN(set)
	if err != nil {
		return nil, err
	}
	return &osslConn{Conn: raw, c: c, buf: make([]byte, 16*1024)}, nil
}

// relayCreds are the relay login: in own mode relay.user, or relay.master_user for
// the user who logged in, with the password file; in dovecot mode the
// submission_relay_* settings, expanded for the user.
func (s *Session) relayCreds(login string) (user, master, pass string, err error) {
	r := s.cfg.Submission.Relay
	if r.PasswordFile != "" {
		pass, err = config.ReadSecret(r.PasswordFile)
		if r.MasterUser != "" {
			return login, r.MasterUser, pass, err
		}
		return r.User, "", pass, err
	}
	vars := s.vars(s.localName, expandReload)
	// The submission service expands them with the mail user's name, which the login
	// process's variables cut.
	vars["user"] = login
	for _, x := range []struct {
		v   string
		out *string
	}{{r.User, &user}, {r.MasterUser, &master}, {r.Password, &pass}} {
		if *x.out, err = varExpand(x.v, vars); err != nil {
			return "", "", "", err
		}
	}
	return user, master, pass, nil
}

// dialRelay connects and logs in to the relay the way the submission service's
// smtp-client does: EHLO, STARTTLS and EHLO again, then AUTH and EHLO again when a
// user is set, with XCLIENT first for a trusted relay, or after that EHLO when only it
// lists XCLIENT. A trusted relay without AUTH gets its XCLIENT before the first MAIL.
func (s *Session) dialRelay(ctx context.Context, st *smtpState) (*relay, error) {
	sc := s.cfg.Submission
	rc := sc.Relay
	addr := net.JoinHostPort(rc.Host, strconv.Itoa(rc.Port))
	connect := rc.ConnectTimeout
	if connect <= 0 {
		connect = relayConnectDefault
	}
	wait := rc.CommandTimeout
	if wait <= 0 {
		wait = relayCommandDefault
	}
	d := net.Dialer{Timeout: connect, KeepAliveConfig: net.KeepAliveConfig{Enable: true,
		Idle: s.d.Dialer.Keepalive.Idle, Interval: s.d.Dialer.Keepalive.Interval, Count: s.d.Dialer.Keepalive.Count}}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) {
			return nil, &relayError{text: relayDNSFailed, err: err}
		}
		return nil, &relayError{text: relayConnectFailed, err: err}
	}
	// smtp-client gives each step before the connection is ready the connect
	// timeout, and a step that runs out fails the connect.
	rl := &relay{raw: raw, conn: raw, cmdWait: connect}
	fail := func(err error) (*relay, error) {
		rl.drop()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			err = &relayError{text: relayConnectFailed, err: err}
		}
		return nil, err
	}
	if err = raw.SetDeadline(time.Now().Add(connect)); err != nil {
		return fail(&relayError{text: relayConnectFailed, err: err})
	}
	rl.w = textproto.NewWriter(bufio.NewWriter(raw))
	if rc.TLS == relayImplicit {
		tc, terr := s.relayTLS(raw)
		if terr != nil {
			return fail(&relayError{text: relayConnectFailed, err: terr})
		}
		rl.w = nil
		if err = tc.handshake(); err != nil {
			tc.c.Free()
			return fail(&relayError{text: relayConnectFailed, err: err})
		}
		rl.conn = tc
	}
	rl.r, rl.w = textproto.NewReader(bufio.NewReader(rl.conn)), textproto.NewWriter(bufio.NewWriter(rl.conn))
	g, err := rl.read()
	if err != nil {
		return fail(err)
	}
	switch {
	case g.code != 220 && g.ok():
		return fail(&relayError{text: relayBadReply, err: textError(fmt.Sprintf("Received inappropriate greeting: %d", g.code))})
	case g.code != 220:
		return fail(relayRefused("greeting", g))
	}
	if err = rl.ehlo(s.smtpHost()); err != nil {
		return fail(err)
	}
	if rc.TLS == relayStartTLS {
		if rl.caps&capStartTLS == 0 {
			return fail(&relayError{text: relayConnectFailed, err: errors.New("the relay does not offer STARTTLS")})
		}
		rr, cerr := rl.cmd("STARTTLS")
		if cerr != nil {
			return fail(cerr)
		}
		if !rr.ok() {
			return fail(relayRefused("STARTTLS", rr))
		}
		if err = raw.SetDeadline(time.Now().Add(connect)); err != nil {
			return fail(&relayError{text: relayConnectFailed, err: err})
		}
		tc, terr := s.relayTLS(raw)
		if terr != nil {
			return fail(&relayError{text: relayConnectFailed, err: terr})
		}
		rl.w = nil
		if err = tc.handshake(); err != nil {
			tc.c.Free()
			return fail(&relayError{text: relayConnectFailed, err: err})
		}
		rl.conn = tc
		rl.r, rl.w = textproto.NewReader(bufio.NewReader(rl.conn)), textproto.NewWriter(bufio.NewWriter(rl.conn))
		if err = rl.ehlo(s.smtpHost()); err != nil {
			return fail(err)
		}
	}
	user, master, pass, err := s.relayCreds(st.user)
	if err != nil {
		return fail(&relayError{text: relayNotEstablish, err: err})
	}
	rl.xclientDue = rc.Trusted
	if user == "" {
		rl.cmdWait = wait
		return rl, nil
	}
	if err = s.relayXclient(rl, st); err != nil {
		return fail(err)
	}
	if rl.caps&capAuth == 0 {
		return fail(&relayError{text: relayConnectFailed, err: textError("Authentication not supported")})
	}
	authid, authzid := user, ""
	if master != "" {
		authid, authzid = master, user
	}
	ir := base64.StdEncoding.EncodeToString([]byte(authzid + "\x00" + authid + "\x00" + pass))
	line := "AUTH PLAIN " + ir
	held := len(line) > smtpBaseLineLimit
	if held {
		line = "AUTH PLAIN"
	}
	rr, err := rl.cmd(line)
	if err != nil {
		return fail(err)
	}
	// smtp_client_connection_auth_cb: a held response goes after one 334 line
	// without text, and any other 334 fails the authentication.
	if held && rr.code == 334 && len(rr.lines) == 1 && rr.lines[0] == "" {
		if rr, err = rl.cmd(ir); err != nil {
			return fail(err)
		}
	}
	if rr.code == 334 {
		return fail(&relayError{text: relayConnectFailed, err: fmt.Errorf("AUTH: %d %s", rr.code, strings.Join(rr.lines, " / "))})
	}
	if !rr.ok() {
		return fail(relayRefused("AUTH", rr))
	}
	if err = rl.ehlo(s.smtpHost()); err != nil {
		return fail(err)
	}
	if err := s.relayXclient(rl, st); err != nil {
		return fail(err)
	}
	rl.cmdWait = wait
	return rl, nil
}

// relayXclient follows smtp_client_connection_send_xclient with the proxy data the
// submission service gives a trusted relay: HELO, PROTO, LOGIN, SESSION, PORT, ADDR,
// DESTPORT and DESTADDR, each only when the relay lists it, in commands of at most
// 512 bytes, then EHLO again. A 421 reply ends the session; another refusal is
// logged and the session goes on. It stays due while the relay lists no XCLIENT.
func (s *Session) relayXclient(rl *relay, st *smtpState) error {
	if !rl.xclientDue || rl.caps&capXCLIENT == 0 {
		return nil
	}
	rl.xclientDue = false
	if len(rl.xclient) == 0 {
		return nil
	}
	has := func(f string) bool {
		return slices.ContainsFunc(rl.xclient, func(x string) bool { return asciiUpper(x) == f })
	}
	var fields [][2]string
	if h := st.relayHelo(); h != "" && has("HELO") {
		fields = append(fields, [2]string{xclientHELO, h})
	}
	if has("PROTO") {
		fields = append(fields, [2]string{"PROTO", st.relayProto()})
	}
	if has("LOGIN") {
		fields = append(fields, [2]string{xclientLOGIN, st.user})
	}
	if has("SESSION") {
		fields = append(fields, [2]string{"SESSION", st.relayID})
	}
	if has("PORT") && s.client.Port() != 0 {
		fields = append(fields, [2]string{xclientPORT, strconv.Itoa(int(s.client.Port()))})
	}
	if has("ADDR") && s.client.Addr().IsValid() {
		fields = append(fields, [2]string{xclientADDR, smtpAddr(s.client.Addr())})
	}
	if has("DESTPORT") && s.local.Port() != 0 {
		fields = append(fields, [2]string{"DESTPORT", strconv.Itoa(int(s.local.Port()))})
	}
	if has("DESTADDR") && s.local.Addr().IsValid() {
		fields = append(fields, [2]string{"DESTADDR", smtpAddr(s.local.Addr())})
	}
	var lines []string
	cur := kwXCLIENT
	for _, f := range fields {
		add := " " + f[0] + "=" + backend.XtextEncode(f[1])
		if cur != kwXCLIENT && len(cur)+len(add) > smtpBaseLineLimit {
			lines = append(lines, cur)
			cur = kwXCLIENT
		}
		cur += add
	}
	if cur != kwXCLIENT {
		lines = append(lines, cur)
	}
	if len(lines) == 0 {
		return nil
	}
	for _, l := range lines {
		rr, err := rl.cmd(l)
		if err != nil {
			return err
		}
		if rr.code == 421 {
			return &relayError{text: relayNotEstablish, err: &relayRefusal{rr}}
		}
		if !rr.ok() && rr.code != 220 {
			s.log.Warn("relay refused XCLIENT", "reply", strconv.Itoa(rr.code)+" "+strings.Join(rr.lines, " / "))
		}
	}
	return rl.ehlo(s.smtpHost())
}

func smtpAddr(a netip.Addr) string {
	if a.Is6() {
		return "IPV6:" + doveconf.IPString(a)
	}
	return doveconf.IPString(a)
}

func (st *smtpState) relayHelo() string {
	switch {
	case st.postHelo:
		if st.heloValid {
			return st.helo
		}
		return ""
	case st.proxyHelo != "":
		return st.proxyHelo
	case st.heloValid:
		return st.helo
	}
	return ""
}

// relayProto is the submission service's PROTO: ESMTP, or SMTP after a HELO it got.
func (st *smtpState) relayProto() string {
	if st.postHelo && st.oldSMTP {
		return "SMTP"
	}
	return "ESMTP"
}

// newRelayID is the shape of smtp-server's session ID: 16 random bytes in base64,
// with the padding cut.
func newRelayID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawStdEncoding.EncodeToString(b)
}

// relaySession is the submission service in dovecot and own mode: it sends the 235
// as the service does when it starts, then relays the session to the relay.
func (s *Session) relaySession(ctx context.Context, st *smtpState, user string) {
	sc := s.cfg.Submission
	if s.write(smtpReply(235, "2.7.0", "Logged in.")) != nil {
		return
	}
	s.mu.Lock()
	st.user = user
	s.phase = phaseSpliced
	s.backend = s.raw
	kicked := s.kicked || s.bye.Load()
	s.mu.Unlock()
	defer s.loggedIn(user, route.Backend{ID: "relay"}, "mode", sc.Mode)()
	if kicked {
		return
	}
	st.relayID = newRelayID()
	rl, err := s.dialRelay(ctx, st)
	if err != nil {
		s.relayFailed(err)
		s.d.Metrics.SubmissionLogin(sc.Mode, "relay_failed")
		return
	}
	s.d.Metrics.SubmissionLogin(sc.Mode, "ok")
	rs := &relaySess{ctx: ctx, s: s, st: st, rl: rl}
	defer func() { rs.rl.drop() }()
	s.out.setProgress(s.smtpIdle())
	rs.loop()
}

// relayFailed sends the 421 the submission service sends for a relay that failed.
func (s *Session) relayFailed(err error) {
	text, enh := relayLost, "4.4.0"
	var re *relayError
	if errors.As(err, &re) {
		text = re.text
		if re.enh != "" {
			enh = re.enh
		}
	}
	s.log.Warn("relay failed", "err", err)
	s.d.Metrics.TempFailure(s.ln.Proto, "relay")
	s.smtpNotice(s.smtpBye(enh, text))
}
