package frontend

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"strings"

	"dovproxy/internal/backend"
)

func (s *Session) imapCaps(ctx context.Context) string {
	// get_capability appends each extra with a leading space, even to an empty list.
	caps := s.lists[0]
	if s.st.IMAPLiteralMinus != s.literalMinus {
		caps = s.lists[1]
	}
	add := func(c string) { caps += " " + c }
	if s.tlsAvailable() {
		add("STARTTLS")
	}
	if s.loginDisabled(ctx) {
		add("LOGINDISABLED")
	}
	for _, m := range s.mechs(ctx) {
		add("AUTH=" + m.Name)
	}
	return caps
}

type imapSASL struct{ s *Session }

func (x imapSASL) challenge(data string) error { return x.s.write("+ " + data + "\r\n") }

// response follows client_auth_parse_response.
func (x imapSASL) response() (string, *authFail, error) {
	x.s.readDeadline()
	line, err := readAuthLine(x.s.r)
	if err != nil && !errors.Is(err, errAuthTooLarge) {
		x.s.inactive(err, true)
	}
	return line, nil, err
}

// imapState is the part of an imap_client the command loop keeps.
type imapState struct {
	tag    string
	bad    int
	skip   bool
	parser *imapParser
}

// imapInvalid follows client_invalid_command; it returns true when the session is over.
func (s *Session) imapInvalid(st *imapState) bool {
	tag := st.tag
	if tag == "" {
		tag = "*"
	}
	st.bad++
	if st.bad >= maxBadCommands {
		_ = s.write("* BYE Too many invalid IMAP commands.\r\n")
		return true
	}
	return s.write(tag+" BAD Error in IMAP command received by server.\r\n") != nil
}

// inputError ends the session on a read error, as client_read and client_destroy do, for
// each protocol.
func (s *Session) inputError(err error) {
	if errors.Is(err, errBufferFull) {
		switch s.ln.Proto {
		case protoIMAP:
			_ = s.write("* BYE " + inputFull + "\r\n")
		case protoPOP3:
			_ = s.write("-ERR " + inputFull + "\r\n")
		case protoSubmission:
			_ = s.write(s.smtpBye("4.0.0", inputFull))
		default:
			_ = s.write(sieveReply("BYE", "", inputFull))
		}
		return
	}
	s.inactive(err, false)
}

func (s *Session) imap(ctx context.Context) {
	if s.write("* OK [CAPABILITY "+s.imapCaps(ctx)+"] "+s.greeting+"\r\n") != nil {
		return
	}
	cont := func() error { return s.write("+ OK\r\n") }
	st := &imapState{}
	for {
		s.readDeadline()
		if !s.authGate(ctx) {
			return
		}
		in := input{s.r}
		if st.skip {
			if err := in.skipLine(); err != nil {
				s.inputError(err)
				return
			}
			st.skip = false
		}
		st.tag = ""
		// imap_client_starttls makes a new parser without LITERAL-.
		st.parser = newIMAPParser(in, s.literalMinus && !s.usedStartTLS, cont)
		p := st.parser
		tag, ret, err := readAtom(in, true, &p.lineSize)
		if err != nil {
			s.inputError(err)
			return
		}
		if ret < 0 || len(tag) > imapTagMaxLen {
			st.skip = true
			if s.imapInvalid(st) {
				return
			}
			continue
		}
		st.tag = tag
		name, ret, err := readAtom(in, false, &p.lineSize)
		if err != nil {
			s.inputError(err)
			return
		}
		if ret < 0 {
			st.skip = true
			if s.imapInvalid(st) {
				return
			}
			continue
		}
		var over bool
		switch asciiUpper(name) {
		case kwAUTHENTICATE:
			over = s.imapAuthenticate(ctx, st)
		case "ID":
			over = s.imapID(st)
		default:
			over = s.imapCommand(ctx, st, name)
		}
		if over {
			return
		}
	}
}

// imapParserError follows client_handle_parser_error; it returns true when the session is over.
func (s *Session) imapParserError(st *imapState, pe *parseError) bool {
	if pe.kind == parseLiteralTooBig {
		_ = s.write("* BYE " + pe.msg + "\r\n")
		return true
	}
	st.skip = true
	return s.write(st.tag+" BAD "+pe.msg+"\r\n") != nil
}

func (s *Session) imapCommand(ctx context.Context, st *imapState, name string) bool {
	in := input{s.r}
	args, err := st.parser.read(0, 0)
	if err != nil {
		s.inputError(err)
		return true
	}
	if st.parser.err != nil {
		return s.imapParserError(st, st.parser.err)
	}
	if err := in.skipLine(); err != nil {
		s.inputError(err)
		return true
	}
	tag := st.tag
	var werr error
	switch asciiUpper(name) {
	case kwCAPABILITY:
		// cmd_capability: a client that asks before any STARTTLS gets the post-login
		// list untagged.
		if !s.usedStartTLS {
			s.ignoresCapResp = true
		}
		werr = s.write("* CAPABILITY " + s.imapCaps(ctx) + "\r\n" + tag + " OK Pre-login capabilities listed, post-login capabilities have more.\r\n")
	case kwNOOP:
		werr = s.write(tag + " OK NOOP completed.\r\n")
	case kwLOGOUT:
		_ = s.write("* BYE Logging out\r\n" + tag + " OK Logout completed.\r\n")
		return true
	case kwENABLE:
		werr = s.write("* ENABLED\r\n" + tag + " OK ENABLE ignored in non-authenticated state.\r\n")
	case kwSTARTTLS:
		switch {
		case s.tls != nil || s.proxyTLS:
			werr = s.write(tag + " BAD TLS is already active.\r\n")
		case !s.tlsAvailable():
			werr = s.write(tag + " BAD TLS support isn't enabled.\r\n")
		default:
			if s.write(tag+" OK Begin TLS negotiation now.\r\n") != nil {
				return true
			}
			pre, failed := s.starttlsFailed()
			if failed {
				return true
			}
			s.usedStartTLS = true
			if err := s.startTLS(ctx, pre); err != nil {
				s.log.Info("STARTTLS handshake failed", "err", err)
				return true
			}
		}
	case kwLOGIN:
		// cmd_login takes two astrings as C strings, so a NUL ends each.
		if len(args) != 2 {
			return s.imapInvalid(st)
		}
		user, ok1 := args[0].astr()
		pass, ok2 := args[1].astr()
		if !ok1 || !ok2 {
			return s.imapInvalid(st)
		}
		user, _, _ = strings.Cut(user, "\x00")
		pass, _, _ = strings.Cut(pass, "\x00")
		if f := s.plaintextRefusal(true); f != nil {
			if s.virtualUser == nil {
				s.virtualUser = &user
			}
			s.failed(f)
			werr = s.write(imapFailLine(tag, f))
			break
		}
		ir := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pass))
		return s.imapLogin(ctx, tag, "PLAIN", &ir, user)
	default:
		if asciiUpper(tag) == kwLOGIN {
			werr = s.write(tag + " BAD First parameter in line is IMAP's command tag, not the command name. Add that before the command, like: a login user pass\r\n")
			break
		}
		return s.imapInvalid(st)
	}
	return werr != nil
}

// imapAuthenticate follows cmd_authenticate: the mechanism up to a space, then the rest
// of the line as the initial response.
func (s *Session) imapAuthenticate(ctx context.Context, st *imapState) bool {
	in := input{s.r}
	var mech string
	for {
		d := in.data()
		if i := bytes.IndexAny(d, " \r\n"); i >= 0 {
			if i == 0 {
				st.skip = true
				return s.imapInvalid(st)
			}
			// i_strndup gives a C string, which ends at a NUL.
			mech, _, _ = strings.Cut(string(d[:i]), "\x00")
			s.authMech = mech
			if d[i] == ' ' {
				i++
			}
			in.skip(i)
			break
		}
		if err := in.more(); err != nil {
			s.inputError(err)
			return true
		}
	}
	resp, err := readAuthLine(s.r)
	if err != nil {
		if !errors.Is(err, errAuthTooLarge) {
			s.inputError(err)
		}
		return true
	}
	// imap_client_auth_begin takes the response as a C string.
	resp, _, _ = strings.Cut(resp, "\x00")
	var ir *string
	switch resp {
	case "":
	case "=":
		ir = new(string)
	default:
		ir = &resp
	}
	return s.imapLogin(ctx, st.tag, mech, ir, "")
}

// imapLogin returns true when the session is over.
func (s *Session) imapLogin(ctx context.Context, tag, mech string, ir *string, hint string) bool {
	s.authTried = true
	mech, f := s.authBegin(ctx, mech, false)
	if f != nil {
		s.failed(f)
		return s.write(imapFailLine(tag, f)) != nil
	}
	user, f, err := s.authenticate(ctx, mech, ir, imapSASL{s})
	if err != nil {
		return true
	}
	if f != nil {
		s.failed(f)
		s.log.Info("authentication failed", "mech", mech, "user", cmp.Or(f.user, hint), "reason", f.res.String())
		return s.write(imapFailLine(tag, f)) != nil
	}
	t, err := s.afterAuth(ctx, user)
	if line, end, ok := s.afterAuthLine(tag, err); ok {
		werr := s.write(line)
		return end || werr != nil
	}
	if err != nil {
		return s.imapBackendFail(tag, err)
	}
	if s.sessionCacheOn(t, user) {
		return s.imapCachedLogin(ctx, tag, user, t)
	}
	res, b, err := s.connectBackend(ctx, user, t)
	if err != nil {
		return s.imapBackendFail(tag, err)
	}
	if s.noSessionCache && s.sessionCacheApplies() && !s.direct {
		s.d.Metrics.Park(b.ID, "passdb")
	}
	if err := s.imapLoginReply(tag, res.Reply, res.Caps); err != nil {
		_ = res.Conn.Close()
		return true
	}
	s.splice(res, b, user, newTracker(true))
	return true
}

// imapBackendFail answers a login whose backend connection failed; it returns true when
// the session is over.
func (s *Session) imapBackendFail(tag string, err error) bool {
	if le := (*limitError)(nil); errors.As(err, &le) {
		_ = s.write(tag + " " + le.line + "\r\n")
		return true
	}
	reply, temp := s.proxyFailReply(err)
	if temp {
		s.d.Metrics.TempFailure(s.ln.Proto, "backend")
	}
	return s.write(tag+" "+reply+"\r\n") != nil
}

// imapLoginReply sends the backend's login reply with the client's tag; rep is "OK "
// and the text after the backend's OK, and caps the backend's capabilities, empty when
// it listed none.
func (s *Session) imapLoginReply(tag, rep, caps string) error {
	return s.write(loginReply(tag, rep, caps, s.ignoresCapResp))
}

// loginReply is client_send_login_reply: a reply without capabilities gets the
// backend's, and a client that sent CAPABILITY before login gets them untagged
// instead. Where the reply opens with another response code, 2.4.5 means to skip it
// and keeps its ']'; dovproxy skips it whole.
func loginReply(tag, rep, caps string, ignores bool) string {
	line := strings.TrimPrefix(rep, "OK ")
	tagged := hasPrefixFold(line, "[CAPABILITY ")
	if tagged {
		caps, _, _ = strings.Cut(line[len("[CAPABILITY "):], "]")
	}
	var sb strings.Builder
	if ignores && caps != "" {
		sb.WriteString("* CAPABILITY " + caps + "\r\n")
	}
	sb.WriteString(tag + " OK ")
	if !ignores && !tagged && caps != "" {
		sb.WriteString("[CAPABILITY " + caps + "] ")
		if strings.HasPrefix(line, "[") {
			_, line, _ = strings.Cut(line, "]")
			line = strings.TrimPrefix(line, " ")
		}
	}
	sb.WriteString(line + "\r\n")
	return sb.String()
}

// heldLoginReply sends the login reply a parked connection keeps. A client that sent
// CAPABILITY before login gets the capabilities untagged and the reply without them,
// which is what a Dovecot backend makes of the CAPABILITY imap-login sends it for such
// a client.
func (s *Session) heldLoginReply(tag, rep string) error {
	reply := tag + " " + rep + "\r\n"
	if c, ok := strings.CutPrefix(rep, "OK [CAPABILITY "); ok && s.ignoresCapResp {
		if caps, text, ok := strings.Cut(c, "] "); ok {
			reply = "* CAPABILITY " + caps + "\r\n" + tag + " OK " + text + "\r\n"
		}
	}
	return s.write(reply)
}

// cachedReply is the login reply a parked connection keeps: the one a client that sent
// no CAPABILITY before login gets, without the tag.
func cachedReply(res *backend.Result) string {
	return strings.TrimSuffix(strings.TrimPrefix(loginReply("", res.Reply, res.Caps, false), " "), "\r\n")
}
