package frontend

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"dovproxy/internal/backend"
	"dovproxy/internal/route"
)

// sieveQuote follows managesieve_quote_append: QUOTED-SPECIALS are escaped, CR or LF
// turns the string into a literal, invalid UTF-8 is replaced, and with compress, runs of
// spaces and tabs become one space and leading ones go.
func sieveQuote(s string, compress bool) string {
	literal, modify, escape, extra := false, false, 0, 0
	lastLWSP := true
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t':
			if lastLWSP && compress {
				modify = true
				extra++
			}
			lastLWSP = true
		case '"', '\\':
			escape++
			lastLWSP = false
		case '\r', '\n':
			literal = true
			lastLWSP = true
		default:
			lastLWSP = false
		}
	}
	var sb strings.Builder
	if !literal {
		sb.WriteByte('"')
	} else {
		sb.WriteString("{" + strconv.Itoa(len(s)-extra) + "}\r\n")
	}
	var tmp strings.Builder
	if !modify && (literal || escape == 0) {
		tmp.WriteString(s)
	} else {
		lastLWSP = true
		for i := 0; i < len(s); i++ {
			switch c := s[i]; c {
			case '"', '\\':
				lastLWSP = false
				if !literal {
					tmp.WriteByte('\\')
				}
				tmp.WriteByte(c)
			case ' ', '\t':
				if !lastLWSP || !compress {
					tmp.WriteByte(' ')
				}
				lastLWSP = true
			case '\r', '\n':
				lastLWSP = true
				tmp.WriteByte(c)
			default:
				lastLWSP = false
				tmp.WriteByte(c)
			}
		}
	}
	sb.WriteString(validUTF8(tmp.String()))
	if !literal {
		sb.WriteByte('"')
	}
	return sb.String()
}

// validUTF8 follows uni_utf8_get_valid_data: each invalid byte becomes U+FFFD, unless
// the output already ends with one.
func validUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	const repl = "\uFFFD"
	var sb strings.Builder
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && n == 1 {
			if !strings.HasSuffix(sb.String(), repl) {
				sb.WriteString(repl)
			}
		} else {
			sb.WriteString(s[:n])
		}
		s = s[n:]
	}
	return sb.String()
}

// sieveReply follows client_send_reply_raw in managesieve-login.
func sieveReply(verb, code, text string) string {
	line := verb
	if code != "" {
		line += " (" + code + ")"
	}
	return line + " " + sieveQuote(text, true) + "\r\n"
}

// sieveCaps follows client_send_capabilities, which writes the values as they are.
func (s *Session) sieveCaps(ctx context.Context) string {
	mechs := s.mechs(ctx)
	names := make([]string, 0, len(mechs))
	for _, m := range mechs {
		names = append(names, m.Name)
	}
	var sb strings.Builder
	sb.WriteString(`"IMPLEMENTATION" "` + s.impl + "\"\r\n")
	sb.WriteString(`"SIEVE" "` + s.lists[2] + "\"\r\n")
	if s.lists[3] != "" {
		sb.WriteString(`"NOTIFY" "` + s.lists[3] + "\"\r\n")
	}
	if s.lists[4] != "" {
		sb.WriteString(`"EXTLISTS" "` + s.lists[4] + "\"\r\n")
	}
	sb.WriteString(`"SASL" "` + strings.Join(names, " ") + "\"\r\n")
	if s.sslInitialized() && s.tls == nil && !s.proxyTLS {
		sb.WriteString("\"STARTTLS\"\r\n")
	}
	sb.WriteString("\"VERSION\" \"1.0\"\r\n")
	if s.trusted {
		sb.WriteString("\"XCLIENT\"\r\n")
	}
	return sb.String()
}

type sieveSASL struct{ s *Session }

func (x sieveSASL) challenge(data string) error { return x.s.write(sieveQuote(data, true) + "\r\n") }

// response follows managesieve_client_auth_parse_response.
func (x sieveSASL) response() (string, *authFail, error) {
	x.s.readDeadline()
	resp, _, msg, err := x.s.sieveAuthResponse(false)
	if err != nil {
		if !errors.Is(err, errAuthTooLarge) {
			x.s.inputError(err)
		}
		return "", nil, err
	}
	if msg != "" {
		return "", &authFail{res: resAuthFailedReason, text: msg}, nil
	}
	return resp, nil, nil
}

// sieveAuthResponse follows managesieve_client_auth_read_response: an empty line, or a
// string or literal followed by anything up to the end of the line. A message is a
// failure reply; noIR is an empty line.
func (s *Session) sieveAuthResponse(initial bool) (resp string, noIR bool, msg string, err error) {
	in := input{s.r}
	if s.sieveSkip {
		if _, err = pop3ReadArgs(in); err != nil {
			return "", false, "", err
		}
		s.sieveSkip = false
	}
	p := &sieveParser{in: in}
	args, err := p.read(0, true)
	if err != nil {
		return "", false, "", err
	}
	if p.err != "" {
		s.sieveSkip = true
		if p.fatal {
			_ = s.write(sieveReply("BYE", "", p.err))
			return "", false, "", errAuthTooLarge
		}
		return "", false, p.err, nil
	}
	s.sieveSkip = true
	if len(args) == 0 {
		if !initial {
			return "", false, "Received empty AUTHENTICATE client response line.", nil
		}
		return "", true, "", nil
	}
	if !p.stream || len(args) != 1 {
		if initial {
			return "", false, "Invalid AUTHENTICATE initial response.", nil
		}
		return "", false, "Invalid AUTHENTICATE client response.", nil
	}
	s.sieveSkip = false
	s.sieveRespAlloc = true
	resp, smsg, err := p.readStringStream()
	if err != nil {
		return "", false, "", err
	}
	if smsg != "" {
		s.sieveSkip = true
		return "", false, "Error in AUTHENTICATE response string: " + smsg, nil
	}
	if _, err := pop3ReadArgs(in); err != nil {
		return "", false, "", err
	}
	return resp, false, "", nil
}

// sieveSkipLine follows managesieve-login's client_skip_line, which drops what it has
// read while it looks for the LF.
func sieveSkipLine(in input) error {
	for {
		d := in.data()
		if i := bytes.IndexByte(d, '\n'); i >= 0 {
			in.skip(i + 1)
			return nil
		}
		in.skip(len(d))
		if err := in.more(); err != nil {
			return err
		}
	}
}

var sieveCommands = map[string]int{kwAUTHENTICATE: 1, kwCAPABILITY: -1, kwSTARTTLS: -1, kwNOOP: 0, kwLOGOUT: -1, kwXCLIENT: 0}

func (s *Session) sieve(ctx context.Context) {
	if s.write(s.sieveCaps(ctx)+sieveReply("OK", "", s.greeting)) != nil {
		return
	}
	bad := 0
	invalid := func() bool {
		bad++
		if bad >= maxBadCommands {
			_ = s.write(sieveReply("BYE", "", "Too many invalid MANAGESIEVE commands."))
			return true
		}
		return s.write(sieveReply("NO", "", "Error in MANAGESIEVE command received by server.")) != nil
	}
	for {
		s.readDeadline()
		if !s.authGate(ctx) {
			return
		}
		in := input{s.r}
		if s.sieveSkip {
			if err := sieveSkipLine(in); err != nil {
				s.inputError(err)
				return
			}
			s.sieveSkip = false
		}
		// managesieve_parser_read_word.
		var word string
		p := &sieveParser{in: in}
		for {
			d := in.data()
			if i := bytes.IndexAny(d, " \r\n"); i >= 0 {
				word = string(d[:i])
				n := i
				if d[i] == ' ' {
					n++
				}
				p.lineSize += n
				in.skip(n)
				break
			}
			if err := in.more(); err != nil {
				s.inputError(err)
				return
			}
		}
		// p_strndup stops at a NUL, and t_str_ucase is ASCII toupper.
		word, _, _ = strings.Cut(word, "\x00")
		cmd := asciiUpper(word)
		pre, known := sieveCommands[cmd]
		if !known {
			s.sieveSkip = true
			if invalid() {
				return
			}
			continue
		}
		count := max(pre, 0)
		args, err := p.read(count, false)
		if err != nil {
			s.inputError(err)
			return
		}
		if p.err != "" {
			if p.fatal {
				_ = s.write(sieveReply("BYE", "", p.err))
				return
			}
			s.sieveSkip = true
			if s.write(sieveReply("NO", "", p.err)) != nil {
				return
			}
			continue
		}
		if count == 0 {
			if err := sieveSkipLine(in); err != nil {
				s.inputError(err)
				return
			}
		} else {
			s.sieveSkip = true
		}
		if pre == -1 && len(args) > 0 {
			if invalid() {
				return
			}
			continue
		}
		var werr error
		ok := true
		switch cmd {
		case kwCAPABILITY:
			werr = s.write(s.sieveCaps(ctx) + sieveReply("OK", "", "Capability completed."))
		case kwNOOP:
			switch {
			case len(args) == 0:
				werr = s.write(sieveReply("OK", "", "NOOP Completed"))
			case len(args) > 1:
				ok = false
			case args[0].kind != argString:
				werr = s.write(sieveReply("NO", "", "Invalid echo tag."))
			default:
				// managesieve_arg_get_string gives a C string, which ends at a NUL.
				tag, _, _ := strings.Cut(args[0].s, "\x00")
				werr = s.write("OK (TAG " + sieveQuote(tag, false) + ") " + sieveQuote("Done", true) + "\r\n")
			}
		case kwLOGOUT:
			_ = s.write(sieveReply("OK", "", "Logout completed."))
			return
		case kwSTARTTLS:
			switch {
			case s.tls != nil || s.proxyTLS:
				werr = s.write(sieveReply("NO", "", "TLS is already active."))
			case !s.tlsAvailable():
				werr = s.write(sieveReply("NO", "", "TLS support isn't enabled."))
			default:
				if s.write(sieveReply("OK", "", "Begin TLS negotiation now.")) != nil {
					return
				}
				pre, failed := s.starttlsFailed()
				if failed {
					return
				}
				if err := s.startTLS(ctx, pre); err != nil {
					s.log.Info("STARTTLS handshake failed", "err", err)
					return
				}
				// CRLF is lost from buffer when streams are reopened.
				s.sieveSkip = false
				werr = s.write(s.sieveCaps(ctx) + sieveReply("OK", "", "TLS negotiation successful."))
			}
		case kwXCLIENT:
			var over bool
			over, ok, werr = s.sieveXClient(args)
			if over {
				return
			}
		case kwAUTHENTICATE:
			mech, _, _ := strings.Cut(args[0].s, "\x00")
			if args[0].kind != argString || mech == "" {
				ok = false
				break
			}
			s.authMech = mech
			s.sieveSkip = false
			ir, noIR, msg, err := s.sieveAuthResponse(true)
			if err != nil {
				if !errors.Is(err, errAuthTooLarge) {
					s.inputError(err)
				}
				return
			}
			if msg != "" {
				werr = s.write(sieveReply("NO", "", msg))
				break
			}
			// cmd_authenticate sends auth_response as a C string; it stays allocated after the first one.
			ir, _, _ = strings.Cut(ir, "\x00")
			var irp *string
			if !noIR || s.sieveRespAlloc {
				irp = &ir
			}
			if s.sieveLogin(ctx, mech, irp) {
				return
			}
		}
		if werr != nil {
			return
		}
		if !ok && invalid() {
			return
		}
	}
}

// sieveXClient follows cmd_xclient in managesieve-login.
func (s *Session) sieveXClient(args []arg) (over, ok bool, werr error) {
	if !s.trusted {
		return false, true, s.write(sieveReply("NO", "", "You are not from trusted IP"))
	}
	good := true
	i := 0
	for ; i < len(args) && args[i].kind == argAtom; i++ {
		if !s.xclientSet(args[i].s) {
			good = false
		}
	}
	if !good || i < len(args) {
		return false, false, nil
	}
	if !s.addressesChanged() {
		_ = s.write(sieveReply("NO", "TRYLATER/NORETRY", "Failed to reload configuration"))
		return true, false, nil
	}
	return false, true, s.write(sieveReply("OK", "", "Updated"))
}

func (s *Session) sieveLogin(ctx context.Context, mech string, ir *string) bool {
	s.authTried = true
	mech, f := s.authBegin(ctx, mech, false)
	if f != nil {
		s.failed(f)
		return s.write(sieveFailLine(f)) != nil
	}
	user, f, err := s.authenticate(ctx, mech, ir, sieveSASL{s})
	if err != nil {
		return true
	}
	if f != nil {
		s.failed(f)
		s.log.Info("authentication failed", "mech", mech, "user", f.user, "reason", f.res.String())
		return s.write(sieveFailLine(f)) != nil
	}
	t, err := s.afterAuth(ctx, user)
	if line, end, ok := s.afterAuthLine("", err); ok {
		werr := s.write(line)
		return end || werr != nil
	}
	var res *backend.Result
	var b route.Backend
	if err == nil {
		res, b, err = s.connectBackend(ctx, user, t)
	}
	if le := (*limitError)(nil); errors.As(err, &le) {
		_ = s.write(le.line + "\r\n")
		return true
	}
	if err != nil {
		reply, temp := s.proxyFailReply(err)
		if temp {
			s.d.Metrics.TempFailure(s.ln.Proto, "backend")
		}
		return s.write(reply+"\r\n") != nil
	}
	if err := s.write(res.Reply + "\r\n"); err != nil {
		_ = res.Conn.Close()
		return true
	}
	s.splice(res, b, user, newTracker(true))
	return true
}
