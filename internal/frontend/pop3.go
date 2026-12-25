package frontend

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/backend"
	"dovproxy/internal/route"
)

type pop3SASL struct{ s *Session }

func (x pop3SASL) challenge(data string) error { return x.s.write("+ " + data + "\r\n") }

func (x pop3SASL) response() (string, *authFail, error) {
	x.s.readDeadline()
	line, err := readAuthLine(x.s.r)
	if err != nil && !errors.Is(err, errAuthTooLarge) {
		x.s.inactive(err, true)
	}
	return line, nil, err
}

func (s *Session) pop3Capa(ctx context.Context) string {
	var sb strings.Builder
	sb.WriteString("+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\n")
	if s.tlsAvailable() {
		sb.WriteString("STLS\r\n")
	}
	if s.st.AllowCleartext || s.secured() {
		sb.WriteString("USER\r\n")
	}
	sb.WriteString("SASL")
	for _, m := range s.mechs(ctx) {
		sb.WriteString(" " + m.Name)
	}
	sb.WriteString("\r\n.\r\n")
	return sb.String()
}

// pop3ReadCmd follows client_read_cmd_name: up to 8 bytes, upper-cased, ending at a
// space, LF or NUL; a CR is dropped.
func pop3ReadCmd(in input) (string, error) {
	for {
		d := in.data()
		var cmd []byte
		for i := 0; i < len(d); i++ {
			c := d[i]
			if c == '\r' {
				continue
			}
			if c == ' ' || c == '\n' || c == 0 || i >= 8 {
				n := i
				if c == ' ' {
					n++
				}
				in.skip(n)
				return string(cmd), nil
			}
			if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			cmd = append(cmd, c)
		}
		if err := in.more(); err != nil {
			return "", err
		}
	}
}

// pop3ReadArgs follows i_stream_next_line, and the C string that cuts it at a NUL.
func pop3ReadArgs(in input) (string, error) {
	for {
		d := in.data()
		if i := bytes.IndexByte(d, '\n'); i >= 0 {
			line := strings.TrimSuffix(string(d[:i]), "\r")
			in.skip(i + 1)
			line, _, _ = strings.Cut(line, "\x00")
			return line, nil
		}
		if err := in.more(); err != nil {
			return "", err
		}
	}
}

func (s *Session) pop3(ctx context.Context) {
	greeting := s.greeting
	if s.trusted {
		greeting = "[XCLIENT] " + greeting
	}
	if c := s.apopChallengeFor(ctx); c != "" {
		greeting += " " + c
	}
	if s.write("+OK "+greeting+"\r\n") != nil {
		return
	}
	var user *string
	bad := 0
	for {
		s.readDeadline()
		if !s.authGate(ctx) {
			return
		}
		in := input{s.r}
		cmd, err := pop3ReadCmd(in)
		if err != nil {
			s.inputError(err)
			return
		}
		if cmd == kwAUTH {
			// cmd_auth leaves the bad command count alone.
			if s.pop3Auth(ctx) {
				return
			}
			continue
		}
		arg, err := pop3ReadArgs(in)
		if err != nil {
			s.inputError(err)
			return
		}
		ok := true
		var werr error
		switch cmd {
		case "CAPA":
			werr = s.write(s.pop3Capa(ctx))
		case kwQUIT:
			_ = s.write("+OK Logging out\r\n")
			return
		case "STLS":
			switch {
			case s.tls != nil || s.proxyTLS:
				werr = s.write("-ERR TLS is already active.\r\n")
			case !s.tlsAvailable():
				werr = s.write("-ERR TLS support isn't enabled.\r\n")
			default:
				// pop3_client_starttls keeps the USER, as Dovecot 2.4.5 does.
				if s.write("+OK Begin TLS negotiation now.\r\n") != nil {
					return
				}
				pre, failed := s.starttlsFailed()
				if failed {
					return
				}
				if err := s.startTLS(ctx, pre); err != nil {
					s.log.Info("STLS handshake failed", "err", err)
					return
				}
			}
		case "USER":
			if f := s.plaintextRefusal(false); f != nil {
				if s.virtualUser == nil {
					u, _, _ := strings.Cut(arg, "\x00")
					s.virtualUser = &u
				}
				s.failed(f)
				werr = s.write(pop3FailLine(f))
				break
			}
			u := arg
			user = &u
			werr = s.write("+OK\r\n")
		case "PASS":
			if user == nil {
				if f := s.plaintextRefusal(true); f != nil {
					s.failed(f)
					werr = s.write(pop3FailLine(f))
					break
				}
				werr = s.write("-ERR No username given.\r\n")
				break
			}
			ir := base64.StdEncoding.EncodeToString([]byte("\x00" + *user + "\x00" + arg))
			hint := *user
			user = nil
			if s.pop3Login(ctx, "PLAIN", &ir, hint, false) {
				return
			}
		case "APOP":
			over, w := s.pop3APOP(ctx, arg)
			if over {
				return
			}
			werr = w
		case kwXCLIENT, "XOIP":
			if cmd == "XOIP" {
				arg = "ADDR=" + arg
			}
			over, w := s.pop3XClient(arg)
			if over {
				return
			}
			werr = w
		default:
			ok = false
			werr = s.write("-ERR Unknown command.\r\n")
		}
		if werr != nil {
			return
		}
		if ok {
			bad = 0
		} else if bad++; bad >= maxBadCommands {
			_ = s.write("-ERR Too many invalid bad commands.\r\n")
			return
		}
	}
}

// pop3XClient follows cmd_xclient in pop3-login.
func (s *Session) pop3XClient(args string) (bool, error) {
	if !s.trusted {
		return false, s.write("+OK You are not from trusted IP - ignoring\r\n")
	}
	ok := true
	for _, a := range strings.Split(args, " ") {
		if !s.xclientSet(a) {
			ok = false
		}
	}
	if !ok {
		return false, s.write("-ERR Invalid parameters\r\n")
	}
	if !s.addressesChanged() {
		_ = s.write("-ERR Failed to reload configuration\r\n")
		return true, nil
	}
	return false, s.write("+OK Updated\r\n")
}

// pop3Auth follows cmd_auth; it returns true when the session is over.
func (s *Session) pop3Auth(ctx context.Context) bool {
	in := input{s.r}
	var mech string
	for {
		d := in.data()
		if i := bytes.IndexAny(d, " \r\n"); i >= 0 {
			if i == 0 {
				// Old-style SASL discovery, used by MS Outlook.
				var sb strings.Builder
				sb.WriteString("+OK\r\n")
				for _, m := range s.mechs(ctx) {
					sb.WriteString(m.Name + "\r\n")
				}
				sb.WriteString(".\r\n")
				if s.write(sb.String()) != nil {
					return true
				}
				if _, err := pop3ReadArgs(in); err != nil {
					s.inputError(err)
					return true
				}
				return false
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
	// cmd_auth sends an initial response when the line has any bytes, as a C string.
	var ir *string
	if resp != "" {
		resp, _, _ = strings.Cut(resp, "\x00")
		ir = &resp
	}
	return s.pop3Login(ctx, mech, ir, "", false)
}

func (s *Session) pop3Login(ctx context.Context, mech string, ir *string, hint string, private bool) bool {
	s.authTried = true
	mech, f := s.authBegin(ctx, mech, private)
	if f != nil {
		s.failed(f)
		return s.write(pop3FailLine(f)) != nil
	}
	user, f, err := s.authenticate(ctx, mech, ir, pop3SASL{s})
	if err != nil {
		return true
	}
	if f != nil {
		s.failed(f)
		s.log.Info("authentication failed", "mech", mech, "user", cmp.Or(f.user, hint), "reason", f.res.String())
		return s.write(pop3FailLine(f)) != nil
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
	s.splice(res, b, user, newPOP3Tracker())
	return true
}

// decodeForward follows client_forward_decode_base64: tab-escaped fields, kept as they are.
func decodeForward(v string) ([]string, bool) {
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(raw) == 0 || strings.ContainsRune(string(raw), 0) {
		return nil, false
	}
	var out []string
	for _, f := range strings.Split(string(raw), "\t") {
		out = append(out, authclient.Unescape(f))
	}
	return out, true
}

// apopChallengeFor follows get_apop_challenge: with an APOP mechanism in auth's list,
// <server pid.connect uid.time.random@hostname>, in hex where the C code uses %x.
func (s *Session) apopChallengeFor(ctx context.Context) string {
	if _, ok := findMech(s.allMechs(ctx), "APOP"); !ok {
		return ""
	}
	spid, cuid, err := s.auth().ConnectID(ctx)
	if err != nil {
		return ""
	}
	pid, _ := strconv.ParseUint(spid, 10, 32)
	uid, _ := strconv.ParseUint(cuid, 10, 32)
	r := make([]byte, 16)
	rand.Read(r)
	s.apopSPID, s.apopCUID = spid, cuid
	s.apopChallenge = fmt.Sprintf("<%x.%x.%x.%s@%s>", pid, uid, time.Now().Unix(), base64.StdEncoding.EncodeToString(r), hostname)
	return s.apopChallenge
}

// pop3APOP follows cmd_apop; over is a session client_destroy ends with no reply.
func (s *Session) pop3APOP(ctx context.Context, args string) (bool, error) {
	if s.apopChallenge == "" {
		return false, s.write("-ERR APOP not enabled.\r\n")
	}
	user, digest, ok := strings.Cut(args, " ")
	if !ok || len(digest) != 32 {
		return false, s.write("-ERR Invalid parameters.\r\n")
	}
	bin, err := hex.DecodeString(digest)
	if err != nil {
		return false, s.write("-ERR Invalid characters in MD5 response.\r\n")
	}
	data := base64.StdEncoding.EncodeToString(append([]byte(s.apopChallenge+"\x00"+user+"\x00"), bin...))
	// The challenge names the auth connection it came from; a new one cannot check it.
	if spid, cuid, err := s.auth().ConnectID(ctx); err != nil || spid != s.apopSPID || cuid != s.apopCUID {
		s.log.Info("Reconnected to auth server, can't do APOP")
		return true, nil
	}
	return s.pop3Login(ctx, "APOP", &data, user, true), nil
}
