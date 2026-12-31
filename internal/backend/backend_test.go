package backend

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

func serve(t *testing.T, script func(c net.Conn, r *bufio.Reader)) string {
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				script(c, bufio.NewReader(c))
			}()
		}
	}()
	return ln.Addr().String()
}

func writeString(t *testing.T, w io.Writer, s string) {
	t.Helper()
	if _, err := io.WriteString(w, s); err != nil {
		t.Error(err)
	}
}

func login(proto string) *Login {
	return &Login{ // #nosec G101 -- MasterPass is a field name; the value is test data
		Proto: proto, User: "alice@example.com", MasterUser: "dovproxy", MasterPass: "lab-master-secret",
		Info: ClientInfo{
			Client: netip.MustParseAddrPort("203.0.113.7:40001"), Local: netip.MustParseAddrPort("192.0.2.30:993"),
			Session: "sess1", LocalName: "imap.example.com", TLS: true, ProxyTTL: 6,
		},
	}
}

var dialer = &Dialer{Connect: 2 * time.Second, Keepalive: Keepalive{Idle: 31 * time.Second, Interval: 11 * time.Second, Count: 4, UserTimeout: 61 * time.Second}}

func run(t *testing.T, l *Login, addr string) (*Result, error) {
	c, err := dialer.Dial(context.Background(), "", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return l.Do(ctx, c)
}

func line(r *bufio.Reader) string {
	l, _ := r.ReadString('\n')
	return strings.TrimRight(l, "\r\n")
}

func TestKeepaliveAndUserTimeout(t *testing.T) {
	addr := serve(t, func(c net.Conn, r *bufio.Reader) { _, _ = io.Copy(io.Discard, r) })
	c, err := dialer.Dial(context.Background(), "", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	raw, _ := c.(*net.TCPConn).SyscallConn()
	get := func(level, opt int) int {
		var v int
		var gerr error
		if err := raw.Control(func(fd uintptr) { v, gerr = syscall.GetsockoptInt(int(fd), level, opt) }); err != nil {
			t.Fatal(err)
		}
		if gerr != nil {
			t.Fatal(gerr)
		}
		return v
	}
	if get(syscall.SOL_SOCKET, syscall.SO_KEEPALIVE) != 1 {
		t.Error("SO_KEEPALIVE is off")
	}
	if v := get(syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE); v != 31 {
		t.Errorf("TCP_KEEPIDLE %d", v)
	}
	if v := get(syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL); v != 11 {
		t.Errorf("TCP_KEEPINTVL %d", v)
	}
	if v := get(syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT); v != 4 {
		t.Errorf("TCP_KEEPCNT %d", v)
	}
	if v := get(syscall.IPPROTO_TCP, tcpUserTimeout); v != 61000 {
		t.Errorf("TCP_USER_TIMEOUT %d", v)
	}
}

func TestIMAPLogin(t *testing.T) {
	got := make(chan []string, 1)
	addr := serve(t, func(c net.Conn, r *bufio.Reader) {
		writeString(t, c, "* OK [CAPABILITY IMAP4rev1 SASL-IR ID] Dovecot ready.\r\n")
		id := line(r)
		writeString(t, c, "* ID (\"name\" \"Dovecot\")\r\nP1 OK Trusted ID completed.\r\n")
		auth := line(r)
		writeString(t, c, "P2 OK [CAPABILITY IMAP4rev1 IDLE MOVE] Logged in\r\n* extra after login\r\n")
		got <- []string{id, auth}
		_, _ = io.Copy(io.Discard, r)
	})
	res, err := run(t, login("imap"), addr)
	if err != nil {
		t.Fatal(err)
	}
	lines := <-got
	wantID := `P1 ID ("x-originating-ip" "203.0.113.7" "x-originating-port" "40001" "x-connected-ip" "192.0.2.30" "x-connected-port" "993" "x-session-ext-id" "sess1" "x-proxy-ttl" "6" "x-connected-name" "imap.example.com" "x-client-transport" "TLS")`
	if lines[0] != wantID {
		t.Errorf("ID\n got %s\nwant %s", lines[0], wantID)
	}
	if lines[1] != "P2 AUTHENTICATE PLAIN YWxpY2VAZXhhbXBsZS5jb20AZG92cHJveHkAbGFiLW1hc3Rlci1zZWNyZXQ=" {
		t.Errorf("login %s", lines[1])
	}
	if res.Reply != "OK [CAPABILITY IMAP4rev1 IDLE MOVE] Logged in" || !res.Trusted {
		t.Errorf("result %+v", res)
	}
	if l := line(res.Reader); l != "* extra after login" {
		t.Errorf("bytes after the login reply were lost: %q", l)
	}
}

func TestPOP3AndSieveLogin(t *testing.T) {
	got := make(chan string, 4)
	pop := serve(t, func(c net.Conn, r *bufio.Reader) {
		writeString(t, c, "+OK [XCLIENT] Dovecot ready.\r\n")
		got <- line(r)
		writeString(t, c, "+OK Updated\r\n")
		got <- line(r)
		writeString(t, c, "+OK Logged in.\r\n")
		_, _ = io.Copy(io.Discard, r)
	})
	res, err := run(t, login("pop3"), pop)
	if err != nil {
		t.Fatal(err)
	}
	if x := <-got; x != "XCLIENT ADDR=203.0.113.7 PORT=40001 DESTADDR=192.0.2.30 DESTPORT=993 SESSION=sess1 TTL=6 DESTNAME=imap.example.com CLIENT-TRANSPORT=TLS" {
		t.Errorf("XCLIENT %s", x)
	}
	if a := <-got; a != "AUTH PLAIN YWxpY2VAZXhhbXBsZS5jb20AZG92cHJveHkAbGFiLW1hc3Rlci1zZWNyZXQ=" {
		t.Errorf("AUTH %s", a)
	}
	if res.Reply != "+OK Logged in." || !res.Trusted {
		t.Errorf("%+v", res)
	}

	sv := serve(t, func(c net.Conn, r *bufio.Reader) {
		writeString(t, c, "\"IMPLEMENTATION\" \"Dovecot Pigeonhole\"\r\n\"SASL\" \"PLAIN\"\r\n\"XCLIENT\"\r\nOK \"Dovecot ready.\"\r\n")
		got <- line(r)
		writeString(t, c, "OK \"Updated\"\r\n")
		got <- line(r)
		writeString(t, c, "OK \"Logged in.\"\r\n")
		_, _ = io.Copy(io.Discard, r)
	})
	l := login("sieve")
	l.SieveArgs = greetingArgs
	res, err = run(t, l, sv)
	if err != nil {
		t.Fatal(err)
	}
	if x := <-got; !strings.HasPrefix(x, "XCLIENT ADDR=203.0.113.7 PORT=40001 ") {
		t.Errorf("XCLIENT %s", x)
	}
	if a := <-got; a != `AUTHENTICATE "PLAIN" "YWxpY2VAZXhhbXBsZS5jb20AZG92cHJveHkAbGFiLW1hc3Rlci1zZWNyZXQ="` {
		t.Errorf("AUTHENTICATE %s", a)
	}
	if res.Reply != `OK "Logged in."` {
		t.Errorf("%+v", res)
	}
}

// greetingArgs is what managesieve_parser_read_args reads from the greeting lines
// TestPOP3AndSieveLogin sends.
func greetingArgs(s string) ([]SieveArg, error) {
	a, ok := map[string][]SieveArg{
		`"IMPLEMENTATION" "Dovecot Pigeonhole"`: {{S: "IMPLEMENTATION"}, {S: "Dovecot Pigeonhole"}},
		`"SASL" "PLAIN"`:                        {{S: "SASL"}, {S: "PLAIN"}},
		`"XCLIENT"`:                             {{S: "XCLIENT"}},
		`OK "Dovecot ready."`:                   {{Atom: true, S: "OK"}, {S: "Dovecot ready."}},
	}[s]
	if !ok {
		return nil, errors.New("unexpected line")
	}
	return a, nil
}

func TestUntrustedBackendSkipsXCLIENT(t *testing.T) {
	got := make(chan string, 1)
	addr := serve(t, func(c net.Conn, r *bufio.Reader) {
		writeString(t, c, "+OK Dovecot ready.\r\n")
		got <- line(r)
		writeString(t, c, "+OK Logged in.\r\n")
	})
	res, err := run(t, login("pop3"), addr)
	if err != nil {
		t.Fatal(err)
	}
	if l := <-got; !strings.HasPrefix(l, "AUTH PLAIN ") {
		t.Errorf("sent %q to a backend that did not offer XCLIENT", l)
	}
	if res.Trusted {
		t.Error("Trusted set without XCLIENT")
	}
}

func TestLoginFailures(t *testing.T) {
	cases := map[string]func(c net.Conn, r *bufio.Reader){
		"greeting BYE": func(c net.Conn, r *bufio.Reader) { writeString(t, c, "* BYE Too many connections\r\n") },
		"login NO": func(c net.Conn, r *bufio.Reader) {
			writeString(t, c, "* OK ready\r\n")
			line(r)
			writeString(t, c, "P1 OK ID completed.\r\n")
			line(r)
			writeString(t, c, "P2 NO [UNAVAILABLE] Internal error occurred.\r\n")
		},
		"ID SERVERBUG": func(c net.Conn, r *bufio.Reader) {
			writeString(t, c, "* OK ready\r\n")
			line(r)
			writeString(t, c, "P1 NO [SERVERBUG] Error\r\n")
		},
		"closed mid-login": func(c net.Conn, r *bufio.Reader) {
			writeString(t, c, "* OK ready\r\n")
			line(r)
		},
		"silent": func(c net.Conn, r *bufio.Reader) { time.Sleep(5 * time.Second) },
		"continuation": func(c net.Conn, r *bufio.Reader) {
			writeString(t, c, "* OK ready\r\n")
			line(r)
			writeString(t, c, "P1 OK Trusted ID completed.\r\n")
			line(r)
			writeString(t, c, "+ \r\n")
			line(r)
		},
	}
	for name, script := range cases {
		addr := serve(t, script)
		start := time.Now()
		_, err := run(t, login("imap"), addr)
		var be *Error
		if !errors.As(err, &be) {
			t.Errorf("%s: err %v", name, err)
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s: took %v, beyond the login timeout", name, d)
		}
	}
}

// No login process sends a SASL cancel to a backend: a challenge that fails the login
// ends it with nothing more sent, as Dovecot 2.4.5's imap-login did after "+ eA==" and
// as pop3-login, submission-login and managesieve-login do in their source.
func TestBadChallengeSendsNothing(t *testing.T) {
	sasl := []string{"* OK [CAPABILITY IMAP4rev1 SASL-IR] ready"}
	pop := []string{"+OK ready"}
	sieve := []string{`"SASL" "PLAIN"`, `OK "Dovecot ready."`}
	smtp := []string{"220 backend.example ready"}
	for _, c := range []struct {
		proto, challenge string
		greeting         []string
	}{
		{"imap", "+ eA==", sasl},
		{"imap", "+ ", sasl},
		{"pop3", "+ abc", pop},
		{"pop3", "+X", pop},
		{"sieve", `"abc"`, sieve},
		{"sieve", "{3}", sieve},
		{"submission", "334 eA==", smtp},
		{"submission", "334 ", smtp},
	} {
		got := make(chan []string, 1)
		addr := serve(t, func(conn net.Conn, r *bufio.Reader) {
			var extra []string
			defer func() { got <- extra }()
			write := func(s string) bool {
				_, err := io.WriteString(conn, s+"\r\n")
				return err == nil
			}
			if conn.SetDeadline(time.Now().Add(time.Second)) != nil || !write(strings.Join(c.greeting, "\r\n")) {
				return
			}
			challenged := false
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				switch {
				case challenged:
					extra = append(extra, strings.TrimRight(l, "\r\n"))
				case strings.HasPrefix(l, "EHLO "):
					if !write(ehloPlain) {
						return
					}
				case strings.HasPrefix(l, "P2 AUTHENTICATE "), strings.HasPrefix(l, "AUTH "), strings.HasPrefix(l, "AUTHENTICATE "):
					if !write(c.challenge) || conn.SetDeadline(time.Now().Add(300*time.Millisecond)) != nil {
						return
					}
					challenged = true
				}
			}
		})
		l := login(c.proto)
		l.SieveArgs = greetingArgs
		_, err := run(t, l, addr)
		extra := <-got
		be := (*Error)(nil)
		if !errors.As(err, &be) || be.Stage != "login" || be.Line != c.challenge || len(extra) != 0 {
			t.Errorf("%s %q: %v, backend got %q after the challenge; want the login to fail with nothing sent", c.proto, c.challenge, err, extra)
		}
	}
}

// Dovecot's login proxy reads backend lines into a 4096 byte buffer; a longer one is a
// protocol failure.
func TestLongBackendLine(t *testing.T) {
	for _, c := range []struct {
		pad int
		ok  bool
	}{{4096 - len("* OK ") - 2, true}, {4096 - len("* OK ") - 1, false}, {1 << 20, false}} {
		addr := serve(t, func(conn net.Conn, r *bufio.Reader) {
			write := func(s string) {
				if _, err := io.WriteString(conn, s); err != nil && c.ok {
					t.Error(err)
				}
			}
			write("* OK " + strings.Repeat("x", c.pad) + "\r\n")
			line(r)
			write("* ID NIL\r\nP1 OK Trusted ID completed.\r\n")
			line(r)
			write("P2 OK Logged in\r\n")
			time.Sleep(time.Second)
		})
		_, err := run(t, login("imap"), addr)
		if (err == nil) != c.ok || !c.ok && !errors.Is(err, ErrBadInput) {
			t.Errorf("greeting of %d bytes: %v", len("* OK ")+c.pad+2, err)
		}
	}
}

// managesieve-login reads the status word of the backend's greeting and replies in
// any case.
func TestSieveStatusAnyCase(t *testing.T) {
	for _, c := range []struct{ line, want string }{
		{"OK", "OK"}, {"ok", "OK"}, {`Ok "Logged in."`, "OK"}, {"no x", "NO"}, {"Bye", "BYE"},
		{"OKAY", ""}, {"o", ""}, {"", ""}, {"O\u212a", ""}, {`"OK"`, ""},
	} {
		if got := sieveStatus(c.line); got != c.want {
			t.Errorf("sieveStatus(%q) = %q, want %q", c.line, got, c.want)
		}
	}
}

// The login processes' proxies read each backend line as a C string, up to its first
// NUL.
func TestBackendLineEndsAtNUL(t *testing.T) {
	for in, want := range map[string]string{
		"OK\x00x \"Logged in.\"\r\n": "OK",
		"OK \"x\x00y\"\r\n":          `OK "x`,
		"\x00\r\n":                   "",
		"+OK Logged in.\r\n":         "+OK Logged in.",
	} {
		b := &bconn{r: bufio.NewReader(strings.NewReader(in))}
		if got, err := b.line("login"); err != nil || got != want {
			t.Errorf("line from %q = %q, %v; want %q", in, got, err, want)
		}
	}
}

// i_stream_next_line strips the LF and one CR before it, so a line that ends in CR CR
// LF keeps a CR.
func TestBackendLineStripsOneCR(t *testing.T) {
	for in, want := range map[string]string{
		"OK\r\r\n":   "OK\r",
		"OK\r\n":     "OK",
		"OK\n":       "OK",
		"\r\r\n":     "\r",
		"OK\r\x00\n": "OK\r",
	} {
		b := &bconn{r: bufio.NewReader(strings.NewReader(in))}
		if got, err := b.line("login"); err != nil || got != want {
			t.Errorf("line from %q = %q, %v; want %q", in, got, err, want)
		}
	}
}
