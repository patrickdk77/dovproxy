package backend

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// switched is the connection a StartTLS hook returns: it goes on over the same socket
// in plaintext, reading what the old reader holds first.
type switched struct {
	net.Conn
	r io.Reader
}

func (s switched) Read(b []byte) (int, error) { return s.r.Read(b) }

func startTLSHook(called *int) func(net.Conn, io.Reader) (net.Conn, error) {
	return func(c net.Conn, r io.Reader) (net.Conn, error) {
		*called++
		return switched{c, r}, nil
	}
}

// startTLSSieveArgs is what managesieve_parser_read_args reads from the capability
// lines TestStartTLS sends.
func startTLSSieveArgs(s string) ([]SieveArg, error) {
	a, ok := map[string][]SieveArg{
		`"SASL" "PLAIN"`:   {{S: "SASL"}, {S: "PLAIN"}},
		`"STARTTLS"`:       {{S: "STARTTLS"}},
		`"XCLIENT"`:        {{S: "XCLIENT"}},
		`OK "ready"`:       {{Atom: true, S: "OK"}, {S: "ready"}},
		`OK "ready again"`: {{Atom: true, S: "OK"}, {S: "ready again"}},
	}[s]
	if !ok {
		return nil, errors.New("unexpected line")
	}
	return a, nil
}

// The login sends STARTTLS, or STLS, where each login proxy does and goes on over the
// connection the hook returns; a server that does not list STARTTLS fails with
// ErrNoStartTLS before anything is sent.
func TestStartTLS(t *testing.T) {
	for _, c := range []struct {
		proto, greeting string
		script          []string
		lines           []string
	}{
		{"imap", "* OK [CAPABILITY IMAP4rev1 ID STARTTLS] ready\r\n",
			[]string{"P1 OK Trusted ID completed.\r\n", "S OK Begin TLS negotiation now.\r\n", "P2 OK [CAPABILITY IMAP4rev1] Logged in\r\n"},
			[]string{"P1 ID", "S STARTTLS", "P2 AUTHENTICATE PLAIN"}},
		{"imap", "* OK ready\r\n",
			[]string{"S OK Begin TLS negotiation now.\r\n", "* CAPABILITY IMAP4rev1\r\nP3 OK Capability completed.\r\n", "P2 OK [CAPABILITY IMAP4rev1] Logged in\r\n"},
			[]string{"S STARTTLS", "P3 CAPABILITY", "P2 AUTHENTICATE PLAIN"}},
		{"pop3", "+OK [XCLIENT] ready\r\n",
			[]string{"+OK Begin TLS negotiation now.\r\n", "+OK Updated\r\n", "+OK Logged in.\r\n"},
			[]string{"STLS", "XCLIENT ", "AUTH PLAIN "}},
		{"sieve", "\"SASL\" \"PLAIN\"\r\n\"STARTTLS\"\r\n\"XCLIENT\"\r\nOK \"ready\"\r\n",
			[]string{"OK \"Begin TLS negotiation now.\"\r\n\"SASL\" \"PLAIN\"\r\n\"XCLIENT\"\r\nOK \"ready again\"\r\n", "OK \"Updated\"\r\n", "OK \"Logged in.\"\r\n"},
			[]string{"STARTTLS", "XCLIENT ", "AUTHENTICATE \"PLAIN\""}},
	} {
		t.Run(c.proto+" "+strings.TrimSpace(c.greeting), func(t *testing.T) {
			got := make(chan string, 10)
			addr := serve(t, func(conn net.Conn, r *bufio.Reader) {
				writeString(t, conn, c.greeting)
				for _, out := range c.script {
					got <- line(r)
					writeString(t, conn, out)
				}
				_, _ = io.Copy(io.Discard, r)
			})
			l := login(c.proto)
			l.SieveArgs = startTLSSieveArgs
			called := 0
			l.StartTLS = startTLSHook(&called)
			res, err := run(t, l, addr)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range c.lines {
				if g := <-got; !strings.HasPrefix(g, want) {
					t.Errorf("sent %q, want %q", g, want)
				}
			}
			if called != 1 {
				t.Errorf("hook called %d times", called)
			}
			if _, ok := res.Conn.(switched); !ok {
				t.Errorf("the result's connection is %T, not the one the hook gave", res.Conn)
			}
		})
	}
	for _, c := range []struct{ proto, greeting string }{
		{"imap", "* OK [CAPABILITY IMAP4rev1 ID] ready\r\n"},
		{"sieve", "\"XCLIENT\"\r\nOK \"ready\"\r\n"},
	} {
		t.Run(c.proto+" without STARTTLS", func(t *testing.T) {
			got := make(chan string, 10)
			addr := serve(t, func(conn net.Conn, r *bufio.Reader) {
				writeString(t, conn, c.greeting)
				for {
					l := line(r)
					if l == "" {
						return
					}
					got <- l
					if strings.HasPrefix(l, "P1 ID") {
						writeString(t, conn, "P1 OK Trusted ID completed.\r\n")
					}
				}
			})
			l := login(c.proto)
			l.SieveArgs = startTLSSieveArgs
			called := 0
			l.StartTLS = startTLSHook(&called)
			_, err := run(t, l, addr)
			if !errors.Is(err, ErrNoStartTLS) || called != 0 {
				t.Fatalf("err %v, hook called %d times", err, called)
			}
			select {
			case g := <-got:
				t.Errorf("sent %q to a server without STARTTLS", g)
			case <-time.After(200 * time.Millisecond):
			}
		})
	}
}

// A reply to STARTTLS, or STLS, other than the protocol's OK fails the login with that
// line before any handshake. ManageSieve takes only an OK as the first line, as
// managesieve-login's MSIEVE_PROXY_STATE_TLS_START does.
func TestRefusedStartTLS(t *testing.T) {
	for _, c := range []struct{ proto, greeting, reply, line string }{
		{"imap", "* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n", "S NO not now\r\n", "S NO not now"},
		{"pop3", "+OK ready\r\n", "-ERR not now\r\n", "-ERR not now"},
		{"sieve", "\"STARTTLS\"\r\nOK \"ready\"\r\n", "NO \"not now\"\r\n", "NO \"not now\""},
		{"sieve", "\"STARTTLS\"\r\nOK \"ready\"\r\n", "\"IMPLEMENTATION\" \"x\"\r\nOK\r\n", "\"IMPLEMENTATION\" \"x\""},
	} {
		t.Run(c.proto+" "+strings.TrimSpace(c.reply), func(t *testing.T) {
			addr := serve(t, func(conn net.Conn, r *bufio.Reader) {
				writeString(t, conn, c.greeting)
				for l := line(r); l != ""; l = line(r) {
					if strings.Contains(l, "STARTTLS") || strings.HasPrefix(l, "STLS") {
						if _, err := io.WriteString(conn, c.reply); err != nil {
							return
						}
					}
				}
			})
			l := login(c.proto)
			l.SieveArgs = startTLSSieveArgs
			called := 0
			l.StartTLS = startTLSHook(&called)
			_, err := run(t, l, addr)
			var be *Error
			if !errors.As(err, &be) || be.Stage != "starttls" || be.Err != nil || be.Line != c.line || called != 0 {
				t.Fatalf("err %v, hook called %d times", err, called)
			}
		})
	}
}
