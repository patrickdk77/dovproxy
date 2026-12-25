package frontend

import (
	"bufio"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/metrics"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// newGreetingBackend is a ManageSieve backend that sends greeting, answers XCLIENT and
// logs every AUTHENTICATE in, and records the lines it gets. It closes its connections
// when the test ends.
func newGreetingBackend(t *testing.T, greeting ...string) (*scriptBackend, int) {
	sb := &scriptBackend{}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var open []net.Conn
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Error(err)
		}
		sb.mu.Lock()
		defer sb.mu.Unlock()
		for _, c := range open {
			if err := c.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			sb.mu.Lock()
			sb.conns++
			open = append(open, c)
			sb.mu.Unlock()
			go sb.serveGreeting(c, greeting)
		}
	}()
	return sb, ln.Addr().(*net.TCPAddr).Port
}

func (sb *scriptBackend) serveGreeting(c net.Conn, greeting []string) {
	send := func(s string) bool {
		_, err := io.WriteString(c, s+"\r\n")
		return err == nil
	}
	for _, g := range greeting {
		if !send(g) {
			return
		}
	}
	r := bufio.NewReader(c)
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		l = strings.TrimRight(l, "\r\n")
		sb.mu.Lock()
		sb.lines = append(sb.lines, l)
		sb.mu.Unlock()
		reply := `OK "Logged in."`
		if strings.HasPrefix(l, "XCLIENT ") {
			reply = `OK "Updated"`
		}
		if !send(reply) {
			return
		}
	}
}

// managesieve-login reads each line of the backend's greeting with its ManageSieve
// parser and sends no credentials to a backend that lists no SASL mechanism, as
// Dovecot 2.4.5 did against a scripted backend. A line that ends inside a literal
// kills managesieve-login; dovproxy takes it as a protocol failure.
func TestSieveBackendGreeting(t *testing.T) {
	const (
		ok       = `OK "Logged in."`
		noretry  = `NO (TRYLATER/NORETRY) "Account is temporarily unavailable."`
		trylater = `NO (TRYLATER) "Account is temporarily unavailable."`
		sasl     = `"SASL" "PLAIN"`
		end      = `OK "ready"`
	)
	for _, c := range []struct {
		name     string
		greeting []string
		want     string
		conns    int
		xclient  bool
	}{
		{"empty SASL list", []string{`"IMPLEMENTATION" "b"`, `"SASL" ""`, end}, noretry, 1, false},
		{"no SASL", []string{`"IMPLEMENTATION" "b"`, end}, noretry, 1, false},
		{"XCLIENT without SASL", []string{`"XCLIENT"`, end}, noretry, 1, true},
		{"empty literal SASL list", []string{`"SASL" {0}`, end}, noretry, 1, false},
		{"long s", []string{"\"\u017fASL\" \"PLAIN\"", end}, noretry, 1, false},
		{"unknown atom", []string{sasl, "FOO", end}, trylater, 4, false},
		{"unknown atom with a string", []string{sasl, `FOO "x"`, end}, trylater, 4, false},
		{"OK with a list", []string{sasl, `OK (X) "y"`}, trylater, 4, false},
		{"OK glued to a string", []string{sasl, `OK"x"`}, trylater, 4, false},
		{"list after a string", []string{sasl, `"x" (`, end}, trylater, 4, false},
		{"empty line", []string{sasl, "", end}, trylater, 4, false},
		{"spaces only", []string{sasl, "   ", end}, trylater, 4, false},
		{"SASL without a list", []string{`"SASL"`, end}, trylater, 4, false},
		{"SASL list as an atom", []string{`"SASL" PLAIN`, end}, trylater, 4, false},
		{"tab", []string{sasl, "\"X\"\t\"y\"", end}, trylater, 4, false},
		{"8-bit atom", []string{sasl, "OK\xff", end}, trylater, 4, false},
		{"XCLIENT as an atom", []string{sasl, "XCLIENT", end}, trylater, 4, false},
		{"NO", []string{sasl, `NO "busy"`}, trylater, 4, false},
		{"BYE", []string{sasl, `BYE "bye"`}, trylater, 4, false},
		{"open literal", []string{`"SASL" {5}`, "PLAIN", end}, trylater, 4, false},
		{"OK and an open literal", []string{sasl, "OK {5}"}, trylater, 4, false},
		{"XCLIENT and an open literal", []string{sasl, `"XCLIENT" {5}`, end}, trylater, 4, false},
		{"OK and a CR", []string{sasl, "OK\r"}, trylater, 4, false},
		{"SASL list of a space", []string{`"SASL" " "`, end}, ok, 1, false},
		{"sasl in lower case", []string{`"sasl" "PLAIN"`, end}, ok, 1, false},
		{"SASL then an empty one", []string{sasl, `"SASL" ""`, end}, ok, 1, false},
		{"another mechanism", []string{`"SASL" "SCRAM-SHA-1"`, end}, ok, 1, false},
		{"more than two arguments", []string{`"SASL" "PLAIN" (`, end}, ok, 1, false},
		{"XCLIENT and a space", []string{sasl, `"XCLIENT" `, end}, ok, 1, true},
		{"XCLIENT with a value", []string{sasl, `"XCLIENT" "x"`, end}, ok, 1, true},
		{"xclient in lower case", []string{sasl, `"xclient"`, end}, ok, 1, true},
		{"ok in lower case", []string{sasl, `ok "ready"`}, ok, 1, false},
		{"OK alone", []string{sasl, "OK"}, ok, 1, false},
		{"OK and a NUL", []string{sasl, "OK\x00junk"}, ok, 1, false},
		{"XCLIENT and a NUL", []string{sasl, "\"XCLIENT\"\x00x", end}, ok, 1, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			sb, port := newGreetingBackend(t, c.greeting...)
			h := scriptHarness(t, "sieve", port, 3)
			cl := greetLogin(t, h, "sieve")
			if l := cl.line(); l != c.want {
				t.Errorf("client got %q, want %q", l, c.want)
			}
			if n := sb.count(); n != c.conns {
				t.Errorf("%d backend connections, want %d", n, c.conns)
			}
			got := sb.got()
			auth := slices.ContainsFunc(got, func(l string) bool { return strings.HasPrefix(l, "AUTHENTICATE ") })
			if auth != (c.want == ok) {
				t.Errorf("AUTHENTICATE sent: %v; lines %q", auth, got)
			}
			xclient := slices.ContainsFunc(got, func(l string) bool { return strings.HasPrefix(l, "XCLIENT ") })
			if xclient != c.xclient {
				t.Errorf("XCLIENT sent: %v, want %v", xclient, c.xclient)
			}
		})
	}
}

// submission-login fails the backend's banner at its first line other than 220, so a
// backend that sends "421-backend.example busy" and then nothing fails each try at
// once. Dovecot 2.4.5's submission-login connected 4 times, a second apart, closed each
// connection after that line and sent the client its 454 3 s after AUTH.
func TestSubmissionBannerDecidedAtFirstLine(t *testing.T) {
	sb, port := newGreetingBackend(t, "421-backend.example busy")
	h := redirectHarness(t, "submission", port)
	start := time.Now()
	if l := loginReplyLine(t, h, "submission"); l != serverbugLine["submission"] {
		t.Errorf("client got %q, want %q", l, serverbugLine["submission"])
	}
	if d := time.Since(start); d > 3*proxyRetry+500*time.Millisecond {
		t.Errorf("the reply took %v, Dovecot 3 s", d)
	}
	if n := sb.count(); n != 4 {
		t.Errorf("%d backend connections, want 4", n)
	}
	if l := sb.got(); len(l) != 0 {
		t.Errorf("backend got %q", l)
	}
}

// The login processes' proxies read each backend line up to its first NUL, as Dovecot
// 2.4.5 did against a scripted backend.
func TestBackendLoginReplyEndsAtNUL(t *testing.T) {
	for _, c := range []struct{ proto, reply, want string }{
		{"imap", "P2 OK Logged in\x00x", "a OK [CAPABILITY IMAP4rev1 SASL-IR ID] Logged in"},
		{"pop3", "+OK Logged in.\x00x", "+OK Logged in."},
		{"sieve", "OK\x00x \"Logged in.\"", "OK"},
		{"sieve", "OK \"x\x00y\"", `OK "x`},
	} {
		t.Run(c.proto, func(t *testing.T) {
			t.Parallel()
			_, port := newScriptBackend(t, c.proto, c.reply)
			h := scriptHarness(t, c.proto, port, 3)
			cl := greetLogin(t, h, c.proto)
			if l := cl.line(); l != c.want {
				t.Errorf("client got %q, want %q", l, c.want)
			}
		})
	}
}

// The login processes' proxies strip the LF and one CR before it from each backend
// line, so a login reply that ends in CR CR LF keeps a CR, as Dovecot 2.4.5 did against
// a scripted backend: OK followed by a CR is no OK, and a success line reaches the
// client with its CR.
func TestBackendLoginReplyKeepsSecondCR(t *testing.T) {
	for _, c := range []struct{ proto, reply, want string }{
		{"imap", "P2 OK\r", "a NO [AUTHENTICATIONFAILED] Authentication failed.\r\n"},
		{"sieve", "OK\r", "NO \"Authentication failed.\"\r\n"},
		{"pop3", "+OK Logged in.\r", "+OK Logged in.\r\r\n"},
	} {
		t.Run(c.proto, func(t *testing.T) {
			t.Parallel()
			_, port := newScriptBackend(t, c.proto, c.reply)
			h := scriptHarness(t, c.proto, port, 3)
			cl := greetLogin(t, h, c.proto)
			if l, err := cl.r.ReadString('\n'); err != nil || l != c.want {
				t.Errorf("client got %q, %v; want %q", l, err, c.want)
			}
		})
	}
}

// A backend that lists no mechanism fails the login before any credentials go out,
// which is no refused login: the backend login failure counts as an error.
func TestBackendWithoutMechanismCountsAsError(t *testing.T) {
	check := func(t *testing.T, m *metrics.Proxy, proto string) {
		t.Helper()
		if v := testutil.ToFloat64(m.BackendLoginFailures.WithLabelValues("b1", proto, "error")); v != 1 {
			t.Errorf("backend login failures{error} %v, want 1", v)
		}
		if v := testutil.ToFloat64(m.BackendLoginFailures.WithLabelValues("b1", proto, "refused")); v != 0 {
			t.Errorf("backend login failures{refused} %v, want 0", v)
		}
	}
	t.Run("sieve", func(t *testing.T) {
		m := metrics.New()
		_, port := newGreetingBackend(t, `"SASL" ""`, `OK "ready"`)
		h := scriptHarness(t, "sieve", port, 3, withMetrics(m))
		cl := greetLogin(t, h, "sieve")
		if l := cl.line(); l != serverbugLine["sieve"] {
			t.Errorf("client got %q, want %q", l, serverbugLine["sieve"])
		}
		check(t, m, "sieve")
	})
	t.Run("submission", func(t *testing.T) {
		m := metrics.New()
		h := redirectHarness(t, "submission", newNoAuthBackend(t), withMetrics(m))
		if l := loginReplyLine(t, h, "submission"); l != serverbugLine["submission"] {
			t.Errorf("client got %q, want %q", l, serverbugLine["submission"])
		}
		check(t, m, "submission")
	})
}

// newNoAuthBackend is a submission backend whose EHLO lists no AUTH. It closes its
// connections when the test ends.
func newNoAuthBackend(t *testing.T) int {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var open []net.Conn
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Error(err)
		}
		mu.Lock()
		defer mu.Unlock()
		for _, c := range open {
			if err := c.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			open = append(open, c)
			mu.Unlock()
			go func() {
				if _, err := io.WriteString(c, "220 backend.example ready\r\n"); err != nil {
					return
				}
				r := bufio.NewReader(c)
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if !strings.HasPrefix(l, "EHLO ") {
						continue
					}
					if _, err := io.WriteString(c, "250-backend.example\r\n250 ENHANCEDSTATUSCODES\r\n"); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}
