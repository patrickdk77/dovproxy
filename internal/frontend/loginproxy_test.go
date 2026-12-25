package frontend

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/route"
)

// scriptBackend is a Dovecot backend whose reply to the login command on the nth
// connection is replies[n], the last one repeating: OK logs in, CLOSE hangs up and
// HANG never answers. It records the lines it gets.
type scriptBackend struct {
	mu    sync.Mutex
	conns int
	at    []time.Time
	lines []string
}

func (sb *scriptBackend) count() int {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.conns
}

func (sb *scriptBackend) got() []string {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return append([]string(nil), sb.lines...)
}

func newScriptBackend(t *testing.T, proto string, replies ...string) (*scriptBackend, int) {
	return newScriptBackendAt(t, "127.0.0.1:0", proto, replies...)
}

func newScriptBackendAt(t *testing.T, addr, proto string, replies ...string) (*scriptBackend, int) {
	sb := &scriptBackend{}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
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
			sb.mu.Lock()
			rep := replies[min(sb.conns, len(replies)-1)]
			sb.conns++
			sb.at = append(sb.at, time.Now())
			sb.mu.Unlock()
			go sb.serveScript(c, proto, rep)
		}
	}()
	return sb, ln.Addr().(*net.TCPAddr).Port
}

func (sb *scriptBackend) serveScript(c net.Conn, proto, rep string) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReader(c)
	send := func(s string) {
		if _, err := io.WriteString(c, s+"\r\n"); err != nil {
			_ = c.Close()
		}
	}
	switch proto {
	case "imap":
		send("* OK [CAPABILITY IMAP4rev1 SASL-IR ID] ready")
	case "pop3":
		send("+OK ready")
	case "sieve":
		send(`"IMPLEMENTATION" "fake"`)
		send(`"SASL" "PLAIN"`)
		send(`OK "ready"`)
	case "submission":
		send("220 backend.example ready")
	}
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		sb.mu.Lock()
		sb.lines = append(sb.lines, strings.TrimRight(l, "\r\n"))
		sb.mu.Unlock()
		u := strings.ToUpper(l)
		switch {
		case strings.HasPrefix(u, "P1 ID "):
			send("P1 OK ID completed.")
			continue
		case strings.HasPrefix(u, "EHLO "):
			send("250-backend.example\r\n250-AUTH PLAIN\r\n250 ENHANCEDSTATUSCODES")
			continue
		case rep == "HANG":
			continue
		}
		switch rep {
		case "CLOSE":
			return
		case "OK":
			switch proto {
			case "imap":
				send("P2 OK Logged in")
			case "pop3":
				send("+OK Logged in.")
			case "sieve":
				send(`OK "Logged in."`)
			case "submission":
				send("235 2.7.0 Logged in.")
			}
		default:
			send(rep)
		}
	}
}

// noReconnects sets login_proxy_max_reconnects to 0, so each login makes one backend
// connection.
func noReconnects(_ *Deps, cfg *Config) {
	for _, st := range cfg.Snap.AllSettings() {
		st.LoginProxyMaxReconnects = 0
	}
}

func scriptHarness(t *testing.T, proto string, port int, reconnects uint64, opts ...func(*Deps, *Config)) *harness {
	return newHarness(t, proto, labUsers, append([]func(*Deps, *Config){func(d *Deps, cfg *Config) {
		cfg.BackendPorts[proto] = port
		d.Backends = func() []route.Backend { return []route.Backend{{ID: "b1", Address: "127.0.0.1"}} }
		for _, st := range cfg.Snap.AllSettings() {
			st.LoginProxyMaxReconnects = reconnects
		}
	}}, opts...)...)
}

func loginLine(proto string) string {
	switch proto {
	case "imap":
		return "a AUTHENTICATE PLAIN " + b64("\x00alice@example.com\x00lab-alice-pass") + "\r\n"
	case "pop3":
		return "AUTH PLAIN " + b64("\x00alice@example.com\x00lab-alice-pass") + "\r\n"
	}
	return `AUTHENTICATE "PLAIN" "` + b64("\x00alice@example.com\x00lab-alice-pass") + "\"\r\n"
}

func greetLogin(t *testing.T, h *harness, proto string) *client {
	t.Helper()
	c := h.dial()
	if proto == "sieve" {
		c.until("OK ")
	} else {
		c.line()
	}
	c.send(loginLine(proto))
	return c
}

// A backend refusal reaches the client as each login process's proxy forwards it, and
// a temporary one is tried again on a new connection, as Dovecot 2.4.5's proxies did
// against a scripted backend.
func TestBackendRefusalForwarded(t *testing.T) {
	for _, c := range []struct {
		proto, reply, want string
		conns              int
	}{
		{"imap", "P2 NO [UNAVAILABLE] Backend busy", "a NO [UNAVAILABLE] Backend busy", 4},
		{"imap", "P2 no [unavailable] lower case", "a NO [unavailable] lower case", 4},
		{"imap", "P2 NO [AUTHENTICATIONFAILED] Who are you", "a NO [AUTHENTICATIONFAILED] Authentication failed.", 1},
		{"imap", "P2 NO [SERVERBUG] Broken", "a NO [SERVERBUG] Account is temporarily unavailable.", 1},
		{"imap", "P2 NO [ALERT] Read this", "a NO [ALERT] Read this", 1},
		{"imap", "P2 NO Plain text", "a NO [AUTHENTICATIONFAILED] Authentication failed.", 1},
		{"imap", "P2 BAD Nonsense", "a NO [AUTHENTICATIONFAILED] Authentication failed.", 1},
		{"imap", "P2 NO [REFERRAL imap://bob@host.example/] Go there", "a NO [SERVERBUG] Account is temporarily unavailable.", 1},
		{"imap", "P2 NO [REFERRAL imap://127.0.0.1:99/] Backend", "a NO [SERVERBUG] Account is temporarily unavailable.", 1},
		{"imap", "P2 NO [REFERRAL imap://host.example/ extra] x", "a NO [REFERRAL imap://host.example/ extra] x", 1},
		{"imap", "P2 NO [REFERRAL junk] Go there", "a NO [REFERRAL junk] Go there", 1},
		{"imap", "+ ", "a NO [UNAVAILABLE] Account is temporarily unavailable.", 4},
		{"imap", "CLOSE", "a NO [UNAVAILABLE] Account is temporarily unavailable.", 4},
		{"pop3", "-ERR [SYS/TEMP] Backend busy", "-ERR [SYS/TEMP] Backend busy", 4},
		{"pop3", "-ERR [AUTH] Bad password", "-ERR [AUTH] Bad password", 1},
		{"pop3", "-ERR [REFERRAL/bob@host.example] Go there", "-ERR Account is temporarily unavailable.", 1},
		{"pop3", "-ERR [REFERRAL/host.example/] x", "-ERR [REFERRAL/host.example/] x", 1},
		{"pop3", "-ERR Plain", "-ERR Plain", 1},
		{"pop3", "-ERR", "-ERR Authentication failed.", 1},
		{"pop3", "garbage", "-ERR Authentication failed.", 1},
		{"pop3", "+ abc", "-ERR [SYS/TEMP] Account is temporarily unavailable.", 4},
		{"pop3", "+X", "-ERR Authentication failed.", 1},
		{"pop3", "CLOSE", "-ERR [SYS/TEMP] Account is temporarily unavailable.", 4},
		{"sieve", `NO (TRYLATER) "Backend busy"`, `NO (TRYLATER) "Backend busy"`, 4},
		{"sieve", `NO (trylater) "lower"`, `NO (trylater) "lower"`, 4},
		{"sieve", `NO (TRYLATER/OTHER) "a"`, `NO (TRYLATER/OTHER) "a"`, 4},
		{"sieve", `NO (TRYLATER "x") "d"`, `NO (TRYLATER "x") "d"`, 4},
		{"sieve", `NO (TRYLATER/NORETRY) "noretry"`, `NO (TRYLATER) "Account is temporarily unavailable."`, 4},
		{"sieve", `NO (TRYLATER)`, `NO "Authentication failed."`, 1},
		{"sieve", `NO "Plain refusal"`, `NO "Authentication failed."`, 1},
		{"sieve", `NO (AUTH-TOO-WEAK) "Weak"`, `NO "Authentication failed."`, 1},
		{"sieve", `BYE (TRYLATER) "Bye later"`, `NO "Authentication failed."`, 1},
		{"sieve", `NO (REFERRAL sieve://host.example) "Go there"`, `NO (TRYLATER/NORETRY) "Account is temporarily unavailable."`, 1},
		{"sieve", `NO (REFERRAL "sieve://host.example") "Quoted"`, `NO "Authentication failed."`, 1},
		{"sieve", `BYE (REFERRAL sieve://host.example) "Bye"`, `NO "Authentication failed."`, 1},
		{"sieve", `"abc"`, `NO (TRYLATER) "Account is temporarily unavailable."`, 4},
		{"sieve", "garbage", `NO "Authentication failed."`, 1},
		{"sieve", "CLOSE", `NO (TRYLATER) "Account is temporarily unavailable."`, 4},
		{"sieve", "NO (TRYLATER) ", `NO (TRYLATER) ""`, 4},
		{"sieve", `NO (TRYLATER) "x`, `NO (TRYLATER) "\"x"`, 4},
		{"sieve", `NO (TRYLATER) "x" extra`, `NO (TRYLATER) "\"x\" extra"`, 4},
		{"sieve", `NO (TRYLATER) "x"y`, `NO (TRYLATER) "\"x\"y"`, 4},
		{"sieve", `NO (TRYLATER) "x" `, `NO (TRYLATER) "x"`, 4},
		{"sieve", `NO (TRYLATER)  "x"`, `NO (TRYLATER) "x"`, 4},
		{"sieve", `NO (TRYLATER) x y`, `NO (TRYLATER) "x y"`, 4},
		{"sieve", `NO (TRYLATER) x`, `NO (TRYLATER) "x"`, 4},
		{"sieve", `NO (TRYLATER) "x" y"`, `NO (TRYLATER) "x"`, 4},
		{"sieve", `NO (TRYLATER) "x" "y`, `NO (TRYLATER) "x"`, 4},
		{"sieve", `NO (TRYLATER) "x" {`, `NO (TRYLATER) "x"`, 4},
		{"sieve", `NO (TRYLATER) "x" (`, `NO (TRYLATER) "x"`, 4},
		{"sieve", "NO (TRYLATER) \"x\"\t", `NO (TRYLATER) "x"`, 4},
		{"sieve", `NO (TRYLATER) "x" ""`, `NO (TRYLATER) "\"x\" \"\""`, 4},
		{"sieve", `NO (TRYLATER) {3}`, `NO (TRYLATER) "{3}"`, 4},
		{"sieve", `NO (TRYLATER) "a\"b"`, `NO (TRYLATER) "a\"b"`, 4},
		{"sieve", `NO (TRYLATER) "a\b"`, `NO (TRYLATER) "\"a\\b\""`, 4},
		{"sieve", "NO (TRYLATER) \"\xff\"", "NO (TRYLATER) \"\\\"\ufffd\\\"\"", 4},
		{"sieve", "NO (TRYLATER) \"x\"\x00z", `NO (TRYLATER) "x"`, 4},
		{"sieve", `NO (TRYLATER x) "y"`, `NO (TRYLATER x) "y"`, 4},
		{"sieve", `NO (TRYLATER/) "x"`, `NO (TRYLATER/) "x"`, 4},
		{"sieve", `NO (TRYLATER/ x) "y"`, `NO (TRYLATER/ x) "y"`, 4},
		{"sieve", `NO (TRYLATER/NORETRY/x) "y"`, `NO (TRYLATER/NORETRY/x) "y"`, 4},
		{"sieve", `NO (TRYLATER/NORETRY) "x" extra`, `NO (TRYLATER) "Account is temporarily unavailable."`, 4},
		{"sieve", `NO (TRYLATER/NORETRY x) "y"`, `NO (TRYLATER) "Account is temporarily unavailable."`, 4},
		{"sieve", `NO (trylater/noretry) "x"`, `NO (TRYLATER) "Account is temporarily unavailable."`, 4},
		{"sieve", `NO (TRYLATERX) "x"`, `NO "Authentication failed."`, 1},
		{"sieve", "NO (TRYLATER\x00) \"x\"", `NO "Authentication failed."`, 1},
	} {
		t.Run(c.proto+" "+c.reply, func(t *testing.T) {
			t.Parallel()
			sb, port := newScriptBackend(t, c.proto, c.reply)
			h := scriptHarness(t, c.proto, port, 3)
			cl := greetLogin(t, h, c.proto)
			if l := cl.line(); l != c.want {
				t.Errorf("client got %q, want %q", l, c.want)
			}
			if n := sb.count(); n != c.conns {
				t.Errorf("%d backend connections, want %d", n, c.conns)
			}
		})
	}
}

// A temporary refusal followed by a login that works logs the client in, one second
// after the first try.
func TestBackendReconnectLogsIn(t *testing.T) {
	for proto, busy := range map[string]string{"imap": "P2 NO [UNAVAILABLE] busy", "pop3": "-ERR [SYS/TEMP] busy",
		"sieve": `NO (TRYLATER) "busy"`} {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			testReconnectLogsIn(t, proto, busy)
		})
	}
}

func testReconnectLogsIn(t *testing.T, proto, busy string) {
	sb, port := newScriptBackend(t, proto, busy, "OK")
	h := scriptHarness(t, proto, port, 3)
	cl := greetLogin(t, h, proto)
	want := map[string]string{"imap": "a OK [CAPABILITY IMAP4rev1 SASL-IR ID] Logged in", "pop3": "+OK Logged in.", "sieve": `OK "Logged in."`}[proto]
	if l := cl.line(); l != want {
		t.Errorf("%s: client got %q, want %q", proto, l, want)
	}
	sb.mu.Lock()
	at := append([]time.Time(nil), sb.at...)
	sb.mu.Unlock()
	if len(at) != 2 {
		t.Fatalf("%s: %d backend connections, want 2", proto, len(at))
	}
	if d := at[1].Sub(at[0]); d < proxyRetry {
		t.Errorf("%s: reconnected after %v, before %v", proto, d, proxyRetry)
	}
}

// login_proxy_max_reconnects bounds the retries, and so does the connect timeout: none
// starts with proxyRetryMin or less of it left.
func TestReconnectLimits(t *testing.T) {
	busy := &proxyError{kind: failAuthTempfail, err: errors.New("busy")}
	s := &Session{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for _, c := range []struct {
		max     uint64
		timeout time.Duration
		err     error
		want    int
	}{
		{3, 30 * time.Second, busy, 4},
		{1, 30 * time.Second, busy, 2},
		{0, 30 * time.Second, busy, 1},
		{3, 3 * time.Second, busy, 3},
		{3, 2 * time.Second, busy, 2},
		{3, 0, busy, 1},
		{3, 30 * time.Second, &proxyError{kind: failAuthReplied, err: errors.New("no")}, 1},
		{3, 30 * time.Second, &proxyError{kind: failRemoteConfig, err: errors.New("xclient")}, 1},
		{3, 30 * time.Second, &tempError{"no master password"}, 1},
	} {
		n := 0
		_, _, err := s.reconnect(context.Background(), c.timeout, c.max, loginTarget{}, func(loginTarget) (*backend.Result, error) {
			n++
			return nil, c.err
		})
		if n != c.want || !errors.Is(err, c.err) {
			t.Errorf("max %d timeout %v %v: %d attempts, err %v; want %d", c.max, c.timeout, c.err, n, err, c.want)
		}
	}
}

// A drain or a closed session stops the retries.
func TestReconnectStopsWithSession(t *testing.T) {
	busy := &proxyError{kind: failConnect, err: errors.New("refused")}
	s := &Session{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	start := time.Now()
	_, _, err := s.reconnect(ctx, 30*time.Second, 3, loginTarget{}, func(loginTarget) (*backend.Result, error) {
		n++
		cancel()
		return nil, busy
	})
	if n != 1 || time.Since(start) >= proxyRetry || !errors.Is(err, busy) {
		t.Errorf("closed session: %d attempts in %v, err %v", n, time.Since(start), err)
	}
	n = 0
	_, _, err = s.reconnect(context.Background(), 30*time.Second, 3, loginTarget{}, func(loginTarget) (*backend.Result, error) {
		n++
		s.bye.Store(true)
		return nil, busy
	})
	if n != 1 || !errors.Is(err, busy) {
		t.Errorf("drain: %d attempts, err %v", n, err)
	}
}

// IMAP's ID reply is no reason to stop a login unless it is NO [SERVERBUG].
func TestIMAPFailedIDIgnored(t *testing.T) {
	ok := "a OK [CAPABILITY IMAP4rev1 SASL-IR ID] Logged in"
	for reply, want := range map[string]string{"P1 NO ID refused": ok, "P1 BAD x": ok, "P1 NO [SERVERBUG]x": ok,
		"P1 NO [SERVERBUG] ID broken": "a NO [SERVERBUG] Account is temporarily unavailable.",
		"P1 no [serverbug] lower":     "a NO [SERVERBUG] Account is temporarily unavailable.",
		"P1 NO [SERVERBUG]":           "a NO [SERVERBUG] Account is temporarily unavailable."} {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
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
					r := bufio.NewReader(c)
					for _, s := range []string{"* OK [CAPABILITY IMAP4rev1 SASL-IR ID] ready\r\n", reply + "\r\n", "P2 OK Logged in\r\n"} {
						if _, err := io.WriteString(c, s); err != nil {
							return
						}
						if _, err := r.ReadString('\n'); err != nil {
							return
						}
					}
				}()
			}
		}()
		h := scriptHarness(t, "imap", ln.Addr().(*net.TCPAddr).Port, 3)
		cl := greetLogin(t, h, "imap")
		if l := cl.line(); l != want {
			t.Errorf("ID reply %q: client got %q, want %q", reply, l, want)
		}
	}
}

// submission-login's proxy tries a backend's 4xx again, forwards the last reply and
// counts it as a temporary failure; a 421 ends the connection, the user's connection
// limit when its last line has 4.7.0.
func TestSubmissionBackendReconnect(t *testing.T) {
	for _, c := range []struct {
		replies []string
		want    string
		conns   int
		closed  bool
		reason  string
		temp    float64
	}{
		{[]string{"454 4.7.0 busy", "OK"}, "235 2.7.0 Logged in.", 2, false, "", 0},
		{[]string{"454 4.7.0 Backend busy"}, "454 4.7.0 Backend busy", 4, false, "refused", 1},
		{[]string{"451-4.3.0 First\r\n451 4.7.0 Last"}, "451-4.3.0 First|451 4.3.0 Last", 4, false, "refused", 1},
		{[]string{"535 5.7.8 Bad password"}, "535 5.7.8 Bad password", 1, false, "refused", 0},
		{[]string{"421 4.7.0 Limit"}, "421 4.7.0 Limit", 1, true, "limit", 0},
		{[]string{"421-4.3.2 First\r\n421 4.7.0 Last"}, "421-4.3.2 First|421 4.3.2 Last", 1, true, "limit", 0},
		{[]string{"421-4.7.0 First\r\n421 4.3.2 Last"}, "421-4.7.0 First|421 4.7.0 Last", 1, true, "refused", 1},
		{[]string{"334 abc"}, "454 4.7.0 Account is temporarily unavailable.", 4, false, "refused", 1},
		{[]string{"CLOSE"}, "454 4.7.0 Account is temporarily unavailable.", 4, false, "refused", 1},
		{[]string{"0235 2.7.0 Logged in."}, "235 2.7.0 Logged in.", 1, false, "", 0},
		{[]string{"0454 4.7.0 Backend busy"}, "454 4.7.0 Backend busy", 4, false, "refused", 1},
		{[]string{"0535 5.7.8 Bad password"}, "535 5.7.8 Bad password", 1, false, "refused", 0},
		{[]string{"0421 4.7.0 Limit"}, "421 4.7.0 Limit", 1, true, "limit", 0},
	} {
		t.Run(c.replies[0], func(t *testing.T) {
			t.Parallel()
			sb, port := newScriptBackend(t, "submission", c.replies...)
			h := newSubmHarness(t, "backend", submLn, relayEHLO, func(d *Deps, cfg *Config) {
				cfg.BackendPorts["submission"] = port
			})
			cl := h.dial()
			cl.line()
			cl.send("EHLO client.example\r\nAUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n")
			cl.reply()
			if r := strings.Join(cl.reply(), "|"); r != c.want {
				t.Errorf("AUTH: %q, want %q", r, c.want)
			}
			if n := sb.count(); n != c.conns {
				t.Errorf("%d backend connections, want %d", n, c.conns)
			}
			if c.closed {
				if _, err := cl.tryLine(2 * time.Second); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("connection still open: %v", err)
				}
			}
			if c.reason != "" {
				if v := counterValue(t, h.m, "dovproxy_backend_login_failures_total", map[string]string{"reason": c.reason}); v != float64(c.conns) {
					t.Errorf("backend login failures{%s} %v, want %d", c.reason, v, c.conns)
				}
			}
			if v := counterValue(t, h.m, "dovproxy_temp_failures_total", map[string]string{"protocol": "submission", "reason": "backend"}); v != c.temp {
				t.Errorf("temp failures %v, want %v", v, c.temp)
			}
		})
	}
}

// imap_proxy_parse_line forwards the backend's untagged lines to the client as they
// come, on every try, before the reply to the login.
func TestUntaggedLinesForwarded(t *testing.T) {
	for _, c := range []struct {
		reply string
		want  []string
		conns int
	}{
		{"* OK [ALERT] Your password expires\r\nP2 NO [UNAVAILABLE] busy", []string{"* OK [ALERT] Your password expires",
			"* OK [ALERT] Your password expires", "* OK [ALERT] Your password expires", "* OK [ALERT] Your password expires",
			"a NO [UNAVAILABLE] busy"}, 4},
		{"* OK [ALERT] Your password expires\r\n* BYE not this\r\n* CAPABILITY IMAP4rev1 X\r\nP2 OK Logged in",
			[]string{"* OK [ALERT] Your password expires", "a OK [CAPABILITY IMAP4rev1 X] Logged in"}, 1},
	} {
		sb, port := newScriptBackend(t, "imap", c.reply)
		h := scriptHarness(t, "imap", port, 3)
		cl := greetLogin(t, h, "imap")
		if got := cl.until("a "); !slices.Equal(got, c.want) {
			t.Errorf("%q: client got %q, want %q", c.reply, got, c.want)
		}
		if n := sb.count(); n != c.conns {
			t.Errorf("%q: %d backend connections, want %d", c.reply, n, c.conns)
		}
	}
}

// client_send_login_reply: a reply without capabilities gets the backend's; a client
// that sent CAPABILITY before login gets them untagged and the reply as it came.
func TestLoginReplyCapabilities(t *testing.T) {
	for _, c := range []struct {
		rep, caps string
		ignores   bool
		want      string
	}{
		{"OK [CAPABILITY IMAP4rev1 IDLE] Logged in", "IMAP4rev1 X", false, "t OK [CAPABILITY IMAP4rev1 IDLE] Logged in\r\n"},
		{"OK [capability IMAP4rev1 IDLE] Logged in", "IMAP4rev1 X", false, "t OK [capability IMAP4rev1 IDLE] Logged in\r\n"},
		{"OK Logged in", "IMAP4rev1 X", false, "t OK [CAPABILITY IMAP4rev1 X] Logged in\r\n"},
		{"OK ", "IMAP4rev1 X", false, "t OK [CAPABILITY IMAP4rev1 X] \r\n"},
		{"OK [ALERT] hi", "IMAP4rev1 X", false, "t OK [CAPABILITY IMAP4rev1 X] hi\r\n"},
		{"OK Logged in", "", false, "t OK Logged in\r\n"},
		{"OK [CAPABILITY IMAP4rev1 IDLE] Logged in", "IMAP4rev1 X", true, "* CAPABILITY IMAP4rev1 IDLE\r\nt OK [CAPABILITY IMAP4rev1 IDLE] Logged in\r\n"},
		{"OK [ALERT] hi", "IMAP4rev1 X", true, "* CAPABILITY IMAP4rev1 X\r\nt OK [ALERT] hi\r\n"},
		{"OK Logged in", "", true, "t OK Logged in\r\n"},
	} {
		if got := loginReply("t", c.rep, c.caps, c.ignores); got != c.want {
			t.Errorf("%q caps %q ignores %v: %q, want %q", c.rep, c.caps, c.ignores, got, c.want)
		}
	}
	if got := cachedReply(&backend.Result{Reply: "OK [ALERT] hi", Caps: "IMAP4rev1 X"}); got != "OK [CAPABILITY IMAP4rev1 X] hi" {
		t.Errorf("parked reply %q", got)
	}
}

// The retries' budget is the passdb's proxy_timeout, else login_proxy_timeout, as
// proxy_start sets connect_timeout_msecs; backend.timeout.connect plays no part. A
// proxy_timeout that does not parse fails the login as client_auth_reply_args does.
func TestReconnectBudget(t *testing.T) {
	for _, c := range []struct {
		name, pass string
		timeout    time.Duration
		conns      int
		want       string
	}{
		{"login_proxy_timeout", "lab-alice-pass", 3 * time.Second, 3, "a NO [UNAVAILABLE] busy"},
		{"proxy_timeout seconds", "ok:user=alice@example.com|proxy_timeout=3", 30 * time.Second, 3, "a NO [UNAVAILABLE] busy"},
		{"proxy_timeout milliseconds", "ok:user=alice@example.com|proxy_timeout=2500ms", 30 * time.Second, 3, "a NO [UNAVAILABLE] busy"},
		{"proxy_timeout 0", "ok:user=alice@example.com|proxy_timeout=0", 3 * time.Second, 3, "a NO [UNAVAILABLE] busy"},
		{"invalid proxy_timeout", "ok:user=alice@example.com|proxy_timeout=3x", 30 * time.Second, 0, "a NO [UNAVAILABLE] Temporary authentication failure."},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			sb, port := newScriptBackend(t, "imap", "P2 NO [UNAVAILABLE] busy")
			h := scriptHarness(t, "imap", port, 3, func(d *Deps, cfg *Config) {
				d.Dialer.Connect = time.Second
				for _, st := range cfg.Snap.AllSettings() {
					st.LoginProxyTimeout = c.timeout
				}
			})
			cl := h.dial()
			cl.line()
			cl.send("a AUTHENTICATE PLAIN " + b64("\x00alice@example.com\x00"+c.pass) + "\r\n")
			if l := cl.line(); l != c.want {
				t.Errorf("client got %q, want %q", l, c.want)
			}
			if n := sb.count(); n != c.conns {
				t.Errorf("%d backend connections, want %d", n, c.conns)
			}
		})
	}
}

// Each try's timer is the connect timeout and covers the whole login, from the
// connect: a backend that never answers fails the try when it runs out, and a later
// try gets a timer of its own.
func TestLoginTimerCoversEachTry(t *testing.T) {
	for _, c := range []struct {
		replies  []string
		timeout  time.Duration
		conns    int
		min, max time.Duration
	}{
		{[]string{"HANG"}, 2 * time.Second, 1, 2 * time.Second, 3500 * time.Millisecond},
		{[]string{"P2 NO [UNAVAILABLE] busy", "HANG"}, 3 * time.Second, 2, 3900 * time.Millisecond, 5500 * time.Millisecond},
	} {
		t.Run(c.replies[0], func(t *testing.T) {
			t.Parallel()
			sb, port := newScriptBackend(t, "imap", c.replies...)
			h := scriptHarness(t, "imap", port, 3, func(d *Deps, cfg *Config) {
				d.LoginTimeout = 30 * time.Second
				for _, st := range cfg.Snap.AllSettings() {
					st.LoginProxyTimeout = c.timeout
				}
			})
			start := time.Now()
			cl := greetLogin(t, h, "imap")
			l := cl.line()
			took := time.Since(start)
			if l != "a NO [UNAVAILABLE] Account is temporarily unavailable." || sb.count() != c.conns {
				t.Errorf("client got %q after %d backend connections", l, sb.count())
			}
			if took < c.min || took > c.max {
				t.Errorf("reply after %v, want between %v and %v", took, c.min, c.max)
			}
		})
	}
}

// A login that the backend refuses on every try logs each try and each retry, and
// "login refused" once; one that works on a later try logs no refusal. A master
// password file that cannot be read logs its own refusal, and only that one.
func TestLoginRefusedLoggedOnce(t *testing.T) {
	for _, c := range []struct {
		replies               []string
		passFile              string
		tries, retries, final int
	}{
		{[]string{"P2 NO [UNAVAILABLE] busy"}, "", 4, 3, 1},
		{[]string{"P2 NO [UNAVAILABLE] busy", "OK"}, "", 1, 1, 0},
		{[]string{"OK"}, filepath.Join(t.TempDir(), "missing"), 0, 0, 1},
	} {
		_, port := newScriptBackend(t, "imap", c.replies...)
		buf := &syncBuf{}
		h := scriptHarness(t, "imap", port, 3, func(d *Deps, _ *Config) {
			d.Log = slog.New(slog.NewTextHandler(buf, nil))
			if c.passFile != "" {
				d.MasterPassFile = c.passFile
			}
		})
		greetLogin(t, h, "imap").line()
		logs := buf.String()
		if n := strings.Count(logs, `msg="backend login failed" `); n != c.tries {
			t.Errorf("%q: %d try lines, want %d", c.replies, n, c.tries)
		}
		if n := strings.Count(logs, `msg="backend login failed, reconnecting"`); n != c.retries {
			t.Errorf("%q: %d retry lines, want %d", c.replies, n, c.retries)
		}
		if n := strings.Count(logs, "login refused"); n != c.final {
			t.Errorf("%q: %d refusal lines, want %d:\n%s", c.replies, n, c.final, logs)
		}
	}
}

// The failure types of errors from the backend login: a reply line whose code differs
// from the line before is a protocol failure even in XCLIENT, where another invalid
// line is a remote configuration failure; a line imap-login takes as invalid input, a
// line past MAX_PROXY_INPUT_SIZE included, is a protocol failure. A refused STARTTLS is
// a remote failure in every protocol.
func TestProxyFailureTypes(t *testing.T) {
	for _, c := range []struct {
		err  *backend.Error
		want proxyFail
	}{
		{&backend.Error{Stage: "XCLIENT", Err: fmt.Errorf("%w: x", backend.ErrInconsistent)}, failProtocol},
		{&backend.Error{Stage: "XCLIENT", Err: fmt.Errorf("%w: x", backend.ErrBadReply)}, failRemoteConfig},
		{&backend.Error{Stage: "EHLO", Err: fmt.Errorf("%w: x", backend.ErrBadReply)}, failProtocol},
		{&backend.Error{Stage: "greeting", Err: fmt.Errorf("%w: Too long input line", backend.ErrBadInput)}, failProtocol},
		{&backend.Error{Stage: "login", Err: fmt.Errorf("%w: x", backend.ErrBadInput)}, failProtocol},
		{&backend.Error{Stage: "login", Err: io.ErrUnexpectedEOF}, failConnect},
	} {
		if got := proxyFailure("submission", c.err).kind; got != c.want {
			t.Errorf("%v: %d, want %d", c.err, got, c.want)
		}
	}
	for proto, line := range map[string]string{"imap": "S NO not now", "pop3": "-ERR not now", "sieve": "NO \"not now\"", "submission": "454 4.7.0 not now"} {
		if got := proxyFailure(proto, &backend.Error{Stage: "starttls", Line: line}).kind; got != failRemote {
			t.Errorf("%s: a refused STARTTLS is %d, want a remote failure", proto, got)
		}
	}
}

// The limit of a 421 comes from the enhanced code only when the EHLO after XCLIENT
// lists ENHANCEDSTATUSCODES: here only the first EHLO does, so the 421 is forwarded
// whole and is no connection limit.
func TestSubmissionEnhancedCodesCleared(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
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
				r := bufio.NewReader(c)
				if _, err := io.WriteString(c, "220 backend.example ready\r\n"); err != nil {
					return
				}
				ehlo := 0
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					var reply string
					switch {
					case strings.HasPrefix(l, "EHLO "):
						if ehlo++; ehlo == 1 {
							reply = "250-backend.example\r\n250-ENHANCEDSTATUSCODES\r\n250-AUTH PLAIN\r\n250 XCLIENT ADDR PORT\r\n"
						} else {
							reply = "250-backend.example\r\n250 AUTH PLAIN\r\n"
						}
					case strings.HasPrefix(l, "XCLIENT "):
						reply = "220 updated\r\n"
					default:
						_, _ = io.WriteString(c, "421 4.7.0 Limit\r\n")
						return
					}
					if _, err := io.WriteString(c, reply); err != nil {
						return
					}
				}
			}()
		}
	}()
	h := newSubmHarness(t, "backend", submLn, relayEHLO, func(_ *Deps, cfg *Config) { cfg.BackendPorts["submission"] = ln.Addr().(*net.TCPAddr).Port })
	cl := h.dial()
	cl.line()
	cl.send("EHLO client.example\r\nAUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n")
	cl.reply()
	if r := strings.Join(cl.reply(), "|"); r != "421 4.7.0 Limit" {
		t.Errorf("AUTH: %q", r)
	}
	if v := counterValue(t, h.m, "dovproxy_backend_login_failures_total", map[string]string{"reason": "limit"}); v != 0 {
		t.Errorf("%v limit failures, want 0", v)
	}
	if v := counterValue(t, h.m, "dovproxy_backend_login_failures_total", map[string]string{"reason": "refused"}); v != 1 {
		t.Errorf("%v refused failures, want 1", v)
	}
}

// hangingPort is a loopback port whose connects never complete: its listen queue is
// full and nothing accepts from it, so the kernel drops each new SYN.
func hangingPort(t *testing.T) int {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := syscall.Close(fd); cerr != nil {
			t.Error(cerr)
		}
	})
	if err = syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err = syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	port := sa.(*syscall.SockaddrInet4).Port
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})
	return port
}

// A connect that one user's proxy_timeout, shorter than login_proxy_timeout, cuts off
// says nothing about the backend: it is not reported as unreachable. A connect the
// backend refuses is, under any timer, and so is one that login_proxy_timeout cuts
// off. A dial cut off by its deadline returns one of two errors, whichever timer fires
// first, so the short timer's case logs in five times.
func TestShortProxyTimeoutLeavesBackendReachable(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	hanging := hangingPort(t)
	for _, c := range []struct {
		name    string
		port    int
		pass    string
		timeout time.Duration
		logins  int
		down    int
	}{
		{"refused, short proxy_timeout", closed, "ok:user=alice@example.com|proxy_timeout=2", 30 * time.Second, 1, 1},
		{"refused", closed, "lab-alice-pass", 30 * time.Second, 1, 1},
		{"timed out, short proxy_timeout", hanging, "ok:user=alice@example.com|proxy_timeout=1", 30 * time.Second, 5, 0},
		{"timed out", hanging, "lab-alice-pass", time.Second, 1, 1},
	} {
		var mu sync.Mutex
		down := 0
		h := scriptHarness(t, "imap", c.port, 0, func(d *Deps, cfg *Config) {
			d.OnBackend = func(_ string, ok bool) {
				mu.Lock()
				defer mu.Unlock()
				if !ok {
					down++
				}
			}
			for _, st := range cfg.Snap.AllSettings() {
				st.LoginProxyTimeout = c.timeout
			}
		})
		var cls []*client
		for range c.logins {
			cl := h.dial()
			cl.line()
			cl.send("a AUTHENTICATE PLAIN " + b64("\x00alice@example.com\x00"+c.pass) + "\r\n")
			cls = append(cls, cl)
		}
		for _, cl := range cls {
			if l := cl.line(); l != "a NO [UNAVAILABLE] Account is temporarily unavailable." {
				t.Errorf("%s: client got %q", c.name, l)
			}
		}
		mu.Lock()
		if down != c.down {
			t.Errorf("%s: backend reported unreachable %d times, want %d", c.name, down, c.down)
		}
		mu.Unlock()
	}
}
