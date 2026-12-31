package lmtp

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

var connectionLost = regexp.MustCompile(`^451 4\.4\.0 Proxy failed \(connection lost, session=[^)]+\)\r\n$`)

const fake421 = "421 4.3.2 dovecot-0 shutting down"

// A 421 from a backend at any stage fails its session as a lost connection, as
// smtp_client_connection_input_reply does, and the recipient gets lmtp-proxy.c's reply.
func TestBackend421FailsSession(t *testing.T) {
	for _, c := range []struct {
		name string
		opt  func(*fakeBackend)
		set  func(*fakeBackend)
		data string
	}{
		{name: "greeting", opt: func(b *fakeBackend) { b.greetReply = fake421 }},
		{name: "LHLO", set: func(b *fakeBackend) { b.lhloReply = map[int]string{1: fake421} }},
		{name: "XCLIENT", set: func(b *fakeBackend) { b.xclient = fake421 }},
		{name: "second LHLO", set: func(b *fakeBackend) { b.lhloReply = map[int]string{2: fake421} }},
		{name: "MAIL", set: func(b *fakeBackend) { b.mailReply = fake421 }},
		{name: "RCPT", set: func(b *fakeBackend) { b.rcpt = func(string) string { return fake421 } }},
		{name: "DATA", set: func(b *fakeBackend) { b.dataReply = fake421 }, data: "DATA"},
		{name: "data reply", set: func(b *fakeBackend) { b.firstReply = fake421 }, data: "DATA"},
		{name: "BDAT chunk", set: func(b *fakeBackend) { b.chunkReply = fake421 }, data: "BDAT"},
		{name: "BDAT LAST reply", set: func(b *fakeBackend) { b.firstReply = fake421 }, data: "BDAT LAST"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var opts []func(*fakeBackend)
			if c.opt != nil {
				opts = append(opts, c.opt)
			}
			a := newFakeBackend(t, "dovecot-0", opts...)
			if c.set != nil {
				c.set(a)
			}
			h := newHarness(t, threeRoutes, threeUsers, a)
			rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
			got := rr[0]
			switch c.data {
			case "DATA":
				if g := h.cmd("DATA"); g != "354 OK\r\n" {
					t.Fatalf("DATA %q", g)
				}
				h.send("m\r\n.\r\n")
				got = h.reply()
			case "BDAT":
				h.expect("BDAT 2\r\nab", "250 2.0.0 Added 2 octets\r\n")
				got = h.cmd("BDAT 1 LAST\r\nc")
			case "BDAT LAST":
				got = h.cmd("BDAT 2 LAST\r\nab")
			}
			if !connectionLost.MatchString(got) {
				t.Errorf("alice %q", got)
			}
			h.expect("QUIT", "221 2.0.0 Bye\r\n")
			<-h.done
			if n := testutil.ToFloat64(h.metrics.LMTP.BackendSessions.WithLabelValues("dovecot-0", "connection_lost")); n != 1 {
				t.Errorf("connection_lost sessions %v", n)
			}
		})
	}
}

var fiveUsers = map[string]string{
	"alice@example.com": "alice@example.com", "carol@example.com": "carol@example.com",
	"dave@example.com": "dave@example.com", "erin@example.com": "erin@example.com",
}

var fiveRoutes = map[string]string{
	"alice@example.com": "dovecot-0", "carol@example.com": "dovecot-0",
	"dave@example.com": "dovecot-0", "erin@example.com": "dovecot-0",
}

// firstRCPT gives reply to the first RCPT the backend gets and accepts the rest.
func firstRCPT(reply string) func(string) string {
	var once sync.Once
	return func(string) string {
		r := "250 2.1.5 OK"
		once.Do(func() { r = reply })
		return r
	}
}

// A recipient after a backend session failed once it was ready gets what lib-smtp gives
// it: the first gets a lost connection while lib-smtp drops the connection it opens for
// it, the next one a new connection with a handshake and the first failure, and the ones
// after that the first failure on that connection.
func TestLaterRecipientAfterReadyFailure(t *testing.T) {
	for _, c := range []struct {
		name   string
		set    func(*fakeBackend)
		first  *regexp.Regexp
		closes bool
	}{
		{name: "bad reply", set: func(b *fakeBackend) { b.rcpt = firstRCPT("600 6.0.0 x") }, first: regexp.MustCompile(`^451 4\.4\.0 Proxy failed \(bad reply, `)},
		{name: "421", set: func(b *fakeBackend) { b.rcpt = firstRCPT(fake421) }, first: regexp.MustCompile(`^451 4\.4\.0 Proxy failed \(connection lost, `)},
		{name: "closed", set: func(b *fakeBackend) { b.dropAt = "RCPT" }, first: regexp.MustCompile(`^451 4\.4\.0 Proxy failed \(connection lost, `), closes: true},
		{name: "timeout", set: func(b *fakeBackend) {
			slow := firstRCPT("slow")
			b.rcpt = func(l string) string {
				if slow(l) == "slow" {
					time.Sleep(time.Second)
				}
				return "250 2.1.5 OK"
			}
		}, first: regexp.MustCompile(`^451 4\.4\.0 Proxy failed \(timed out, `)},
	} {
		t.Run(c.name, func(t *testing.T) {
			setTimeout(t, &commandTimeout, 300*time.Millisecond)
			a := newFakeBackend(t, "dovecot-0")
			c.set(a)
			h := newHarness(t, fiveRoutes, fiveUsers, a)
			rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<carol@example.com>")
			if !c.first.MatchString(rr[0]) {
				t.Errorf("alice %q", rr[0])
			}
			if !connectionLost.MatchString(rr[1]) {
				t.Errorf("carol %q", rr[1])
			}
			for end := time.Now().Add(2 * time.Second); len(a.connLines()) < 2 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			}
			for _, u := range []string{"dave", "erin"} {
				if g := h.cmd("RCPT TO:<" + u + "@example.com>"); !c.first.MatchString(g) {
					t.Errorf("%s %q", u, g)
				}
			}
			h.expect("QUIT", "221 2.0.0 Bye\r\n")
			<-h.done
			a.waitLines("QUIT", 2)
			conns := a.connLines()
			if len(conns) != 3 {
				t.Fatalf("%d connections: %q", len(conns), conns)
			}
			if want := !c.closes; want != (len(conns[0]) > 0 && conns[0][len(conns[0])-1] == "QUIT") {
				t.Errorf("first connection %q", conns[0])
			}
			if len(conns[1]) != 0 {
				t.Errorf("the dropped connection got %q", conns[1])
			}
			re := regexp.MustCompile(`^XCLIENT .*SESSION=(\S+) `)
			first := re.FindStringSubmatch(conns[0][1])
			again := conns[2]
			if len(again) != 4 || again[0] != "LHLO lmtp.example.com" || again[2] != "LHLO lmtp.example.com" || again[3] != "QUIT" ||
				first == nil || re.FindStringSubmatch(again[1]) == nil || re.FindStringSubmatch(again[1])[1] != first[1] {
				t.Errorf("reconnect %q, first %q", again, conns[0])
			}
		})
	}
}

// A recipient after a backend session failed before it was ready makes a new connection
// with its handshake, and gets its failure, or the first failure when it gets through.
func TestLaterRecipientBeforeReady(t *testing.T) {
	t.Run("greeting 421", func(t *testing.T) {
		a := newFakeBackend(t, "dovecot-0", func(b *fakeBackend) { b.greetReply = fake421 })
		h := newHarness(t, fiveRoutes, fiveUsers, a)
		rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<carol@example.com>", "RCPT TO:<dave@example.com>")
		for i, r := range rr {
			if !connectionLost.MatchString(r) {
				t.Errorf("recipient %d %q", i, r)
			}
		}
		h.expect("QUIT", "221 2.0.0 Bye\r\n")
		<-h.done
		a.waitLines("QUIT", 3)
		if conns := a.connLines(); len(conns) != 3 || len(conns[2]) != 1 || conns[2][0] != "QUIT" {
			t.Errorf("connections %q", conns)
		}
	})
	t.Run("greeting 421 once", func(t *testing.T) {
		a := newFakeBackend(t, "dovecot-0", func(b *fakeBackend) { b.greetReply, b.once = fake421, true })
		h := newHarness(t, fiveRoutes, fiveUsers, a)
		rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<carol@example.com>", "RCPT TO:<dave@example.com>")
		for i, r := range rr {
			if !connectionLost.MatchString(r) {
				t.Errorf("recipient %d %q", i, r)
			}
		}
		h.expect("QUIT", "221 2.0.0 Bye\r\n")
		<-h.done
		a.waitLines("QUIT", 2)
		conns := a.connLines()
		if len(conns) != 2 || len(conns[1]) != 4 || conns[1][1][:8] != "XCLIENT " || conns[1][3] != "QUIT" {
			t.Errorf("connections %q", conns)
		}
	})
	t.Run("refused", func(t *testing.T) {
		a := newFakeBackend(t, "dovecot-0")
		if err := a.ln.Close(); err != nil {
			t.Fatal(err)
		}
		h, d := setupHarness(t, fiveRoutes, fiveUsers, a)
		dials := 0
		var mu sync.Mutex
		inner := d.Dial
		d.Dial = func(ctx context.Context, id, addr string) (net.Conn, error) {
			mu.Lock()
			dials++
			mu.Unlock()
			return inner(ctx, id, addr)
		}
		h.start(d)
		rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<carol@example.com>")
		for i, r := range rr {
			if !strings.HasPrefix(r, "451 4.4.0 Proxy failed (connect, session=") {
				t.Errorf("recipient %d %q", i, r)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if dials != 2 {
			t.Errorf("%d dials", dials)
		}
	})
	t.Run("handshake timeout", func(t *testing.T) {
		setTimeout(t, &connectTimeout, 300*time.Millisecond)
		a := newFakeBackend(t, "dovecot-0")
		a.lhloReply = map[int]string{1: "-"}
		h := newHarness(t, fiveRoutes, fiveUsers, a)
		h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
		start := time.Now()
		if g := h.cmd("RCPT TO:<carol@example.com>"); !strings.HasPrefix(g, "451 4.4.0 Proxy failed (connect, session=") {
			t.Errorf("carol %q", g)
		}
		if el := time.Since(start); el < 250*time.Millisecond {
			t.Errorf("carol's reply came after %s, without a handshake of its own", el)
		}
	})
}

// A backend session that fails ends with QUIT, as smtp_client_connection_disconnect does,
// but not while the backend reads a message.
func TestFailedSessionQuits(t *testing.T) {
	t.Run("bad reply", func(t *testing.T) {
		a := newFakeBackend(t, "dovecot-0")
		a.rcpt = func(string) string { return "600 6.0.0 x" }
		h := newHarness(t, threeRoutes, threeUsers, a)
		h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
		if n := a.waitLines("QUIT", 1); n != 1 {
			t.Errorf("the backend got %d QUITs: %q", n, a.got())
		}
	})
	t.Run("in the message", func(t *testing.T) {
		a := newFakeBackend(t, "dovecot-0")
		h := newHarness(t, threeRoutes, threeUsers, a)
		h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
		h.expect("DATA", "354 OK\r\n")
		h.send("Subject: x\r\n\r\npart")
		time.Sleep(100 * time.Millisecond)
		if err := h.cli.Close(); err != nil {
			t.Fatal(err)
		}
		<-h.done
		var p []string
		for end := time.Now().Add(2 * time.Second); len(p) == 0 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			a.mu.Lock()
			p = append([]string(nil), a.partials...)
			a.mu.Unlock()
		}
		if len(p) != 1 || strings.Contains(p[0], "QUIT") {
			t.Errorf("message bytes %q", p)
		}
	})
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Each failure of a backend session is logged with its backend and stage, as
// smtp_client_connection_fail logs it.
func TestBackendFailureIsLogged(t *testing.T) {
	for _, c := range []struct {
		stage string
		set   func(*fakeBackend)
		run   func(h *harness)
	}{
		{"RCPT", func(b *fakeBackend) { b.dropAt = "RCPT" }, func(h *harness) {}},
		{"DATA", func(b *fakeBackend) { b.dataReply = fake421 }, func(h *harness) { h.data("m\r\n.\r\n", 1) }},
		{"message", func(b *fakeBackend) { b.dropAfter = 5 }, func(h *harness) {
			h.data("Subject: x\r\n\r\n"+strings.Repeat(strings.Repeat("x", 998)+"\r\n", 2000)+".\r\n", 1)
		}},
		{"data reply", func(b *fakeBackend) { b.firstReply = "600 x" }, func(h *harness) { h.data("m\r\n.\r\n", 1) }},
		{"BDAT", func(b *fakeBackend) { b.chunkReply = fake421 }, func(h *harness) { h.cmd("BDAT 2\r\nab") }},
	} {
		t.Run(c.stage, func(t *testing.T) {
			a := newFakeBackend(t, "dovecot-0")
			c.set(a)
			h, d := setupHarness(t, threeRoutes, threeUsers, a)
			var buf logBuf
			h.fc.log = slog.New(slog.NewTextHandler(&buf, nil))
			h.start(d)
			h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
			c.run(h)
			h.expect("QUIT", "221 2.0.0 Bye\r\n")
			<-h.done
			stage := c.stage
			if strings.Contains(stage, " ") {
				stage = `"` + stage + `"`
			}
			want := `level=WARN msg="backend session failed" backend=dovecot-0 stage=` + stage + ` err=`
			if !strings.Contains(buf.String(), want) {
				t.Errorf("log %q, want %q", buf.String(), want)
			}
		})
	}
}

// A settings read that fails ends the connection, before the greeting when the
// connection starts and after the TLS handshake for its server name.
func TestSettingsErrorEndsSession(t *testing.T) {
	for _, name := range []string{"", "mx.example.com"} {
		h, d := setupHarness(t, nil, nil)
		var buf logBuf
		h.fc.log = slog.New(slog.NewTextHandler(&buf, nil))
		h.fc.settingsErr = map[string]error{name: errors.New("lmtp settings: Failed to parse configuration: x")}
		if name != "" {
			h.fc.tlsOn, h.fc.sniName = true, name
		}
		h.start(d)
		if g := h.reply(); !strings.HasPrefix(g, "<") {
			t.Errorf("%q: %q", name, g)
		}
		<-h.done
		if !strings.Contains(buf.String(), "Failed to parse configuration: x") {
			t.Errorf("%q: log %q", name, buf.String())
		}
	}
}
