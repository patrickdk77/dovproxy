package lmtp

import (
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/route"
)

// reuseHarness is a session whose backend sessions are kept with cfg.
func reuseHarness(t *testing.T, cfg ReuseConfig, backends ...*fakeBackend) (*harness, *Deps) {
	t.Helper()
	h, d := setupHarness(t, threeRoutes, threeUsers, backends...)
	d.Reuse = &Reuse{}
	d.Reuse.SetConfig(cfg)
	t.Cleanup(func() { d.Reuse.DropAll() })
	return h, d
}

// deliver runs one transaction to alice on an open session and wants it saved.
func (h *harness) deliver() {
	h.t.Helper()
	h.expect("MAIL FROM:<s@example.org>", "250 2.1.0 OK\r\n")
	h.expect("RCPT TO:<alice@example.com>", "250 2.1.5 OK\r\n")
	if got := h.data("Subject: x\r\n\r\nbody\r\n.\r\n", 1); !strings.HasPrefix(got[0], "250 2.0.0 <alice@example.com>") {
		h.t.Fatalf("data: %q", got)
	}
}

// commands are the command names of lines.
func commands(lines []string) []string {
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		out = append(out, strings.SplitN(l, " ", 2)[0])
	}
	return out
}

// waitIdle waits up to 2 s for n sessions kept for backend id.
func waitIdle(t *testing.T, r *Reuse, id string, n int) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); r.Len(id) != n; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d sessions kept for %s, want %d", r.Len(id), id, n)
		}
	}
}

// A second transaction to the same backend takes the session the first one ended with
// RSET. Its XCLIENT values differ, since SESSION names each transaction, so it sends
// XCLIENT and LHLO again before MAIL.
func TestReuseSecondTransaction(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	h, d := reuseHarness(t, ReuseConfig{Idle: 5 * time.Second, MaxIdle: 4}, a)
	h.start(d)
	h.reply()
	h.cmd("LHLO postfix.example")
	h.deliver()
	waitIdle(t, d.Reuse, "dovecot-0", 1)
	h.deliver()
	conns := a.connLines()
	if len(conns) != 1 {
		t.Fatalf("%d backend connections, want 1", len(conns))
	}
	want := []string{"LHLO", "XCLIENT", "LHLO", "MAIL", "RCPT", "DATA", "RSET", "XCLIENT", "LHLO", "MAIL", "RCPT", "DATA"}
	if got := commands(conns[0]); !slices.Equal(got[:min(len(got), len(want))], want) {
		t.Fatalf("backend got %q, want %q first", got, want)
	}
	if !strings.Contains(conns[0][1], " SESSION=") || conns[0][1] == conns[0][7] {
		t.Errorf("XCLIENT %q, then %q", conns[0][1], conns[0][7])
	}
}

// With XCLIENT values that stay the same the kept session goes straight to MAIL; a
// changed value sends XCLIENT and LHLO again.
func TestReuseXCLIENTOnlyWhenChanged(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0", func(b *fakeBackend) { b.xclientCaps = "ADDR PORT PROTO" })
	h, d := reuseHarness(t, ReuseConfig{Idle: 5 * time.Second, MaxIdle: 4}, a)
	h.start(d)
	h.reply()
	h.cmd("LHLO postfix.example")
	h.deliver()
	waitIdle(t, d.Reuse, "dovecot-0", 1)
	h.deliver()
	waitIdle(t, d.Reuse, "dovecot-0", 1)
	h.expect("XCLIENT ADDR=198.51.100.9", "220 lmtp.example.com Dovecot ready.\r\n")
	h.deliver()
	conns := a.connLines()
	if len(conns) != 1 {
		t.Fatalf("%d backend connections, want 1", len(conns))
	}
	want := []string{"LHLO", "XCLIENT", "LHLO", "MAIL", "RCPT", "DATA", "RSET", "MAIL", "RCPT", "DATA", "RSET", "XCLIENT", "LHLO", "MAIL", "RCPT", "DATA"}
	if got := commands(conns[0]); !slices.Equal(got[:min(len(got), len(want))], want) {
		t.Fatalf("backend got %q, want %q first", got, want)
	}
	if x := conns[0][11]; !strings.Contains(x, "ADDR=198.51.100.9") {
		t.Errorf("second XCLIENT %q", x)
	}
}

// A kept session ends with QUIT once it has waited idle.
func TestReuseEndsAtIdle(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	h, d := reuseHarness(t, ReuseConfig{Idle: 300 * time.Millisecond, MaxIdle: 4}, a)
	h.start(d)
	h.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>")
	h.data("Subject: x\r\n\r\nbody\r\n.\r\n", 1)
	waitIdle(t, d.Reuse, "dovecot-0", 1)
	if n := a.waitLines("QUIT", 1); n != 1 {
		t.Fatalf("%d QUITs after the idle time", n)
	}
	waitIdle(t, d.Reuse, "dovecot-0", 0)
}

// max_idle caps the sessions kept for a backend: of two sessions that end their
// transactions, the older one gets QUIT.
func TestReuseMaxIdle(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	h1, d := reuseHarness(t, ReuseConfig{Idle: 5 * time.Second, MaxIdle: 1}, a)
	h2, d2 := setupHarness(t, threeRoutes, threeUsers, a)
	d2.Reuse = d.Reuse
	h1.start(d)
	h2.start(d2)
	h1.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>")
	h2.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>")
	h1.data("Subject: x\r\n\r\nbody\r\n.\r\n", 1)
	waitIdle(t, d.Reuse, "dovecot-0", 1)
	h2.data("Subject: x\r\n\r\nbody\r\n.\r\n", 1)
	if n := a.waitLines("QUIT", 1); n != 1 {
		t.Fatalf("%d QUITs, want the older session's", n)
	}
	waitIdle(t, d.Reuse, "dovecot-0", 1)
	if conns := a.connLines(); len(conns) != 2 || commands(conns[0])[len(conns[0])-1] != "QUIT" {
		t.Fatalf("backend connections %q", conns)
	}
}

// Drop and DropAll end the kept sessions with QUIT, the server's answer to a backend
// that leaves up, a storage stall, flush-cache and a reload that changes backend.tls.
func TestReuseDrop(t *testing.T) {
	a, b := newFakeBackend(t, "dovecot-0"), newFakeBackend(t, "dovecot-1")
	h, d := reuseHarness(t, ReuseConfig{Idle: 5 * time.Second, MaxIdle: 4}, a, b)
	h.start(d)
	h.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>", "RCPT TO:<bob@example.com>")
	h.data("Subject: x\r\n\r\nbody\r\n.\r\n", 2)
	waitIdle(t, d.Reuse, "dovecot-0", 1)
	waitIdle(t, d.Reuse, "dovecot-1", 1)
	if n := d.Reuse.Drop("dovecot-0"); n != 1 || a.waitLines("QUIT", 1) != 1 || d.Reuse.Len("dovecot-1") != 1 {
		t.Fatalf("Drop: %d ended, dovecot-1 keeps %d", n, d.Reuse.Len("dovecot-1"))
	}
	if n := d.Reuse.DropAll(); n != 1 || b.waitLines("QUIT", 1) != 1 {
		t.Fatalf("DropAll: %d ended", n)
	}
}

// A session in a transaction when Drop or DropAll runs ends with QUIT at the end of the
// transaction instead of being kept: those signals end every session that may no longer
// fit, idle or not.
func TestReuseBusySessionEndsAfterADrop(t *testing.T) {
	for name, drop := range map[string]func(*Reuse){"Drop": func(r *Reuse) { r.Drop("dovecot-0") }, "DropAll": func(r *Reuse) { r.DropAll() }} {
		a := newFakeBackend(t, "dovecot-0")
		h, d := reuseHarness(t, ReuseConfig{Idle: 5 * time.Second, MaxIdle: 4}, a)
		h.start(d)
		h.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>")
		drop(d.Reuse)
		h.data("Subject: x\r\n\r\nbody\r\n.\r\n", 1)
		if n := a.waitLines("QUIT", 1); n != 1 || d.Reuse.Len("dovecot-0") != 0 {
			t.Errorf("%s during the transaction: %d QUITs, %d sessions kept", name, n, d.Reuse.Len("dovecot-0"))
		}
	}
}

// Close ends the kept sessions, and a transaction that ends after it ends its session
// with QUIT and no RSET.
func TestReuseClose(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	h1, d := reuseHarness(t, ReuseConfig{Idle: 5 * time.Second, MaxIdle: 4}, a)
	h2, d2 := setupHarness(t, threeRoutes, threeUsers, a)
	d2.Reuse = d.Reuse
	h1.start(d)
	h2.start(d2)
	h1.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>")
	h2.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>")
	h1.data("Subject: x\r\n\r\nbody\r\n.\r\n", 1)
	waitIdle(t, d.Reuse, "dovecot-0", 1)
	d.Reuse.Close()
	if n := a.waitLines("QUIT", 1); n != 1 || d.Reuse.Len("dovecot-0") != 0 {
		t.Fatalf("Close: %d QUITs, %d sessions kept", n, d.Reuse.Len("dovecot-0"))
	}
	h2.data("Subject: x\r\n\r\nbody\r\n.\r\n", 1)
	if n := a.waitLines("QUIT", 2); n != 2 || d.Reuse.Len("dovecot-0") != 0 {
		t.Fatalf("a transaction after Close: %d QUITs, %d sessions kept", n, d.Reuse.Len("dovecot-0"))
	}
	if conns := a.connLines(); len(conns) != 2 || slices.Contains(conns[1], "RSET") {
		t.Fatalf("backend connections %q", conns)
	}
}

// SetConfig with another idle time ends the kept sessions, which wait with the old one;
// another max_idle that still holds them keeps them.
func TestReuseNewIdleEndsKept(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	h, d := reuseHarness(t, ReuseConfig{Idle: 5 * time.Second, MaxIdle: 4}, a)
	h.start(d)
	h.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>")
	h.data("Subject: x\r\n\r\nbody\r\n.\r\n", 1)
	waitIdle(t, d.Reuse, "dovecot-0", 1)
	d.Reuse.SetConfig(ReuseConfig{Idle: 5 * time.Second, MaxIdle: 3})
	if d.Reuse.Len("dovecot-0") != 1 {
		t.Fatal("a new max_idle ended the kept session")
	}
	d.Reuse.SetConfig(ReuseConfig{Idle: 10 * time.Second, MaxIdle: 3})
	if n := a.waitLines("QUIT", 1); n != 1 || d.Reuse.Len("dovecot-0") != 0 {
		t.Fatalf("a new idle time: %d QUITs, %d sessions kept", n, d.Reuse.Len("dovecot-0"))
	}
}

// The reply to the RSET that ends a transaction gets one second, as QUIT does. A
// backend that stalls longer gets QUIT, and the client's next command waits no longer.
func TestReuseRSETWaitsOneSecond(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0", func(b *fakeBackend) { b.rsetDelay = 2500 * time.Millisecond })
	h, d := reuseHarness(t, ReuseConfig{Idle: 5 * time.Second, MaxIdle: 4}, a)
	h.start(d)
	h.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>")
	h.data("Subject: x\r\n\r\nbody\r\n.\r\n", 1)
	start := time.Now()
	h.expect("NOOP", "250 2.0.0 OK\r\n")
	if took := time.Since(start); took > 1500*time.Millisecond {
		t.Errorf("the next command waited %v", took)
	}
	if n := a.waitLines("QUIT", 1); n != 1 || d.Reuse.Len("dovecot-0") != 0 {
		t.Fatalf("%d QUITs, %d sessions kept", n, d.Reuse.Len("dovecot-0"))
	}
}

// A kept session that fails at the next transaction's first command, before any
// recipient went to it, gives way to one new session.
func TestReuseDeadSessionRedialsOnce(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0", func(b *fakeBackend) { b.dropAfterRSET, b.once = true, true })
	h, d := reuseHarness(t, ReuseConfig{Idle: 5 * time.Second, MaxIdle: 4}, a)
	h.start(d)
	h.reply()
	h.cmd("LHLO postfix.example")
	h.deliver()
	waitIdle(t, d.Reuse, "dovecot-0", 1)
	h.deliver()
	conns := a.connLines()
	if len(conns) != 2 {
		t.Fatalf("%d backend connections, want 2", len(conns))
	}
	if got := commands(conns[0]); got[len(got)-1] != "XCLIENT" || got[len(got)-2] != "RSET" {
		t.Errorf("first connection %q", got)
	}
	if got := commands(conns[1]); !slices.Equal(got[:3], []string{"LHLO", "XCLIENT", "LHLO"}) || !slices.Contains(got, "DATA") {
		t.Errorf("second connection %q", got)
	}
}

// With idle 0 a transaction ends its backend session with QUIT, as without reuse.
func TestReuseOff(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	h, d := reuseHarness(t, ReuseConfig{Idle: 0, MaxIdle: 4}, a)
	h.start(d)
	h.reply()
	h.cmd("LHLO postfix.example")
	h.deliver()
	if n := a.waitLines("QUIT", 1); n != 1 {
		t.Fatalf("%d QUITs", n)
	}
	h.deliver()
	if n := a.waitLines("QUIT", 2); n != 2 {
		t.Fatalf("%d QUITs", n)
	}
	if conns := a.connLines(); len(conns) != 2 || slices.Contains(a.got(), "RSET") {
		t.Fatalf("backend connections %q", conns)
	}
}

// A move waits for the user's open transactions; a kept session holds none.
func TestReuseKeptSessionHoldsNoUser(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	h, d := reuseHarness(t, ReuseConfig{Idle: 5 * time.Second, MaxIdle: 4}, a)
	d.InFlight = &route.InFlight{}
	h.start(d)
	h.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>")
	if n := d.InFlight.Count("alice@example.com"); n != 1 {
		t.Fatalf("%d holds in the transaction", n)
	}
	h.data("Subject: x\r\n\r\nbody\r\n.\r\n", 1)
	waitIdle(t, d.Reuse, "dovecot-0", 1)
	if n := d.InFlight.Count("alice@example.com"); n != 0 {
		t.Fatalf("%d holds with the session kept", n)
	}
}

// Dovecot keeps a field that a later XCLIENT leaves out, so a session that got DESTNAME
// doesn't take a transaction without a TLS server name; that one connects anew, and
// the first session stays kept. A third transaction, with a server name, takes the
// newest kept session, since XCLIENT can add a field.
func TestReuseNotWhenXCLIENTCannotClearAField(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	h1, d := reuseHarness(t, ReuseConfig{Idle: 5 * time.Second, MaxIdle: 4}, a)
	h1.fc.tlsOn, h1.fc.sniName = true, "mx.example.com"
	h2, d2 := setupHarness(t, threeRoutes, threeUsers, a)
	d2.Reuse = d.Reuse
	h3, d3 := setupHarness(t, threeRoutes, threeUsers, a)
	h3.fc.tlsOn, h3.fc.sniName = true, "mx.example.com"
	d3.Reuse = d.Reuse
	h1.start(d)
	h2.start(d2)
	h3.start(d3)
	h1.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>")
	h1.data("Subject: x\r\n\r\nbody\r\n.\r\n", 1)
	waitIdle(t, d.Reuse, "dovecot-0", 1)
	h2.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>")
	h2.data("Subject: x\r\n\r\nbody\r\n.\r\n", 1)
	waitIdle(t, d.Reuse, "dovecot-0", 2)
	conns := a.connLines()
	if len(conns) != 2 || !strings.Contains(conns[0][1], " DESTNAME=mx.example.com ") || strings.Contains(conns[1][1], "DESTNAME") {
		t.Fatalf("backend connections %q", conns)
	}
	h3.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>")
	h3.data("Subject: x\r\n\r\nbody\r\n.\r\n", 1)
	n := 0
	for _, l := range a.got() {
		if strings.HasPrefix(l, "XCLIENT ") && strings.Contains(l, " DESTNAME=mx.example.com ") {
			n++
		}
	}
	if conns := a.connLines(); len(conns) != 2 || n != 2 {
		t.Fatalf("backend connections after a third transaction with DESTNAME %q", conns)
	}
}

// A kept session ends when the backend sends anything or closes the connection, and
// the next transaction connects anew.
func TestReuseEndsWhenTheBackendSpeaksOrCloses(t *testing.T) {
	for _, after := range []string{"421 4.3.2 Shutting down\r\n", "CLOSE"} {
		a := newFakeBackend(t, "dovecot-0", func(b *fakeBackend) { b.afterRSET, b.once = after, true })
		h, d := reuseHarness(t, ReuseConfig{Idle: 5 * time.Second, MaxIdle: 4}, a)
		h.start(d)
		h.reply()
		h.cmd("LHLO postfix.example")
		h.deliver()
		waitIdle(t, d.Reuse, "dovecot-0", 1)
		waitIdle(t, d.Reuse, "dovecot-0", 0)
		h.deliver()
		if conns := a.connLines(); len(conns) != 2 {
			t.Fatalf("%q after RSET: backend connections %q", after, conns)
		}
	}
}
