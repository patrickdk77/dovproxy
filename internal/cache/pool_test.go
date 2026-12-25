package cache

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// fakeSide is the backend end of one parked connection. It answers IDLE, DONE and
// UNSELECT like Dovecot unless told to stall or misbehave.
type fakeSide struct {
	c           net.Conn
	mu          sync.Mutex
	lines       []string
	stalled     atomic.Bool // read commands but answer nothing
	deaf        atomic.Bool // stop reading at the next line
	noIdle      atomic.Bool // answer DONE but not IDLE
	idleGate    chan struct{}
	badUnselect atomic.Bool
	// slow delays the replies to UNSELECT and IDLE.
	slow    atomic.Int64
	idleTag string
	closed  chan struct{}
}

func (f *fakeSide) reply(s string) error {
	_, err := io.WriteString(f.c, s+"\r\n")
	return err
}

func (f *fakeSide) send(t *testing.T, s string) {
	t.Helper()
	if err := f.reply(s); err != nil {
		t.Fatal(err)
	}
}

func (f *fakeSide) close(t *testing.T) {
	t.Helper()
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
}

func (f *fakeSide) got() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.lines...)
}

func (f *fakeSide) count(line string) int {
	n := 0
	for _, l := range f.got() {
		if strings.HasSuffix(l, line) {
			n++
		}
	}
	return n
}

func (f *fakeSide) run() {
	defer close(f.closed)
	r := bufio.NewReader(f.c)
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		l = strings.TrimRight(l, "\r\n")
		f.mu.Lock()
		f.lines = append(f.lines, l)
		f.mu.Unlock()
		if f.deaf.Load() {
			return
		}
		if f.stalled.Load() {
			continue
		}
		tag, cmd, _ := strings.Cut(l, " ")
		switch {
		case l == "DONE":
			err = f.reply(f.idleTag + " OK Idle completed.")
		case cmd == "IDLE":
			f.idleTag = tag
			if f.idleGate != nil {
				<-f.idleGate
			}
			time.Sleep(time.Duration(f.slow.Load()))
			if !f.noIdle.Load() {
				err = f.reply("+ idling")
			}
		case cmd == "UNSELECT" && f.badUnselect.Load():
			err = f.reply(tag + " BAD No mailbox selected.")
		case cmd == "UNSELECT":
			time.Sleep(time.Duration(f.slow.Load()))
			if err = f.reply("* 3 EXISTS"); err == nil {
				err = f.reply(tag + " OK Unselect completed.")
			}
		default:
			err = f.reply(tag + " BAD unknown")
		}
		if err != nil {
			return
		}
	}
}

// newParkable returns a logged-in connection for user and its backend end.
func newParkable(t *testing.T, p *Pool, user, backend string) (*Conn, *fakeSide) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	acc := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		acc <- c
	}()
	cc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sc := <-acc
	f := &fakeSide{c: sc, closed: make(chan struct{})}
	go f.run()
	t.Cleanup(func() { _ = cc.Close(); _ = sc.Close() })
	c := p.Reserve("s-"+user, user, "", backend, 1)
	c.Attach("OK [CAPABILITY IMAP4rev1 IDLE] Logged in", Source{}, cc, bufio.NewReaderSize(cc, 16*1024))
	return c, f
}

func testPool(cfg PoolConfig) (*Pool, *Stats, *strings.Builder) {
	var logb strings.Builder
	var mu sync.Mutex
	st := &Stats{}
	p := NewPool(cfg, slog.New(slog.NewTextHandler(lockedWriter{&mu, &logb}, nil)), st)
	return p, st, &logb
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

var baseCfg = PoolConfig{TTL: time.Minute, MaxIdlePerUser: 4, MaxIdle: 100, CheckoutTimeout: 500 * time.Millisecond,
	ProbeInterval: time.Hour, ProbeTimeout: 500 * time.Millisecond}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func killed(st *Stats, reason string) uint64 { return st.Snapshot().Kills[reason] }

func TestParkAndCheckout(t *testing.T) {
	p, st, _ := testPool(baseCfg)
	c, f := newParkable(t, p, "alice@example.com", "b1")
	c.EnableKey, c.Enabled = "QRESYNC", []string{"QRESYNC"}
	if !p.Park(c, true) {
		t.Fatal("park failed")
	}
	got := f.got()
	if len(got) != 2 || !strings.HasSuffix(got[0], " UNSELECT") || !strings.HasSuffix(got[1], " IDLE") {
		t.Fatalf("parking sent %q, want UNSELECT then IDLE", got)
	}
	if p.Len() != 1 || st.Snapshot().Parked != 1 {
		t.Fatal("not counted as parked")
	}
	if r, ok := p.LoginReply("alice@example.com", "b1", "", 1, Source{}); !ok || r != c.Reply {
		t.Fatal("no login reply for the parked user")
	}
	for _, miss := range []struct {
		b   string
		e   uint64
		key string
	}{{"b2", 1, "QRESYNC"}, {"b1", 2, "QRESYNC"}, {"b1", 1, ""}} {
		if p.Take("alice@example.com", "", miss.b, "", miss.e, miss.key, c.Reply, Source{}) != nil {
			t.Fatalf("Take matched %v", miss)
		}
	}
	got1 := p.Take("alice@example.com", "", "b1", "", 1, "QRESYNC", c.Reply, Source{})
	if got1 != c {
		t.Fatal("Take did not return the parked connection")
	}
	if p.Len() != 0 {
		t.Fatal("taken connection still counted")
	}
	if err := c.Checkout(time.Second); err != nil {
		t.Fatal(err)
	}
	if f.count("DONE") != 1 {
		t.Fatal("checkout sent no DONE")
	}
	// The session owns it now: a plain command goes through.
	if _, err := io.WriteString(c.NetConn(), "x1 NOOP\r\n"); err != nil {
		t.Fatal(err)
	}
	l, err := c.Reader().ReadString('\n')
	if err != nil || !strings.HasPrefix(l, "x1 ") {
		t.Fatalf("after checkout: %q %v", l, err)
	}
	// Park it again: no UNSELECT when nothing is selected.
	if !p.Park(c, false) {
		t.Fatal("second park failed")
	}
	if n := f.count(" UNSELECT"); n != 1 {
		t.Fatalf("%d UNSELECTs, want 1", n)
	}
}

func TestStillHereIsNormalTraffic(t *testing.T) {
	p, st, _ := testPool(baseCfg)
	c, f := newParkable(t, p, "alice@example.com", "b1")
	p.Park(c, false)
	for range 3 {
		f.send(t, stillHere)
	}
	time.Sleep(100 * time.Millisecond)
	if p.Len() != 1 || len(st.Snapshot().Kills) != 0 {
		t.Fatal("Still here killed the connection")
	}
	if p.Take("alice@example.com", "", "b1", "", 1, "", c.Reply, Source{}) == nil || c.Checkout(time.Second) != nil {
		t.Fatal("checkout after Still here failed")
	}
}

func TestBackendSignalsKill(t *testing.T) {
	cases := []struct {
		name   string
		act    func(t *testing.T, f *fakeSide)
		reason string
	}{
		{"bye", func(t *testing.T, f *fakeSide) { f.send(t, "* BYE Server shutting down.") }, KillBye},
		{"close", func(t *testing.T, f *fakeSide) { f.close(t) }, KillClosed},
		{"reset", func(t *testing.T, f *fakeSide) {
			if err := f.c.(*net.TCPConn).SetLinger(0); err != nil {
				t.Fatal(err)
			}
			f.close(t)
		}, KillClosed},
		{"unexpected", func(t *testing.T, f *fakeSide) { f.send(t, "* 1 EXISTS") }, KillProtocol},
		{"tagged", func(t *testing.T, f *fakeSide) { f.send(t, "DP9 OK what") }, KillProtocol},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, st, _ := testPool(baseCfg)
			c, f := newParkable(t, p, "alice@example.com", "b1")
			p.Park(c, false)
			tc.act(t, f)
			waitFor(t, "the kill", func() bool { return killed(st, tc.reason) == 1 })
			if p.Len() != 0 || st.Snapshot().Parked != 0 {
				t.Fatal("killed connection still parked")
			}
			if _, err := c.NetConn().Write([]byte("x")); err == nil {
				t.Fatal("killed connection's socket is open")
			}
		})
	}
}

func TestReadTimeoutIsKeepaliveKill(t *testing.T) {
	if readReason(syscall.ETIMEDOUT) != KillTimeout {
		t.Fatal("ETIMEDOUT, which keepalive and TCP_USER_TIMEOUT give, is not a timeout kill")
	}
	if readReason(&net.OpError{Op: "read", Err: syscall.ECONNRESET}) != KillClosed {
		t.Fatal("a reset is not a closed kill")
	}
}

func TestPeriodicProbe(t *testing.T) {
	cfg := baseCfg
	cfg.ProbeInterval = 100 * time.Millisecond
	p, st, _ := testPool(cfg)
	c, f := newParkable(t, p, "alice@example.com", "b1")
	p.Park(c, false)
	waitFor(t, "three probes", func() bool { return f.count("DONE") >= 3 && f.count(" IDLE") >= 4 })
	if p.Len() != 1 || len(st.Snapshot().Kills) != 0 {
		t.Fatal("a probe that passed killed the connection")
	}
	// A stuck process behind a live socket: the probe's DONE gets no reply.
	f.stalled.Store(true)
	start := time.Now()
	waitFor(t, "the probe kill", func() bool { return killed(st, KillProbe) == 1 })
	if d := time.Since(start); d > cfg.ProbeInterval+cfg.ProbeTimeout+time.Second {
		t.Fatalf("probe kill took %v", d)
	}
	if p.Len() != 0 {
		t.Fatal("still parked")
	}
}

func TestProbeReidleMustAnswer(t *testing.T) {
	cfg := baseCfg
	cfg.ProbeInterval = 50 * time.Millisecond
	p, st, _ := testPool(cfg)
	c, f := newParkable(t, p, "alice@example.com", "b1")
	p.Park(c, false)
	// The probe's DONE is answered, the IDLE after it is not.
	f.noIdle.Store(true)
	waitFor(t, "the kill", func() bool { return killed(st, KillProbe) == 1 })
	if f.count("DONE") != 1 || f.count(" IDLE") != 2 {
		t.Fatalf("lines %q, want IDLE, DONE, IDLE", f.got())
	}
}

func TestCheckoutProbeFails(t *testing.T) {
	p, st, _ := testPool(baseCfg)
	c, f := newParkable(t, p, "alice@example.com", "b1")
	p.Park(c, false)
	f.stalled.Store(true)
	got := p.Take("alice@example.com", "", "b1", "", 1, "", c.Reply, Source{})
	start := time.Now()
	if err := got.Checkout(200 * time.Millisecond); err == nil {
		t.Fatal("checkout of a stuck connection succeeded")
	}
	if d := time.Since(start); d < 150*time.Millisecond || d > time.Second {
		t.Fatalf("checkout gave up after %v, want the 200ms timeout", d)
	}
	if killed(st, KillCheckout) != 1 {
		t.Fatal("not counted as a checkout kill")
	}
	if _, err := c.NetConn().Write([]byte("x")); err == nil {
		t.Fatal("socket left open")
	}
}

func TestParkingFails(t *testing.T) {
	for _, sel := range []bool{false, true} {
		p, st, _ := testPool(baseCfg)
		c, f := newParkable(t, p, "alice@example.com", "b1")
		f.stalled.Store(true)
		start := time.Now()
		if p.Park(c, sel) {
			t.Fatal("parked a connection that never answered")
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("park took %v", d)
		}
		if p.Len() != 0 || killed(st, KillPark) != 1 {
			t.Fatal("not a park kill")
		}
	}
	p, _, _ := testPool(baseCfg)
	c, f := newParkable(t, p, "alice@example.com", "b1")
	f.badUnselect.Store(true)
	if p.Park(c, true) {
		t.Fatal("parked after UNSELECT failed")
	}
	if f.count(" IDLE") != 0 {
		t.Fatal("IDLE sent after a failed UNSELECT")
	}
}

func TestTTL(t *testing.T) {
	cfg := baseCfg
	cfg.TTL = 300 * time.Millisecond
	p, st, _ := testPool(cfg)
	c, _ := newParkable(t, p, "alice@example.com", "b1")
	p.Park(c, false)
	waitFor(t, "the TTL kill", func() bool { return killed(st, KillTTL) == 1 })
	// A connection past the TTL is never parked again.
	c2, f2 := newParkable(t, p, "bob@example.com", "b1")
	c2.Created = time.Now().Add(-time.Second)
	if p.Park(c2, false) {
		t.Fatal("parked a connection older than session.ttl")
	}
	if len(f2.got()) != 0 {
		t.Fatal("an expired connection was reset")
	}
}

func TestLimits(t *testing.T) {
	cfg := baseCfg
	cfg.MaxIdlePerUser = 2
	cfg.MaxIdle = 3
	p, st, _ := testPool(cfg)
	conns := make([]*Conn, 0, 3)
	for range 3 {
		c, _ := newParkable(t, p, "alice@example.com", "b1")
		conns = append(conns, c)
		p.Park(c, false)
	}
	if p.Len() != 2 || killed(st, KillLimit) != 1 {
		t.Fatalf("per-user limit: %d parked, %d limit kills", p.Len(), killed(st, KillLimit))
	}
	if _, err := conns[0].NetConn().Write([]byte("x")); err == nil {
		t.Fatal("the oldest was not the one evicted")
	}
	b1, _ := newParkable(t, p, "bob@example.com", "b1")
	p.Park(b1, false)
	b2, _ := newParkable(t, p, "bob@example.com", "b1")
	p.Park(b2, false)
	if p.Len() != 3 || killed(st, KillLimit) != 2 {
		t.Fatalf("total limit: %d parked, %d limit kills", p.Len(), killed(st, KillLimit))
	}
	if _, err := conns[1].NetConn().Write([]byte("x")); err == nil {
		t.Fatal("the total limit did not evict the oldest of all")
	}
}

func TestFlushes(t *testing.T) {
	p, st, _ := testPool(baseCfg)
	a1, _ := newParkable(t, p, "alice@example.com", "b1")
	a2, _ := newParkable(t, p, "alice@example.com", "b2")
	b1, _ := newParkable(t, p, "bob@example.com", "b1")
	c1, _ := newParkable(t, p, "carol@example.com", "b2")
	for _, c := range []*Conn{a1, a2, b1, c1} {
		p.Park(c, false)
	}
	if n := p.DropUser("Alice@Example.com", KillLogin); n != 2 || killed(st, KillLogin) != 2 {
		t.Fatalf("DropUser killed %d", n)
	}
	if n := p.FlushBackend("b1", KillBackend); n != 1 || killed(st, KillBackend) != 1 {
		t.Fatalf("FlushBackend killed %d", n)
	}
	if p.Len() != 1 {
		t.Fatal("wrong connection flushed")
	}
	if n := p.FlushAll(KillEpoch); n != 1 || p.Len() != 0 {
		t.Fatalf("FlushAll killed %d", n)
	}
}

func TestParkChecksCurrentEpoch(t *testing.T) {
	p, st, _ := testPool(baseCfg)
	epoch := uint64(1)
	p.Current = func(string) (string, uint64, bool) { return "b1", epoch, true }
	c, _ := newParkable(t, p, "alice@example.com", "b1")
	epoch = 2
	if p.Park(c, false) {
		t.Fatal("parked under an old epoch")
	}
	if killed(st, KillEpoch) != 1 {
		t.Fatal("not an epoch kill")
	}
}

func TestOffAndClosed(t *testing.T) {
	cfg := baseCfg
	p, st, _ := testPool(cfg)
	c, _ := newParkable(t, p, "alice@example.com", "b1")
	p.Park(c, false)
	off := cfg
	off.TTL = 0
	p.SetConfig(off)
	if p.Len() != 0 || killed(st, KillConfig) != 1 {
		t.Fatal("turning the cache off kept parked connections")
	}
	c2, f2 := newParkable(t, p, "alice@example.com", "b1")
	if p.Park(c2, false) || len(f2.got()) != 0 {
		t.Fatal("parked while off")
	}
	p.SetConfig(cfg)
	c3, _ := newParkable(t, p, "alice@example.com", "b1")
	p.Park(c3, false)
	p.Close()
	if p.Len() != 0 || killed(st, KillDrain) != 1 {
		t.Fatal("Close kept parked connections")
	}
	c4, _ := newParkable(t, p, "alice@example.com", "b1")
	if p.Park(c4, false) {
		t.Fatal("parked after Close")
	}
}

func TestKillNeverBlocks(t *testing.T) {
	// A backend that takes no bytes, with both socket buffers full: the kill still
	// returns at once.
	p, _, _ := testPool(baseCfg)
	c, f := newParkable(t, p, "alice@example.com", "b1")
	p.Park(c, false)
	f.deaf.Store(true)
	if _, err := io.WriteString(c.NetConn(), "x NOOP\r\n"); err != nil {
		t.Fatal(err)
	}
	<-f.closed
	buf := make([]byte, 64*1024)
	for _, n := range []int{len(buf), 1} {
		for {
			if err := c.NetConn().SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if _, err := c.NetConn().Write(buf[:n]); err != nil {
				break
			}
		}
	}
	if err := c.NetConn().SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	done := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		p.FlushAll(KillFlush)
		done <- time.Since(start)
	}()
	select {
	case d := <-done:
		if d > 100*time.Millisecond {
			t.Fatalf("flush took %v", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the flush blocked on a backend that takes no bytes")
	}
	if _, err := c.NetConn().Write([]byte("x")); err == nil {
		t.Fatal("the socket is open after the kill")
	}
}

// A connection belongs to one account: the pool matches the user exactly, as auth
// named it, and the login reply the client already has. Drops fold case, which can
// only drop more.
func TestTakeMatchesUserAndReply(t *testing.T) {
	p, _, _ := testPool(baseCfg)
	upper, _ := newParkable(t, p, "Alice@example.com", "b1")
	p.Park(upper, false)
	if _, ok := p.LoginReply("alice@example.com", "b1", "", 1, Source{}); ok {
		t.Fatal("LoginReply gave alice the parked connection of Alice")
	}
	if p.Take("alice@example.com", "", "b1", "", 1, "", upper.Reply, Source{}) != nil {
		t.Fatal("Take gave alice the parked connection of Alice")
	}
	if p.Take("Alice@example.com", "", "b1", "", 1, "", "OK [CAPABILITY IMAP4rev1 IDLE XNEW] Logged in", Source{}) != nil {
		t.Fatal("Take ignored the login reply the client got")
	}
	if p.Take("Alice@example.com", "", "b1", "", 1, "", upper.Reply, Source{}) != upper {
		t.Fatal("Take did not find the exact user's connection")
	}
	c, _ := newParkable(t, p, "Alice@example.com", "b1")
	p.Park(c, false)
	if p.DropUser("alice@EXAMPLE.com", KillLogin) != 1 {
		t.Fatal("DropUser does not fold case")
	}
}

// A flush that runs while a connection is still parking reaches it too.
func TestFlushReachesParking(t *testing.T) {
	cases := []struct {
		name   string
		flush  func(p *Pool)
		reason string
	}{
		{"backend", func(p *Pool) { p.FlushBackend("b1", KillBackend) }, KillBackend},
		{"user", func(p *Pool) { p.DropUser("alice@example.com", KillLogin) }, KillLogin},
		{"off", func(p *Pool) { off := baseCfg; off.TTL = 0; p.SetConfig(off) }, KillConfig},
		{"other backend", func(p *Pool) { p.FlushBackend("b2", KillBackend) }, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, st, _ := testPool(baseCfg)
			c, f := newParkable(t, p, "alice@example.com", "b1")
			f.idleGate = make(chan struct{})
			res := make(chan bool, 1)
			go func() { res <- p.Park(c, false) }()
			waitFor(t, "the IDLE", func() bool { return f.count(" IDLE") == 1 })
			tc.flush(p)
			close(f.idleGate)
			parked := <-res
			if tc.reason == "" {
				if !parked || p.Len() != 1 {
					t.Fatal("a flush of another backend stopped the park")
				}
				return
			}
			if parked || p.Len() != 0 || killed(st, tc.reason) != 1 {
				t.Fatalf("parked %v, %d in the pool, kills %v", parked, p.Len(), st.Snapshot().Kills)
			}
		})
	}
}

// The TTL and probe timers kill only from the states they fire for, so a connection a
// session took in the meantime stays open.
func TestTimerKillsSpareTakenConnections(t *testing.T) {
	p, st, _ := testPool(baseCfg)
	c, _ := newParkable(t, p, "alice@example.com", "b1")
	p.Park(c, false)
	if p.Take("alice@example.com", "", "b1", "", 1, "", c.Reply, Source{}) != c || c.Checkout(time.Second) != nil {
		t.Fatal("checkout failed")
	}
	c.expire()
	c.probeDeadline()
	c.reidleDeadline()
	if len(st.Snapshot().Kills) != 0 {
		t.Fatalf("a timer killed a connection a session owns: %v", st.Snapshot().Kills)
	}
	if _, err := c.NetConn().Write([]byte("x1 NOOP\r\n")); err != nil {
		t.Fatal(err)
	}
}

// A connection is out of the pool from Reserve or Take until put, a kill or
// Close. A drop that matches it then makes put refuse it with the drop's reason.
func TestDropReachesConnectionsOutOfThePool(t *testing.T) {
	cases := []struct {
		name   string
		taken  bool
		drop   func(p *Pool)
		reason string
	}{
		{"user, new", false, func(p *Pool) { p.DropUser("ALICE@example.com", KillLogin) }, KillLogin},
		{"user, taken", true, func(p *Pool) { p.DropUser("alice@example.com", KillLogin) }, KillLogin},
		{"backend, new", false, func(p *Pool) { p.FlushBackend("b1", KillBackend) }, KillBackend},
		{"backend, taken", true, func(p *Pool) { p.FlushBackend("b1", KillBackend) }, KillBackend},
		{"cache off and on again", false, func(p *Pool) {
			off := baseCfg
			off.TTL = 0
			p.SetConfig(off)
			p.SetConfig(baseCfg)
		}, KillConfig},
		{"another backend", true, func(p *Pool) { p.FlushBackend("b2", KillBackend) }, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, st, _ := testPool(baseCfg)
			c, _ := newParkable(t, p, "alice@example.com", "b1")
			if tc.taken {
				p.Park(c, false)
				if p.Take("alice@example.com", "", "b1", "", 1, "", c.Reply, Source{}) != c || c.Checkout(time.Second) != nil {
					t.Fatal("checkout failed")
				}
			}
			tc.drop(p)
			parked := p.Park(c, false)
			if tc.reason == "" {
				if !parked || p.Len() != 1 {
					t.Fatal("a drop that does not match kept the connection out")
				}
			} else if parked || p.Len() != 0 || killed(st, tc.reason) != 1 {
				t.Fatalf("parked %v, %d in the pool, kills %v", parked, p.Len(), st.Snapshot().Kills)
			}
			if p.Out() != 0 {
				t.Fatalf("%d connections left out", p.Out())
			}
		})
	}
}

// Every way a connection ends or parks takes it out of the set of connections
// out of the pool.
func TestOutSetEmptiesInThePool(t *testing.T) {
	cases := []struct {
		name string
		run  func(t *testing.T, p *Pool, c *Conn, f *fakeSide)
	}{
		{"parked", func(t *testing.T, p *Pool, c *Conn, f *fakeSide) {
			if !p.Park(c, true) {
				t.Fatal("park failed")
			}
		}},
		{"closed", func(t *testing.T, p *Pool, c *Conn, f *fakeSide) { c.Close() }},
		{"park after drain", func(t *testing.T, p *Pool, c *Conn, f *fakeSide) { p.Close(); p.Park(c, false) }},
		{"park with the cache off", func(t *testing.T, p *Pool, c *Conn, f *fakeSide) {
			off := baseCfg
			off.MaxIdle = 0
			p.SetConfig(off)
			p.Park(c, false)
		}},
		{"park past the TTL", func(t *testing.T, p *Pool, c *Conn, f *fakeSide) {
			c.Created = time.Now().Add(-time.Hour)
			p.Park(c, false)
		}},
		{"park that fails", func(t *testing.T, p *Pool, c *Conn, f *fakeSide) {
			f.badUnselect.Store(true)
			p.Park(c, true)
		}},
		{"park under another epoch", func(t *testing.T, p *Pool, c *Conn, f *fakeSide) {
			p.Current = func(string) (string, uint64, bool) { return "b1", 2, true }
			p.Park(c, false)
		}},
		{"taken and closed", func(t *testing.T, p *Pool, c *Conn, f *fakeSide) {
			p.Park(c, false)
			p.Take("alice@example.com", "", "b1", "", 1, "", c.Reply, Source{})
			if c.Checkout(time.Second) != nil {
				t.Fatal("checkout failed")
			}
			c.Close()
		}},
		{"taken and parked again", func(t *testing.T, p *Pool, c *Conn, f *fakeSide) {
			p.Park(c, false)
			p.Take("alice@example.com", "", "b1", "", 1, "", c.Reply, Source{})
			if c.Checkout(time.Second) != nil || !p.Park(c, false) {
				t.Fatal("checkout or park failed")
			}
		}},
		{"failed checkout", func(t *testing.T, p *Pool, c *Conn, f *fakeSide) {
			p.Park(c, false)
			f.stalled.Store(true)
			p.Take("alice@example.com", "", "b1", "", 1, "", c.Reply, Source{})
			if c.Checkout(100*time.Millisecond) == nil {
				t.Fatal("checkout of a stalled connection succeeded")
			}
		}},
		{"killed while taken", func(t *testing.T, p *Pool, c *Conn, f *fakeSide) {
			p.Park(c, false)
			p.Take("alice@example.com", "", "b1", "", 1, "", c.Reply, Source{})
			f.send(t, "* BYE going away")
			waitFor(t, "the kill", func() bool { return p.Stats.Snapshot().Kills[KillBye] == 1 })
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, _, _ := testPool(baseCfg)
			c, f := newParkable(t, p, "alice@example.com", "b1")
			if p.Out() != 1 {
				t.Fatal("a new connection is not out of the pool")
			}
			tc.run(t, p, c, f)
			if p.Out() != 0 {
				t.Fatalf("%d connections left out", p.Out())
			}
		})
	}
}

// hookHandler runs hook after each record it writes.
type hookHandler struct {
	slog.Handler
	hook func(slog.Record)
}

func (h hookHandler) Handle(ctx context.Context, r slog.Record) error {
	err := h.Handler.Handle(ctx, r)
	h.hook(r)
	return err
}

func (h hookHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return hookHandler{h.Handler.WithAttrs(as), h.hook}
}

func (h hookHandler) WithGroup(name string) slog.Handler {
	return hookHandler{h.Handler.WithGroup(name), h.hook}
}

// A flush that kills a connection after put let go of the pool lock, but
// before put started its watcher, makes Park return false, and the log has the
// "parked" line before the kill's. The flush runs from the log line of the limit kill
// put does there.
func TestPutSkipsConnectionKilledWhileParking(t *testing.T) {
	cfg := baseCfg
	cfg.MaxIdle = 1
	var logb strings.Builder
	var mu sync.Mutex
	st := &Stats{}
	var p *Pool
	var once sync.Once
	h := hookHandler{slog.NewTextHandler(lockedWriter{&mu, &logb}, nil), func(r slog.Record) {
		if r.Message != "closed a parked backend connection" {
			return
		}
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "conn" && a.Value.String() == "s-bob@example.com" {
				once.Do(func() { p.DropUser("alice@example.com", KillFlush) })
			}
			return true
		})
	}}
	p = NewPool(cfg, slog.New(h), st)
	bob, _ := newParkable(t, p, "bob@example.com", "b1")
	if !p.Park(bob, false) {
		t.Fatal("park failed")
	}
	c, _ := newParkable(t, p, "alice@example.com", "b1")
	if p.Park(c, false) {
		t.Fatal("Park reported a connection a flush killed as parked")
	}
	mu.Lock()
	out := logb.String()
	mu.Unlock()
	if !parkedThenClosed(out, "s-alice@example.com", KillFlush) || killed(st, KillFlush) != 1 {
		t.Fatalf("log:\n%s", out)
	}
}

// parkedThenClosed reports a log with one "parked" line for conn and after it a kill
// line for reason.
func parkedThenClosed(log, conn, reason string) bool {
	parked := strings.Index(log, `msg="parked a backend connection" conn=`+conn+" ")
	closed := strings.Index(log, `msg="closed a parked backend connection" conn=`+conn+" ")
	return parked >= 0 && closed > parked && strings.Count(log, `msg="parked a backend connection" conn=`+conn+" ") == 1 &&
		strings.Contains(log[closed:], "reason="+reason+"\n")
}

// Put writes the "parked" line before it takes the pool
// lock, and each way it then refuses the connection writes a kill line after it.
func TestPutLogsParkedThenClosed(t *testing.T) {
	t.Run("flush during the reset", func(t *testing.T) {
		p, st, logb := testPool(baseCfg)
		c, f := newParkable(t, p, "alice@example.com", "b1")
		f.idleGate = make(chan struct{})
		done := make(chan bool)
		go func() { done <- p.Park(c, false) }()
		waitFor(t, "the IDLE", func() bool { return f.count(" IDLE") == 1 })
		p.DropUser("alice@example.com", KillFlush)
		close(f.idleGate)
		if <-done {
			t.Fatal("Park parked a connection a flush marked")
		}
		if out := logb.String(); !parkedThenClosed(out, "s-alice@example.com", KillFlush) || killed(st, KillFlush) != 1 {
			t.Fatalf("log:\n%s", out)
		}
	})
	t.Run("route changed", func(t *testing.T) {
		p, st, logb := testPool(baseCfg)
		p.Current = func(string) (string, uint64, bool) { return "b1", 2, true }
		c, _ := newParkable(t, p, "alice@example.com", "b1")
		if p.Park(c, false) {
			t.Fatal("Park parked a connection of an old epoch")
		}
		if out := logb.String(); !parkedThenClosed(out, "s-alice@example.com", KillEpoch) || killed(st, KillEpoch) != 1 {
			t.Fatalf("log:\n%s", out)
		}
	})
}

// A routing load flushes only connections of an older epoch.
func TestFlushBefore(t *testing.T) {
	p, st, _ := testPool(baseCfg)
	old, _ := newParkable(t, p, "alice@example.com", "b1")
	if !p.Park(old, false) {
		t.Fatal("park failed")
	}
	outOld, _ := newParkable(t, p, "bob@example.com", "b1")
	cur, _ := newParkable(t, p, "carol@example.com", "b1")
	cur.Epoch = 2
	if n := p.FlushBefore(2, KillEpoch); n != 1 || killed(st, KillEpoch) != 1 {
		t.Fatalf("flushed %d", n)
	}
	if p.Park(outOld, false) {
		t.Fatal("a connection of epoch 1 out of the pool parked after the flush")
	}
	if !p.Park(cur, false) {
		t.Fatal("a connection of epoch 2 did not park after the flush")
	}
}

// UNSELECT and IDLE each get probe.timeout when parking.
func TestParkGivesEachStepTheTimeout(t *testing.T) {
	cfg := baseCfg
	cfg.ProbeTimeout = 300 * time.Millisecond
	p, _, _ := testPool(cfg)
	c, f := newParkable(t, p, "alice@example.com", "b1")
	f.slow.Store(int64(200 * time.Millisecond))
	if !p.Park(c, true) {
		t.Fatal("park failed with each reply within probe.timeout")
	}
}

// Each probe step's deadline kills only from its own step, so the DONE's
// deadline, run as the DONE's OK moves the probe on, cannot kill the IDLE step.
func TestProbeDeadlineKillsOnlyItsStep(t *testing.T) {
	p, st, _ := testPool(baseCfg)
	c, _ := newParkable(t, p, "alice@example.com", "b1")
	p.Park(c, false)
	set := func(s connState) {
		c.mu.Lock()
		c.state = s
		c.mu.Unlock()
	}
	set(stReidle)
	c.probeDeadline()
	set(stProbe)
	c.reidleDeadline()
	if len(st.Snapshot().Kills) != 0 {
		t.Fatalf("a deadline killed another step: %v", st.Snapshot().Kills)
	}
	c.probeDeadline()
	if killed(st, KillProbe) != 1 {
		t.Fatal("the DONE's deadline did not kill its own step")
	}
}

// LoginReply and Take match the source the backend login sent.
func TestTakeMatchesSource(t *testing.T) {
	p, _, _ := testPool(baseCfg)
	src := Source{Client: netip.MustParseAddr("192.0.2.1"), Local: netip.MustParseAddrPort("192.0.2.9:143"), LocalName: "mail.example.com", TLS: true,
		ProxyTTL: 6, ClientID: `"name" "a"`}
	c, _ := newParkable(t, p, "alice@example.com", "b1")
	c.Source = src
	p.Park(c, false)
	others := []Source{{}, src, src, src, src, src, src}
	others[1].Client = netip.MustParseAddr("192.0.2.2")
	others[2].Local = netip.MustParseAddrPort("192.0.2.9:993")
	others[3].LocalName = "mail.example.net"
	others[4].TLS = false
	others[5].ProxyTTL = 4
	others[6].ClientID = `"name" "b"`
	for _, o := range others {
		if _, ok := p.LoginReply("alice@example.com", "b1", "", 1, o); ok {
			t.Fatalf("LoginReply matched %+v", o)
		}
		if p.Take("alice@example.com", "", "b1", "", 1, "", c.Reply, o) != nil {
			t.Fatalf("Take matched %+v", o)
		}
	}
	if _, ok := p.LoginReply("alice@example.com", "b1", "", 1, src); !ok || p.Take("alice@example.com", "", "b1", "", 1, "", c.Reply, src) != c {
		t.Fatal("the same source did not match")
	}
}

// Take hands out a parked connection only for the address it was made to, so a backend
// that moved keeps its old connections out of new sessions.
func TestTakeMatchesAddress(t *testing.T) {
	p, _, _ := testPool(baseCfg)
	c, _ := newParkable(t, p, "alice@example.com", "b1")
	c.Address = "192.0.2.11"
	p.Park(c, false)
	for _, addr := range []string{"", "192.0.2.12"} {
		if p.Take("alice@example.com", "", "b1", addr, 1, "", c.Reply, Source{}) != nil {
			t.Fatalf("Take matched address %q", addr)
		}
	}
	if p.Take("alice@example.com", "", "b1", "192.0.2.11", 1, "", c.Reply, Source{}) != c {
		t.Fatal("the same address did not match")
	}
}

// LoginReply and EnableMismatch also look only at connections made to the address they
// are given.
func TestLoginReplyAndEnableMismatchMatchAddress(t *testing.T) {
	p, _, _ := testPool(baseCfg)
	c, _ := newParkable(t, p, "alice@example.com", "b1")
	c.Address = "192.0.2.11"
	p.Park(c, false)
	for _, addr := range []string{"", "192.0.2.12"} {
		if _, ok := p.LoginReply("alice@example.com", "b1", addr, 1, Source{}); ok {
			t.Fatalf("LoginReply matched address %q", addr)
		}
		if p.EnableMismatch("alice@example.com", "b1", addr, 1, "QRESYNC", c.Reply, Source{}) {
			t.Fatalf("EnableMismatch matched address %q", addr)
		}
	}
	if r, ok := p.LoginReply("alice@example.com", "b1", "192.0.2.11", 1, Source{}); !ok || r != c.Reply {
		t.Fatalf("LoginReply for the same address: %q %v", r, ok)
	}
	if !p.EnableMismatch("alice@example.com", "b1", "192.0.2.11", 1, "QRESYNC", c.Reply, Source{}) {
		t.Fatal("EnableMismatch for the same address found nothing")
	}
}

// The backend's tagged OK reaches handle while Checkout's deadline kills the
// connection. The test holds the connection's lock until the watcher and Checkout's
// kill both wait for it, in that order, and long enough for the mutex to starve. Each
// Unlock then hands the processor to the next waiter, so kill runs between handle's
// Unlock and its send on got, and fills got first. The garbage collector is off and a
// few attempts are allowed, since the runtime can still run the watcher first.
func TestCheckoutDeadlineRaceEndsWatcher(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	p, _, _ := testPool(baseCfg)
	for range 5 {
		c, f := newParkable(t, p, "alice@example.com", "b1")
		if !p.Park(c, false) {
			t.Fatal("park failed")
		}
		f.stalled.Store(true)
		if p.Take("alice@example.com", "", "b1", "", 1, "", c.Reply, Source{}) != c {
			t.Fatal("Take did not return the parked connection")
		}
		res := make(chan error, 1)
		go func() { res <- c.Checkout(200 * time.Millisecond) }()
		waitFor(t, "DONE", func() bool { return f.count("DONE") == 1 })
		c.mu.Lock()
		f.send(t, c.tag+" OK Idle completed.")
		time.Sleep(350 * time.Millisecond)
		c.mu.Unlock()
		c.mu.Lock()
		time.Sleep(20 * time.Millisecond)
		got, exited := c.got, c.exited
		c.mu.Unlock()
		if err := <-res; !errors.Is(err, errTimeout) {
			t.Fatalf("checkout: %v, want the timeout", err)
		}
		select {
		case <-exited:
		case <-time.After(2 * time.Second):
			t.Fatal("the watcher never returned")
		}
		var de deadError
		if errors.As(<-got, &de) {
			return
		}
	}
	t.Fatal("in 5 attempts handle sent on got before kill each time: the race did not happen")
}

// DropUser matches a connection by the login's original_user too.
func TestDropUserMatchesOriginalUser(t *testing.T) {
	p, st, _ := testPool(baseCfg)
	c, _ := newParkable(t, p, "bob@example.net", "b1")
	c.OriginalUsers = []string{"bob"}
	if !p.Park(c, false) {
		t.Fatal("park failed")
	}
	if n := p.DropUser("Bob", KillLogin); n != 1 || p.Len() != 0 || killed(st, KillLogin) != 1 {
		t.Fatalf("DropUser by the original name dropped %d, %d left", n, p.Len())
	}
}

// A take adds the taking login's original_user, so a refused login under that name
// drops a connection that a login under another name dialed.
func TestDropUserMatchesTakerOriginalUser(t *testing.T) {
	p, st, _ := testPool(baseCfg)
	c, _ := newParkable(t, p, "bob@example.net", "b1")
	if !p.Park(c, false) {
		t.Fatal("park failed")
	}
	if p.Take("bob@example.net", "bob", "b1", "", 1, "", c.Reply, Source{}) != c || c.Checkout(time.Second) != nil {
		t.Fatal("checkout failed")
	}
	if !p.Park(c, false) {
		t.Fatal("repark failed")
	}
	if n := p.DropUser("Bob", KillLogin); n != 1 || p.Len() != 0 || killed(st, KillLogin) != 1 {
		t.Fatalf("DropUser by the taker's original name dropped %d, %d left", n, p.Len())
	}
}
