package bans

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/config"
	"dovproxy/internal/metrics"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type rig struct {
	e    *Engine
	clk  *clock
	logs *syncBuf
	reg  *prometheus.Registry
	tab  *Local
}

// newRig is an engine with the default bans block that mod changes, the in-memory
// counts and a Local table, on a clock that moves only when the test moves it.
func newRig(t *testing.T, mod func(*config.Bans)) *rig {
	t.Helper()
	b := config.Defaults().Bans
	if mod != nil {
		mod(&b)
	}
	r := &rig{clk: &clock{t: time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)}, logs: &syncBuf{}, reg: prometheus.NewRegistry(), tab: NewLocal()}
	r.e = &Engine{ID: "p1", Log: slog.New(slog.NewTextHandler(r.logs, nil)), Table: r.tab, Good: r.tab, Counts: NewMemory(), Now: r.clk.now}
	r.e.Metrics = metrics.NewBans(r.reg, r.e.Active)
	r.e.SetConfig(&b)
	t.Cleanup(r.e.Stop)
	return r
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func (r *rig) fail(user, a string, n int) {
	for range n {
		r.e.Failed(user, addr(a))
		r.e.Wait()
		r.clk.add(time.Second)
	}
}

func (r *rig) banned(kind, target string) bool {
	_, ok := r.tab.Banned(kind, target, r.clk.now())
	return ok
}

func (r *rig) good(user, a string) {
	r.e.MarkGood(user, addr(a))
	r.e.Wait()
}

func counter(t *testing.T, c *prometheus.CounterVec, labels ...string) float64 {
	t.Helper()
	return testutil.ToFloat64(c.WithLabelValues(labels...))
}

// The user rule bans a user at user.failures failed logins within user.window, and
// not with the rule off or the failures spread wider than the window.
func TestBanUserRule(t *testing.T) {
	r := newRig(t, func(b *config.Bans) { b.User.Failures, b.IP.Failures = 3, 0 })
	r.fail("Alice@Example.com", "192.0.2.10", 2)
	if r.banned(KindUser, "alice@example.com") {
		t.Fatal("banned after 2 of 3 failures")
	}
	r.fail("alice@example.com", "198.51.100.7", 1)
	b, ok := r.tab.Banned(KindUser, "alice@example.com", r.clk.now())
	if !ok || b.Failures != 3 || b.Source != "p1" || !b.Until.Equal(b.Start.Add(30*time.Minute)) {
		t.Fatalf("after the third failure: %+v %v", b, ok)
	}
	if got := counter(t, r.e.Metrics.Failures, KindUser); got != 3 {
		t.Errorf("user failures counted: %v", got)
	}
	if got := counter(t, r.e.Metrics.Started, KindUser); got != 1 {
		t.Errorf("user bans started: %v", got)
	}
	if l := r.logs.String(); !strings.Contains(l, `msg="ban started" kind=user target=alice@example.com`) || !strings.Contains(l, "failures=3") {
		t.Errorf("start log: %s", l)
	}

	spread := newRig(t, func(b *config.Bans) { b.User.Failures, b.IP.Failures = 3, 0 })
	for range 3 {
		spread.fail("bob@example.com", "192.0.2.10", 1)
		spread.clk.add(8 * time.Minute)
	}
	if spread.banned(KindUser, "bob@example.com") {
		t.Error("banned for failures wider apart than the window")
	}

	off := newRig(t, func(b *config.Bans) { b.User.Failures, b.IP.Failures = 0, 0 })
	off.fail("alice@example.com", "192.0.2.10", 20)
	if off.banned(KindUser, "alice@example.com") || counter(t, off.e.Metrics.Failures, KindUser) != 0 {
		t.Error("the user rule counted or banned with failures 0")
	}
}

// The ip rule needs ip.failures failures from one range for at least ip.users users.
func TestBanIPRule(t *testing.T) {
	r := newRig(t, func(b *config.Bans) { b.User.Failures, b.IP.Failures, b.IP.Users = 0, 4, 2 })
	r.fail("alice@example.com", "192.0.2.10", 6)
	if r.banned(KindIP, "192.0.2.10/32") {
		t.Fatal("banned for one user's failures with ip.users 2")
	}
	r.fail("bob@example.com", "192.0.2.10", 1)
	b, ok := r.tab.Banned(KindIP, "192.0.2.10/32", r.clk.now())
	if !ok || b.Users != 2 || b.Failures != 4 || !b.Until.Equal(b.Start.Add(time.Hour)) {
		t.Fatalf("after a second user: %+v %v", b, ok)
	}
	if r.banned(KindIP, "192.0.2.11/32") {
		t.Error("the ban covers the next address with prefix 32")
	}

	off := newRig(t, func(b *config.Bans) { b.User.Failures, b.IP.Failures = 0, 0 })
	off.fail("alice@example.com", "192.0.2.10", 10)
	off.fail("bob@example.com", "192.0.2.10", 10)
	off.fail("carol@example.com", "192.0.2.10", 10)
	if off.banned(KindIP, "192.0.2.10/32") || counter(t, off.e.Metrics.Failures, KindIP) != 0 {
		t.Error("the ip rule counted or banned with failures 0")
	}
}

// The drive-by rule bans a range at driveby.connections drive-bys within the window.
func TestBanDriveByRule(t *testing.T) {
	r := newRig(t, func(b *config.Bans) { b.DriveBy.Connections = 3 })
	for i := range 3 {
		if r.banned(KindDriveBy, "203.0.113.5/32") {
			t.Fatalf("banned after %d drive-bys", i)
		}
		r.e.DriveBy("imap", "no_auth", addr("203.0.113.5"))
		r.e.Wait()
	}
	b, ok := r.tab.Banned(KindDriveBy, "203.0.113.5/32", r.clk.now())
	if !ok || b.Connections != 3 {
		t.Fatalf("after 3 drive-bys: %+v %v", b, ok)
	}
	if got := counter(t, r.e.Metrics.DriveBys, "imap", "no_auth"); got != 3 {
		t.Errorf("drive-bys counted: %v", got)
	}
	r.e.DriveBy("imap", "no_auth", addr("203.0.113.5"))
	r.e.Wait()
	if got := counter(t, r.e.Metrics.DriveBys, "imap", "no_auth"); got != 3 {
		t.Errorf("a drive-by from a banned range counted: %v", got)
	}
	if refuse, _ := r.e.Check("pop3", addr("203.0.113.5")); refuse != KindDriveBy {
		t.Errorf("a login from the range: %q", refuse)
	}

	off := newRig(t, func(b *config.Bans) { b.DriveBy.Connections = 0 })
	for range 100 {
		off.e.DriveBy("imap", "timeout", addr("203.0.113.5"))
	}
	off.e.Wait()
	if off.banned(KindDriveBy, "203.0.113.5/32") || counter(t, off.e.Metrics.DriveBys, "imap", "timeout") != 0 {
		t.Error("the drive-by rule counted or banned with connections 0")
	}
}

// With user.skip_known_good a user ban lets the user in from a known-good address; a
// failed login from there still counts, a refused one doesn't.
func TestBanUserSkipKnownGood(t *testing.T) {
	for _, skipOn := range []bool{true, false} {
		r := newRig(t, func(b *config.Bans) { b.User.Failures, b.IP.Failures, b.User.SkipKnownGood = 2, 0, skipOn })
		r.good("alice@example.com", "192.0.2.10")
		r.fail("alice@example.com", "198.51.100.7", 2)
		if !r.banned(KindUser, "alice@example.com") {
			t.Fatal("no user ban")
		}
		want := ""
		if !skipOn {
			want = KindUser
		}
		if got := r.e.Admit("imap", "alice@example.com", addr("192.0.2.10"), Wait{}, true); got != want {
			t.Errorf("skip %v: login from the known-good address: %q, want %q", skipOn, got, want)
		}
		if got := r.e.Admit("imap", "alice@example.com", addr("198.51.100.7"), Wait{}, true); got != KindUser {
			t.Errorf("skip %v: login from another address: %q", skipOn, got)
		}
		lt := counter(t, r.e.Metrics.KnownGood, "imap", KindUser)
		if skipOn && lt != 1 || !skipOn && lt != 0 {
			t.Errorf("skip %v: let through as known good: %v", skipOn, lt)
		}
	}
}

// With ip.skip_known_good a range ban waits for the user while someone is known good
// from the range, and lets only users known good from it in. Without it, or with no
// one known good there, it refuses before auth.
func TestBanIPSkipKnownGood(t *testing.T) {
	for _, skipOn := range []bool{true, false} {
		r := newRig(t, func(b *config.Bans) { b.IP.SkipKnownGood = skipOn })
		if _, err := r.tab.CommitBan(t.Context(), Ban{Kind: KindIP, Target: "192.0.2.10/32", Start: r.clk.now(), Until: r.clk.now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if refuse, wait := r.e.Check("imap", addr("192.0.2.10")); refuse != KindIP || wait.Kind != "" {
			t.Errorf("skip %v: no one known good: %q %q", skipOn, refuse, wait.Kind)
		}
		r.good("alice@example.com", "192.0.2.10")
		refuse, wait := r.e.Check("imap", addr("192.0.2.10"))
		if skipOn && (refuse != "" || wait.Kind != KindIP) || !skipOn && (refuse != KindIP || wait.Kind != "") {
			t.Fatalf("skip %v: with a known-good user: %q %q", skipOn, refuse, wait.Kind)
		}
		if !skipOn {
			continue
		}
		if got := r.e.Admit("imap", "alice@example.com", addr("192.0.2.10"), wait, true); got != "" {
			t.Errorf("the known-good user: %q", got)
		}
		if got := r.e.Admit("imap", "bob@example.com", addr("192.0.2.10"), wait, true); got != KindIP {
			t.Errorf("another user: %q", got)
		}
		if got := counter(t, r.e.Metrics.KnownGood, "imap", KindIP); got != 1 {
			t.Errorf("let through: %v", got)
		}
		if got := counter(t, r.e.Metrics.Refusals, "imap", KindIP); got != 2 {
			t.Errorf("refused: %v", got)
		}
	}
}

// Whitelisted addresses are never counted or banned.
func TestBanWhitelist(t *testing.T) {
	r := newRig(t, func(b *config.Bans) {
		b.User.Failures, b.IP.Failures, b.IP.Users, b.DriveBy.Connections = 2, 2, 1, 2
		b.WhitelistNets = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/48")}
	})
	r.fail("alice@example.com", "192.0.2.10", 5)
	r.fail("alice@example.com", "2001:db8::5", 5)
	for range 5 {
		r.e.DriveBy("imap", "no_auth", addr("::ffff:192.0.2.10"))
	}
	r.e.Wait()
	if l := r.tab.Bans(); len(l) != 0 {
		t.Fatalf("bans from whitelisted addresses: %+v", l)
	}
	for _, k := range []string{KindUser, KindIP} {
		if got := counter(t, r.e.Metrics.Failures, k); got != 0 {
			t.Errorf("%s failures counted from the whitelist: %v", k, got)
		}
	}
	now := r.clk.now()
	for _, b := range []Ban{{Kind: KindIP, Target: "192.0.2.0/24"}, {Kind: KindUser, Target: "alice@example.com"}} {
		b.Start, b.Until = now, now.Add(time.Hour)
		if _, err := r.tab.CommitBan(t.Context(), b); err != nil {
			t.Fatal(err)
		}
	}
	if refuse, wait := r.e.Check("imap", addr("192.0.2.10")); refuse != "" || wait.Kind != "" {
		t.Errorf("a whitelisted address in a banned range: %q %q", refuse, wait.Kind)
	}
	if got := r.e.Admit("imap", "alice@example.com", addr("192.0.2.10"), Wait{}, true); got != "" {
		t.Errorf("a banned user from a whitelisted address: %q", got)
	}
	if got := r.e.Admit("imap", "alice@example.com", addr("198.51.100.7"), Wait{}, true); got != KindUser {
		t.Errorf("a banned user from elsewhere: %q", got)
	}
}

// bans.prefix sets the range a ban covers, and known_good.prefix the range a known-good
// pair covers, for IPv4 and IPv6.
func TestBanPrefixes(t *testing.T) {
	r := newRig(t, func(b *config.Bans) {
		b.User.Failures, b.IP.Failures, b.IP.Users = 0, 2, 1
		b.Prefix = config.BanPrefix{IPv4: 24, IPv6: 64}
		b.KnownGood.Prefix = config.BanPrefix{IPv4: 28, IPv6: 56}
	})
	r.fail("alice@example.com", "192.0.2.1", 1)
	r.fail("alice@example.com", "192.0.2.200", 1)
	if !r.banned(KindIP, "192.0.2.0/24") {
		t.Fatalf("no /24 ban: %+v", r.tab.Bans())
	}
	r.fail("alice@example.com", "2001:db8:0:1::1", 1)
	r.fail("alice@example.com", "2001:db8:0:2::1", 1)
	if r.banned(KindIP, "2001:db8:0:1::/64") || r.banned(KindIP, "2001:db8:0:2::/64") {
		t.Fatal("failures in two /64s made one ban")
	}
	r.fail("alice@example.com", "2001:db8:0:1:ffff::9", 1)
	if !r.banned(KindIP, "2001:db8:0:1::/64") {
		t.Fatalf("no /64 ban: %+v", r.tab.Bans())
	}
	for a, want := range map[string]string{"192.0.2.77": KindIP, "::ffff:192.0.2.77": KindIP, "198.51.100.1": "",
		"2001:db8:0:1::abcd": KindIP, "2001:db8:0:3::1": ""} {
		if refuse, _ := r.e.Check("imap", addr(a)); refuse != want {
			t.Errorf("%s: %q, want %q", a, refuse, want)
		}
	}
	r.good("bob@example.com", "198.51.100.5")
	r.good("bob@example.com", "2001:db8:0:1::1")
	c := r.e.conf()
	for a, want := range map[string]bool{"198.51.100.14": true, "198.51.100.17": false, "2001:db8:0:ff::1": true, "2001:db8:0:100::1": false} {
		if got := r.e.known(c, "bob@example.com", addr(a), 0); got != want {
			t.Errorf("bob known good from %s: %v, want %v", a, got, want)
		}
	}
}

// A ban ends by itself at its end time, and the proxy that logs ends logs it once.
func TestBanEndsOnTime(t *testing.T) {
	r := newRig(t, func(b *config.Bans) {
		b.User.Failures, b.IP.Failures, b.User.Ban = 1, 0, config.Duration(10*time.Minute)
	})
	r.e.last = r.clk.now()
	r.fail("alice@example.com", "192.0.2.10", 1)
	if got := r.e.Admit("imap", "alice@example.com", addr("192.0.2.10"), Wait{}, true); got != KindUser {
		t.Fatalf("during the ban: %q", got)
	}
	if got := r.e.Active()[KindUser]; got != 1 {
		t.Errorf("active: %d", got)
	}
	r.clk.add(10*time.Minute - 2*time.Second)
	r.e.logEnds()
	if got := r.e.Admit("imap", "alice@example.com", addr("192.0.2.10"), Wait{}, true); got != KindUser {
		t.Fatalf("a second before the end: %q", got)
	}
	r.clk.add(time.Second)
	r.e.logEnds()
	if got := r.e.Admit("imap", "alice@example.com", addr("192.0.2.10"), Wait{}, true); got != "" {
		t.Fatalf("at the end: %q", got)
	}
	r.clk.add(time.Second)
	r.e.logEnds()
	if n := strings.Count(r.logs.String(), `msg="ban ended" kind=user target=alice@example.com`); n != 1 {
		t.Errorf("ban ended lines: %d\n%s", n, r.logs.String())
	}
	if got := r.e.Active()[KindUser]; got != 0 {
		t.Errorf("active after the end: %d", got)
	}
	r.e.Leader = func() bool { return false }
	r.fail("bob@example.com", "192.0.2.10", 1)
	r.clk.add(11 * time.Minute)
	r.e.logEnds()
	if strings.Contains(r.logs.String(), `msg="ban ended" kind=user target=bob@example.com`) {
		t.Error("a proxy that doesn't lead logged an end")
	}
}

// countingGood counts the writes of the store it wraps.
type countingGood struct {
	GoodStore
	mu     sync.Mutex
	writes int
}

func (c *countingGood) MarkGood(ctx context.Context, g Good, maxPerUser int) error {
	c.mu.Lock()
	c.writes++
	c.mu.Unlock()
	return c.GoodStore.MarkGood(ctx, g, maxPerUser)
}

// A known-good pair is written the first time and again once its entry is older than
// half of known_good.keep.
func TestBanKnownGoodWrites(t *testing.T) {
	r := newRig(t, func(b *config.Bans) { b.KnownGood.Keep = config.Duration(10 * 24 * time.Hour) })
	cg := &countingGood{GoodStore: r.tab}
	r.e.Good = cg
	r.good("alice@example.com", "192.0.2.10")
	r.good("alice@example.com", "192.0.2.10")
	r.clk.add(4 * 24 * time.Hour)
	r.good("alice@example.com", "192.0.2.10")
	if cg.writes != 1 {
		t.Fatalf("writes within half of keep: %d", cg.writes)
	}
	r.clk.add(24*time.Hour + time.Second)
	r.good("alice@example.com", "192.0.2.10")
	if cg.writes != 2 {
		t.Fatalf("writes after half of keep: %d", cg.writes)
	}
	r.good("alice@example.com", "198.51.100.7")
	if cg.writes != 3 {
		t.Fatalf("writes after a new place: %d", cg.writes)
	}
	c := r.e.conf()
	r.clk.add(10*24*time.Hour - time.Second)
	if !r.e.known(c, "alice@example.com", addr("198.51.100.7"), 0) {
		t.Error("not known good a second before keep ends")
	}
	r.clk.add(time.Second)
	if r.e.known(c, "alice@example.com", addr("198.51.100.7"), 0) {
		t.Error("known good after keep")
	}
}

// deadStore answers nothing until its context ends, or fails at once.
type deadStore struct{ hang bool }

func (d deadStore) wait(ctx context.Context) error {
	if d.hang {
		<-ctx.Done()
		return ctx.Err()
	}
	return errors.New("valkey: connection refused")
}

func (d deadStore) GoodSeen(ctx context.Context, _, _ string, _ time.Time) (time.Time, bool, error) {
	return time.Time{}, false, d.wait(ctx)
}

func (d deadStore) GoodAny(ctx context.Context, _ string, _, _ time.Time) (bool, error) {
	return false, d.wait(ctx)
}
func (d deadStore) MarkGood(ctx context.Context, _ Good, _ int) error { return d.wait(ctx) }

func (d deadStore) UserFailure(ctx context.Context, _ string, _ time.Time, _ time.Duration, _ int) (int, error) {
	return 0, d.wait(ctx)
}

func (d deadStore) IPFailure(ctx context.Context, _, _ string, _ time.Time, _ time.Duration, _, _ int) (int, int, error) {
	return 0, 0, d.wait(ctx)
}

func (d deadStore) DriveBy(ctx context.Context, _ string, _ time.Time, _ time.Duration, _ int) (int, error) {
	return 0, d.wait(ctx)
}
func (d deadStore) Reset(ctx context.Context, _, _ string) error { return d.wait(ctx) }

// countStore is a deadStore that counts its GoodSeen calls.
type countStore struct {
	deadStore
	n atomic.Int64
}

func (c *countStore) GoodSeen(ctx context.Context, user, rng string, now time.Time) (time.Time, bool, error) {
	c.n.Add(1)
	return c.deadStore.GoodSeen(ctx, user, rng, now)
}

// A known-good lookup gets what the login's earlier lookups left of Timeout. With
// nothing left it doesn't run, and one that runs out of what was left is not the store
// failing. One that runs out of the whole Timeout is.
func TestBanKnownBudget(t *testing.T) {
	r := newRig(t, nil)
	c := r.e.conf()
	cs := &countStore{deadStore: deadStore{hang: true}}
	r.e.Good, r.e.Timeout = cs, time.Second
	a := addr("192.0.2.10")
	if r.e.known(c, "alice@example.com", a, time.Second) || cs.n.Load() != 0 {
		t.Fatalf("a lookup ran with no time left: %d calls", cs.n.Load())
	}
	start := time.Now()
	if r.e.known(c, "alice@example.com", a, 900*time.Millisecond) || cs.n.Load() != 1 {
		t.Fatalf("a lookup with 100ms left: %d calls", cs.n.Load())
	}
	if took := time.Since(start); took > 600*time.Millisecond {
		t.Errorf("a lookup with 100ms left took %s", took)
	}
	if l := r.logs.String(); strings.Contains(l, "does not answer") || r.e.failing.Load() {
		t.Fatalf("a lookup cut short by earlier lookups counted as the store failing: %s", l)
	}
	r.e.known(c, "alice@example.com", a, 0)
	if l := r.logs.String(); !strings.Contains(l, "does not answer") || !r.e.failing.Load() {
		t.Fatalf("a lookup that ran out of the whole timeout: %s", l)
	}
}

// While the shared store doesn't answer, nothing is counted, a known-good lookup is a
// miss, and a login waits at most Timeout for it.
func TestBanStoreDown(t *testing.T) {
	r := newRig(t, func(b *config.Bans) { b.User.Failures, b.IP.Failures, b.IP.Users, b.DriveBy.Connections = 1, 1, 1, 1 })
	r.e.Counts, r.e.Good, r.e.Timeout = deadStore{}, deadStore{hang: true}, 200*time.Millisecond
	r.fail("alice@example.com", "192.0.2.10", 3)
	r.e.DriveBy("imap", "no_auth", addr("192.0.2.10"))
	r.e.Wait()
	if l := r.tab.Bans(); len(l) != 0 {
		t.Fatalf("bans counted while the store fails: %+v", l)
	}
	for _, k := range []string{KindUser, KindIP} {
		if got := counter(t, r.e.Metrics.Failures, k); got != 0 {
			t.Errorf("%s failures counted: %v", k, got)
		}
	}
	if !strings.Contains(r.logs.String(), "the bans' store does not answer") {
		t.Errorf("no warning: %s", r.logs.String())
	}
	now := r.clk.now()
	if _, err := r.tab.CommitBan(t.Context(), Ban{Kind: KindUser, Target: "alice@example.com", Start: now, Until: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.tab.CommitBan(t.Context(), Ban{Kind: KindIP, Target: "198.51.100.7/32", Start: now, Until: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if got := r.e.Admit("imap", "alice@example.com", addr("192.0.2.10"), Wait{}, true); got != KindUser {
		t.Errorf("a banned user while the store hangs: %q", got)
	}
	if refuse, _ := r.e.Check("imap", addr("198.51.100.7")); refuse != KindIP {
		t.Errorf("a banned range while the store hangs: %q", refuse)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("two lookups took %s with a 200ms timeout", took)
	}
}

// The admin commands add, list and remove bans, and refuse with bans off.
func TestBanAdmin(t *testing.T) {
	r := newRig(t, func(b *config.Bans) { b.Prefix.IPv6 = 64 })
	ctx := t.Context()
	b, err := r.e.Add(ctx, KindIP, "2001:db8::1", "1h")
	if err != nil || b.Target != "2001:db8::/64" || b.Source != SourceAdmin || !b.Until.Equal(r.clk.now().Add(time.Hour)) {
		t.Fatalf("add ip: %+v %v", b, err)
	}
	if b, err = r.e.Add(ctx, KindIP, "198.51.100.0/24", "30d"); err != nil || b.Target != "198.51.100.0/24" || !b.Until.Equal(r.clk.now().Add(30*24*time.Hour)) {
		t.Fatalf("add a network: %+v %v", b, err)
	}
	if b, err = r.e.Add(ctx, KindUser, "Alice@Example.com", "10m"); err != nil || b.Target != "alice@example.com" {
		t.Fatalf("add user: %+v %v", b, err)
	}
	if b, err = r.e.Add(ctx, KindUser, "alice@example.com", "5m"); err != nil || !b.Until.Equal(r.clk.now().Add(10*time.Minute)) {
		t.Fatalf("a shorter add keeps the end: %+v %v", b, err)
	}
	for _, c := range []struct{ kind, target, d string }{{"host", "x", "1h"}, {KindIP, "not-an-ip", "1h"}, {KindUser, "", "1h"},
		{KindUser, "x", "0"}, {KindUser, "x", "soon"}, {KindIP, "fe80::1%eth0", "1h"}} {
		var se *admin.StatusError
		if _, aerr := r.e.Add(ctx, c.kind, c.target, c.d); !errors.As(aerr, &se) || se.Code != 400 {
			t.Errorf("add %v: %v", c, aerr)
		}
	}
	l, err := r.e.List(ctx)
	if err != nil || len(l) != 3 {
		t.Fatalf("list: %+v %v", l, err)
	}
	if got := counter(t, r.e.Metrics.Started, KindIP); got != 2 {
		t.Errorf("ip bans started: %v", got)
	}
	if n, err := r.e.Remove(ctx, KindIP, "2001:db8::77"); err != nil || n != 1 {
		t.Fatalf("remove by an address in the range: %d %v", n, err)
	}
	if !strings.Contains(r.logs.String(), `msg="ban ended" kind=ip target=2001:db8::/64`) || !strings.Contains(r.logs.String(), "reason=removed") {
		t.Errorf("no end log: %s", r.logs.String())
	}
	var se *admin.StatusError
	if _, err := r.e.Remove(ctx, KindIP, "2001:db8::77"); !errors.As(err, &se) || se.Code != 404 {
		t.Errorf("a second remove: %v", err)
	}
	if n, err := r.e.Remove(ctx, KindUser, "ALICE@example.com"); err != nil || n != 1 {
		t.Errorf("remove user: %d %v", n, err)
	}
	r.e.SetConfig(nil)
	if _, err := r.e.List(ctx); !errors.Is(err, errOff) {
		t.Errorf("list with bans off: %v", err)
	}
	if _, err := r.e.Add(ctx, KindUser, "x", "1h"); !errors.Is(err, errOff) {
		t.Errorf("add with bans off: %v", err)
	}
}

// With bans off, or on a nil engine, nothing is checked or counted.
func TestBanOff(t *testing.T) {
	var nilEngine *Engine
	if nilEngine.On() || nilEngine.CloseReply("imap", addr("192.0.2.1")) {
		t.Fatal("a nil engine bans")
	}
	if refuse, wait := nilEngine.Check("imap", addr("192.0.2.1")); refuse != "" || wait.Kind != "" {
		t.Fatal("a nil engine checks")
	}
	nilEngine.Failed("alice@example.com", addr("192.0.2.1"))
	nilEngine.DriveBy("imap", "no_auth", addr("192.0.2.1"))
	nilEngine.MarkGood("alice@example.com", addr("192.0.2.1"))
	if got := nilEngine.Addr(addr("192.0.2.1"), addr("198.51.100.1")); got != addr("198.51.100.1") {
		t.Errorf("a nil engine's address: %s", got)
	}
	r := newRig(t, func(b *config.Bans) { b.User.Failures = 1 })
	r.e.SetConfig(nil)
	r.fail("alice@example.com", "192.0.2.10", 3)
	if len(r.tab.Bans()) != 0 {
		t.Error("banned with bans off")
	}
}

// bans.forwarded_ip picks the forwarded address over the connecting one.
func TestBanForwardedIP(t *testing.T) {
	r := newRig(t, nil)
	if got := r.e.Addr(addr("::ffff:192.0.2.10"), addr("198.51.100.1")); got != addr("192.0.2.10") {
		t.Errorf("forwarded: %s", got)
	}
	r = newRig(t, func(b *config.Bans) { b.ForwardedIP = false })
	if got := r.e.Addr(addr("192.0.2.10"), addr("198.51.100.1")); got != addr("198.51.100.1") {
		t.Errorf("connecting: %s", got)
	}
}

// bans.reply close turns away connections from a range an ip or driveby ban covers,
// and only with reply close.
func TestBanCloseReply(t *testing.T) {
	for _, reply := range []string{config.BanReplyClose, config.BanReplyFail, config.BanReplyBan} {
		r := newRig(t, func(b *config.Bans) { b.Reply = reply })
		now := r.clk.now()
		for _, b := range []Ban{{Kind: KindDriveBy, Target: "192.0.2.10/32"}, {Kind: KindUser, Target: "198.51.100.7/32"}} {
			b.Start, b.Until = now, now.Add(time.Hour)
			if _, err := r.tab.CommitBan(t.Context(), b); err != nil {
				t.Fatal(err)
			}
		}
		if got := r.e.CloseReply("imap", addr("192.0.2.10")); got != (reply == config.BanReplyClose) {
			t.Errorf("%s: a banned range: %v", reply, got)
		}
		if r.e.CloseReply("imap", addr("198.51.100.7")) {
			t.Errorf("%s: a user ban's target closed a connection", reply)
		}
	}
}

// The active gauge counts the bans that hold, by kind, and the counters start at zero.
func TestBanMetrics(t *testing.T) {
	r := newRig(t, nil)
	now := r.clk.now()
	for _, b := range []Ban{{Kind: KindUser, Target: "a"}, {Kind: KindUser, Target: "b"}, {Kind: KindIP, Target: "192.0.2.1/32"}} {
		b.Start, b.Until = now, now.Add(time.Minute)
		if _, err := r.tab.CommitBan(t.Context(), b); err != nil {
			t.Fatal(err)
		}
	}
	want := `
# HELP dovproxy_bans_active Bans that hold now in this proxy's table, by kind.
# TYPE dovproxy_bans_active gauge
dovproxy_bans_active{kind="driveby"} 0
dovproxy_bans_active{kind="ip"} 1
dovproxy_bans_active{kind="user"} 2
`
	if err := testutil.GatherAndCompare(r.reg, strings.NewReader(want), "dovproxy_bans_active"); err != nil {
		t.Error(err)
	}
	n, err := testutil.GatherAndCount(r.reg, "dovproxy_ban_failures_total", "dovproxy_ban_drivebys_total", "dovproxy_bans_started_total",
		"dovproxy_ban_refusals_total", "dovproxy_ban_known_good_total")
	if err != nil || n != 2+16+3+12+12 {
		t.Errorf("series at zero: %d %v", n, err)
	}
}

// The known-good count goes up only for a login the exemption let through: a user
// known good from an ip-banned range whom a user ban then refuses counts as refused,
// not as let through.
func TestBanKnownGoodCountsOnlyLetThrough(t *testing.T) {
	r := newRig(t, func(b *config.Bans) { b.User.SkipKnownGood = false })
	r.good("alice@example.com", "192.0.2.10")
	now := r.clk.now()
	for _, b := range []Ban{{Kind: KindIP, Target: "192.0.2.10/32", Start: now, Until: now.Add(time.Hour)},
		{Kind: KindUser, Target: "alice@example.com", Start: now, Until: now.Add(time.Hour)}} {
		if _, err := r.tab.CommitBan(t.Context(), b); err != nil {
			t.Fatal(err)
		}
	}
	refuse, wait := r.e.Check("imap", addr("192.0.2.10"))
	if refuse != "" || wait.Kind != KindIP {
		t.Fatalf("check: %q %q", refuse, wait.Kind)
	}
	if got := r.e.Admit("imap", "alice@example.com", addr("192.0.2.10"), wait, true); got != KindUser {
		t.Fatalf("admit: %q", got)
	}
	if got := counter(t, r.e.Metrics.KnownGood, "imap", KindIP); got != 0 {
		t.Errorf("let through as known good, then refused: %v", got)
	}
	if got := counter(t, r.e.Metrics.Refusals, "imap", KindUser); got != 1 {
		t.Errorf("refused: %v", got)
	}
	c := *r.e.conf()
	c.User.SkipKnownGood = true
	r.e.SetConfig(&c)
	if got := r.e.Admit("imap", "alice@example.com", addr("192.0.2.10"), wait, true); got != "" {
		t.Fatalf("admit with user.skip_known_good: %q", got)
	}
	if ip, user := counter(t, r.e.Metrics.KnownGood, "imap", KindIP), counter(t, r.e.Metrics.KnownGood, "imap", KindUser); ip != 1 || user != 1 {
		t.Errorf("let through: ip %v user %v", ip, user)
	}
}

// busyStore refuses every call as busy, as Valkey's client does past its bound.
type busyStore struct{ deadStore }

func (busyStore) GoodSeen(context.Context, string, string, time.Time) (time.Time, bool, error) {
	return time.Time{}, false, ErrBusy
}

func (busyStore) DriveBy(context.Context, string, time.Time, time.Duration, int) (int, error) {
	return 0, fmt.Errorf("valkey: %w", ErrBusy)
}

// A call the store refused as busy changes neither its up nor its down state, and logs
// neither line; a real failure and a real answer do.
func TestBanBusyStoreState(t *testing.T) {
	r := newRig(t, func(b *config.Bans) { b.DriveBy.Connections = 5 })
	r.e.Counts, r.e.Good = busyStore{}, busyStore{}
	r.e.DriveBy("imap", "no_auth", addr("192.0.2.10"))
	r.e.Wait()
	r.e.known(r.e.conf(), "alice@example.com", addr("192.0.2.10"), 0)
	if l := r.logs.String(); strings.Contains(l, "does not answer") || strings.Contains(l, "answers again") || r.e.failing.Load() {
		t.Fatalf("a busy store flipped the state: %v %s", r.e.failing.Load(), l)
	}
	r.e.answered(errors.New("valkey: connection refused"))
	r.e.answered(ErrBusy)
	if l := r.logs.String(); strings.Count(l, "does not answer") != 1 || strings.Contains(l, "answers again") || !r.e.failing.Load() {
		t.Fatalf("a busy call after a failure: %v %s", r.e.failing.Load(), l)
	}
	r.e.answered(nil)
	if l := r.logs.String(); strings.Count(l, "answers again") != 1 || r.e.failing.Load() {
		t.Fatalf("an answer after the failure: %s", l)
	}
}

// The tables drop a ban or a known-good pair only PruneAfter past its end, so a sweep
// or command time ahead of the clock leaves active entries; lookups end each entry on
// its own end.
func TestBanPruneAfterTheEnd(t *testing.T) {
	at := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	l := NewLocal()
	if _, err := l.CommitBan(t.Context(), Ban{Kind: KindIP, Target: "192.0.2.1/32", Start: at, Until: at.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := l.MarkGood(t.Context(), Good{User: "alice@example.com", Range: "192.0.2.1/32", Seen: at, Until: at.Add(time.Hour)}, 0); err != nil {
		t.Fatal(err)
	}
	ahead := at.Add(2 * time.Hour)
	if _, err := l.CommitBan(t.Context(), Ban{Kind: KindIP, Target: "192.0.2.2/32", Start: ahead, Until: ahead.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := l.MarkGood(t.Context(), Good{User: "bob@example.com", Range: "192.0.2.1/32", Seen: ahead, Until: ahead.Add(time.Hour)}, 0); err != nil {
		t.Fatal(err)
	}
	if len(l.Bans()) != 2 || l.good.Len() != 2 {
		t.Fatalf("a time 2h ahead dropped entries: %+v %+v", l.Bans(), l.good.List())
	}
	if _, ok := l.Banned(KindIP, "192.0.2.1/32", at.Add(30*time.Minute)); !ok {
		t.Error("the first ban does not hold before its end")
	}
	if _, ok := l.Banned(KindIP, "192.0.2.1/32", at.Add(time.Hour)); ok {
		t.Error("an ended ban still holds")
	}
	if _, ok, _ := l.GoodSeen(t.Context(), "alice@example.com", "192.0.2.1/32", at.Add(time.Hour)); ok {
		t.Error("an ended pair still counts")
	}
	late := at.Add(time.Hour + PruneAfter + time.Minute)
	if _, err := l.CommitBan(t.Context(), Ban{Kind: KindUser, Target: "carol@example.com", Start: late, Until: late.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if got := l.Bans(); len(got) != 2 || got[0].Target == "192.0.2.1/32" || got[1].Target == "192.0.2.1/32" {
		t.Errorf("a ban past PruneAfter: %+v", got)
	}
	if g := l.good.List(); len(g) != 1 || g[0].User != "bob@example.com" {
		t.Errorf("a pair past PruneAfter: %+v", g)
	}

	s := NewSet()
	s.Add(Ban{Kind: KindDriveBy, Target: "198.51.100.0/24", Start: at, Until: at.Add(time.Hour)}, at)
	s.Prune(at.Add(time.Hour + PruneAfter))
	if len(s.List()) != 1 {
		t.Error("Prune dropped a ban that ended exactly PruneAfter before")
	}
	s.Prune(at.Add(time.Hour + PruneAfter + time.Nanosecond))
	if len(s.List()) != 0 {
		t.Error("Prune kept a ban past PruneAfter")
	}
}

// bans.known_good.max_per_user caps one user's pairs in the table, the oldest sighting
// dropped first and then the first range in sort order; 0 caps nothing.
func TestBanKnownGoodCap(t *testing.T) {
	r := newRig(t, func(b *config.Bans) { b.KnownGood.MaxPerUser = 2 })
	for _, a := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		r.good("alice@example.com", a)
		r.clk.add(time.Minute)
	}
	r.good("bob@example.com", "192.0.2.1")
	var alice []string
	for _, g := range r.tab.good.List() {
		if g.User == "alice@example.com" {
			alice = append(alice, g.Range)
		}
	}
	if strings.Join(alice, " ") != "192.0.2.2/32 192.0.2.3/32" {
		t.Errorf("alice's pairs: %v", alice)
	}
	if _, ok, _ := r.tab.GoodSeen(t.Context(), "bob@example.com", "192.0.2.1/32", r.clk.now()); !ok {
		t.Error("the cap dropped another user's pair")
	}

	at := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	g := NewGoodSet()
	for _, rng := range []string{"198.51.100.5/32", "198.51.100.4/32"} {
		g.Add(Good{User: "carol@example.com", Range: rng, Seen: at, Until: at.Add(time.Hour)}, at, 2)
	}
	g.Add(Good{User: "carol@example.com", Range: "198.51.100.6/32", Seen: at.Add(time.Second), Until: at.Add(time.Hour)}, at, 2)
	if l := g.List(); len(l) != 2 || l[0].Range != "198.51.100.5/32" || l[1].Range != "198.51.100.6/32" {
		t.Errorf("equal sightings: %+v", l)
	}
	for i := range 5 {
		g.Add(Good{User: "dave@example.com", Range: fmt.Sprintf("203.0.113.%d/32", i), Seen: at, Until: at.Add(time.Hour)}, at, 0)
	}
	if g.Len() != 7 {
		t.Errorf("max_per_user 0 capped: %d", g.Len())
	}
}

// startTable is a Local that reports the bans it starts itself.
type startTable struct {
	*Local
	fn func(Ban)
}

func (s *startTable) NotifyStarts(fn func(Ban)) { s.fn = fn }

// With a table that reports its starts, the engine that commits a ban neither logs nor
// counts its start; the function it gave the table at Start does, once.
func TestBanStartsFromTheTable(t *testing.T) {
	r := newRig(t, func(b *config.Bans) { b.User.Failures, b.IP.Failures = 1, 0 })
	st := &startTable{Local: r.tab}
	r.e.Table = st
	r.e.Start()
	r.fail("alice@example.com", "192.0.2.10", 1)
	if _, err := r.e.Add(t.Context(), KindIP, "198.51.100.7", "1h"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.logs.String(), "ban started") || counter(t, r.e.Metrics.Started, KindUser) != 0 {
		t.Fatalf("the committing engine logged the start: %s", r.logs.String())
	}
	if st.fn == nil {
		t.Fatal("Start gave the table no function")
	}
	b, _ := r.tab.Banned(KindUser, "alice@example.com", r.clk.now())
	st.fn(b)
	if n := strings.Count(r.logs.String(), `msg="ban started" kind=user target=alice@example.com`); n != 1 || counter(t, r.e.Metrics.Started, KindUser) != 1 {
		t.Errorf("start lines %d: %s", n, r.logs.String())
	}
	r.e.SetConfig(nil)
	st.fn(b)
	if n := strings.Count(r.logs.String(), `msg="ban started"`); n != 1 {
		t.Errorf("a start logged with bans off: %d", n)
	}
}

// syncTable is a Local whose Sync returns ended and err, and counts its calls.
type syncTable struct {
	*Local
	calls int
	ended []Ban
	err   error
}

func (s *syncTable) Sync(context.Context) ([]Ban, error) {
	s.calls++
	return s.ended, s.err
}

// With a Syncer table the engine syncs with bans on, logs the bans Sync ended once and
// leaves the ends past in its copy to the proxy that ended them, logs its own starts,
// and logs a Sync that fails as a store that does not answer.
func TestBanSyncerTable(t *testing.T) {
	r := newRig(t, func(b *config.Bans) { b.User.Failures, b.IP.Failures, b.User.Ban = 1, 0, config.Duration(time.Minute) })
	st := &syncTable{Local: r.tab}
	r.e.Table = st
	r.e.last = r.clk.now()
	r.fail("alice@example.com", "192.0.2.10", 1)
	if n := strings.Count(r.logs.String(), `msg="ban started" kind=user target=alice@example.com`); n != 1 || counter(t, r.e.Metrics.Started, KindUser) != 1 {
		t.Fatalf("start lines %d: %s", n, r.logs.String())
	}
	r.clk.add(2 * time.Minute)
	r.e.sync()
	r.e.logEnds()
	if st.calls != 1 || strings.Contains(r.logs.String(), "ban ended") {
		t.Fatalf("an end the table's copy holds was logged, or no sync: %d calls\n%s", st.calls, r.logs.String())
	}
	b := Ban{Kind: KindIP, Target: "198.51.100.0/24", Start: r.clk.now().Add(-time.Hour), Until: r.clk.now()}
	st.ended = []Ban{b}
	r.e.sync()
	st.ended = nil
	r.e.sync()
	if n := strings.Count(r.logs.String(), `msg="ban ended" kind=ip target=198.51.100.0/24`); n != 1 || !strings.Contains(r.logs.String(), "reason=expired") {
		t.Fatalf("end lines %d: %s", n, r.logs.String())
	}
	st.err = errors.New("valkey: down")
	r.e.sync()
	r.e.sync()
	if n := strings.Count(r.logs.String(), "the bans' store does not answer"); n != 1 {
		t.Errorf("store warnings %d: %s", n, r.logs.String())
	}
	r.e.SetConfig(nil)
	calls := st.calls
	r.e.sync()
	if st.calls != calls {
		t.Error("synced with bans off")
	}
}
