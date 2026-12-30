package cluster

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"dovproxy/internal/bans"
	"dovproxy/internal/config"
)

// newBansValkey makes the bans' store on a client of its own, which closes with it.
func newBansValkey(t *testing.T, v testValkey, prefix string) *BansValkey {
	t.Helper()
	k, err := OpenValkey(v.Valkey, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	b := OpenBansValkey(k, prefix)
	k.Close()
	t.Cleanup(b.Close)
	return b
}

// Two proxies on one Valkey count against the same numbers, in sliding windows that
// keep at most the limit, in keys that expire with their window.
func testBansValkeyCounts(t *testing.T, env string) {
	addr := valkeyAddr(t, env)
	prefix := valkeyPrefix(t)
	v := valkeyConfig(addr, prefix)
	a, b := newBansValkey(t, v, prefix+"bans:"), newBansValkey(t, v, prefix+"bans:")
	ctx := t.Context()
	now := time.Now()
	for i, s := range []*BansValkey{a, b, a} {
		n, err := s.UserFailure(ctx, "alice@example.com", now.Add(time.Duration(i)*time.Millisecond), time.Minute, 10)
		if err != nil || n != i+1 {
			t.Fatalf("failure %d: %d %v", i+1, n, err)
		}
	}
	if n, err := b.UserFailure(ctx, "alice@example.com", now.Add(2*time.Minute), time.Minute, 10); err != nil || n != 1 {
		t.Fatalf("a failure past the window: %d %v", n, err)
	}
	for i := range 5 {
		if n, err := a.UserFailure(ctx, "bob@example.com", now.Add(time.Duration(i)*time.Millisecond), time.Minute, 3); err != nil || n != min(i+1, 3) {
			t.Fatalf("bob %d: %d %v", i, n, err)
		}
	}
	rc := rawValkey(t, addr)
	if pttl, err := rc.Do(ctx, rc.B().Pttl().Key(prefix+"bans:fail:user:bob@example.com").Build()).AsInt64(); err != nil || pttl <= 0 || pttl > time.Minute.Milliseconds() {
		t.Fatalf("pttl %d %v", pttl, err)
	}
	for i, u := range []string{"alice@example.com", "alice@example.com", "", "bob@example.com", "carol@example.com"} {
		s := []*BansValkey{a, b}[i%2]
		fails, users, err := s.IPFailure(ctx, "192.0.2.0/24", u, now.Add(time.Duration(i)*time.Millisecond), time.Minute, 4, 2)
		wantUsers := map[int]int{0: 1, 1: 1, 2: 1, 3: 2, 4: 2}[i]
		if err != nil || fails != min(i+1, 4) || users != wantUsers {
			t.Fatalf("ip failure %d: %d %d %v", i, fails, users, err)
		}
	}
	if n, err := b.DriveBy(ctx, "2001:db8::/64", now, time.Minute, 50); err != nil || n != 1 {
		t.Fatalf("drive-by: %d %v", n, err)
	}
	for kind, target := range map[string]string{bans.KindUser: "bob@example.com", bans.KindIP: "192.0.2.0/24", bans.KindDriveBy: "2001:db8::/64"} {
		if err := a.Reset(ctx, kind, target); err != nil {
			t.Fatal(err)
		}
	}
	for _, k := range []string{"fail:user:bob@example.com", "fail:ip:192.0.2.0/24", "users:ip:192.0.2.0/24", "driveby:2001:db8::/64"} {
		if n, err := rc.Do(ctx, rc.B().Exists().Key(prefix+"bans:"+k).Build()).AsInt64(); err != nil || n != 0 {
			t.Errorf("%s after the reset: %d %v", k, n, err)
		}
	}
	if n, err := a.UserFailure(ctx, "alice@example.com", now.Add(2*time.Minute), time.Minute, 10); err != nil || n != 2 {
		t.Fatalf("a reset of bob touched alice: %d %v", n, err)
	}

	g := bans.Good{User: "alice@example.com", Range: "192.0.2.10/32", Seen: now, Until: now.Add(time.Hour)}
	if err := a.MarkGood(ctx, g, 0); err != nil {
		t.Fatal(err)
	}
	seen, ok, err := b.GoodSeen(ctx, "alice@example.com", "192.0.2.10/32", time.Now())
	if err != nil || !ok || seen.UnixMilli() != now.UnixMilli() {
		t.Fatalf("seen on the other proxy: %v %v %v", seen, ok, err)
	}
	if _, ok, err := b.GoodSeen(ctx, "bob@example.com", "192.0.2.10/32", time.Now()); err != nil || ok {
		t.Fatalf("an unknown pair: %v %v", ok, err)
	}
	if ok, err := b.GoodAny(ctx, "192.0.2.10/32", now.Add(-time.Minute), now); err != nil || !ok {
		t.Fatalf("any: %v %v", ok, err)
	}
	if ok, err := b.GoodAny(ctx, "192.0.2.10/32", now, now); err != nil || ok {
		t.Fatalf("any after the last login: %v %v", ok, err)
	}
	later := now.Add(2 * time.Hour)
	if err := b.MarkGood(ctx, bans.Good{User: "bob@example.com", Range: "192.0.2.10/32", Seen: later, Until: later.Add(time.Hour)}, 0); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := a.GoodSeen(ctx, "alice@example.com", "192.0.2.10/32", time.Now()); ok {
		t.Error("a pair older than keep survived the next write")
	}
}

func TestBansValkeyCounts(t *testing.T) { testBansValkeyCounts(t, valkeyEnv) }

func TestBansValkeyClusterCounts(t *testing.T) { testBansValkeyCounts(t, valkeyClusterEnv) }

// Two engines on one Valkey and one table: failures counted on two proxies add up to a
// ban, and a pair one proxy marked is known good on the other.
func TestBansValkeyEngines(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	prefix := valkeyPrefix(t)
	v := valkeyConfig(addr, prefix)
	cfg := config.Defaults().Bans
	cfg.User.Failures, cfg.IP.Failures = 2, 0
	tab := bans.NewLocal()
	es := make([]*bans.Engine, 0, 2)
	for _, id := range []string{"p1", "p2"} {
		vk := newBansValkey(t, v, prefix)
		e := &bans.Engine{ID: id, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Table: tab, Good: vk, Counts: vk, Timeout: vk.Timeout()}
		e.SetConfig(&cfg)
		t.Cleanup(e.Stop)
		es = append(es, e)
	}
	a := netip.MustParseAddr("198.51.100.7")
	es[0].Failed("alice@example.com", a)
	es[0].Wait()
	if _, ok := tab.Banned(bans.KindUser, "alice@example.com", time.Now()); ok {
		t.Fatal("banned after one failure")
	}
	es[1].Failed("alice@example.com", a)
	es[1].Wait()
	if _, ok := tab.Banned(bans.KindUser, "alice@example.com", time.Now()); !ok {
		t.Fatal("failures on two proxies made no ban")
	}
	es[0].MarkGood("alice@example.com", netip.MustParseAddr("192.0.2.10"))
	es[0].Wait()
	if got := es[1].Admit("imap", "alice@example.com", netip.MustParseAddr("192.0.2.10"), bans.Wait{}, true); got != "" {
		t.Errorf("the pair p1 marked on p2: %q", got)
	}
	if got := es[1].Admit("imap", "alice@example.com", netip.MustParseAddr("192.0.2.11"), bans.Wait{}, true); got != bans.KindUser {
		t.Errorf("another address: %q", got)
	}
}

// A Valkey that refuses the connection, or takes it and never answers, fails each call
// within timeout.command: nothing is counted and a known-good lookup is a miss. Calls
// past the bound on waiting ones fail at once.
func TestBansValkeyBusy(t *testing.T) {
	v := valkeyConfig("192.0.2.1:6379", "dovproxy-test:")
	vk := newBansValkey(t, v, "dovproxy-test:bans:")
	for range bansValkeyCalls {
		vk.calls <- struct{}{}
	}
	if _, err := vk.DriveBy(t.Context(), "192.0.2.0/24", time.Now(), time.Minute, 1); !errors.Is(err, errBansValkeyBusy) || !errors.Is(err, bans.ErrBusy) {
		t.Fatalf("a call past the bound: %v", err)
	}
	<-vk.calls
	if len(vk.calls) != bansValkeyCalls-1 {
		t.Fatal("a refused call kept a slot")
	}
}

func TestBansValkeyDown(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		var held []net.Conn
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				for _, h := range held {
					_ = h.Close()
				}
				return
			}
			held = append(held, c)
		}
	}()
	refused, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := refused.Addr().String()
	_ = refused.Close()
	for name, addr := range map[string]string{"silent": ln.Addr().String(), "refused": closed} {
		v := valkeyConfig(addr, "dovproxy-test:")
		v.Timeout = config.RaftValkeyTimeout{Connect: 5 * time.Second, Command: 300 * time.Millisecond}
		vk := newBansValkey(t, v, "dovproxy-test:bans:")
		start := time.Now()
		if _, err := vk.UserFailure(t.Context(), "alice@example.com", start, time.Minute, 10); err == nil {
			t.Errorf("%s: a count passed", name)
		}
		if _, ok, err := vk.GoodSeen(t.Context(), "alice@example.com", "192.0.2.10/32", time.Now()); err == nil || ok {
			t.Errorf("%s: a lookup passed: %v %v", name, ok, err)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("%s: two calls took %s with timeout.command 300ms", name, took)
		}
		if name == "silent" {
			continue
		}
		cfg := config.Defaults().Bans
		cfg.User.Failures = 1
		tab := bans.NewLocal()
		e := &bans.Engine{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Table: tab, Good: vk, Counts: vk, Timeout: vk.Timeout()}
		e.SetConfig(&cfg)
		e.Failed("alice@example.com", netip.MustParseAddr("192.0.2.10"))
		e.Wait()
		if l := tab.Bans(); len(l) != 0 {
			t.Errorf("%s: a ban while Valkey is down: %+v", name, l)
		}
		e.Stop()
	}
}
