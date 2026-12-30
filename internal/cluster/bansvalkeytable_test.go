package cluster

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/bans"
	"dovproxy/internal/config"
	"dovproxy/internal/metrics"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/valkey-io/valkey-go"
)

// Two proxies on one Valkey share the table: a start on one is an extension on the
// other and keeps the later end, each ban has its member in the set and its JSON in a
// key of its own that expires an hour after the end, a removal counts the bans that
// held, and of two proxies that sync at once after a ban's end, one ends it.
func testBansValkeyTable(t *testing.T, v testValkey, raw valkey.Client) {
	prefix := v.Prefix + "bans:"
	a, b := newBansValkey(t, v, prefix).Table(), newBansValkey(t, v, prefix).Table()
	ctx := t.Context()
	now := time.Now()
	ban := bans.Ban{Kind: bans.KindIP, Target: "198.51.100.0/24", Start: now, Until: now.Add(time.Hour), Failures: 20, Users: 3, Source: "p1"}
	if started, err := a.CommitBan(ctx, ban); err != nil || !started {
		t.Fatalf("the first start: %v %v", started, err)
	}
	if _, ok := a.RangeBanned(netip.MustParseAddr("198.51.100.7"), time.Now()); !ok {
		t.Fatal("the proxy that started the ban does not hold it")
	}
	if _, ok := b.Banned(bans.KindIP, ban.Target, time.Now()); ok {
		t.Fatal("the other proxy holds the ban before it synced")
	}
	if ended, err := b.Sync(ctx); err != nil || len(ended) != 0 {
		t.Fatalf("sync: %v %v", ended, err)
	}
	got, ok := b.RangeBanned(netip.MustParseAddr("198.51.100.200"), time.Now())
	if !ok || got.Source != "p1" || got.Failures != 20 || got.Users != 3 || !got.Start.Equal(ban.Start) || got.Until.Sub(now) < 59*time.Minute {
		t.Fatalf("the ban on the other proxy: %+v %v", got, ok)
	}
	longer := ban
	longer.Source, longer.Until = "p2", now.Add(2*time.Hour)
	if started, err := b.CommitBan(ctx, longer); err != nil || started {
		t.Fatalf("a second start of a ban that holds: %v %v", started, err)
	}
	ext, _ := b.Banned(bans.KindIP, ban.Target, time.Now())
	if ext.Source != "p1" || ext.Until.Sub(now) < 119*time.Minute {
		t.Fatalf("the extended ban: %+v", ext)
	}
	shorter := ban
	shorter.Until = now.Add(time.Minute)
	if started, err := a.CommitBan(ctx, shorter); err != nil || started {
		t.Fatalf("a shorter start: %v %v", started, err)
	}
	if cur, _ := a.Banned(bans.KindIP, ban.Target, time.Now()); !cur.Until.Equal(ext.Until) {
		t.Fatalf("a shorter ban moved the end from %s to %s", ext.Until, cur.Until)
	}
	m := bans.KindIP + " " + ban.Target
	if set := a.setKey(m); !strings.HasPrefix(set, prefix+"{bans}:set:") {
		t.Fatalf("the member's set %s", set)
	}
	score, err := raw.Do(ctx, raw.B().Zscore().Key(a.setKey(m)).Member(m).Build()).AsFloat64()
	if err != nil || int64(score) != ext.Until.UnixMilli() {
		t.Fatalf("the member's score %v, want %d: %v", score, ext.Until.UnixMilli(), err)
	}
	key := prefix + "{bans}:ban:" + m
	js, err := raw.Do(ctx, raw.B().Get().Key(key).Build()).ToString()
	var stored bans.Ban
	if err != nil || json.Unmarshal([]byte(js), &stored) != nil || stored.Source != "p1" || stored.Failures != 20 {
		t.Fatalf("the ban's key: %q %v", js, err)
	}
	at, err := raw.Do(ctx, raw.B().Pexpiretime().Key(key).Build()).AsInt64()
	if want := ext.Until.Add(banKeyKeep).UnixMilli(); err != nil || at != want {
		t.Fatalf("the ban's key expires at %d, want %d: %v", at, want, err)
	}
	drive := bans.Ban{Kind: bans.KindDriveBy, Target: ban.Target, Start: now, Until: now.Add(time.Hour), Connections: 50}
	if started, err := a.CommitBan(ctx, drive); err != nil || !started {
		t.Fatalf("a drive-by ban of the range: %v %v", started, err)
	}
	if n, err := b.RemoveBans(ctx, ban.Target, time.Now(), bans.KindIP, bans.KindDriveBy); err != nil || n != 2 {
		t.Fatalf("remove: %d %v", n, err)
	}
	if _, ok := b.RangeBanned(netip.MustParseAddr("198.51.100.7"), time.Now()); ok {
		t.Fatal("the removing proxy still holds a ban of the range")
	}
	if _, err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if l := a.Bans(); len(l) != 0 {
		t.Fatalf("the other proxy after the removal: %+v", l)
	}
	if n, err := raw.Do(ctx, raw.B().Exists().Key(key, prefix+"{bans}:ban:"+bans.KindDriveBy+" "+ban.Target).Build()).AsInt64(); err != nil || n != 0 {
		t.Fatalf("keys after the removal: %d %v", n, err)
	}
	if n, err := a.RemoveBans(ctx, ban.Target, time.Now(), bans.KindIP, bans.KindDriveBy); err != nil || n != 0 {
		t.Fatalf("a second removal: %d %v", n, err)
	}

	short := bans.Ban{Kind: bans.KindUser, Target: "alice@example.com", Start: time.Now(), Until: time.Now().Add(300 * time.Millisecond), Failures: 10}
	if _, err := a.CommitBan(ctx, short); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	var wg sync.WaitGroup
	ended := make([][]bans.Ban, 2)
	errs := make([]error, 2)
	for i, tab := range []*BansValkeyTable{a, b} {
		wg.Go(func() { ended[i], errs[i] = tab.Sync(ctx) })
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil || len(ended[0])+len(ended[1]) != 1 {
		t.Fatalf("ends %+v, errors %v", ended, errs)
	}
	e := append(ended[0], ended[1]...)[0]
	if e.Kind != bans.KindUser || e.Target != "alice@example.com" || e.Failures != 10 {
		t.Fatalf("the ended ban: %+v", e)
	}
	for _, tab := range []*BansValkeyTable{a, b} {
		if l := tab.Bans(); len(l) != 0 {
			t.Errorf("a copy after the end: %+v", l)
		}
	}
	if n, err := raw.Do(ctx, raw.B().Exists().Key(append(a.setKeys(), prefix+"{bans}:ban:user alice@example.com")...).Build()).AsInt64(); err != nil || n != 0 {
		t.Fatalf("keys after the end: %d %v", n, err)
	}
}

func TestBansValkeyTable(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	testBansValkeyTable(t, valkeyConfig(addr, valkeyPrefix(t)), rawValkey(t, addr))
}

func TestBansValkeyTableCluster(t *testing.T) {
	addr := valkeyAddr(t, valkeyClusterEnv)
	testBansValkeyTable(t, valkeyConfig(addr, valkeyPrefix(t)), rawValkey(t, addr))
}

func TestBansValkeyTableSentinel(t *testing.T) {
	sn := newValkeySentinels(t)
	testBansValkeyTable(t, sn.config(t, sn.dataPass, sn.pass), passwordValkey(t, sn.primary(t), sn.dataPass))
}

// The refresh reads the set in pages and the ban keys in batches, and keeps the bans it
// already has without reading their keys again.
func TestBansValkeyTableLarge(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	prefix := v.Prefix + "bans:"
	a, b := newBansValkey(t, v, prefix).Table(), newBansValkey(t, v, prefix).Table()
	ctx := t.Context()
	now := time.Now()
	const n = 20000
	for i := range n {
		target := fmt.Sprintf("2001:db8:%x::/64", i)
		if _, err := a.CommitBan(ctx, bans.Ban{Kind: bans.KindDriveBy, Target: target, Start: now, Until: now.Add(time.Hour), Connections: i + 1}); err != nil {
			t.Fatal(err)
		}
	}
	raw := rawValkey(t, addr)
	most := int64(0)
	for _, set := range a.setKeys() {
		c, err := raw.Do(ctx, raw.B().Zcard().Key(set).Build()).AsInt64()
		if err != nil {
			t.Fatal(err)
		}
		most = max(most, c)
	}
	if most <= banScanCount {
		t.Fatalf("the largest set holds %d members, so no refresh reads a second page of %d", most, banScanCount)
	}
	if _, err := b.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	l := b.Bans()
	if len(l) != n {
		t.Fatalf("%d bans in the copy, want %d", len(l), n)
	}
	for _, x := range l {
		var i int
		if _, err := fmt.Sscanf(x.Target, "2001:db8:%x::/64", &i); err != nil || x.Connections != i+1 {
			t.Fatalf("ban %+v", x)
		}
	}
	if err := raw.Do(ctx, raw.B().Del().Key(prefix+"{bans}:ban:"+bans.KindDriveBy+" 2001:db8:0::/64").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if x, ok := b.Banned(bans.KindDriveBy, "2001:db8:0::/64", time.Now()); !ok || x.Connections != 1 {
		t.Fatalf("a ban the copy held lost its fields to a refresh: %+v %v", x, ok)
	}
	c := newBansValkey(t, v, prefix).Table()
	if _, err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if x, ok := c.Banned(bans.KindDriveBy, "2001:db8:0::/64", time.Now()); !ok || x.Connections != 0 || x.Until.Sub(now) < 59*time.Minute {
		t.Fatalf("a ban whose key is gone: %+v %v", x, ok)
	}
}

// tableEngine is an engine on its own client of v, with the table, the counts and the
// known-good pairs in Valkey under prefix.
func tableEngine(t *testing.T, v testValkey, prefix, id string, cfg config.Bans) (*bans.Engine, *BansValkeyTable, *syncBuf, *prometheus.Registry) {
	t.Helper()
	bv := newBansValkey(t, v, prefix)
	tab, logs, reg := bv.Table(), &syncBuf{}, prometheus.NewRegistry()
	e := &bans.Engine{ID: id, Log: slog.New(slog.NewTextHandler(logs, nil)), Table: tab, Good: bv, Counts: bv, Timeout: bv.Timeout()}
	e.Metrics = metrics.NewBans(reg, e.Active)
	e.SetConfig(&cfg)
	t.Cleanup(e.Stop)
	return e, tab, logs, reg
}

func startedTotal(t *testing.T, reg *prometheus.Registry, kind string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "dovproxy_bans_started_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "kind" && l.GetValue() == kind {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

// Two engines without a cluster block on one Valkey: failures counted on both start a
// ban both enforce, two engines that start the same ban at once log one start, the end
// of a ban is logged once, and the admin commands work on the shared table.
func TestBansValkeyTableEngines(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	prefix := v.Prefix + "bans:"
	cfg := config.Defaults().Bans
	cfg.User.Failures, cfg.IP.Failures, cfg.User.SkipKnownGood = 2, 0, false
	e1, t1, l1, r1 := tableEngine(t, v, prefix, "", cfg)
	e2, t2, l2, r2 := tableEngine(t, v, prefix, "", cfg)
	ctx := t.Context()
	a := netip.MustParseAddr("192.0.2.10")
	e1.Failed("alice@example.com", a)
	e1.Wait()
	if got := e2.Admit("imap", "alice@example.com", a, bans.Wait{}, true); got != "" {
		t.Fatalf("banned after one failure: %q", got)
	}
	e2.Failed("alice@example.com", a)
	e2.Wait()
	if got := e2.Admit("imap", "alice@example.com", a, bans.Wait{}, true); got != bans.KindUser {
		t.Fatalf("the engine that started the ban: %q", got)
	}
	if _, err := t1.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e1.Admit("imap", "alice@example.com", a, bans.Wait{}, true); got != bans.KindUser {
		t.Fatalf("the other engine: %q", got)
	}

	race := cfg
	race.User.Failures = 1
	e1.SetConfig(&race)
	e2.SetConfig(&race)
	for i := range 10 {
		user := fmt.Sprintf("race%d@example.com", i)
		var wg sync.WaitGroup
		for _, e := range []*bans.Engine{e1, e2} {
			wg.Go(func() { e.Failed(user, a) })
		}
		wg.Wait()
		e1.Wait()
		e2.Wait()
		line := `msg="ban started" kind=user target=` + user
		if n := strings.Count(l1.String(), line) + strings.Count(l2.String(), line); n != 1 {
			t.Fatalf("%s: %d start lines\n%s\n%s", user, n, l1.String(), l2.String())
		}
	}
	if n := startedTotal(t, r1, bans.KindUser) + startedTotal(t, r2, bans.KindUser); n != 11 {
		t.Errorf("dovproxy_bans_started_total{kind=user} %v on the two, want 11", n)
	}

	info, err := e1.Add(ctx, bans.KindIP, "198.51.100.7", "1h")
	if err != nil || info.Target != "198.51.100.7/32" {
		t.Fatalf("add: %+v %v", info, err)
	}
	if _, err = t2.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := e2.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, b := range list {
		found = found || b.Kind == bans.KindIP && b.Target == "198.51.100.7/32"
	}
	if !found {
		t.Fatalf("the other engine's list lacks the ban: %+v", list)
	}
	if info, err = e2.Add(ctx, bans.KindIP, "198.51.100.7", "2h"); err != nil || time.Until(info.Until) < 119*time.Minute {
		t.Fatalf("a longer add: %+v %v", info, err)
	}
	if info, err = e1.Add(ctx, bans.KindIP, "198.51.100.7", "30m"); err != nil || time.Until(info.Until) < 119*time.Minute {
		t.Fatalf("a shorter add kept the later end? %+v %v", info, err)
	}
	now := time.Now()
	if _, err := t1.CommitBan(ctx, bans.Ban{Kind: bans.KindDriveBy, Target: "198.51.100.7/32", Start: now, Until: now.Add(time.Hour), Connections: 50}); err != nil {
		t.Fatal(err)
	}
	if _, err := t2.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := e2.Remove(ctx, bans.KindIP, "198.51.100.7"); err != nil || n != 2 {
		t.Fatalf("remove ip: %d %v", n, err)
	}
	if n := strings.Count(l2.String(), `msg="ban ended" kind=`); n != 2 || strings.Count(l2.String(), "target=198.51.100.7/32") < 2 || !strings.Contains(l2.String(), "reason=removed") {
		t.Errorf("end lines of the removal %d:\n%s", n, l2.String())
	}
	if _, err := t1.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := t1.RangeBanned(netip.MustParseAddr("198.51.100.7"), time.Now()); ok {
		t.Fatal("the other engine still holds a ban of the removed range")
	}

	mark1, mark2 := len(l1.String()), len(l2.String())
	e1.Start()
	e2.Start()
	if _, err := e1.Add(ctx, bans.KindUser, "carol@example.com", "1s"); err != nil {
		t.Fatal(err)
	}
	line := `msg="ban ended" kind=user target=carol@example.com`
	count := func() int { return strings.Count(l1.String()[mark1:], line) + strings.Count(l2.String()[mark2:], line) }
	waitUntil(t, 10*time.Second, "the end of carol's ban", func() bool { return count() > 0 })
	time.Sleep(2500 * time.Millisecond)
	if n := count(); n != 1 {
		t.Errorf("%d end lines for carol's ban\n%s\n%s", n, l1.String()[mark1:], l2.String()[mark2:])
	}
	if !strings.Contains(l1.String()[mark1:]+l2.String()[mark2:], "reason=expired") {
		t.Error("the end has no reason=expired")
	}
	for _, e := range []*bans.Engine{e1, e2} {
		if n := e.Active()[bans.KindUser]; n != 11 {
			t.Errorf("active user bans %d, want alice's and the 10 races'", n)
		}
	}
}

// A proxy whose Valkey goes down keeps its copy, and each ban stops applying at its own
// end; once Valkey is back the proxy ends the ban there.
func TestBansValkeyTableDown(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	gate := newTCPGate(t, addr)
	v := valkeyConfig(addr, valkeyPrefix(t))
	prefix := v.Prefix + "bans:"
	gv := v
	gv.Addresses = []string{gate.addr()}
	gv.Timeout = config.RaftValkeyTimeout{Connect: time.Second, Command: 500 * time.Millisecond}
	a, b := newBansValkey(t, v, prefix).Table(), newBansValkey(t, gv, prefix).Table()
	ctx := t.Context()
	now := time.Now()
	ban := bans.Ban{Kind: bans.KindUser, Target: "alice@example.com", Start: now, Until: now.Add(2 * time.Second)}
	if _, err := a.CommitBan(ctx, ban); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	gate.set(true)
	if _, err := b.Sync(ctx); err == nil {
		t.Fatal("a sync while Valkey is down passed")
	}
	cur, ok := b.Banned(bans.KindUser, "alice@example.com", time.Now())
	if !ok {
		t.Fatal("the copy lost the ban while Valkey is down")
	}
	time.Sleep(time.Until(cur.Until))
	if _, ok := b.Banned(bans.KindUser, "alice@example.com", time.Now()); ok {
		t.Fatal("the ban applies past its end while Valkey is down")
	}
	gate.set(false)
	var ended []bans.Ban
	waitUntil(t, 10*time.Second, "a sync once Valkey is back", func() bool {
		var err error
		ended, err = b.Sync(ctx)
		return err == nil
	})
	if len(ended) != 1 || ended[0].Target != "alice@example.com" {
		t.Fatalf("ended once Valkey is back: %+v", ended)
	}
}

// While a sync waits for a Valkey that never answers, the login checks answer from the
// copy at once and the copy stays. A login's known-good lookups wait at most
// timeout.command in all: here the first answers late and the second goes to the
// Valkey that never answers.
func TestBansValkeyTableLoginNeverWaits(t *testing.T) {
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
	v := valkeyConfig(ln.Addr().String(), "dovproxy-test:")
	v.Timeout = config.RaftValkeyTimeout{Connect: 5 * time.Second, Command: 2 * time.Second}
	bv := newBansValkey(t, v, "dovproxy-test:bans:")
	tab := bv.Table()
	now := time.Now()
	for _, b := range []bans.Ban{
		{Kind: bans.KindIP, Target: "198.51.100.0/24", Start: now, Until: now.Add(time.Hour)},
		{Kind: bans.KindUser, Target: "alice@example.com", Start: now, Until: now.Add(time.Hour)},
	} {
		tab.cur[b.Kind+" "+b.Target] = b
		tab.set.Add(b, now)
	}
	cfg := config.Defaults().Bans
	cfg.IP.SkipKnownGood, cfg.User.SkipKnownGood = false, false
	e := &bans.Engine{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Table: tab, Good: slowGood{bv, bv.Timeout() * 6 / 10},
		Counts: bv, Timeout: bv.Timeout()}
	e.SetConfig(&cfg)
	t.Cleanup(e.Stop)
	synced := make(chan error, 1)
	go func() {
		_, err := tab.Sync(context.Background())
		synced <- err
	}()
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	for range 100 {
		if refuse, _ := e.Check("imap", netip.MustParseAddr("198.51.100.7")); refuse != bans.KindIP {
			t.Fatalf("check: %q", refuse)
		}
		if got := e.Admit("imap", "alice@example.com", netip.MustParseAddr("192.0.2.10"), bans.Wait{}, true); got != bans.KindUser {
			t.Fatalf("admit: %q", got)
		}
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("200 login checks took %s while a sync waited for Valkey", took)
	}
	select {
	case err := <-synced:
		t.Fatalf("the sync returned before timeout.command: %v", err)
	default:
	}
	if err := <-synced; err == nil {
		t.Fatal("a sync with a silent Valkey passed")
	}
	if _, ok := tab.Banned(bans.KindUser, "alice@example.com", time.Now()); !ok {
		t.Fatal("the failed sync dropped the copy")
	}

	kg := cfg
	kg.IP.SkipKnownGood, kg.User.SkipKnownGood = true, true
	e.SetConfig(&kg)
	a := netip.MustParseAddr("198.51.100.7")
	start = time.Now()
	refuse, wait := e.Check("imap", a)
	if refuse != "" || wait.Kind != bans.KindIP {
		t.Fatalf("check with a user known good from the range: %q %q", refuse, wait.Kind)
	}
	if got := e.Admit("imap", "alice@example.com", a, wait, true); got != bans.KindIP {
		t.Fatalf("admit with a silent Valkey: %q", got)
	}
	if took, most := time.Since(start), bv.Timeout()+500*time.Millisecond; took > most {
		t.Errorf("a login's known-good lookups took %s, want at most %s", took, most)
	}
}

// slowGood answers GoodAny yes after wait, and passes the rest to its GoodStore.
type slowGood struct {
	bans.GoodStore
	wait time.Duration
}

func (g slowGood) GoodAny(ctx context.Context, _ string, _, _ time.Time) (bool, error) {
	select {
	case <-time.After(g.wait):
		return true, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// A refresh puts the bans this proxy started or removed while it read Valkey over what
// it read.
func TestBansValkeyTableRefreshKeepsLocalChanges(t *testing.T) {
	tab := (&BansValkey{}).Table()
	now := time.Now()
	started := bans.Ban{Kind: bans.KindUser, Target: "alice@example.com", Start: now, Until: now.Add(time.Hour)}
	removed := bans.Ban{Kind: bans.KindIP, Target: "198.51.100.0/24", Start: now, Until: now.Add(time.Hour)}
	kept := bans.Ban{Kind: bans.KindDriveBy, Target: "203.0.113.0/24", Start: now, Until: now.Add(time.Hour)}
	tab.dirty = map[string]*bans.Ban{}
	tab.changed("user alice@example.com", &started)
	tab.changed("ip 198.51.100.0/24", nil)
	tab.apply(map[string]bans.Ban{"ip 198.51.100.0/24": removed, "driveby 203.0.113.0/24": kept})
	if _, ok := tab.Banned(bans.KindUser, "alice@example.com", now); !ok {
		t.Error("a refresh dropped a ban this proxy started while it read")
	}
	if _, ok := tab.Banned(bans.KindIP, "198.51.100.0/24", now); ok {
		t.Error("a refresh brought back a ban this proxy removed while it read")
	}
	if _, ok := tab.Banned(bans.KindDriveBy, "203.0.113.0/24", now); !ok {
		t.Error("a refresh dropped a ban it read")
	}
}

// The members spread over the banSets sets by their hash, each member in the set its
// hash picks, and a sync ends and reads the bans of every set, as a removal reaches
// them.
func TestBansValkeyTableSets(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	prefix := v.Prefix + "bans:"
	a, b := newBansValkey(t, v, prefix).Table(), newBansValkey(t, v, prefix).Table()
	raw := rawValkey(t, addr)
	ctx := t.Context()
	now := time.Now()
	const n = 200
	target := func(i int) string { return fmt.Sprintf("2001:db8:%x::/64", i) }
	for i := range n {
		until := now.Add(time.Hour)
		if i%2 == 0 {
			until = now.Add(6 * time.Second)
		}
		if _, err := a.CommitBan(ctx, bans.Ban{Kind: bans.KindDriveBy, Target: target(i), Start: now, Until: until}); err != nil {
			t.Fatal(err)
		}
	}
	committed := time.Now()
	used, total := 0, 0
	for i, set := range a.setKeys() {
		if want := fmt.Sprintf("%s{bans}:set:%d", prefix, i); set != want {
			t.Fatalf("set %d is %s, want %s", i, set, want)
		}
		members, err := raw.Do(ctx, raw.B().Zrange().Key(set).Min("0").Max("-1").Build()).AsStrSlice()
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range members {
			if got := a.setKey(m); got != set {
				t.Errorf("member %q is in %s, its hash picks %s", m, set, got)
			}
		}
		if len(members) > 0 {
			used++
		}
		total += len(members)
	}
	if total != n || used != banSets {
		t.Fatalf("%d members in %d sets, want %d in %d", total, used, n, banSets)
	}
	if _, err := b.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if l := b.Bans(); len(l) != n {
		t.Fatalf("%d bans in the copy, want %d", len(l), n)
	}
	time.Sleep(time.Until(committed.Add(6200 * time.Millisecond)))
	ended, err := b.Sync(ctx)
	if err != nil || len(ended) != n/2 {
		t.Fatalf("%d bans ended (%v), want %d", len(ended), err, n/2)
	}
	if l := b.Bans(); len(l) != n/2 {
		t.Fatalf("%d bans in the copy after the end, want %d", len(l), n/2)
	}
	for i := 1; i < n; i += 2 {
		if c, err := a.RemoveBans(ctx, target(i), time.Now(), bans.KindDriveBy); err != nil || c != 1 {
			t.Fatalf("remove %s: %d %v", target(i), c, err)
		}
	}
	if keys := valkeyKeys(t, raw, prefix); len(keys) != 0 {
		t.Fatalf("keys after every ban ended or was removed: %q", keys)
	}
}

// A user name over 254 bytes goes into the keys and members of the counts, the
// known-good pairs and the table as # and its SHA-256 in hex, and the ban's JSON keeps
// the name. A name of 254 bytes goes in as it is.
func TestBansValkeyLongNames(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	prefix := v.Prefix + "bans:"
	bv := newBansValkey(t, v, prefix)
	a, b := bv.Table(), newBansValkey(t, v, prefix).Table()
	raw := rawValkey(t, addr)
	ctx := t.Context()
	now := time.Now()
	long := strings.Repeat("a", 300) + "@example.com"
	sum := sha256.Sum256([]byte(long))
	hashed := "#" + hex.EncodeToString(sum[:])
	edge := strings.Repeat("b", 254-len("@example.com")) + "@example.com"
	for _, u := range []string{long, edge} {
		if _, err := bv.UserFailure(ctx, u, now, time.Minute, 10); err != nil {
			t.Fatal(err)
		}
		if _, _, err := bv.IPFailure(ctx, "192.0.2.0/24", u, now, time.Minute, 10, 3); err != nil {
			t.Fatal(err)
		}
		if err := bv.MarkGood(ctx, bans.Good{User: u, Range: "192.0.2.10/32", Seen: now, Until: now.Add(time.Hour)}, 0); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := bv.GoodSeen(ctx, u, "192.0.2.10/32", now); err != nil || !ok {
			t.Fatalf("%.20s... is not known good after the mark: %v %v", u, ok, err)
		}
	}
	keys := valkeyKeys(t, raw, prefix)
	for _, want := range []string{prefix + "fail:user:" + hashed, prefix + "fail:user:" + edge} {
		if !slices.Contains(keys, want) {
			t.Errorf("no key %.60s...", want)
		}
	}
	for _, k := range keys {
		if strings.Contains(k, long[:255]) {
			t.Errorf("key %.60s... holds the long name", k)
		}
	}
	for _, k := range []string{prefix + "users:ip:192.0.2.0/24", prefix + "good:192.0.2.10/32"} {
		members, err := raw.Do(ctx, raw.B().Zrange().Key(k).Min("0").Max("-1").Build()).AsStrSlice()
		slices.Sort(members)
		if want := []string{hashed, edge}; err != nil || !slices.Equal(members, want) {
			t.Errorf("%s holds %q (%v), want %q", k, members, err, want)
		}
	}
	if err := bv.Reset(ctx, bans.KindUser, long); err != nil {
		t.Fatal(err)
	}
	if n, err := raw.Do(ctx, raw.B().Exists().Key(prefix+"fail:user:"+hashed).Build()).AsInt64(); err != nil || n != 0 {
		t.Fatalf("the long name's count after a reset: %d %v", n, err)
	}

	if started, err := a.CommitBan(ctx, bans.Ban{Kind: bans.KindUser, Target: long, Start: now, Until: now.Add(time.Hour), Failures: 10}); err != nil || !started {
		t.Fatalf("start: %v %v", started, err)
	}
	m := bans.KindUser + " " + hashed
	if _, err := raw.Do(ctx, raw.B().Zscore().Key(a.setKey(m)).Member(m).Build()).AsFloat64(); err != nil {
		t.Fatalf("no member %q: %v", m, err)
	}
	key := prefix + "{bans}:ban:" + m
	js, err := raw.Do(ctx, raw.B().Get().Key(key).Build()).ToString()
	var stored bans.Ban
	if err != nil || json.Unmarshal([]byte(js), &stored) != nil || stored.Target != long {
		t.Fatalf("the ban's key: %.80s... %v", js, err)
	}
	if _, err := b.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got, ok := b.Banned(bans.KindUser, long, time.Now()); !ok || got.Target != long || got.Failures != 10 {
		t.Fatalf("the other proxy's copy: %v %v", ok, got.Failures)
	}
	if err := raw.Do(ctx, raw.B().Del().Key(key).Build()).Error(); err != nil {
		t.Fatal(err)
	}
	c := newBansValkey(t, v, prefix).Table()
	if _, err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Banned(bans.KindUser, long, time.Now()); !ok {
		t.Fatal("a copy of the ban whose key is gone doesn't hold it")
	}
	if n, err := c.RemoveBans(ctx, long, time.Now(), bans.KindUser); err != nil || n != 1 {
		t.Fatalf("remove: %d %v", n, err)
	}
	if _, ok := c.Banned(bans.KindUser, long, time.Now()); ok {
		t.Fatal("the removing proxy still holds the ban")
	}
	if n, err := raw.Do(ctx, raw.B().Exists().Key(a.setKey(m)).Build()).AsInt64(); err != nil || n != 0 {
		t.Fatalf("the member's set after the removal: %d %v", n, err)
	}
}

// A good:<range> key keeps the goodMax users who logged in from the range last.
func TestBansValkeyGoodCap(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	prefix := valkeyPrefix(t) + "bans:"
	bv := newBansValkey(t, valkeyConfig(addr, prefix), prefix)
	raw := rawValkey(t, addr)
	ctx := t.Context()
	key := prefix + "good:192.0.2.10/32"
	now := time.Now()
	for i := 0; i < goodMax; i += 5000 {
		cmd := raw.B().Zadd().Key(key).ScoreMember()
		for j := i; j < i+5000; j++ {
			cmd = cmd.ScoreMember(float64(now.Add(time.Duration(j-goodMax)*time.Millisecond).UnixMilli()), fmt.Sprintf("u%d@example.com", j))
		}
		if err := raw.Do(ctx, cmd.Build()).Error(); err != nil {
			t.Fatal(err)
		}
	}
	if err := bv.MarkGood(ctx, bans.Good{User: "new@example.com", Range: "192.0.2.10/32", Seen: now, Until: now.Add(time.Hour)}, 0); err != nil {
		t.Fatal(err)
	}
	if n, err := raw.Do(ctx, raw.B().Zcard().Key(key).Build()).AsInt64(); err != nil || n != goodMax {
		t.Fatalf("%d users known good from the range (%v), want %d", n, err, goodMax)
	}
	for user, want := range map[string]bool{"u0@example.com": false, "u1@example.com": true, "new@example.com": true} {
		if _, ok, err := bv.GoodSeen(ctx, user, "192.0.2.10/32", now); err != nil || ok != want {
			t.Errorf("%s known good %v (%v), want %v", user, ok, err, want)
		}
	}
}

// A start over a ban whose end passed and that no sync removed yet logs that ban's end
// once, before the new start, and no sync logs it again.
func TestBansValkeyTableStartOverEndedBan(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	prefix := v.Prefix + "bans:"
	cfg := config.Defaults().Bans
	e1, t1, l1, _ := tableEngine(t, v, prefix, "p1", cfg)
	e2, t2, l2, _ := tableEngine(t, v, prefix, "p2", cfg)
	ctx := t.Context()
	if _, err := e1.Add(ctx, bans.KindUser, "alice@example.com", "300ms"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if _, err := e2.Add(ctx, bans.KindUser, "alice@example.com", "1h"); err != nil {
		t.Fatal(err)
	}
	for _, tab := range []*BansValkeyTable{t1, t2} {
		if ended, err := tab.Sync(ctx); err != nil || len(ended) != 0 {
			t.Fatalf("a sync after the start: %+v %v", ended, err)
		}
	}
	logs := l2.String()
	end := strings.Index(logs, `msg="ban ended" kind=user target=alice@example.com`)
	start := strings.Index(logs, `msg="ban started" kind=user target=alice@example.com`)
	if end < 0 || start < end || strings.Count(logs, `msg="ban ended"`) != 1 || !strings.Contains(logs[end:start], "source=admin reason=expired") {
		t.Fatalf("want one end line of the old ban, then the start line:\n%s", logs)
	}
	if strings.Contains(l1.String(), `msg="ban ended"`) {
		t.Errorf("the proxy that started the old ban logged an end:\n%s", l1.String())
	}
}

// ban remove logs the end of each ban Valkey removed: one the copy lacks yet, and not
// one the copy holds that another proxy removed. A ban whose end passed stays for the
// sync, which ends it.
func TestBansValkeyTableRemoveLogsValkeysBans(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	prefix := v.Prefix + "bans:"
	cfg := config.Defaults().Bans
	e1, t1, _, _ := tableEngine(t, v, prefix, "p1", cfg)
	e2, t2, l2, _ := tableEngine(t, v, prefix, "p2", cfg)
	ctx := t.Context()
	if _, err := e1.Add(ctx, bans.KindUser, "alice@example.com", "1h"); err != nil {
		t.Fatal(err)
	}
	if n, err := e2.Remove(ctx, bans.KindUser, "alice@example.com"); err != nil || n != 1 {
		t.Fatalf("remove a ban the copy lacks: %d %v", n, err)
	}
	if logs := l2.String(); !strings.Contains(logs, `msg="ban ended" kind=user target=alice@example.com`) || !strings.Contains(logs, "reason=removed") {
		t.Fatalf("no end line for the ban the copy lacked:\n%s", logs)
	}

	if _, err := e1.Add(ctx, bans.KindIP, "198.51.100.7", "1h"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := t1.CommitBan(ctx, bans.Ban{Kind: bans.KindDriveBy, Target: "198.51.100.7/32", Start: now, Until: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := t2.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := t1.RemoveBans(ctx, "198.51.100.7/32", now, bans.KindIP); err != nil || n != 1 {
		t.Fatalf("remove the ip ban on the other proxy: %d %v", n, err)
	}
	mark := len(l2.String())
	if n, err := e2.Remove(ctx, bans.KindIP, "198.51.100.7"); err != nil || n != 1 {
		t.Fatalf("remove ip: %d %v", n, err)
	}
	if logs := l2.String()[mark:]; strings.Count(logs, `msg="ban ended"`) != 1 || !strings.Contains(logs, `msg="ban ended" kind=driveby`) {
		t.Fatalf("end lines of the removal, want the drive-by ban's only:\n%s", logs)
	}

	if _, err := e1.Add(ctx, bans.KindUser, "bob@example.com", "300ms"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if n, err := e2.Remove(ctx, bans.KindUser, "bob@example.com"); err == nil || n != 0 {
		t.Fatalf("remove a ban whose end passed: %d %v", n, err)
	}
	if ended, err := t1.Sync(ctx); err != nil || len(ended) != 1 || ended[0].Target != "bob@example.com" {
		t.Fatalf("the sync after the removal ended %+v %v, want bob's ban", ended, err)
	}
}

// An engine that turns bans on reads the table before its first login check, at start
// and when bans come back on.
func TestBansValkeyTableFirstLoad(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	prefix := v.Prefix + "bans:"
	a := newBansValkey(t, v, prefix).Table()
	ctx := t.Context()
	now := time.Now()
	if _, err := a.CommitBan(ctx, bans.Ban{Kind: bans.KindIP, Target: "198.51.100.0/24", Start: now, Until: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults().Bans
	cfg.IP.SkipKnownGood, cfg.User.SkipKnownGood = false, false
	e, _, _, _ := tableEngine(t, v, prefix, "p2", cfg)
	if refuse, _ := e.Check("imap", netip.MustParseAddr("198.51.100.7")); refuse != bans.KindIP {
		t.Fatalf("the first check once bans are on: %q", refuse)
	}
	e.SetConfig(nil)
	if _, err := a.CommitBan(ctx, bans.Ban{Kind: bans.KindUser, Target: "carol@example.com", Start: now, Until: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	e.SetConfig(&cfg)
	if got := e.Admit("imap", "carol@example.com", netip.MustParseAddr("192.0.2.10"), bans.Wait{}, true); got != bans.KindUser {
		t.Fatalf("the first login once bans are back on: %q", got)
	}
}

// slowReplies passes connections to addr, and their replies at rate bytes a second.
func slowReplies(t *testing.T, addr string, rate int) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
			if err != nil {
				_ = c.Close()
				continue
			}
			mu.Lock()
			conns = append(conns, c, u)
			mu.Unlock()
			go func() { _, _ = io.Copy(u, c) }()
			go func() {
				buf := make([]byte, 4096)
				for {
					n, err := u.Read(buf)
					if n > 0 {
						time.Sleep(time.Duration(n) * time.Second / time.Duration(rate))
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// A refresh reads each batch of ban keys within timeout.command of its own, so a table
// whose keys take longer than that in all still loads.
func TestBansValkeyTableRefreshBatches(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	prefix := v.Prefix + "bans:"
	w := newBansValkey(t, v, prefix).Table()
	raw := rawValkey(t, addr)
	ctx := t.Context()
	now := time.Now()
	const n = 5 * banGetCount
	until := now.Add(time.Hour)
	for i := 0; i < n; i += banGetCount {
		var cmds []valkey.Completed
		for j := i; j < i+banGetCount; j++ {
			b := bans.Ban{Kind: bans.KindDriveBy, Target: fmt.Sprintf("2001:db8:%x::/64", j), Start: now, Until: until, Connections: 50,
				Source: "proxy-with-a-long-name.example.net"}
			js, err := json.Marshal(b)
			if err != nil {
				t.Fatal(err)
			}
			m := banMember(b.Kind, b.Target)
			cmds = append(cmds, raw.B().Zadd().Key(w.setKey(m)).ScoreMember().ScoreMember(float64(until.UnixMilli()), m).Build(),
				raw.B().Set().Key(w.banKey(m)).Value(string(js)).Px(2*time.Hour).Build())
		}
		for _, r := range raw.DoMulti(ctx, cmds...) {
			if err := r.Error(); err != nil {
				t.Fatal(err)
			}
		}
	}
	slow := v
	slow.Addresses = []string{slowReplies(t, addr, 1<<20)}
	slow.Timeout = config.RaftValkeyTimeout{Connect: 2 * time.Second, Command: 500 * time.Millisecond}
	r := newBansValkey(t, slow, prefix).Table()
	start := time.Now()
	if _, err := r.Sync(ctx); err != nil {
		t.Fatalf("a sync through the slow replies, after %s: %v", time.Since(start).Round(time.Millisecond), err)
	}
	t.Logf("the sync took %s", time.Since(start).Round(time.Millisecond))
	if l := r.Bans(); len(l) != n {
		t.Fatalf("%d bans in the copy, want %d", len(l), n)
	}
}
