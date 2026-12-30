package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/bans"
	"dovproxy/internal/config"
	"dovproxy/internal/metrics"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// The table applies bans, unbans and known-good pairs by their command time, keeps
// them in its snapshot, and a snapshot without them restores none.
func TestFSMBans(t *testing.T) {
	l := &fsmLog{f: NewFSM()}
	at := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	ban := func(kind, target string, start time.Time, d time.Duration) *Result {
		return l.apply(t, command{Op: opBan, Ban: &banOp{Ban: &bans.Ban{Kind: kind, Target: target, Start: start, Until: start.Add(d), Failures: 3}, At: start}})
	}
	if r := ban(bans.KindUser, "alice@example.com", at, time.Hour); r.Err != "" || !r.Changed {
		t.Fatalf("first ban: %+v", r)
	}
	if r := ban(bans.KindUser, "alice@example.com", at.Add(time.Minute), 2*time.Hour); r.Err != "" || r.Changed {
		t.Fatalf("a longer ban while one holds starts none: %+v", r)
	}
	if b, ok := l.f.banned(bans.KindUser, "alice@example.com", at); !ok || !b.Until.Equal(at.Add(121*time.Minute)) || !b.Start.Equal(at) {
		t.Fatalf("the extended ban: %+v %v", b, ok)
	}
	if r := ban(bans.KindIP, "2001:db8::/64", at, time.Hour); !r.Changed {
		t.Fatalf("ip ban: %+v", r)
	}
	if b, ok := l.f.rangeBanned(netip.MustParseAddr("2001:db8::99"), at); !ok || b.Target != "2001:db8::/64" {
		t.Fatalf("range lookup: %+v %v", b, ok)
	}
	if r := l.apply(t, command{Op: opGood, Ban: &banOp{Good: &bans.Good{User: "bob@example.com", Range: "192.0.2.10/32", Seen: at, Until: at.Add(24 * time.Hour)}, At: at}}); !r.Changed {
		t.Fatalf("good: %+v", r)
	}
	for _, c := range []command{{Op: opBan}, {Op: opBan, Ban: &banOp{}}, {Op: opUnban, Ban: &banOp{Target: "x"}}, {Op: opGood, Ban: &banOp{Good: &bans.Good{User: "x"}}}} {
		if r := l.apply(t, c); r.Err == "" {
			t.Errorf("%+v applied", c)
		}
	}
	snap, err := l.f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var sink bufSink
	if err := snap.Persist(&sink); err != nil {
		t.Fatal(err)
	}
	f := NewFSM()
	if err := f.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatal(err)
	}
	if b, ok := f.banned(bans.KindUser, "alice@example.com", at); !ok || b.Failures != 3 {
		t.Fatalf("the restore lost the user ban: %+v", f.banList())
	}
	if _, ok := f.rangeBanned(netip.MustParseAddr("2001:db8::1"), at); !ok {
		t.Fatal("the restore lost the range index")
	}
	if seen, ok := f.goodSeen("bob@example.com", "192.0.2.10/32", at); !ok || !seen.Equal(at) {
		t.Fatal("the restore lost the known-good pair")
	}
	if _, ok := f.goodSeen("bob@example.com", "192.0.2.10/32", at.Add(24*time.Hour)); ok || f.goodAny("192.0.2.10/32", time.Time{}, at.Add(24*time.Hour)) {
		t.Fatal("a pair past its end that no command dropped yet still counts")
	}
	l2 := &fsmLog{f: f, idx: 100}
	if r := l2.apply(t, command{Op: opUnban, Ban: &banOp{Target: "2001:db8::/64", Kinds: []string{bans.KindIP, bans.KindDriveBy}, At: at}}); r.Removed != 1 {
		t.Fatalf("unban: %+v", r)
	}
	if r := l2.apply(t, command{Op: opUnban, Ban: &banOp{Target: "alice@example.com", Kinds: []string{bans.KindUser}, At: at.Add(3 * time.Hour)}}); r.Removed != 0 {
		t.Fatalf("an unban of an ended ban counts it: %+v", r)
	}
	if err := f.Restore(io.NopCloser(strings.NewReader(`{"index":1,"users":{}}`))); err != nil {
		t.Fatal(err)
	}
	if len(f.banList()) != 0 || f.goodAny("192.0.2.10/32", time.Time{}, at) {
		t.Fatal("a snapshot without bans kept the old ones")
	}
}

// A proxy that predates bans answers their commands with an error, and a snapshot
// with bans restores on it with the fields it doesn't know left out.
func TestFSMBansOnAnOldProxy(t *testing.T) {
	l := &fsmLog{f: NewFSM()}
	r := l.apply(t, command{Op: "ban_v2_unknown", Ban: &banOp{Target: "x"}})
	if !strings.Contains(r.Err, "unknown command") {
		t.Fatalf("an unknown op: %+v", r)
	}
	var old struct {
		Index uint64                `json:"index"`
		Users map[string]Assignment `json:"users"`
	}
	l.apply(t, command{Op: opBan, Ban: &banOp{Ban: &bans.Ban{Kind: bans.KindUser, Target: "a", Until: time.Now().Add(time.Hour)}}})
	snap, err := l.f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var sink bufSink
	if err := snap.Persist(&sink); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sink.String(), `"bans":[`) {
		t.Fatalf("no bans in the snapshot: %s", sink.String())
	}
	if err := json.Unmarshal(sink.Bytes(), &old); err != nil {
		t.Fatalf("an older decoder: %v", err)
	}
}

// banEngine is an engine on node n with the in-memory counts.
func banEngine(n *Node, id string, b config.Bans) *bans.Engine {
	e := &bans.Engine{ID: id, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Table: n, Good: n, Counts: bans.NewMemory(), Leader: n.IsLeader}
	e.SetConfig(&b)
	return e
}

// A ban a follower counts goes through the leader to every proxy; a pair known good on
// one proxy lets the user through a range ban on another; and a ban survives a restart
// and ends on time.
func TestBansAcrossProxies(t *testing.T) {
	c := newTestCluster(t, 3)
	c.startStatic(3, 3)
	c.waitLeases(0, 1, 2)
	i, f := c.follower()
	other := (i + 1) % 3
	cfg := config.Defaults().Bans
	cfg.User.Failures, cfg.IP.Failures, cfg.User.Ban = 2, 0, config.Duration(8*time.Second)
	ef := banEngine(f, "follower", cfg)
	defer ef.Stop()
	eo := banEngine(c.nodes[other], "other", cfg)
	defer eo.Stop()

	ef.Failed("alice@example.com", netip.MustParseAddr("192.0.2.10"))
	ef.Failed("alice@example.com", netip.MustParseAddr("192.0.2.10"))
	ef.Wait()
	var until time.Time
	for j, n := range c.nodes {
		waitUntil(t, 5*time.Second, "the ban on every proxy", func() bool {
			b, ok := n.Banned(bans.KindUser, "alice@example.com", time.Now())
			until = b.Until
			return ok
		})
		if j == other {
			if got := eo.Admit("imap", "alice@example.com", netip.MustParseAddr("198.51.100.7"), bans.Wait{}, true); got != bans.KindUser {
				t.Errorf("the other proxy let the banned user in: %q", got)
			}
		}
	}

	ef.MarkGood("carol@example.com", netip.MustParseAddr("203.0.113.9"))
	ef.Wait()
	o := c.nodes[other]
	waitUntil(t, 5*time.Second, "the pair on the other proxy", func() bool {
		_, ok, _ := o.GoodSeen(t.Context(), "carol@example.com", "203.0.113.9/32", time.Now())
		return ok
	})
	now := time.Now()
	if started, err := o.CommitBan(t.Context(), bans.Ban{Kind: bans.KindIP, Target: "203.0.113.9/32", Start: now, Until: now.Add(time.Hour)}); err != nil || !started {
		t.Fatalf("ip ban from the other proxy: %v %v", started, err)
	}
	refuse, wait := eo.Check("imap", netip.MustParseAddr("203.0.113.9"))
	if refuse != "" || wait.Kind != bans.KindIP {
		t.Fatalf("a range with a user known good elsewhere: %q %q", refuse, wait.Kind)
	}
	if got := eo.Admit("imap", "carol@example.com", netip.MustParseAddr("203.0.113.9"), wait, true); got != "" {
		t.Errorf("the user known good on the follower: %q", got)
	}
	if got := eo.Admit("imap", "dave@example.com", netip.MustParseAddr("203.0.113.9"), wait, true); got != bans.KindIP {
		t.Errorf("another user: %q", got)
	}

	c.stop(other)
	c.start(other, c.opts[other].Config, nil)
	c.waitLeases(0, 1, 2)
	o = c.nodes[other]
	if time.Now().After(until) {
		t.Fatal("the restart took longer than the ban; give the ban more time")
	}
	if _, ok := o.Banned(bans.KindUser, "alice@example.com", time.Now()); !ok {
		t.Fatalf("the ban did not survive the restart: %+v", o.Bans())
	}
	time.Sleep(time.Until(until))
	if _, ok := o.Banned(bans.KindUser, "alice@example.com", time.Now()); ok {
		t.Fatal("the ban held past its end")
	}
	if _, ok := o.Banned(bans.KindIP, "203.0.113.9/32", time.Now()); !ok {
		t.Fatal("the restart lost the ip ban")
	}
	if n, err := f.RemoveBans(t.Context(), "203.0.113.9/32", time.Now(), bans.KindIP, bans.KindDriveBy); err != nil || n != 1 {
		t.Fatalf("remove through the follower: %d %v", n, err)
	}
	waitUntil(t, 5*time.Second, "the removal on the restarted proxy", func() bool {
		_, ok := c.nodes[other].Banned(bans.KindIP, "203.0.113.9/32", time.Now())
		return !ok
	})
}

// The leader alone logs the end of a ban, once.
func TestBanEndLoggedByTheLeader(t *testing.T) {
	c := newTestCluster(t, 3)
	c.startStatic(3, 3)
	c.waitLeases(0, 1, 2)
	cfg := config.Defaults().Bans
	bufs := make([]*syncBuf, 0, len(c.nodes))
	for _, n := range c.nodes {
		b := &syncBuf{}
		bufs = append(bufs, b)
		e := &bans.Engine{ID: n.self(), Log: slog.New(slog.NewTextHandler(b, nil)), Table: n, Good: n, Counts: bans.NewMemory(), Leader: n.IsLeader}
		e.SetConfig(&cfg)
		e.Start()
		defer e.Stop()
	}
	now := time.Now()
	if _, err := c.nodes[0].CommitBan(t.Context(), bans.Ban{Kind: bans.KindDriveBy, Target: "198.51.100.0/24", Start: now, Until: now.Add(1500 * time.Millisecond)}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3500 * time.Millisecond)
	total := 0
	for j, b := range bufs {
		n := strings.Count(b.String(), `msg="ban ended" kind=driveby target=198.51.100.0/24`)
		total += n
		if n > 0 && !c.nodes[j].IsLeader() {
			t.Errorf("p%d logged the end and does not lead", j+1)
		}
	}
	if total != 1 {
		t.Errorf("end lines: %d", total)
	}
}

func TestBansRPCRefusesAnUnknownOp(t *testing.T) {
	c := newTestCluster(t, 1)
	c.startStatic(1, 1)
	c.waitLeases(0)
	if _, err := c.nodes[0].leaderBanOp(context.Background(), opJob, banOp{}); err == nil {
		t.Fatal("a job op through the ban RPC")
	}
}

// The table drops an ended ban or pair only bans.PruneAfter past its end by the
// command's time, so a command whose time runs ahead leaves active entries. The prune
// times go into the snapshot, and a snapshot without them restores zero.
func TestFSMBansPruneMargin(t *testing.T) {
	l := &fsmLog{f: NewFSM()}
	at := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	ban := func(target string, start, cmd time.Time) {
		t.Helper()
		if r := l.apply(t, command{Op: opBan, Ban: &banOp{Ban: &bans.Ban{Kind: bans.KindIP, Target: target, Start: start, Until: start.Add(time.Hour)}, At: cmd}}); r.Err != "" {
			t.Fatal(r.Err)
		}
	}
	good := func(user string, seen, cmd time.Time) {
		t.Helper()
		if r := l.apply(t, command{Op: opGood, Ban: &banOp{Good: &bans.Good{User: user, Range: "192.0.2.1/32", Seen: seen, Until: seen.Add(time.Hour)}, At: cmd}}); r.Err != "" {
			t.Fatal(r.Err)
		}
	}
	ban("192.0.2.1/32", at, at)
	good("alice@example.com", at, at)
	ahead := at.Add(2 * time.Hour)
	ban("192.0.2.2/32", at, ahead)
	good("bob@example.com", at, ahead)
	if len(l.f.banList()) != 2 || l.f.good.Len() != 2 {
		t.Fatalf("commands 2h ahead dropped entries: %+v %+v", l.f.banList(), l.f.good.List())
	}
	if _, ok := l.f.banned(bans.KindIP, "192.0.2.1/32", at.Add(30*time.Minute)); !ok {
		t.Error("the first ban does not hold before its end")
	}
	if _, ok := l.f.banned(bans.KindIP, "192.0.2.1/32", at.Add(time.Hour)); ok {
		t.Error("a ban holds at its end")
	}
	snap, err := l.f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var sink bufSink
	if err := snap.Persist(&sink); err != nil {
		t.Fatal(err)
	}
	f := NewFSM()
	if err := f.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatal(err)
	}
	if !f.bansPruned.Equal(l.f.bansPruned) || !f.goodPruned.Equal(l.f.goodPruned) || l.f.bansPruned.IsZero() || l.f.goodPruned.IsZero() {
		t.Fatalf("prune times after a restore: %v %v, want %v %v", f.bansPruned, f.goodPruned, l.f.bansPruned, l.f.goodPruned)
	}
	late := at.Add(time.Hour + bans.PruneAfter + time.Minute)
	ban("198.51.100.0/24", late, late)
	good("carol@example.com", late, late)
	if got := l.f.banList(); len(got) != 1 || got[0].Target != "198.51.100.0/24" {
		t.Errorf("bans past PruneAfter: %+v", got)
	}
	if g := l.f.good.List(); len(g) != 1 || g[0].User != "carol@example.com" {
		t.Errorf("pairs past PruneAfter: %+v", g)
	}
	if err := f.Restore(io.NopCloser(strings.NewReader(`{"index":1,"users":{}}`))); err != nil {
		t.Fatal(err)
	}
	if !f.bansPruned.IsZero() || !f.goodPruned.IsZero() {
		t.Errorf("a snapshot without prune times: %v %v", f.bansPruned, f.goodPruned)
	}
}

// A good command keeps at most its max_per_user pairs of the user: the oldest
// sighting goes first, and on equal sightings the first range in sort order. Every
// table that applies the same commands holds the same pairs.
func TestFSMKnownGoodCap(t *testing.T) {
	at := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	var lists [2][]bans.Good
	for i := range lists {
		l := &fsmLog{f: NewFSM()}
		for _, c := range []struct {
			user, rng string
			seen      time.Duration
			limit     int
		}{
			{"alice@example.com", "192.0.2.3/32", 0, 2}, {"alice@example.com", "192.0.2.1/32", 0, 2},
			{"alice@example.com", "192.0.2.2/32", time.Minute, 2}, {"bob@example.com", "192.0.2.1/32", 0, 0},
			{"bob@example.com", "192.0.2.2/32", 0, 0}, {"bob@example.com", "192.0.2.3/32", 0, 0},
		} {
			g := bans.Good{User: c.user, Range: c.rng, Seen: at.Add(c.seen), Until: at.Add(time.Hour)}
			if r := l.apply(t, command{Op: opGood, Ban: &banOp{Good: &g, MaxPerUser: c.limit, At: at}}); r.Err != "" {
				t.Fatal(r.Err)
			}
		}
		lists[i] = l.f.good.List()
	}
	var alice []string
	bob := 0
	for _, g := range lists[0] {
		switch g.User {
		case "alice@example.com":
			alice = append(alice, g.Range)
		case "bob@example.com":
			bob++
		}
	}
	if strings.Join(alice, " ") != "192.0.2.2/32 192.0.2.3/32" || bob != 3 {
		t.Errorf("alice %v, bob %d", alice, bob)
	}
	a, _ := json.Marshal(lists[0])
	b, _ := json.Marshal(lists[1])
	if !bytes.Equal(a, b) {
		t.Errorf("two tables differ: %s %s", a, b)
	}
}

// The leader gives every ban, unban and good command its own clock's time, whatever
// time the proxy that sent it gave, on a follower's commit and on its own.
func TestBanLeaderStampsAt(t *testing.T) {
	var mu sync.Mutex
	var ats []time.Time
	c := newTestCluster(t, 3)
	peers := c.peerList(3)
	for i := range 3 {
		c.start(i, c.clusterConfig(i, peers, 3), func(o *Options) {
			o.beforeApply = func(cmd command) {
				if cmd.Ban != nil {
					mu.Lock()
					ats = append(ats, cmd.Ban.At)
					mu.Unlock()
				}
			}
		})
	}
	c.waitLeases(0, 1, 2)
	_, f := c.follower()
	l := c.leader()
	ctx := t.Context()
	ahead := time.Now().Add(2 * time.Hour)
	if _, err := f.CommitBan(ctx, bans.Ban{Kind: bans.KindUser, Target: "alice@example.com", Start: ahead, Until: ahead.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := l.MarkGood(ctx, bans.Good{User: "bob@example.com", Range: "192.0.2.10/32", Seen: ahead, Until: ahead.Add(time.Hour)}, 0); err != nil {
		t.Fatal(err)
	}
	if n, err := f.RemoveBans(ctx, "alice@example.com", ahead.Add(2*time.Hour), bans.KindUser); err != nil || n != 1 {
		t.Fatalf("remove through the follower: %d %v", n, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ats) != 3 {
		t.Fatalf("commands: %v", ats)
	}
	for _, at := range ats {
		if d := time.Since(at); d < 0 || d > 10*time.Second {
			t.Errorf("a command time %v is not the leader's clock", at)
		}
	}
}

// The leader logs and counts the start of a ban once, when its table applies the
// command that started it, whichever proxy committed it; an extension starts nothing,
// and an entry of an earlier term reports nothing.
func TestBanStartLoggedByTheLeader(t *testing.T) {
	c := newTestCluster(t, 3)
	c.startStatic(3, 3)
	c.waitLeases(0, 1, 2)
	cfg := config.Defaults().Bans
	cfg.User.Failures, cfg.IP.Failures = 2, 0
	bufs := make([]*syncBuf, 0, len(c.nodes))
	engines := make([]*bans.Engine, 0, len(c.nodes))
	for _, n := range c.nodes {
		b := &syncBuf{}
		bufs = append(bufs, b)
		e := &bans.Engine{ID: n.self(), Log: slog.New(slog.NewTextHandler(b, nil)), Table: n, Good: n, Counts: bans.NewMemory(), Leader: n.IsLeader}
		e.Metrics = metrics.NewBans(prometheus.NewRegistry(), e.Active)
		e.SetConfig(&cfg)
		e.Start()
		defer e.Stop()
		engines = append(engines, e)
	}
	i, f := c.follower()
	lead := -1
	for j, n := range c.nodes {
		if n.IsLeader() {
			lead = j
		}
	}
	ef := engines[i]
	ef.Failed("alice@example.com", netip.MustParseAddr("192.0.2.10"))
	ef.Failed("alice@example.com", netip.MustParseAddr("192.0.2.10"))
	ef.Wait()
	if _, err := ef.Add(t.Context(), bans.KindIP, "198.51.100.7", "1h"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if started, err := f.CommitBan(t.Context(), bans.Ban{Kind: bans.KindIP, Target: "198.51.100.7/32", Start: now, Until: now.Add(2 * time.Hour)}); err != nil || started {
		t.Fatalf("an extension: %v %v", started, err)
	}
	waitUntil(t, 5*time.Second, "the leader's start lines", func() bool {
		return strings.Count(bufs[lead].String(), `msg="ban started"`) == 2
	})
	time.Sleep(300 * time.Millisecond)
	for j, b := range bufs {
		want := 0
		if j == lead {
			want = 2
		}
		if n := strings.Count(b.String(), `msg="ban started"`); n != want {
			t.Errorf("p%d logged %d start lines, want %d: %s", j+1, n, want, b.String())
		}
		user := testutil.ToFloat64(engines[j].Metrics.Started.WithLabelValues(bans.KindUser))
		ip := testutil.ToFloat64(engines[j].Metrics.Started.WithLabelValues(bans.KindIP))
		if user+ip != float64(want) {
			t.Errorf("p%d counted user %v ip %v, want %d in all", j+1, user, ip, want)
		}
	}
	if l := bufs[lead].String(); !strings.Contains(l, `kind=user target=alice@example.com`) || !strings.Contains(l, "source="+f.self()) {
		t.Errorf("the leader's start line: %s", l)
	}

	l := c.nodes[lead]
	var got []bans.Ban
	l.NotifyStarts(func(b bans.Ban) { got = append(got, b) })
	f.NotifyStarts(func(b bans.Ban) { got = append(got, b) })
	term := l.raft().CurrentTerm()
	l.banStart(bans.Ban{Target: "old"}, term-1)
	f.banStart(bans.Ban{Target: "follower"}, term)
	l.banStart(bans.Ban{Target: "this term"}, term)
	if len(got) != 1 || got[0].Target != "this term" {
		t.Errorf("reported: %+v", got)
	}
}
