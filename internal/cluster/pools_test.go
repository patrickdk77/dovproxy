package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/config"
	"dovproxy/internal/route"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/prometheus/common/expfmt"
)

func rowsOf(ids ...string) map[string]*BackendRow {
	out := map[string]*BackendRow{}
	for _, id := range ids {
		out[id] = &BackendRow{ID: id}
	}
	return out
}

func poolNames(v *PoolView) []string {
	out := make([]string, 0, len(v.Pools))
	for _, p := range v.Pools {
		out = append(out, p.Name+"="+strings.Join(p.Backends, ","))
	}
	return out
}

func TestPoolsFormFromMutualSight(t *testing.T) {
	tab := newPoolTable()
	see := func(id string, s ...string) { tab.Sees[id] = &seesRecord{Sees: s, Since: t0} }
	see("a", "b", "gone")
	see("b", "a")
	see("c", "a")
	see("d", "e")
	see("e", "d", "f")
	see("f", "e")
	see("g")
	see("gone", "a")
	v := computePools(rowsOf("a", "b", "c", "d", "e", "f", "g", "x"), tab)
	want := []string{"a=a,b", "c=c", "d=d,e,f", "g=g"}
	if got := poolNames(v); !slices.Equal(got, want) {
		t.Fatalf("pools %v, want %v", got, want)
	}
	if !slices.Equal(v.Unpooled, []string{"x"}) {
		t.Fatalf("unpooled %v", v.Unpooled)
	}
	if !v.SamePool("d", "f") || v.SamePool("a", "c") || v.SamePool("x", "x") {
		t.Fatal("SamePool disagrees with the pools")
	}
}

func claimOf(side, peer string, backends ...string) *ReplicaClaim {
	return &ReplicaClaim{Side: side, Peer: peer, Backends: backends, Since: t0}
}

func TestMirrorsNeedClaimsThatAgree(t *testing.T) {
	tab := newPoolTable()
	for _, g := range [][]string{{"m1"}, {"m2"}, {"s1"}, {"s2"}, {"p1", "p2"}, {"q1"}, {"q2"}, {"q3"}, {"r1"}, {"t1"}, {"t2"}, {"w1", "w2"}, {"w3"}} {
		for _, id := range g {
			tab.Sees[id] = &seesRecord{Sees: slices.DeleteFunc(slices.Clone(g), func(s string) bool { return s == id })}
		}
	}
	for _, c := range []*ReplicaClaim{
		claimOf("sa", "sb", "m1"), claimOf("sb", "sa", "m2"),
		claimOf("sc", "sd", "s1"),
		claimOf("se", "sa", "s2"),
		claimOf("sf", "sg", "p1"), claimOf("sg", "sf", "p2"),
		claimOf("sh", "si", "q1"), claimOf("si", "sh", "q2"), claimOf("sj", "sk", "q1"), claimOf("sk", "sj", "q3"),
		claimOf("sl", "sm", "nosuch"), claimOf("sm", "sl", "r1"),
		claimOf("sn", "so", "t1", "t2"), claimOf("so", "sn", "unpooled"),
		claimOf("sw", "sx", "w1", "w2"), claimOf("sx", "sw", "w3"),
	} {
		tab.Claims[c.Side] = c
	}
	v := computePools(rowsOf("m1", "m2", "s1", "s2", "p1", "p2", "q1", "q2", "q3", "r1", "t1", "t2", "w1", "w2", "w3", "unpooled"), tab)
	want := map[string]string{"sa": ClaimMirror, "sb": ClaimMirror, "sc": ClaimOneSided, "se": ClaimOneSided,
		"sf": ClaimConflicting, "sg": ClaimConflicting, "sh": ClaimConflicting, "si": ClaimConflicting, "sj": ClaimConflicting,
		"sk": ClaimConflicting, "sl": ClaimConflicting, "sm": ClaimConflicting, "sn": ClaimConflicting, "so": ClaimConflicting,
		"sw": ClaimConflicting, "sx": ClaimConflicting}
	for _, c := range v.Claims {
		if c.State != want[c.Side] {
			t.Errorf("claim %s: %s (%s), want %s", c.Side, c.State, c.Problem, want[c.Side])
		}
		if c.State != ClaimMirror && c.Problem == "" {
			t.Errorf("claim %s makes no mirror and names no problem", c.Side)
		}
		if c.Side == "sf" && !strings.Contains(c.Problem, "are both in pool p1") {
			t.Errorf("claim sf, whose peer shares its pool: %q", c.Problem)
		}
		if (c.Side == "sw" || c.Side == "sx") && !strings.Contains(c.Problem, "pool w1 of replicator sw has 2 backends") {
			t.Errorf("claim %s, whose side sw is a pool of two: %q", c.Side, c.Problem)
		}
		if c.Side == "sh" && !strings.Contains(c.Problem, "would mirror more than one pool") {
			t.Errorf("claim sh, whose pool two pairs claim: %q", c.Problem)
		}
	}
	if len(v.Claims) != len(want) {
		t.Fatalf("%d claims, want %d", len(v.Claims), len(want))
	}
	if len(v.Mirrors) != 1 || v.Mirrors[0] != (Mirror{Pools: [2]string{"m1", "m2"}, Sides: [2]string{"sa", "sb"}}) {
		t.Fatalf("mirrors %+v", v.Mirrors)
	}
	for id, m := range map[string]string{"m1": "m2", "m2": "m1", "s1": "", "q1": "", "p1": "", "w1": "", "w3": ""} {
		if p, _ := v.PoolOf(id); p.Mirror != m {
			t.Errorf("pool of %s has mirror %q, want %q", id, p.Mirror, m)
		}
	}
}

func TestPoolTableSnapshotAndBackendsLeaving(t *testing.T) {
	l := newTableLog(t)
	l.ok(t, command{Op: opPoolSees, P: &poolCmd{ID: "b1", Sees: []string{"b2", "b1"}, At: t0}})
	l.ok(t, command{Op: opPoolSees, P: &poolCmd{ID: "b2", Sees: []string{"b1"}, At: t0}})
	l.ok(t, command{Op: opPoolClaim, P: &poolCmd{Claim: claimOf("sa", "sb", "b1"), At: t0}})
	if r := l.row(t, "b2"); r.Pool != "b1" {
		t.Fatalf("b2's pool %q", r.Pool)
	}
	snap, err := l.f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &bufSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	f := NewFSM()
	if err := f.Restore(io.NopCloser(&sink.Buffer)); err != nil {
		t.Fatal(err)
	}
	if r, _ := f.Backend("b2"); r.Pool != "b1" {
		t.Fatalf("restored b2's pool %q", r.Pool)
	}
	if s, ok := f.sees("b1"); !ok || !slices.Equal(s, []string{"b2"}) {
		t.Fatalf("restored b1 sees %v %v", s, ok)
	}
	if c, ok := f.claim("sa"); !ok || c.Peer != "sb" {
		t.Fatalf("restored claim %+v %v", c, ok)
	}
	l.ok(t, bc(opBackendConf, "b2", func(b *backendCmd) { b.Source = SourceConfig }))
	if _, ok := l.f.sees("b2"); ok {
		t.Fatal("b2 left the table and kept its agent's report")
	}
	l.ok(t, bc(opBackendConf, "b2", func(b *backendCmd) { b.Source, b.Present, b.Address = SourceConfig, true, "192.0.2.12" }))
	if r := l.row(t, "b2"); r.Pool != "" {
		t.Fatalf("b2 came back in pool %q before its agent reported", r.Pool)
	}
}

// layout commits agent reports that make each group a pool.
func layout(t *testing.T, n *Node, pools ...[]string) {
	t.Helper()
	for _, g := range pools {
		for _, id := range g {
			reportSees(t, n, id, slices.DeleteFunc(slices.Clone(g), func(s string) bool { return s == id })...)
		}
	}
}

func commitClaim(t *testing.T, n *Node, side, peer string, backends ...string) {
	t.Helper()
	if _, _, err := n.apply(t.Context(), command{Op: opPoolClaim, P: &poolCmd{Claim: claimOf(side, peer, backends...), At: time.Now()}}); err != nil {
		t.Fatal(err)
	}
}

// listeners gives each backend of pools the ssl doveadm listener
// tcps:<id>.example.net:24245, as its fence agent reports it, so a move from another
// pool to it can copy the mail.
func listeners(t *testing.T, n *Node, pools ...[]string) {
	t.Helper()
	for _, p := range pools {
		for _, id := range p {
			mustCommit(t, n, opBackendListen, backendCmd{ID: id, Value: "tcps:" + id + ".example.net:24245"})
		}
	}
}

var poolBackends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "m1", Address: "192.0.2.21"}}

// usersPicking returns n users whose rendezvous choice between a and b is want.
func usersPicking(n int, a, b, want string) []string {
	var out []string
	for i := 0; len(out) < n; i++ {
		u := fmt.Sprintf("u%d@example.com", i)
		if id, _ := Pick(u, []Candidate{{ID: a, Weight: 1}, {ID: b, Weight: 1}}); id == want {
			out = append(out, u)
		}
	}
	return out
}

func failoverSetup(t *testing.T, pools ...[]string) (*Node, *leaderState, *fakeConfirmer, []string) {
	t.Helper()
	conf := &fakeConfirmer{dead: true}
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Confirmer = conf
		o.Backends = poolBackends
	})
	if len(pools) == 0 {
		pools = [][]string{{"b1", "b2"}, {"m1"}}
	}
	layout(t, n, pools...)
	users := append(usersPicking(3, "b2", "m1", "m1"), usersPicking(3, "b2", "m1", "b2")...)
	for _, u := range users {
		if _, err := n.Assign(t.Context(), u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	since := time.Now().Add(-time.Hour)
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: since})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: since})
	return n, ls, conf, users
}

// confirmerAnswered starts the confirmer's run for backend id and waits for its answer,
// so the next evalFailover reads the answer at once, as the leader loop does once the
// run has ended.
func confirmerAnswered(t *testing.T, n *Node, ls *leaderState, id string) {
	t.Helper()
	r, _ := n.fsm.Backend(id)
	n.confirmed(t.Context(), ls, n.confirmer(n.settings()), r, time.Now())
	waitUntil(t, 5*time.Second, "the confirmer's answer for "+id, func() bool {
		ls.mu.Lock()
		defer ls.mu.Unlock()
		cr := ls.confirms[id]
		return cr != nil && cr.done
	})
}

func TestFailoverStaysInThePool(t *testing.T) {
	n, ls, _, users := failoverSetup(t)
	confirmerAnswered(t, n, ls, "b1")
	n.evalFailover(t.Context(), ls, time.Now())
	for _, u := range users {
		if m := moveOf(t, n, u); m.To != "b2" || m.Reason != ReasonFailover {
			t.Errorf("%s fails over %+v, want b2 in its pool", u, m)
		}
	}
	if got := testutil.ToFloat64(n.m.pm.failoverMoves.WithLabelValues(targetPool)); got != float64(len(users)) {
		t.Fatalf("failover moves to the pool %v", got)
	}
	if got := testutil.ToFloat64(n.m.pm.failoverMoves.WithLabelValues(targetMirror)); got != 0 {
		t.Fatalf("failover moves to the mirror %v", got)
	}
}

func TestFailoverGoesToTheMirrorWhenThePoolIsDown(t *testing.T) {
	n, ls, _, users := failoverSetup(t, []string{"b1"}, []string{"b2"}, []string{"m1"})
	confirmerAnswered(t, n, ls, "b1")
	n.evalFailover(t.Context(), ls, time.Now())
	if len(n.fsm.Moves()) != 0 {
		t.Fatalf("moves without a mirror: %+v", n.fsm.Moves())
	}
	commitClaim(t, n, "sp", "sm", "b1")
	commitClaim(t, n, "sm", "sp", "m1")
	n.evalFailover(t.Context(), ls, time.Now())
	for _, u := range users {
		if m := moveOf(t, n, u); m.To != "m1" || m.Reason != ReasonFailover {
			t.Errorf("%s fails over %+v, want the mirror m1", u, m)
		}
	}
	if got := testutil.ToFloat64(n.m.pm.failoverMoves.WithLabelValues(targetMirror)); got != float64(len(users)) {
		t.Fatalf("failover moves to the mirror %v", got)
	}
	n.runMoves(t.Context(), ls, time.Now())
	m := moveOf(t, n, users[0])
	waitUntil(t, 5*time.Second, "this proxy's own ack", func() bool { return n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) })
	n.runMoves(t.Context(), ls, time.Now())
	if s := moveOf(t, n, users[0]).Step; s != StepActivate {
		t.Fatalf("a failover to the mirror is at %s, want activate without a copy", s)
	}
}

func TestStorageStallRuleIsPerPool(t *testing.T) {
	n, ls, conf, users := failoverSetup(t)
	now := time.Now()
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b2", Value: LeaseValid, At: now})
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b1", Value: StorageFailing, At: now})
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b2", Value: StorageFailing, At: now})
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "m1", Value: StorageOK, At: now})
	n.evalFailover(t.Context(), ls, time.Now())
	if conf.count() != 0 || len(n.fsm.Moves()) != 0 {
		t.Fatalf("confirmer calls %d and %d moves while every backend of b1's pool fails its storage check", conf.count(), len(n.fsm.Moves()))
	}
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b2", Value: StorageOK, At: now})
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "m1", Value: StorageFailing, At: now})
	confirmerAnswered(t, n, ls, "b1")
	n.evalFailover(t.Context(), ls, time.Now())
	if conf.count() != 1 {
		t.Fatalf("confirmer calls %d once b2 passes, with only another pool failing", conf.count())
	}
	if m := moveOf(t, n, users[0]); m.To != "b2" {
		t.Fatalf("failover move %+v", m)
	}
}

// fakeSyncer records each sync with the user's assignment at the time and answers
// from a script: "ok", "fail", "block", which waits for the deadline, or "hold",
// which answers ok once hold is closed. Past the script it answers ok. stopped counts
// the syncs whose context ended first.
type fakeSyncer struct {
	n         *Node
	mu        sync.Mutex
	script    []string
	calls     []string
	listeners []string
	hold      chan struct{}
	stopped   int
}

func (f *fakeSyncer) Sync(ctx context.Context, from, to route.Backend, listener, user string) error {
	a, _ := f.n.fsm.Get(user)
	f.mu.Lock()
	f.calls = append(f.calls, fmt.Sprintf("%s>%s %s %s", from.ID, to.ID, user, a.State))
	f.listeners = append(f.listeners, listener)
	do := "ok"
	if len(f.script) > 0 {
		do, f.script = f.script[0], f.script[1:]
	}
	f.mu.Unlock()
	switch do {
	case "fail":
		return errors.New("dsync failed")
	case "block":
		<-ctx.Done()
		return f.stop(ctx)
	case "hold":
		select {
		case <-f.hold:
		case <-ctx.Done():
			return f.stop(ctx)
		}
	}
	return nil
}

func (f *fakeSyncer) stop(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped++
	return ctx.Err()
}

func (f *fakeSyncer) stops() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stopped
}

func (f *fakeSyncer) got() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func syncSetup(t *testing.T, kick time.Duration, script ...string) (*Node, *leaderState, *fakeSyncer) {
	t.Helper()
	fs := &fakeSyncer{script: script}
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.Syncer = fs
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"}}
		o.Moves = config.Moves{Deadline: config.MoveDeadlines{Kick: kick, Copy: 20 * time.Minute}}
	})
	fs.n = n
	layout(t, n, []string{"b1", "b2"}, []string{"b3"})
	listeners(t, n, []string{"b1", "b2"}, []string{"b3"})
	return n, ls, fs
}

func waitStep(t *testing.T, n *Node, user, step string) Move {
	t.Helper()
	var m Move
	waitUntil(t, 10*time.Second, user+"'s move at "+step, func() bool {
		var ok bool
		m, ok = n.fsm.Move(user)
		return ok && m.Step == step
	})
	return m
}

// driveMove runs the leader's move loop until user's move is gone or at step stopAt.
func driveMove(t *testing.T, n *Node, ls *leaderState, user, stopAt string) {
	t.Helper()
	waitUntil(t, 10*time.Second, user+"'s move to run its course", func() bool {
		n.runMoves(t.Context(), ls, time.Now())
		m, ok := n.fsm.Move(user)
		return !ok || m.Step == stopAt
	})
}

func TestMoveBetweenPoolsCopiesFirst(t *testing.T) {
	n, ls, fs := syncSetup(t, 0)
	ctx := t.Context()
	if _, err := n.Assign(ctx, "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: "alice@example.com", To: "b3"}); err != nil {
		t.Fatal(err)
	}
	driveMove(t, n, ls, "alice@example.com", StepStop)
	if got := fs.got(); !slices.Equal(got, []string{"b1>b3 alice@example.com active"}) {
		t.Fatalf("syncs before step 1: %v", got)
	}
	driveMove(t, n, ls, "alice@example.com", "")
	if got := fs.got(); !slices.Equal(got, []string{"b1>b3 alice@example.com active", "b1>b3 alice@example.com moving"}) {
		t.Fatalf("syncs %v, want the copy and the final sync after the kick", got)
	}
	if a, _ := n.fsm.Get("alice@example.com"); a.Backend != "b3" || a.State != StateActive {
		t.Fatalf("alice %+v", a)
	}
	fs.mu.Lock()
	got := slices.Clone(fs.listeners)
	fs.mu.Unlock()
	if want := "b3.example.net:24245"; !slices.Equal(got, []string{want, want}) {
		t.Fatalf("the syncs went to %q, want b3's listener %s", got, want)
	}
	if got := testutil.ToFloat64(n.m.pm.syncs.WithLabelValues(syncOK)); got != 2 {
		t.Fatalf("ok syncs %v", got)
	}
	if _, err := n.Assign(ctx, "bob@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: "bob@example.com", To: "b2"}); err != nil {
		t.Fatal(err)
	}
	driveMove(t, n, ls, "bob@example.com", "")
	if a, _ := n.fsm.Get("bob@example.com"); a.Backend != "b2" || len(fs.got()) != 2 {
		t.Fatalf("bob %+v; a move inside the pool synced: %v", a, fs.got())
	}
}

func TestFailedSyncRollsTheMoveBack(t *testing.T) {
	n, ls, fs := syncSetup(t, 300*time.Millisecond, "fail", "ok", "fail", "ok", "block")
	ctx := t.Context()
	for _, u := range []string{"alice@example.com", "carol@example.com", "dave@example.com"} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: "alice@example.com", To: "b3"}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	n.runMoves(ctx, ls, start)
	m := waitStep(t, n, "alice@example.com", StepQueued)
	if m.Tries != 1 || m.NotBefore.Before(start.Add(4*time.Minute)) {
		t.Fatalf("alice's move after a failed copy %+v", m)
	}
	if a, _ := n.fsm.Get("alice@example.com"); a.Backend != "b1" || a.State != StateActive || a.Epoch != 1 {
		t.Fatalf("alice after a failed copy %+v", a)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: "carol@example.com", To: "b3"}); err != nil {
		t.Fatal(err)
	}
	driveMove(t, n, ls, "carol@example.com", StepQueued)
	if a, _ := n.fsm.Get("carol@example.com"); a.Backend != "b1" || a.State != StateActive || a.Epoch != 3 {
		t.Fatalf("carol after a failed final sync %+v", a)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: "dave@example.com", To: "b3"}); err != nil {
		t.Fatal(err)
	}
	driveMove(t, n, ls, "dave@example.com", StepQueued)
	if a, _ := n.fsm.Get("dave@example.com"); a.Backend != "b1" || a.State != StateActive {
		t.Fatalf("dave after a final sync past its deadline %+v", a)
	}
	if got := fs.got(); len(got) != 5 {
		t.Fatalf("syncs %v", got)
	}
	if got := testutil.ToFloat64(n.m.pm.syncs.WithLabelValues(syncFailed)); got != 3 {
		t.Fatalf("failed syncs %v", got)
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveRolledBack)); got != 3 {
		t.Fatalf("rolled back moves %v", got)
	}
}

func TestUnpooledBackendGetsNoNewUsers(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	if _, err := n.BackendOp(ctx, "add", "b4", admin.BackendRequest{Address: "192.0.2.14", Weight: 1000}); err != nil {
		t.Fatal(err)
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b4", Value: HealthUp, At: time.Now()})
	for i := range 20 {
		b, err := n.Route(fmt.Sprintf("new%d@example.com", i))
		if err != nil || b.ID == "b4" {
			t.Fatalf("first contact %v %v; b4 has no pool", b, err)
		}
	}
	if _, err := n.Assign(ctx, "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: "alice@example.com", To: "b4"}); err == nil || !strings.Contains(err.Error(), "no storage pool") {
		t.Fatalf("a move to b4: %v", err)
	}
	if _, _, err := n.RouteWant(ctx, "pinned@example.com", route.Want{Backend: "b4"}); err == nil {
		t.Fatal("a user pinned to b4 got it at first contact")
	}
	if _, _, err := n.RouteWant(ctx, "alice@example.com", route.Want{Backend: "b4"}); !errors.Is(err, route.ErrPinUnavailable) {
		t.Fatalf("alice, on b1 and pinned to b4, which is in no pool: %v, want the pin's temp failure", err)
	}
	if _, err := n.Assign(ctx, "pia@example.com", "b4"); err != nil {
		t.Fatal(err)
	}
	if b, _, err := n.RouteWant(ctx, "pia@example.com", route.Want{Backend: "b4"}); err != nil || b.ID != "b4" {
		t.Fatalf("pia, on b4 and pinned there: %v %v, want b4", b, err)
	}
	if ms := n.fsm.Moves(); len(ms) != 0 {
		t.Fatalf("a pin to b4 asked for a move: %+v", ms)
	}
	st, _ := n.Status(ctx)
	if !slices.Equal(st.Unpooled, []string{"b4"}) {
		t.Fatalf("status unpooled %v", st.Unpooled)
	}
	reportSees(t, n, "b4")
	if b, err := n.Route("new99@example.com"); err != nil || b.ID != "b4" {
		t.Fatalf("first contact once b4 is a pool of one: %v %v", b, err)
	}
}

func TestAgentReportsMakeThePools(t *testing.T) {
	_, n, ls := manualLeader(t, nil)
	now := time.Now()
	report := func(id, state string, sees ...string) {
		ls.mu.Lock()
		ls.agents[id] = &agentRecord{renewed: now, until: now.Add(n.ttl()), report: AgentReport{ID: id, Storage: StorageReport{State: state, Sees: sees}}}
		ls.mu.Unlock()
		n.evalAgents(t.Context(), ls, now)
	}
	report("b1", StorageReportOK, "b2", "b1", "b9")
	if s, _ := n.fsm.sees("b1"); !slices.Equal(s, []string{"b2", "b9"}) {
		t.Fatalf("b1 sees %v", s)
	}
	if !n.fsm.PoolView().SamePool("b1", "b2") {
		t.Fatal("b1 and b2 see each other but share no pool")
	}
	report("b1", StorageReportFailed)
	report("b1", StorageReportStalled)
	if s, _ := n.fsm.sees("b1"); !slices.Equal(s, []string{"b2", "b9"}) {
		t.Fatalf("a failed check changed what b1 sees: %v", s)
	}
	since := func() time.Time {
		n.fsm.mu.RLock()
		defer n.fsm.mu.RUnlock()
		return n.fsm.pools.Sees["b1"].Since
	}
	was := since()
	now = now.Add(time.Second)
	report("b1", StorageReportOK, "b9", "b2")
	if !since().Equal(was) {
		t.Fatal("an unchanged report was committed again")
	}
	report("b1", StorageReportOK)
	if !n.fsm.PoolView().SamePool("b1", "b2") {
		t.Fatal("b2 left b1's pool before its agent renewed")
	}
	now = now.Add(time.Second)
	report("b2", StorageReportOK)
	report("b1", StorageReportOK)
	if r, _ := n.fsm.Backend("b1"); r.Pool != "b1" || n.fsm.PoolView().SamePool("b1", "b2") {
		t.Fatalf("b1 sees nothing and b2's agent renewed, but b1's pool is %q", r.Pool)
	}
}

func TestPoolTargets(t *testing.T) {
	_, n, _ := manualLeader(t, func(o *Options) {
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"},
			{ID: "m1", Address: "192.0.2.21"}, {ID: "m2", Address: "192.0.2.22"}, {ID: "q1", Address: "192.0.2.31"}}
	})
	layout(t, n, []string{"b1", "b2"}, []string{"m1"}, []string{"m2"}, []string{"q1"})
	commitClaim(t, n, "sb", "sm", "m2")
	commitClaim(t, n, "sm", "sb", "m1")
	ctx := t.Context()
	for u, b := range map[string]string{"alice@example.com": "m2", "bob@example.com": "q1", "carol@example.com": "m1", "dave@example.com": "b2"} {
		if _, err := n.Assign(ctx, u, b); err != nil {
			t.Fatal(err)
		}
	}
	got := n.PoolTargets([]string{"Alice@example.com", "bob@example.com", "carol@example.com", "dave@example.com", "nobody@example.com"})
	want := map[string][]PoolTarget{
		"alice@example.com": {{Pool: "m2", Backend: route.Backend{ID: "m2", Address: "192.0.2.22"}}, {Pool: "m1", Backend: route.Backend{ID: "m1", Address: "192.0.2.21"}}},
		"bob@example.com":   {{Pool: "q1", Backend: route.Backend{ID: "q1", Address: "192.0.2.31"}}},
		"carol@example.com": {{Pool: "m1", Backend: route.Backend{ID: "m1", Address: "192.0.2.21"}}, {Pool: "m2", Backend: route.Backend{ID: "m2", Address: "192.0.2.22"}}},
		"dave@example.com":  {{Pool: "b1", Backend: route.Backend{ID: "b2", Address: "192.0.2.12"}}},
	}
	if len(got) != 4 {
		t.Fatalf("targets %+v", got)
	}
	for u, w := range want {
		if !slices.Equal(got[u], w) {
			t.Errorf("%s: %+v, want %+v", u, got[u], w)
		}
	}
	for _, id := range []string{"m1"} {
		mustCommit(t, n, opBackendHealth, backendCmd{ID: id, Value: HealthDown, At: time.Now()})
	}
	if ts := n.PoolTargets([]string{"alice@example.com"})["alice@example.com"]; len(ts) != 2 || ts[1] != (PoolTarget{Pool: "m1"}) {
		t.Fatalf("alice's targets with the mirror pool down: %+v", ts)
	}
}

func TestReplicatorReportsMakeAMirror(t *testing.T) {
	c, n, _ := manualLeader(t, func(o *Options) { o.Backends = poolBackends })
	layout(t, n, []string{"b1"}, []string{"b2"}, []string{"m1"})
	ac := c.agentClient(t)
	ctx := t.Context()
	for _, bad := range []ReplicaReport{{Side: "sa", Peer: "sa", Backends: []string{"b1"}}, {Side: "sa", Peer: "sb"}, {Peer: "sb", Backends: []string{"b1"}}} {
		if err := ac.ReportReplica(ctx, bad); err == nil {
			t.Fatalf("report %+v taken", bad)
		}
	}
	if err := ac.ReportReplica(ctx, ReplicaReport{Side: "sa", Peer: "sb", Backends: []string{"b1", " b1"}}); err != nil {
		t.Fatal(err)
	}
	st, _ := n.Status(ctx)
	if len(st.Mirrors) != 0 || len(st.Replicators) != 1 || st.Replicators[0].State != ClaimOneSided {
		t.Fatalf("status after one report %+v", st.StoragePools)
	}
	idx := n.fsm.Applied()
	if err := ac.ReportReplica(ctx, ReplicaReport{Side: "sa", Peer: "sb", Backends: []string{"b1"}}); err != nil || n.fsm.Applied() != idx {
		t.Fatalf("an unchanged report: %v, index %d then %d", err, idx, n.fsm.Applied())
	}
	old := ReplicaReportEvery
	ReplicaReportEvery = 50 * time.Millisecond
	defer func() { ReplicaReportEvery = old }()
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunReplicaReports(rctx, ac, ReplicaReport{Side: "sb", Peer: "sa", Backends: []string{"m1"}}, n.log)
	}()
	waitUntil(t, 5*time.Second, "the mirror", func() bool { return len(n.fsm.PoolView().Mirrors) == 1 })
	cancel()
	<-done
	st, _ = n.Status(ctx)
	want := admin.StoragePools{
		Pools:   []admin.PoolInfo{{Name: "b1", Backends: []string{"b1"}, Mirror: "m1"}, {Name: "b2", Backends: []string{"b2"}}, {Name: "m1", Backends: []string{"m1"}, Mirror: "b1"}},
		Mirrors: []admin.MirrorInfo{{Pools: [2]string{"b1", "m1"}, Replicators: [2]string{"sa", "sb"}}},
	}
	if fmt.Sprint(st.Pools) != fmt.Sprint(want.Pools) || fmt.Sprint(st.Mirrors) != fmt.Sprint(want.Mirrors) {
		t.Fatalf("status pools %+v mirrors %+v", st.Pools, st.Mirrors)
	}
	for _, r := range st.Replicators {
		if r.State != ClaimMirror || r.Since.IsZero() {
			t.Fatalf("claim %+v", r)
		}
	}
}

func TestPoolMetrics(t *testing.T) {
	_, n, _ := manualLeader(t, func(o *Options) {
		o.Backends = append(slices.Clone(poolBackends), config.StaticBackend{ID: "q1", Address: "192.0.2.31"})
	})
	layout(t, n, []string{"b1", "b2"}, []string{"m1"}, []string{"q1"})
	commitClaim(t, n, "sa", "sb", "q1")
	commitClaim(t, n, "sb", "sa", "m1")
	out, err := testutil.CollectAndFormat(n.m, expfmt.TypeTextPlain, "dovproxy_pool_backends", "dovproxy_pool_mirror",
		"dovproxy_failover_moves_total", "dovproxy_move_syncs_total")
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, want := range []string{`dovproxy_pool_backends{pool="b1"} 2`, `dovproxy_pool_backends{pool="m1"} 1`,
		`dovproxy_pool_mirror{mirror="m1",pool="q1"} 1`, `dovproxy_pool_mirror{mirror="q1",pool="m1"} 1`,
		`dovproxy_failover_moves_total{target="mirror"} 0`, `dovproxy_move_syncs_total{result="failed"} 0`} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("no %s in\n%s", want, text)
		}
	}
}

func TestStaleClaimMakesNoMirror(t *testing.T) {
	c, n, ls := manualLeader(t, func(o *Options) { o.Backends = poolBackends })
	layout(t, n, []string{"b1"}, []string{"b2"}, []string{"m1"})
	ac := c.agentClient(t)
	ctx := t.Context()
	for _, r := range []ReplicaReport{{Side: "sa", Peer: "sb", Backends: []string{"b1"}}, {Side: "sb", Peer: "sa", Backends: []string{"m1"}}} {
		if err := ac.ReportReplica(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	limit := 3 * ReplicaReportEvery
	ls.mu.Lock()
	ls.pools.replicas["sa"] = now.Add(-limit)
	ls.pools.replicas["sb"] = now.Add(-limit - time.Second)
	ls.agents["m1"] = &agentRecord{renewed: now.Add(-2 * time.Second), until: now.Add(-2 * time.Second).Add(n.ttl())}
	ls.mu.Unlock()
	n.expireClaims(ctx, ls, now)
	if cl, _ := n.fsm.claim("sb"); cl.Stale || len(n.fsm.PoolView().Mirrors) != 1 {
		t.Fatalf("sb fell silent with m1's agent, as when its storage server dies, and its claim went stale: %+v", cl)
	}
	ls.mu.Lock()
	ls.agents["m1"].renewed = now
	ls.mu.Unlock()
	n.expireClaims(ctx, ls, now)
	st, _ := n.Status(ctx)
	claims := map[string]admin.ReplicatorClaim{}
	for _, r := range st.Replicators {
		claims[r.Side] = r
	}
	if sb := claims["sb"]; sb.State != ClaimStale || !sb.Since.Equal(now.Add(-limit-time.Second)) || !strings.Contains(sb.Problem, "sb has not reported since") {
		t.Fatalf("sb's claim after three silent intervals, with m1's agent renewing %+v", sb)
	}
	if sa := claims["sa"]; sa.State != ClaimOneSided || !strings.Contains(sa.Problem, "sb has not reported since") {
		t.Fatalf("sa's claim with its peer stale %+v", sa)
	}
	if p, _ := n.fsm.PoolView().PoolOf("b1"); len(st.Mirrors) != 0 || p.Mirror != "" {
		t.Fatalf("a stale claim makes a mirror: %+v, pool %+v", st.Mirrors, p)
	}
	if err := ac.ReportReplica(ctx, ReplicaReport{Side: "sb", Peer: "sa", Backends: []string{"m1"}}); err != nil {
		t.Fatal(err)
	}
	if len(n.fsm.PoolView().Mirrors) != 1 {
		t.Fatal("sb reported again, unchanged, and the mirror did not come back")
	}
	commitClaim(t, n, "sc", "sd", "gone")
	ls.since = now
	n.expireClaims(ctx, ls, now.Add(limit))
	if cl, ok := n.fsm.claim("sc"); !ok || cl.Stale {
		t.Fatalf("a claim went stale within three intervals of the leader taking over: %+v %v", cl, ok)
	}
	n.expireClaims(ctx, ls, now.Add(limit+time.Millisecond))
	if cl, ok := n.fsm.claim("sc"); ok {
		t.Fatalf("the claim of a silent replicator whose backends are not in the table stays: %+v", cl)
	}
	if _, ok := n.fsm.claim("sb"); !ok {
		t.Fatal("a claim whose backend is in the table went away")
	}
}

func TestDownBackendStaysInItsPool(t *testing.T) {
	_, n, ls := manualLeader(t, nil)
	ctx := t.Context()
	now := time.Now()
	renew := func(id, state string, at time.Time) {
		ls.mu.Lock()
		ls.agents[id] = &agentRecord{renewed: at, until: at.Add(n.ttl()), report: AgentReport{ID: id, Storage: StorageReport{State: state}}}
		ls.mu.Unlock()
	}
	sees := func(id string, at time.Time, others ...string) {
		n.recordSees(ctx, ls, id, StorageReport{State: StorageReportOK, Sees: others}, at, at)
	}
	same := func() bool { return n.fsm.PoolView().SamePool("b1", "b2") }
	renew("b1", StorageReportOK, now)
	renew("b2", StorageReportOK, now)
	sees("b1", now, "b2")
	sees("b2", now, "b1")
	if !same() {
		t.Fatal("b1 and b2 see each other but share no pool")
	}
	sees("b1", now.Add(20*time.Second))
	if !same() {
		t.Fatal("b2 left b1's pool when its check file aged while its agent was silent")
	}
	renew("b2", StorageReportStalled, now.Add(25*time.Second))
	sees("b1", now.Add(25*time.Second))
	if !same() {
		t.Fatal("b2 left b1's pool while its storage check was stalled")
	}
	renew("b2", StorageReportOK, now.Add(30*time.Second))
	sees("b1", now.Add(30*time.Second))
	if same() {
		t.Fatal("b2's agent renews with a passing storage check b1 cannot see, and b2 still shares b1's pool")
	}
	sees("b1", now.Add(35*time.Second), "b2")
	if !same() {
		t.Fatal("b1 sees b2's file again and they share no pool")
	}
}

func TestSyncsWaitForTheNewAgent(t *testing.T) {
	n, ls, fs := syncSetup(t, 0)
	ctx := t.Context()
	recs := map[string]*agentRecord{}
	for _, id := range []string{"b1", "b3"} {
		mustCommit(t, n, opBackendLease, backendCmd{ID: id, Value: LeaseValid, At: time.Now()})
		recs[id] = &agentRecord{renewed: time.Now().Add(time.Hour), until: time.Now().Add(time.Hour).Add(n.ttl())}
		ls.mu.Lock()
		ls.agents[id] = recs[id]
		ls.mu.Unlock()
	}
	ackOn := func(id string, idx uint64) {
		ls.mu.Lock()
		recs[id].index = idx
		ls.mu.Unlock()
	}
	ack := func(idx uint64) { ackOn("b3", idx) }
	const alice = "alice@example.com"
	if _, err := n.Assign(ctx, alice, "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "b3"}); err != nil {
		t.Fatal(err)
	}
	n.runMoves(ctx, ls, time.Now())
	m := waitStep(t, n, alice, StepCopy)
	if d := m.Deadline.Sub(m.StepStart); d != 20*time.Minute {
		t.Fatalf("the copy's deadline is %v after its start, want moves.deadline.copy", d)
	}
	time.Sleep(200 * time.Millisecond)
	if got := fs.got(); len(got) != 0 {
		t.Fatalf("the copy ran before b3's agent knew of it: %v", got)
	}
	ack(m.Index)
	driveMove(t, n, ls, alice, StepStop)
	m = moveOf(t, n, alice)
	ackOn("b1", m.Index)
	driveMove(t, n, ls, alice, StepSync)
	m = moveOf(t, n, alice)
	time.Sleep(200 * time.Millisecond)
	if got := fs.got(); len(got) != 1 {
		t.Fatalf("the final sync ran before b3's agent knew of it: %v", got)
	}
	ack(m.Index)
	time.Sleep(200 * time.Millisecond)
	if got := fs.got(); len(got) != 1 {
		t.Fatalf("the final sync ran before b1's agent, the old backend's, knew of it: %v", got)
	}
	ackOn("b1", m.Index)
	waitUntil(t, 5*time.Second, "the final sync", func() bool { return len(fs.got()) == 2 })
	ack(1 << 62)
	driveMove(t, n, ls, alice, "")
	if got := fs.got(); !slices.Equal(got, []string{"b1>b3 alice@example.com active", "b1>b3 alice@example.com moving"}) {
		t.Fatalf("syncs %v", got)
	}
	if a, _ := n.fsm.Get(alice); a.Backend != "b3" || a.State != StateActive {
		t.Fatalf("alice %+v", a)
	}
}

func TestNewLeaderResumesTheFinalSync(t *testing.T) {
	n, ls, fs := syncSetup(t, 0)
	ctx := t.Context()
	const alice = "alice@example.com"
	if _, err := n.Assign(ctx, alice, "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "b3"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, op := range []string{opMoveCopy, opMoveStart, opMoveKick, opMoveSync} {
		if _, err := n.commitM(ctx, op, alice, moveCmd{At: now, Deadline: now.Add(time.Minute)}); err != nil {
			t.Fatalf("%s: %v", op, err)
		}
	}
	driveMove(t, n, ls, alice, "")
	if got := fs.got(); !slices.Equal(got, []string{"b1>b3 alice@example.com moving"}) {
		t.Fatalf("syncs %v, want the final sync alone", got)
	}
	if a, _ := n.fsm.Get(alice); a.Backend != "b3" || a.State != StateActive {
		t.Fatalf("alice %+v", a)
	}
}

func TestEachBackendIsAPoolUntilAnAgentReports(t *testing.T) {
	l := newTableLog(t)
	if v := l.f.PoolView(); !slices.Equal(poolNames(v), []string{"b1=b1", "b2=b2"}) || len(v.Unpooled) != 0 {
		t.Fatalf("before any agent reports: pools %v, unpooled %v", poolNames(v), v.Unpooled)
	}
	l.ok(t, command{Op: opPoolSees, P: &poolCmd{ID: "b2", At: t0}})
	l.ok(t, bc(opBackendConf, "b3", func(b *backendCmd) { b.Source, b.Present, b.Address, b.Weight = SourceConfig, true, "192.0.2.13", 1 }))
	if v := l.f.PoolView(); !slices.Equal(poolNames(v), []string{"b2=b2"}) || !slices.Equal(v.Unpooled, []string{"b1", "b3"}) {
		t.Fatalf("once b2's agent reported: pools %v, unpooled %v", poolNames(v), v.Unpooled)
	}
	l.ok(t, bc(opBackendConf, "b2", func(b *backendCmd) { b.Source = SourceConfig }))
	if _, ok := l.f.Backend("b2"); ok {
		t.Fatal("b2 is still in the table")
	}
	if v := l.f.PoolView(); len(v.Pools) != 0 || !slices.Equal(v.Unpooled, []string{"b1", "b3"}) {
		t.Fatalf("after the only reporting backend left: pools %v, unpooled %v", poolNames(v), v.Unpooled)
	}
	snap, err := l.f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &bufSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	f := NewFSM()
	if err := f.Restore(io.NopCloser(&sink.Buffer)); err != nil {
		t.Fatal(err)
	}
	if v := f.PoolView(); len(v.Pools) != 0 || !slices.Equal(v.Unpooled, []string{"b1", "b3"}) {
		t.Fatalf("restored: pools %v, unpooled %v", poolNames(v), v.Unpooled)
	}
}

func TestFailoverTakesADrainingPoolMate(t *testing.T) {
	n, ls, _, users := failoverSetup(t)
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b2", Value: AdminDraining})
	confirmerAnswered(t, n, ls, "b1")
	n.evalFailover(t.Context(), ls, time.Now())
	for _, u := range users {
		if m := moveOf(t, n, u); m.To != "b2" || m.Reason != ReasonFailover {
			t.Errorf("%s fails over %+v, want b2, its pool's draining backend", u, m)
		}
	}
	if got := testutil.ToFloat64(n.m.pm.failoverMoves.WithLabelValues(targetPool)); got != float64(len(users)) {
		t.Fatalf("failover moves to the pool %v", got)
	}
}

func TestConfirmDeadMovesAStalledPoolToItsMirror(t *testing.T) {
	n, ls, conf, users := failoverSetup(t, []string{"b1"}, []string{"b2"}, []string{"m1"})
	ctx := t.Context()
	commitClaim(t, n, "sp", "sm", "b1")
	commitClaim(t, n, "sm", "sp", "m1")
	now := time.Now()
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthUp, At: now})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseValid, At: now})
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b1", Value: StorageFailing, At: now})
	rec := &agentRecord{renewed: now.Add(time.Hour), until: now.Add(time.Hour).Add(n.ttl())}
	ls.mu.Lock()
	ls.agents["b1"] = rec
	ls.mu.Unlock()
	if _, err := n.Assign(ctx, "eve@example.com", "b2"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.queueMoves(ctx, []MoveRequest{{User: "eve@example.com", To: "m1", Reason: ReasonAdmin}}, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	n.evalFailover(ctx, ls, now)
	if conf.count() != 0 || len(n.fsm.Moves()) != 1 {
		t.Fatalf("confirmer calls %d and moves %+v while b1's pool stalls and nobody confirmed it", conf.count(), n.fsm.Moves())
	}
	if _, err := n.BackendOp(ctx, "confirm-dead", "b2", admin.BackendRequest{}); err == nil {
		t.Fatal("confirm-dead took b2, which is up and whose pool does not stall")
	}
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b2", Value: LeaseValid, At: now})
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b2", Value: StorageFailing, At: now})
	if _, err := n.BackendOp(ctx, "confirm-dead", "b2", admin.BackendRequest{}); err == nil {
		t.Fatal("confirm-dead took b2, which is up and whose pool stalls but has no mirror")
	}
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b2", Value: StorageOK, At: now})
	if _, err := n.BackendOp(ctx, "confirm-dead", "b1", admin.BackendRequest{}); err != nil {
		t.Fatalf("confirm-dead on b1, up with its mirrored pool stalled: %v", err)
	}
	n.evalFailover(ctx, ls, time.Now())
	for _, u := range users {
		if m := moveOf(t, n, u); m.To != "m1" || m.Reason != ReasonFailover {
			t.Errorf("%s after confirm-dead: %+v, want a failover to the mirror m1", u, m)
		}
	}
	n.runMoves(ctx, ls, time.Now())
	for _, u := range users {
		if s := moveOf(t, n, u).Step; s != StepStop {
			t.Errorf("%s's failover is at %q during the stall, want stop", u, s)
		}
	}
	if m := moveOf(t, n, "eve@example.com"); m.Step == StepQueued && m.Tries == 0 {
		t.Fatalf("eve's move from b2 to m1, whose pools do not stall, did not start during b1's stall: %+v", m)
	}
	ls.mu.Lock()
	rec.index = 1 << 62
	ls.mu.Unlock()
	waitUntil(t, 10*time.Second, "the users on m1", func() bool {
		n.runMoves(ctx, ls, time.Now())
		for _, u := range users {
			if a, _ := n.fsm.Get(u); a.Backend != "m1" || a.State != StateActive {
				return false
			}
		}
		return true
	})
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b1", Value: StorageOK, At: time.Now()})
	if r, _ := n.fsm.Backend("b1"); r.Dead {
		t.Fatal("b1 stays confirmed dead after its storage check passes again")
	}
}

func TestReturningBackendKeepsItsPool(t *testing.T) {
	_, n, ls := manualLeader(t, nil)
	ctx := t.Context()
	now := time.Now()
	report := func(id string, at time.Time, age time.Duration, others ...string) {
		ls.mu.Lock()
		ls.agents[id] = &agentRecord{renewed: at, until: at.Add(n.ttl()), report: AgentReport{ID: id, Storage: StorageReport{State: StorageReportOK, Sees: others, SeesAge: age}}}
		ls.mu.Unlock()
		n.recordSees(ctx, ls, id, ls.agents[id].report.Storage, at.Add(-age), at)
	}
	same := func() bool { return n.fsm.PoolView().SamePool("b1", "b2") }
	report("b1", now, 0, "b2")
	report("b2", now, 0, "b1")
	report("b1", now.Add(20*time.Second), 0)
	report("b2", now.Add(60*time.Second), 45*time.Second, "b1")
	report("b1", now.Add(60*time.Second), time.Second)
	if !same() {
		t.Fatal("b2's agent renewed with a listing from before it went away, and b2 left b1's pool")
	}
	report("b2", now.Add(61*time.Second), 0, "b1")
	report("b1", now.Add(62*time.Second), 3*time.Second)
	if !same() {
		t.Fatal("b2 came back and b1's listing from before b2's new check file left it out of the pool")
	}
	report("b1", now.Add(66*time.Second), 0, "b2")
	if !same() {
		t.Fatal("b1 sees b2 again and they share no pool")
	}
	report("b1", now.Add(90*time.Second), 0)
	report("b2", now.Add(95*time.Second), 0)
	report("b1", now.Add(96*time.Second), 0)
	if same() {
		t.Fatal("b1 listed after b2's passing check and does not see b2, but b2 stays in b1's pool")
	}
}

func TestDeadBackendsStorageStateHoldsNothing(t *testing.T) {
	n, ls, conf, users := failoverSetup(t, []string{"b1"}, []string{"b2"}, []string{"m1"})
	commitClaim(t, n, "sp", "sm", "b1")
	commitClaim(t, n, "sm", "sp", "m1")
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b1", Value: StorageFailing, At: time.Now().Add(-2 * time.Hour)})
	if n.StorageStalled() {
		t.Fatal("b1's lease expired, and its last storage state counts as a stall")
	}
	confirmerAnswered(t, n, ls, "b1")
	n.evalFailover(t.Context(), ls, time.Now())
	if conf.count() != 1 {
		t.Fatalf("confirmer calls %d for b1, dead with its last storage check failing", conf.count())
	}
	n.runMoves(t.Context(), ls, time.Now())
	for _, u := range users {
		if m := moveOf(t, n, u); m.To != "m1" || m.Step != StepStop {
			t.Errorf("%s: %+v, want a running failover to the mirror m1", u, m)
		}
	}
}

func TestReportDuringExpiryKeepsTheClaim(t *testing.T) {
	c, n, ls := manualLeader(t, func(o *Options) { o.Backends = poolBackends })
	layout(t, n, []string{"b1"}, []string{"b2"}, []string{"m1"})
	ac := c.agentClient(t)
	ctx := t.Context()
	rep := ReplicaReport{Side: "sb", Peer: "sa", Backends: []string{"m1"}}
	for _, r := range []ReplicaReport{{Side: "sa", Peer: "sb", Backends: []string{"b1"}}, rep} {
		if err := ac.ReportReplica(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	ls.mu.Lock()
	ls.pools.replicas["sb"] = now.Add(-time.Minute)
	ls.agents["m1"] = &agentRecord{renewed: now, until: now.Add(n.ttl())}
	ls.mu.Unlock()
	done := make(chan error, 1)
	ls.pools.beforeStale = func(string) {
		go func() { done <- ac.ReportReplica(ctx, rep) }()
		time.Sleep(300 * time.Millisecond)
	}
	n.expireClaims(ctx, ls, now)
	ls.pools.beforeStale = nil
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if cl, _ := n.fsm.claim("sb"); cl.Stale || len(n.fsm.PoolView().Mirrors) != 1 {
		t.Fatalf("sb reported while its claim expired, and the claim is %+v", cl)
	}
}

func TestRemovedBackendLeavesItsPool(t *testing.T) {
	_, n, ls := manualLeader(t, nil)
	ctx := t.Context()
	now := time.Now()
	n.recordSees(ctx, ls, "b1", StorageReport{State: StorageReportOK, Sees: []string{"b2"}}, now, now)
	n.recordSees(ctx, ls, "b2", StorageReport{State: StorageReportOK, Sees: []string{"b1"}}, now, now)
	if !n.fsm.PoolView().SamePool("b1", "b2") {
		t.Fatal("b1 and b2 see each other but share no pool")
	}
	if _, err := n.BackendOp(ctx, "remove", "b2", admin.BackendRequest{}); err != nil {
		t.Fatal(err)
	}
	if r, _ := n.fsm.Backend("b2"); r.Admin != AdminRemoved {
		t.Fatalf("b2 after backend remove: %+v", r)
	}
	n.recordSees(ctx, ls, "b1", StorageReport{State: StorageReportOK}, now.Add(20*time.Second), now.Add(20*time.Second))
	if p, _ := n.fsm.PoolView().PoolOf("b1"); !slices.Equal(p.Backends, []string{"b1"}) {
		t.Fatalf("b1's pool %+v once b1 no longer sees the removed b2", p)
	}
}

func TestCopyThatCannotStartGoesBackToTheQueue(t *testing.T) {
	for _, tc := range []struct {
		name  string
		block func(t *testing.T, n *Node)
	}{
		{"stall", func(t *testing.T, n *Node) {
			mustCommit(t, n, opBackendLease, backendCmd{ID: "b2", Value: LeaseValid, At: time.Now()})
			mustCommit(t, n, opBackendStorage, backendCmd{ID: "b2", Value: StorageFailing, At: time.Now()})
		}},
		{"maintenance", func(t *testing.T, n *Node) {
			mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b3", Value: AdminMaintenance})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, ls, fs := syncSetup(t, 0, "hold")
			fs.hold = make(chan struct{})
			ctx := t.Context()
			const alice = "alice@example.com"
			if _, err := n.Assign(ctx, alice, "b1"); err != nil {
				t.Fatal(err)
			}
			if _, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "b3"}); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			n.runMoves(ctx, ls, start)
			waitStep(t, n, alice, StepCopy)
			waitUntil(t, 5*time.Second, "the copy", func() bool { return len(fs.got()) == 1 })
			tc.block(t, n)
			close(fs.hold)
			driveMove(t, n, ls, alice, StepQueued)
			m := moveOf(t, n, alice)
			if m.Tries != 1 || m.NotBefore.Before(start.Add(4*time.Minute)) {
				t.Fatalf("alice's move after a copy that could not start step 1 %+v", m)
			}
			if a, _ := n.fsm.Get(alice); a.Backend != "b1" || a.State != StateActive {
				t.Fatalf("alice %+v", a)
			}
		})
	}
}

func TestFailoverMovesStartFirst(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Confirmer = &fakeConfirmer{dead: true}
		o.Backends = poolBackends
		o.Moves = config.Moves{MaxParallel: 1}
	})
	layout(t, n, []string{"b1", "b2", "m1"})
	ctx := t.Context()
	users := []string{"alice@example.com", "bob@example.com"}
	for _, u := range users {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := n.Assign(ctx, "eve@example.com", "b2"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.queueMoves(ctx, []MoveRequest{{User: "eve@example.com", To: "m1", Reason: ReasonFlush}}, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	since := time.Now().Add(-time.Hour)
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: since})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: since})
	confirmerAnswered(t, n, ls, "b1")
	n.evalFailover(ctx, ls, time.Now())
	n.runMoves(ctx, ls, time.Now())
	var started []string
	for _, m := range n.fsm.Moves() {
		if m.Running() {
			started = append(started, m.User+" "+m.Reason)
		}
	}
	if len(started) != 1 || !slices.Contains(users, strings.Fields(started[0])[0]) {
		t.Fatalf("started %v with moves.max_parallel 1, want one failover before the older flush", started)
	}
}

// noAgentLeader is manualLeader for a cluster in which no fence agent has reported.
func noAgentLeader(t *testing.T, set func(*Options)) (*Node, *leaderState) {
	t.Helper()
	c := newTestCluster(t, 1)
	n := c.start(0, c.clusterConfig(0, c.peerList(1), 1), func(o *Options) {
		o.manual = true
		set(o)
	})
	waitUntil(t, 20*time.Second, "the lease, the backends and the leader state", func() bool {
		if ok, _ := n.LeaseValid(); !ok || n.ls.Load() == nil {
			return false
		}
		for _, b := range n.settings().Backends {
			if _, ok := n.fsm.Backend(b.ID); !ok {
				return false
			}
		}
		return true
	})
	for _, b := range n.settings().Backends {
		mustCommit(t, n, opBackendHealth, backendCmd{ID: b.ID, Value: HealthUp, At: time.Now()})
	}
	ls := n.ls.Load()
	ls.since = time.Now().Add(-time.Hour)
	return n, ls
}

func TestMovesCopyNothingUntilAnAgentReports(t *testing.T) {
	fs := &fakeSyncer{}
	adm := &fakeAdmin{}
	n, ls := noAgentLeader(t, func(o *Options) {
		o.Admin = adm
		o.Syncer = fs
		o.Backends = testBackends
	})
	fs.n = n
	ctx := t.Context()
	const alice = "alice@example.com"
	if _, err := n.Assign(ctx, alice, "b1"); err != nil {
		t.Fatal(err)
	}
	if n.fsm.PoolView().SamePool("b1", "b2") {
		t.Fatal("b1 and b2 share a pool before any agent reported")
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "b2"}); err != nil {
		t.Fatal(err)
	}
	var steps []string
	waitUntil(t, 10*time.Second, "alice's move to run its course", func() bool {
		n.runMoves(ctx, ls, time.Now())
		m, ok := n.fsm.Move(alice)
		if ok && (len(steps) == 0 || steps[len(steps)-1] != m.Step) {
			steps = append(steps, m.Step)
		}
		return !ok
	})
	if got := fs.got(); len(got) != 0 || slices.Contains(steps, StepCopy) || slices.Contains(steps, StepSync) {
		t.Fatalf("a move with no fence agent reported: steps %v, syncs %v; want kick and reassign", steps, got)
	}
	if a, _ := n.fsm.Get(alice); a.Backend != "b2" || a.State != StateActive || !slices.Equal(adm.kicked(), []string{"b1:" + alice}) {
		t.Fatalf("alice %+v, kicked %v", a, adm.kicked())
	}
	reportSees(t, n, "b1")
	reportSees(t, n, "b2")
	listeners(t, n, []string{"b1"}, []string{"b2"})
	if _, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "b1"}); err != nil {
		t.Fatal(err)
	}
	driveMove(t, n, ls, alice, "")
	if got := fs.got(); !slices.Equal(got, []string{"b2>b1 alice@example.com active", "b2>b1 alice@example.com moving"}) {
		t.Fatalf("syncs %v once the agents report b1 and b2 in two pools", got)
	}
}

func TestFailedCopyDecidesAgainOnRetry(t *testing.T) {
	n, ls, fs := syncSetup(t, 0, "fail")
	ctx := t.Context()
	const alice = "alice@example.com"
	if _, err := n.Assign(ctx, alice, "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "b3"}); err != nil {
		t.Fatal(err)
	}
	n.runMoves(ctx, ls, time.Now())
	if m := waitStep(t, n, alice, StepQueued); m.Tries != 1 {
		t.Fatalf("alice's move after the failed copy %+v", m)
	}
	layout(t, n, []string{"b1", "b2", "b3"})
	n.runMoves(ctx, ls, time.Now().Add(time.Hour))
	if m := moveOf(t, n, alice); m.Step != StepStop {
		t.Fatalf("the retry, with b1 and b3 now in one pool, is at %q, want step 1 without a copy", m.Step)
	}
	driveMove(t, n, ls, alice, "")
	if got := fs.got(); len(got) != 1 {
		t.Fatalf("syncs %v, want only the failed copy", got)
	}
	if a, _ := n.fsm.Get(alice); a.Backend != "b3" || a.State != StateActive {
		t.Fatalf("alice %+v", a)
	}
}

func TestCopiesAndOtherMovesTakeSlotsApart(t *testing.T) {
	fs := &fakeSyncer{script: []string{"hold"}, hold: make(chan struct{})}
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.Syncer = fs
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"},
			{ID: "b4", Address: "192.0.2.14"}}
		o.Moves = config.Moves{MaxParallel: 2, Deadline: config.MoveDeadlines{Copy: 20 * time.Minute}}
	})
	fs.n = n
	layout(t, n, []string{"b1", "b2", "b4"}, []string{"b3"})
	listeners(t, n, []string{"b1", "b2", "b4"}, []string{"b3"})
	ctx := t.Context()
	const alice, bob, erin, dave = "alice@example.com", "bob@example.com", "erin@example.com", "dave@example.com"
	for _, u := range []string{alice, dave} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []string{bob, erin} {
		if _, err := n.Assign(ctx, u, "b4"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "b3"}); err != nil {
		t.Fatal(err)
	}
	n.runMoves(ctx, ls, time.Now())
	waitUntil(t, 5*time.Second, "alice's copy", func() bool { return len(fs.got()) == 1 })
	if _, err := n.leaderMove(ctx, MoveRequest{User: dave, To: "b2"}); err != nil {
		t.Fatal(err)
	}
	longDead(t, n, "b4")
	if _, err := n.queueMoves(ctx, []MoveRequest{{User: bob, To: "b1", Reason: ReasonFailover},
		{User: erin, To: "b1", Reason: ReasonFailover}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	steps := func() string {
		out := make([]string, 0, 4)
		for _, u := range []string{alice, bob, erin, dave} {
			s := "none"
			if m, ok := n.fsm.Move(u); ok {
				s = m.Step
			}
			out = append(out, s)
		}
		return strings.Join(out, " ")
	}
	n.runMoves(ctx, ls, time.Now())
	if got := steps(); got != "copy stop stop queued" {
		t.Fatalf("steps of alice, bob, erin and dave %q with moves.max_parallel 2, want both failovers running beside alice's copy", got)
	}
	close(fs.hold)
	waitUntil(t, 5*time.Second, "alice's copy done", func() bool { return n.copied(ls, moveOf(t, n, alice)) })
	n.runMoves(ctx, ls, time.Now())
	if got := strings.Fields(steps()); got[0] != StepCopy || got[3] != StepQueued || !slices.Contains([]string{StepStop, StepActivate}, got[1]) ||
		!slices.Contains([]string{StepStop, StepActivate}, got[2]) {
		t.Fatalf("steps %q while the failovers hold both slots of the other moves, want alice still at her copy", got)
	}
	waitUntil(t, 10*time.Second, "the failovers", func() bool {
		n.runMoves(ctx, ls, time.Now())
		_, b := n.fsm.Move(bob)
		_, e := n.fsm.Move(erin)
		return !b && !e
	})
	n.runMoves(ctx, ls, time.Now())
	if got := strings.Fields(steps()); slices.Contains([]string{StepCopy, StepQueued}, got[0]) || got[3] == StepQueued {
		t.Fatalf("steps %q once the failovers ended, want alice and dave past the queue and the copy", got)
	}
}

func TestQueuedFailoversEndWithTheConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stall   bool
		recover func(t *testing.T, n *Node)
	}{
		{"backend up again", false, func(t *testing.T, n *Node) {
			mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthUp, At: time.Now()})
		}},
		{"stall over", true, func(t *testing.T, n *Node) {
			mustCommit(t, n, opBackendStorage, backendCmd{ID: "b1", Value: StorageOK, At: time.Now()})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var n *Node
			var ls *leaderState
			var users []string
			if tc.stall {
				n, ls, _, users = failoverSetup(t, []string{"b1"}, []string{"b2"}, []string{"m1"})
				commitClaim(t, n, "sp", "sm", "b1")
				commitClaim(t, n, "sm", "sp", "m1")
				now := time.Now()
				mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthUp, At: now})
				mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseValid, At: now})
				mustCommit(t, n, opBackendStorage, backendCmd{ID: "b1", Value: StorageFailing, At: now})
				ls.mu.Lock()
				ls.agents["b1"] = &agentRecord{renewed: now.Add(time.Hour), until: now.Add(time.Hour).Add(n.ttl())}
				ls.mu.Unlock()
				if _, err := n.BackendOp(t.Context(), "confirm-dead", "b1", admin.BackendRequest{}); err != nil {
					t.Fatal(err)
				}
			} else {
				n, ls, _, users = failoverSetup(t)
				confirmerAnswered(t, n, ls, "b1")
			}
			st := *n.settings()
			st.Moves.MaxParallel = 1
			n.set.Store(&st)
			n.evalFailover(t.Context(), ls, time.Now())
			n.runMoves(t.Context(), ls, time.Now())
			if ms := n.fsm.Moves(); len(ms) != len(users) {
				t.Fatalf("moves %+v, want a failover for each of %d users", ms, len(users))
			}
			tc.recover(t, n)
			if r, _ := n.fsm.Backend("b1"); r.Dead {
				t.Fatal("b1 is still confirmed dead")
			}
			n.runMoves(t.Context(), ls, time.Now())
			ms := n.fsm.Moves()
			if len(ms) != 1 || !ms[0].Running() {
				t.Fatalf("moves %+v once b1 is no longer confirmed dead, want only the failover that was running", ms)
			}
			for _, u := range users {
				if a, _ := n.fsm.Get(u); u != ms[0].User && (a.Backend != "b1" || a.State != StateActive) {
					t.Errorf("%s %+v, want it left on b1", u, a)
				}
			}
			if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveCancelled)); got != float64(len(users)-1) {
				t.Fatalf("canceled moves %v", got)
			}
		})
	}
}

func TestRemovedBackendIsInNoPool(t *testing.T) {
	rows := rowsOf("b1", "b2", "m1")
	rows["b2"].Admin = AdminRemoved
	tab := newPoolTable()
	tab.Sees["b1"] = &seesRecord{Sees: []string{"b2"}}
	tab.Sees["b2"] = &seesRecord{Sees: []string{"b1"}}
	tab.Sees["m1"] = &seesRecord{}
	tab.Claims["sa"] = claimOf("sa", "sb", "b1")
	tab.Claims["sb"] = claimOf("sb", "sa", "m1")
	v := computePools(rows, tab)
	if !slices.Equal(poolNames(v), []string{"b1=b1", "m1=m1"}) || len(v.Unpooled) != 0 || len(v.Mirrors) != 1 {
		t.Fatalf("with b2 removed: pools %v, unpooled %v, mirrors %+v", poolNames(v), v.Unpooled, v.Mirrors)
	}
	tab.Claims["sa"] = claimOf("sa", "sb", "b1", "b2")
	v = computePools(rows, tab)
	if len(v.Mirrors) != 0 || v.Claims[0].State != ClaimConflicting || v.Claims[0].Problem != "backend b2 of replicator sa is removed" {
		t.Fatalf("a claim that names the removed b2: mirrors %+v, claims %+v", v.Mirrors, v.Claims)
	}
}

func TestRenewBuildsTheReportForEachPeer(t *testing.T) {
	c, _, ls := manualLeader(t, nil)
	ac := c.agentClient(t)
	gone, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ac.leader = gone.Addr().String()
	if err := gone.Close(); err != nil {
		t.Fatal(err)
	}
	built := 0
	if _, _, _, err := ac.Renew(t.Context(), func() AgentReport {
		built++
		return AgentReport{ID: "b1", Dovecot: strconv.Itoa(built)}
	}); err != nil {
		t.Fatal(err)
	}
	ls.mu.Lock()
	rec := ls.agents["b1"]
	ls.mu.Unlock()
	if built != 2 || rec == nil || rec.report.Dovecot != "2" {
		t.Fatalf("built the report %d times, the leader has %+v; want it built again for the second peer", built, rec)
	}
}

func TestStallPausesOnlyTheMovesOfItsPools(t *testing.T) {
	five := []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"},
		{ID: "b4", Address: "192.0.2.14"}, {ID: "b5", Address: "192.0.2.15"}}
	for _, tc := range []struct {
		name    string
		failing []string
		moves   [][3]string
		start   []string
	}{
		{"one pool", []string{"b4"},
			[][3]string{{"alice@example.com", "b1", "b2"}, {"bob@example.com", "b1", "b5"}, {"carol@example.com", "b1", "b3"}, {"dave@example.com", "b3", "b1"}},
			[]string{"alice@example.com", "bob@example.com"}},
		{"every pool", []string{"b2", "b4", "b5"},
			[][3]string{{"alice@example.com", "b1", "b3"}, {"bob@example.com", "b3", "b1"}, {"carol@example.com", "b5", "b1"}},
			nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := &fakeSyncer{script: []string{"hold", "hold", "hold"}, hold: make(chan struct{})}
			t.Cleanup(func() { close(fs.hold) })
			_, n, ls := manualLeader(t, func(o *Options) {
				o.Admin = &fakeAdmin{}
				o.Syncer = fs
				o.Backends = five
			})
			fs.n = n
			layout(t, n, []string{"b1", "b2"}, []string{"b3", "b4"}, []string{"b5"})
			ctx := t.Context()
			var reqs []MoveRequest
			for _, mv := range tc.moves {
				if _, err := n.Assign(ctx, mv[0], mv[1]); err != nil {
					t.Fatal(err)
				}
				reqs = append(reqs, MoveRequest{User: mv[0], To: mv[2], Reason: ReasonFlush})
			}
			if q, err := n.queueMoves(ctx, reqs, time.Now()); err != nil || q != len(reqs) {
				t.Fatalf("queued %d %v", q, err)
			}
			now := time.Now()
			for _, id := range tc.failing {
				mustCommit(t, n, opBackendLease, backendCmd{ID: id, Value: LeaseValid, At: now})
				mustCommit(t, n, opBackendStorage, backendCmd{ID: id, Value: StorageFailing, At: now})
			}
			n.runMoves(ctx, ls, time.Now())
			var started []string
			for _, m := range n.fsm.Moves() {
				if m.Running() {
					started = append(started, m.User)
				}
			}
			if !slices.Equal(started, tc.start) {
				t.Fatalf("started %v with %v failing their storage checks, want %v", started, tc.failing, tc.start)
			}
		})
	}
}

func TestDoneCopyGoesBackAtItsDeadline(t *testing.T) {
	adm := &fakeAdmin{}
	fs := &fakeSyncer{}
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Admin = adm
		o.Syncer = fs
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"}}
		o.Moves = config.Moves{MaxParallel: 1, Deadline: config.MoveDeadlines{Kick: 2 * time.Hour, Copy: 20 * time.Minute}}
	})
	fs.n = n
	layout(t, n, []string{"b1", "b2"}, []string{"b3"})
	listeners(t, n, []string{"b1", "b2"}, []string{"b3"})
	ctx := t.Context()
	const alice, bob = "alice@example.com", "bob@example.com"
	if _, err := n.Assign(ctx, alice, "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Assign(ctx, bob, "b2"); err != nil {
		t.Fatal(err)
	}
	adm.setLeft(bob, 1)
	if _, err := n.leaderMove(ctx, MoveRequest{User: bob, To: "b1"}); err != nil {
		t.Fatal(err)
	}
	driveMove(t, n, ls, bob, StepKick)
	if _, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "b3"}); err != nil {
		t.Fatal(err)
	}
	n.runMoves(ctx, ls, time.Now())
	waitUntil(t, 5*time.Second, "alice's copy done", func() bool { return n.copied(ls, moveOf(t, n, alice)) })
	m := moveOf(t, n, alice)
	n.runMoves(ctx, ls, m.Deadline.Add(-time.Second))
	if s := moveOf(t, n, alice).Step; s != StepCopy {
		t.Fatalf("alice's done copy at %s before its deadline while bob's move holds the slot", s)
	}
	late := m.Deadline.Add(time.Second)
	n.runMoves(ctx, ls, late)
	got := moveOf(t, n, alice)
	if got.Step != StepQueued || got.Tries != 1 || got.NotBefore.Before(late.Add(4*time.Minute)) {
		t.Fatalf("alice's done copy past moves.deadline.copy %+v, want it back in the queue", got)
	}
	if a, _ := n.fsm.Get(alice); a.Backend != "b1" || a.State != StateActive {
		t.Fatalf("alice %+v", a)
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveRolledBack)); got != 1 {
		t.Fatalf("rolled back moves %v", got)
	}
}

func TestMoveFromADeadBackendFailsOverInstead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pools  [][]string
		mirror bool
		to     string
	}{
		{"pool-mate", [][]string{{"b1", "b2"}, {"b3"}}, false, "b2"},
		{"mirror", [][]string{{"b1"}, {"b2"}, {"b3"}}, true, "b2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := &fakeSyncer{script: []string{"hold"}, hold: make(chan struct{})}
			t.Cleanup(func() { close(fs.hold) })
			c, n, ls := manualLeader(t, func(o *Options) {
				o.Admin = &fakeAdmin{}
				o.Syncer = fs
				o.Confirmer = &fakeConfirmer{dead: true}
				o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"}}
			})
			fs.n = n
			layout(t, n, tc.pools...)
			listeners(t, n, tc.pools...)
			if tc.mirror {
				commitClaim(t, n, "sp", "sm", "b1")
				commitClaim(t, n, "sm", "sp", "b2")
			}
			ctx := t.Context()
			const alice, carol = "alice@example.com", "carol@example.com"
			for _, u := range []string{alice, carol} {
				if _, err := n.Assign(ctx, u, "b1"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := n.leaderMove(ctx, MoveRequest{User: carol, To: "b3", Reason: ReasonWant}); err != nil {
				t.Fatal(err)
			}
			n.runMoves(ctx, ls, time.Now())
			waitStep(t, n, carol, StepCopy)
			waitUntil(t, 5*time.Second, "carol's copy", func() bool { return len(fs.got()) == 1 })
			if _, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "b3"}); err != nil {
				t.Fatal(err)
			}
			since := time.Now().Add(-time.Hour)
			mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: since})
			mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: since})
			tick := func() {
				n.cancelDeadCopies(ctx, ls, time.Now())
				n.evalFailover(ctx, ls, time.Now())
			}
			confirmerAnswered(t, n, ls, "b1")
			tick()
			if r, _ := n.fsm.Backend("b1"); !r.Dead {
				t.Fatal("b1 is not confirmed dead")
			}
			tick()
			for _, u := range []string{alice, carol} {
				if m := moveOf(t, n, u); m.Reason != ReasonFailover || m.To != tc.to {
					t.Errorf("%s's move %+v once b1 is confirmed dead, want a failover to %s", u, m, tc.to)
				}
			}
			waitUntil(t, 5*time.Second, "carol's copy from the dead b1 stopped", func() bool { return fs.stops() == 1 })
			if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveCancelled)); got != 2 {
				t.Fatalf("canceled moves %v", got)
			}
			if got := strings.Count(c.logs[0].String(), "move between pools canceled: its copy needs the old backend, which is confirmed dead; failover takes the user when the pool or its mirror has a backend for it"); got != 2 {
				t.Fatalf("%d cancel lines in the log, want 2", got)
			}
			for _, u := range []string{alice, carol} {
				driveMove(t, n, ls, u, "")
				if a, _ := n.fsm.Get(u); a.Backend != tc.to || a.State != StateActive {
					t.Errorf("%s %+v, want active on %s", u, a, tc.to)
				}
			}
			if got := fs.got(); len(got) != 1 {
				t.Fatalf("syncs %v, want only carol's stopped copy", got)
			}
		})
	}
}

func TestMovesWaitForAgentsThatHaveNotReported(t *testing.T) {
	fs := &fakeSyncer{}
	c, n, ls := manualLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.Syncer = fs
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b3", Address: "192.0.2.13"}}
	})
	fs.n = n
	layout(t, n, []string{"b1"}, []string{"b3"})
	listeners(t, n, []string{"b1"}, []string{"b3"})
	ctx := t.Context()
	if _, err := n.BackendOp(ctx, "add", "b2", admin.BackendRequest{Address: "192.0.2.12", Weight: 1}); err != nil {
		t.Fatal(err)
	}
	listeners(t, n, []string{"b2"})
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b2", Value: HealthUp, At: time.Now()})
	const alice, bob = "alice@example.com", "bob@example.com"
	if _, err := n.Assign(ctx, alice, "b2"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Assign(ctx, bob, "b1"); err != nil {
		t.Fatal(err)
	}
	if q, err := n.queueMoves(ctx, []MoveRequest{{User: alice, To: "b1", Reason: ReasonAdmin}, {User: bob, To: "b2", Reason: ReasonFlush}}, time.Now()); err != nil || q != 2 {
		t.Fatalf("queued %d %v", q, err)
	}
	n.runMoves(ctx, ls, time.Now())
	n.runMoves(ctx, ls, time.Now())
	for _, u := range []string{alice, bob} {
		if m := moveOf(t, n, u); m.Step != StepQueued {
			t.Errorf("%s's move at %s before b2's fence agent reported", u, m.Step)
		}
	}
	if got := fs.got(); len(got) != 0 {
		t.Fatalf("syncs %v before b2's fence agent reported", got)
	}
	log := c.logs[0].String()
	if got := strings.Count(log, "move waits in the queue until the fence agent of its old or new backend reports"); got != 2 || strings.Count(log, "waits_for=[b2]") != 2 {
		t.Fatalf("%d wait lines, want one for each move naming b2:\n%s", got, log)
	}
	var st admin.Status
	n.poolStatus(&st)
	if !slices.Equal(st.Waiting, []admin.AgentWait{{Backend: "b2", Moves: 2}}) {
		t.Fatalf("status waiting %+v", st.Waiting)
	}
	reportSees(t, n, "b2")
	n.runMoves(ctx, ls, time.Now())
	for _, u := range []string{alice, bob} {
		if m := moveOf(t, n, u); m.Step != StepCopy {
			t.Errorf("%s's move at %s once b2 is a pool of its own, want its copy", u, m.Step)
		}
	}
	st = admin.Status{}
	n.poolStatus(&st)
	if len(st.Waiting) != 0 {
		t.Fatalf("status waiting %+v once b2 reported", st.Waiting)
	}
}

func TestFailedCancelCountsNothing(t *testing.T) {
	_, n, ls := manualLeader(t, nil)
	ctx := t.Context()
	const alice = "alice@example.com"
	if _, err := n.Assign(ctx, alice, "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.queueMoves(ctx, []MoveRequest{{User: alice, To: "b2", Reason: ReasonFailover}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	r := n.r.Swap(nil)
	n.runMoves(ctx, ls, time.Now())
	n.r.Store(r)
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveCancelled)); got != 0 {
		t.Fatalf("canceled moves %v after a cancel whose commit failed", got)
	}
	n.runMoves(ctx, ls, time.Now())
	if _, ok := n.fsm.Move(alice); ok {
		t.Fatal("the failover of b1, which is not confirmed dead, is still queued")
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveCancelled)); got != 1 {
		t.Fatalf("canceled moves %v", got)
	}
}

func TestWantOnADeadBackendAsksForNoCopy(t *testing.T) {
	_, n, _ := manualLeader(t, func(o *Options) {
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"}}
	})
	layout(t, n, []string{"b1", "b2"}, []string{"b3"})
	listeners(t, n, []string{"b1", "b2"}, []string{"b3"})
	ctx := t.Context()
	const alice, bob = "alice@example.com", "bob@example.com"
	if _, err := n.Assign(ctx, alice, "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Assign(ctx, bob, "b2"); err != nil {
		t.Fatal(err)
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: time.Now()})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: time.Now()})
	mustCommit(t, n, opBackendDead, backendCmd{ID: "b1", Value: "manual"})
	if _, _, err := n.RouteWant(ctx, alice, route.Want{Backend: "b3"}); !errors.Is(err, errDown) {
		t.Fatalf("alice, on the dead b1 and pinned to b3 in another pool: %v, want b1's temp failure", err)
	}
	if m, ok := n.fsm.Move(alice); ok {
		t.Fatalf("alice has a move %+v that would copy from the dead b1", m)
	}
	if _, _, err := n.RouteWant(ctx, bob, route.Want{Backend: "b3"}); !errors.Is(err, route.ErrMoving) {
		t.Fatalf("bob, on b2 and pinned to b3: %v, want the move", err)
	}
	if m := moveOf(t, n, bob); m.To != "b3" || m.Reason != ReasonWant {
		t.Fatalf("bob's move %+v", m)
	}
}

func TestMovesMetricHelpNamesEveryResult(t *testing.T) {
	help := newMoveMetrics().moves.WithLabelValues(moveCancelled).Desc().String()
	for _, want := range []string{"by the copy step's deadline", "a queued failover's old backend was no longer confirmed dead",
		"a move between pools needed a copy from an old backend confirmed dead"} {
		if !strings.Contains(help, want) {
			t.Errorf("the help of dovproxy_moves_total does not say %q: %s", want, help)
		}
	}
	if strings.Contains(help, "fail over instead") {
		t.Errorf("the help of dovproxy_moves_total says the users of a canceled move fail over, which needs a backend for them: %s", help)
	}
}

func TestStallBeforeAnyReportPausesEveryMove(t *testing.T) {
	n, ls := noAgentLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"}}
	})
	ctx := t.Context()
	const bob = "bob@example.com"
	if _, err := n.Assign(ctx, bob, "b2"); err != nil {
		t.Fatal(err)
	}
	if q, err := n.queueMoves(ctx, []MoveRequest{{User: bob, To: "b3", Reason: ReasonDrain}}, time.Now()); err != nil || q != 1 {
		t.Fatalf("queued %d %v", q, err)
	}
	now := time.Now()
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseValid, At: now})
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b1", Value: StorageFailing, At: now})
	n.runMoves(ctx, ls, time.Now())
	if m := moveOf(t, n, bob); m.Step != StepQueued {
		t.Fatalf("bob's move from b2 to b3 at %s while b1 fails its storage check and no agent has reported a pool, want it queued", m.Step)
	}
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b1", Value: StorageOK, At: time.Now()})
	n.runMoves(ctx, ls, time.Now())
	if m := moveOf(t, n, bob); m.Step != StepStop {
		t.Fatalf("bob's move at %s once b1's check passes, want step 1", m.Step)
	}
}

func TestFailoverBeforeAnyReportTakesEveryBackend(t *testing.T) {
	n, ls := noAgentLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.Confirmer = &fakeConfirmer{dead: true}
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"}}
	})
	ctx := t.Context()
	users := append(usersPicking(2, "b2", "b3", "b2"), usersPicking(2, "b2", "b3", "b3")...)
	for _, u := range users {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	since := time.Now().Add(-time.Hour)
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: since})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: since})
	confirmerAnswered(t, n, ls, "b1")
	n.evalFailover(ctx, ls, time.Now())
	if r, _ := n.fsm.Backend("b1"); !r.Dead {
		t.Fatal("b1 is not confirmed dead")
	}
	if n.fsm.PoolView().SamePool("b1", "b2") {
		t.Fatal("b1 and b2 share a pool before any agent reported")
	}
	for _, u := range users {
		want, _ := Pick(u, []Candidate{{ID: "b2", Weight: 1}, {ID: "b3", Weight: 1}})
		m, ok := n.fsm.Move(u)
		if !ok || m.To != want || m.Reason != ReasonFailover {
			t.Errorf("%s: move %+v (queued %v) after b1 was confirmed dead with no fence agent reported, want a failover to %s", u, m, ok, want)
		}
	}
	if got := testutil.ToFloat64(n.m.pm.failoverMoves.WithLabelValues(targetPool)); got != float64(len(users)) {
		t.Fatalf("failover moves to the pool %v, want %d", got, len(users))
	}
}

func TestMovesOffABackendConfirmedDeadInThePassDoNotStart(t *testing.T) {
	fs := &fakeSyncer{script: []string{"ok", "hold", "hold"}, hold: make(chan struct{})}
	t.Cleanup(func() { close(fs.hold) })
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.Syncer = fs
		o.Confirmer = &fakeConfirmer{dead: true}
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"}}
	})
	fs.n = n
	layout(t, n, []string{"b1", "b2"}, []string{"b3"})
	listeners(t, n, []string{"b1", "b2"}, []string{"b3"})
	ctx := t.Context()
	const alice, carol, dave = "alice@example.com", "carol@example.com", "dave@example.com"
	for _, u := range []string{alice, carol, dave} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: carol, To: "b3"}); err != nil {
		t.Fatal(err)
	}
	n.runMoves(ctx, ls, time.Now())
	waitUntil(t, 5*time.Second, "carol's copy done", func() bool { return n.copied(ls, moveOf(t, n, carol)) })
	if _, err := n.leaderMove(ctx, MoveRequest{User: dave, To: "b3"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := n.commitM(ctx, opMoveCopy, dave, moveCmd{At: now, Deadline: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "b3"}); err != nil {
		t.Fatal(err)
	}
	since := time.Now().Add(-time.Hour)
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: since})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: since})
	pass := func() {
		now := time.Now()
		n.cancelDeadCopies(ctx, ls, now)
		n.evalFailover(ctx, ls, now)
		n.runMoves(ctx, ls, now)
	}
	confirmerAnswered(t, n, ls, "b1")
	pass()
	if r, _ := n.fsm.Backend("b1"); !r.Dead {
		t.Fatal("b1 is not confirmed dead")
	}
	for _, w := range []struct{ user, step string }{{alice, StepQueued}, {carol, StepCopy}, {dave, StepCopy}} {
		if m := moveOf(t, n, w.user); m.Step != w.step {
			t.Errorf("%s's move at %s after the pass that confirmed b1 dead, want %s", w.user, m.Step, w.step)
		}
	}
	ls.mu.Lock()
	working := ls.workers[dave]
	ls.mu.Unlock()
	if working {
		t.Error("dave's copy from b1 started again in the pass that confirmed b1 dead")
	}
	pass()
	for _, u := range []string{alice, carol, dave} {
		if m := moveOf(t, n, u); m.Reason != ReasonFailover || m.To != "b2" {
			t.Errorf("%s's move %+v a pass later, want a failover to b2", u, m)
		}
	}
	if got := fs.got(); len(got) != 1 {
		t.Fatalf("syncs %v, want only carol's copy from before b1 died", got)
	}
}

func TestNoMoveIsQueuedThatNeedsACopyFromADeadBackend(t *testing.T) {
	_, n, _ := manualLeader(t, func(o *Options) {
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"}}
	})
	layout(t, n, []string{"b1", "b2"}, []string{"b3"})
	ctx := t.Context()
	toB3, toB2 := usersPicking(2, "b2", "b3", "b3"), usersPicking(2, "b2", "b3", "b2")
	for _, u := range append(slices.Clone(toB3), toB2...) {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: time.Now()})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: time.Now()})
	mustCommit(t, n, opBackendDead, backendCmd{ID: "b1", Value: "manual"})
	const why = "the move needs a copy from backend b1, which is confirmed dead"
	if _, err := n.leaderMove(ctx, MoveRequest{User: toB3[0], To: "b3"}); err == nil || err.Error() != why {
		t.Fatalf("a move of %s from the dead b1 to b3 in another pool: %v, want %q", toB3[0], err, why)
	}
	if m, ok := n.fsm.Move(toB3[0]); ok {
		t.Fatalf("%s has a move %+v", toB3[0], m)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: toB2[0], To: "b2"}); err != nil {
		t.Fatalf("a move from the dead b1 to b2 in its pool: %v", err)
	}
	res, err := n.BackendOp(ctx, "flush", "b1", admin.BackendRequest{})
	if err != nil {
		t.Fatal(err)
	}
	skipped := make([]string, 0, len(res.Skipped))
	for _, s := range res.Skipped {
		want := why
		if s.User == toB2[0] {
			want = "its move to b2 is queued"
		}
		if s.From != "b1" || s.Reason != want {
			t.Errorf("skipped %+v, want b1 and %q", s, want)
		}
		skipped = append(skipped, s.User)
	}
	if want := slices.Sorted(slices.Values(append(slices.Clone(toB3), toB2[0]))); !slices.Equal(skipped, want) {
		t.Errorf("skipped %v, want %v", skipped, want)
	}
	if len(res.Moves) != 1 || res.Moves[0].User != toB2[1] || res.Moves[0].To != "b2" || res.Queued != 1 {
		t.Errorf("flush of b1 planned %+v and queued %d, want the user without a move toward b2", res.Moves, res.Queued)
	}
	for _, u := range toB3 {
		if m, ok := n.fsm.Move(u); ok {
			t.Errorf("%s has a move %+v after the flush", u, m)
		}
	}
}

func TestDoneCopyIgnoresAStallInOtherPools(t *testing.T) {
	fs := &fakeSyncer{}
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.Syncer = fs
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"}}
	})
	fs.n = n
	layout(t, n, []string{"b1"}, []string{"b2"}, []string{"b3"})
	listeners(t, n, []string{"b1"}, []string{"b2"}, []string{"b3"})
	ctx := t.Context()
	const alice = "alice@example.com"
	if _, err := n.Assign(ctx, alice, "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "b2"}); err != nil {
		t.Fatal(err)
	}
	n.runMoves(ctx, ls, time.Now())
	waitUntil(t, 5*time.Second, "alice's copy done", func() bool { return n.copied(ls, moveOf(t, n, alice)) })
	now := time.Now()
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b3", Value: LeaseValid, At: now})
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b3", Value: StorageFailing, At: now})
	n.runMoves(ctx, ls, time.Now())
	if m := moveOf(t, n, alice); m.Step != StepStop || m.Tries != 0 {
		t.Fatalf("alice's done copy from b1 to b2 while b3's pool stalls: %+v, want step 1", m)
	}
}

func TestDoneCopyOffADeadBackendStartsNoStepOnceItsPoolsMerge(t *testing.T) {
	fs := &fakeSyncer{}
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.Syncer = fs
		o.Confirmer = &fakeConfirmer{dead: true}
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"}}
	})
	fs.n = n
	layout(t, n, []string{"b1", "b2"}, []string{"b3"})
	listeners(t, n, []string{"b1", "b2"}, []string{"b3"})
	ctx := t.Context()
	const carol = "carol@example.com"
	if _, err := n.Assign(ctx, carol, "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: carol, To: "b3"}); err != nil {
		t.Fatal(err)
	}
	n.runMoves(ctx, ls, time.Now())
	waitUntil(t, 5*time.Second, "carol's copy done", func() bool { return n.copied(ls, moveOf(t, n, carol)) })
	layout(t, n, []string{"b1", "b2", "b3"})
	since := time.Now().Add(-time.Hour)
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: since})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: since})
	pass := func() {
		now := time.Now()
		n.cancelDeadCopies(ctx, ls, now)
		n.evalFailover(ctx, ls, now)
		n.runMoves(ctx, ls, now)
	}
	confirmerAnswered(t, n, ls, "b1")
	pass()
	if m := moveOf(t, n, carol); m.Step != StepCopy {
		t.Fatalf("carol's done copy at %s after the pass that confirmed b1 dead, want it held for the cancel", m.Step)
	}
	pass()
	if m := moveOf(t, n, carol); m.Reason != ReasonFailover {
		t.Fatalf("carol's move %+v a pass later, want a failover", m)
	}
}

func TestStorageWideStallBeforeAnyReportHoldsFailover(t *testing.T) {
	n, ls := noAgentLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.Confirmer = &fakeConfirmer{dead: true}
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"}}
	})
	ctx := t.Context()
	const alice = "alice@example.com"
	if _, err := n.Assign(ctx, alice, "b1"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	since := now.Add(-time.Hour)
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: since})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: since})
	for _, id := range []string{"b2", "b3"} {
		mustCommit(t, n, opBackendLease, backendCmd{ID: id, Value: LeaseValid, At: now})
		mustCommit(t, n, opBackendStorage, backendCmd{ID: id, Value: StorageFailing, At: now})
	}
	n.evalFailover(ctx, ls, now)
	if r, _ := n.fsm.Backend("b1"); r.Dead {
		t.Fatal("b1 was confirmed dead while every live backend failed its storage check before any agent reported")
	}
	if m, ok := n.fsm.Move(alice); ok {
		t.Fatalf("alice got move %+v during a storage-wide stall before any agent reported", m)
	}
}

// A backend's ssl doveadm listener is the fence.doveadm.listener its fence agent
// sends with each renewal. The leader commits a changed value and an empty one clears
// it. A renewal with another scheme or no port gets 400 and changes nothing. A record
// the leader seeded when it took over, before the agent renewed, leaves the value.
func TestSSLListenersComeFromTheFenceAgents(t *testing.T) {
	c, n, ls := manualLeader(t, nil)
	ac := c.agentClient(t)
	ctx := t.Context()
	renew := func(v string) error {
		_, _, _, err := ac.Renew(ctx, reportOf(AgentReport{ID: "b1", Listener: v}))
		n.evalAgents(ctx, ls, time.Now())
		return err
	}
	has := func(what, want string) {
		t.Helper()
		if r, _ := n.fsm.Backend("b1"); r.Listener != want {
			t.Fatalf("%s: b1's listener %q, want %q", what, r.Listener, want)
		}
	}
	if _, err := n.sslListener("b1"); err == nil || !strings.Contains(err.Error(), "backend b1 has no ssl doveadm listener") {
		t.Fatalf("before any renewal: %v", err)
	}
	if err := renew("tcps:[2001:db8::11]:24245"); err != nil {
		t.Fatal(err)
	}
	has("a renewal", "tcps:[2001:db8::11]:24245")
	if got, err := n.sslListener("b1"); err != nil || got != "[2001:db8::11]:24245" {
		t.Fatalf("the listener a move copies to: %q %v", got, err)
	}
	idx := n.fsm.Applied()
	if err := renew("tcps:[2001:db8::11]:24245"); err != nil || n.fsm.Applied() != idx {
		t.Fatalf("an unchanged listener: %v, index %d then %d", err, idx, n.fsm.Applied())
	}
	if err := renew("tcps:b1.example.net:24245"); err != nil {
		t.Fatal(err)
	}
	has("a changed listener", "tcps:b1.example.net:24245")
	now := time.Now()
	ls.mu.Lock()
	ls.agents["b1"] = &agentRecord{renewed: now, until: now.Add(n.newLeaderWait())}
	ls.mu.Unlock()
	n.evalAgents(ctx, ls, now)
	has("a record seeded at takeover", "tcps:b1.example.net:24245")
	for _, v := range []string{"tcp:b1.example.net:24245", "b1.example.net:24245", "tcps:b1.example.net"} {
		if err := renew(v); err == nil || !strings.Contains(err.Error(), "listener is not tcps:host:port") {
			t.Fatalf("a renewal with listener %q: %v", v, err)
		}
	}
	has("refused renewals", "tcps:b1.example.net:24245")
	if err := renew(""); err != nil {
		t.Fatal(err)
	}
	has("an empty listener", "")
}

// A move between pools needs the new backend's ssl doveadm listener. user move refuses
// one to a backend with none, with an error that names the backend and
// fence.doveadm.listener, and a flush leaves its users where they are with that
// reason; a move inside a pool needs none. Database fields that send a user to such a
// backend keep it where it is. Once the backend's fence agent reports the listener,
// the moves go ahead.
func TestMoveBetweenPoolsNeedsTheNewBackendsListener(t *testing.T) {
	_, n, _ := manualLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"}}
	})
	layout(t, n, []string{"b1", "b2"}, []string{"b3"})
	ctx := t.Context()
	for _, u := range []string{"alice@example.com", "bob@example.com"} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	_, err := n.leaderMove(ctx, MoveRequest{User: "alice@example.com", To: "b3"})
	var se *admin.StatusError
	if !errors.As(err, &se) || se.Code != http.StatusBadRequest || !strings.Contains(err.Error(), "backend b3 has no ssl doveadm listener") ||
		!strings.Contains(err.Error(), "fence.doveadm.listener") {
		t.Fatalf("a move to a backend with no listener: %v", err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: "alice@example.com", To: "b2"}); err != nil {
		t.Fatalf("a move inside the pool: %v", err)
	}
	for _, id := range []string{"b1", "b2"} {
		mustCommit(t, n, opBackendAdmin, backendCmd{ID: id, Value: AdminDraining})
	}
	plan, skipped := n.planMoves([]string{"b1"}, ReasonFlush)
	if i := slices.IndexFunc(skipped, func(s skippedMove) bool { return s.User == "bob@example.com" }); len(plan) != 0 || i < 0 ||
		!strings.Contains(skipped[i].Reason, "backend b3 has no ssl doveadm listener") {
		t.Fatalf("a flush to a backend with no listener: plan %+v skipped %+v", plan, skipped)
	}
	if b, _, err := n.RouteWant(ctx, "bob@example.com", route.Want{Backend: "b3"}); err != nil || b.ID != "b1" {
		t.Fatalf("fields that pin bob to b3, a backend with no listener: %v %v, want b1", b, err)
	}
	if _, busy := n.fsm.Move("bob@example.com"); busy {
		t.Fatal("fields that pin bob to b3 queued a move with no listener to copy to")
	}
	listeners(t, n, []string{"b3"})
	if plan, _ := n.planMoves([]string{"b1"}, ReasonFlush); !slices.ContainsFunc(plan, func(m MoveRequest) bool { return m.User == "bob@example.com" && m.To == "b3" }) {
		t.Fatalf("a flush once b3 has a listener: %+v", plan)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: "bob@example.com", To: "b3"}); err != nil {
		t.Fatalf("a move once b3 has a listener: %v", err)
	}
}

// A copy whose new backend lost its listener after the move was queued fails, and
// the move goes back to the queue.
func TestCopyWithNoListenerGoesBackToTheQueue(t *testing.T) {
	n, ls, fs := syncSetup(t, 0)
	ctx := t.Context()
	if _, err := n.Assign(ctx, "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: "alice@example.com", To: "b3"}); err != nil {
		t.Fatal(err)
	}
	mustCommit(t, n, opBackendListen, backendCmd{ID: "b3"})
	n.runMoves(ctx, ls, time.Now())
	waitUntil(t, 5*time.Second, "the copy back in the queue", func() bool {
		m, ok := n.fsm.Move("alice@example.com")
		return ok && m.Step == StepQueued && m.Tries == 1
	})
	if got := fs.got(); len(got) != 0 {
		t.Fatalf("syncs %v with no listener", got)
	}
}
