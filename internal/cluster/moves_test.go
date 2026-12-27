package cluster

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/config"
	"dovproxy/internal/route"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// markDead puts b1 down with its fence lease expired and a dead mark.
func markDead(t *testing.T, n *Node) {
	t.Helper()
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: time.Now()})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: time.Now()})
	mustCommit(t, n, opBackendDead, backendCmd{ID: "b1", Value: "manual"})
}

// stopToNext runs the move past its stop step once this proxy has acked it.
func stopToNext(t *testing.T, n *Node, ls *leaderState, user string) Move {
	t.Helper()
	n.runMoves(t.Context(), ls, time.Now())
	m := moveOf(t, n, user)
	if m.Step != StepStop {
		t.Fatalf("move %+v did not start", m)
	}
	waitUntil(t, 5*time.Second, "this proxy's own ack", func() bool { return n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) })
	n.runMoves(t.Context(), ls, time.Now())
	return moveOf(t, n, user)
}

// A failover move that started while its backend was dead kicks the user once the
// backend is up again before the stop step ends, since its agent answers yes for the
// users it holds.
func TestFailoverMoveKicksARevivedBackend(t *testing.T) {
	adm := &fakeAdmin{}
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = adm })
	if _, err := n.Assign(t.Context(), "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	markDead(t, n)
	if _, err := n.queueMoves(t.Context(), []MoveRequest{{User: "alice@example.com", To: "b2", Reason: ReasonFailover}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	n.runMoves(t.Context(), ls, time.Now())
	m := moveOf(t, n, "alice@example.com")
	if m.Step != StepStop {
		t.Fatalf("move %+v did not start", m)
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthUp, At: time.Now()})
	waitUntil(t, 5*time.Second, "this proxy's own ack", func() bool { return n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) })
	n.runMoves(t.Context(), ls, time.Now())
	if m := moveOf(t, n, "alice@example.com"); m.Step == StepActivate {
		t.Fatal("a failover move off a backend that is up again activated without the kick")
	}
	waitUntil(t, 5*time.Second, "the kick on b1", func() bool { return slices.Contains(adm.kicked(), "b1:alice@example.com") })
}

// A move a user had before the backend died skips the kick once the backend is dead and
// down, whatever the move's reason.
func TestOlderMoveOffADeadBackendSkipsTheKick(t *testing.T) {
	adm := &fakeAdmin{}
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = adm })
	if _, err := n.Assign(t.Context(), "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(t.Context(), MoveRequest{User: "alice@example.com", To: "b2"}); err != nil {
		t.Fatal(err)
	}
	markDead(t, n)
	if m := stopToNext(t, n, ls, "alice@example.com"); m.Step != StepActivate {
		t.Fatalf("an admin move off a dead backend is at %s, want activate without the kick", m.Step)
	}
	if k := adm.kicked(); len(k) != 0 {
		t.Fatalf("kicked %v on a dead backend", k)
	}
}

// A user move while the user's move waits in the queue takes its place, and removing a
// backend cancels the queued moves to it.
func TestQueuedMoveCanBeRedirectedOrCancelled(t *testing.T) {
	_, n, ls := manualLeader(t, nil)
	ctx := t.Context()
	listeners(t, n, []string{"b1", "b2"}, []string{"b3"})
	for u, b := range map[string]string{"alice@example.com": "b1", "bob@example.com": "b1"} {
		if _, err := n.Assign(ctx, u, b); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := n.MoveUser(ctx, "alice@example.com", "b2"); err != nil {
		t.Fatal(err)
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b2", Value: HealthDown, At: time.Now()})
	n.runMoves(ctx, ls, time.Now())
	if m := moveOf(t, n, "alice@example.com"); m.Step != StepQueued {
		t.Fatalf("a move to a down backend started: %+v", m)
	}
	m, err := n.MoveUser(ctx, "alice@example.com", "b3")
	if err != nil || m.To != "b3" || m.Step != StepQueued {
		t.Fatalf("redirect %+v %v", m, err)
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveCancelled)); got != 1 {
		t.Fatalf("canceled moves %v, want the replaced one", got)
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b2", Value: HealthUp, At: time.Now()})
	if _, err := n.MoveUser(ctx, "bob@example.com", "b2"); err != nil {
		t.Fatal(err)
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b2", Value: HealthDown, At: time.Now()})
	if _, err := n.BackendOp(ctx, "remove", "b2", adminReq()); err != nil {
		t.Fatalf("remove of a backend with only a queued move to it: %v", err)
	}
	if _, ok := n.fsm.Move("bob@example.com"); ok {
		t.Fatal("bob's queued move to the removed backend stays")
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveCancelled)); got != 2 {
		t.Fatalf("canceled moves %v", got)
	}
}

// A proxy's ack waits for the doveadm commands it proxies for the user, as it waits for
// LMTP.
func TestAckWaitsForProxiedDoveadm(t *testing.T) {
	var mu sync.Mutex
	inFlight := 1
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.DoveadmInFlight = func(string) int {
			mu.Lock()
			defer mu.Unlock()
			return inFlight
		}
	})
	m := startMove(t, n, ls, "alice@example.com", "b1", "b2")
	time.Sleep(time.Second)
	if n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) {
		t.Fatal("this proxy acked with a doveadm command in flight for alice")
	}
	mu.Lock()
	inFlight = 0
	mu.Unlock()
	waitUntil(t, 5*time.Second, "the ack", func() bool { return n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) })
}

// The move metrics count only steps and cancellations whose commit went through: a
// follower that runs the move code commits nothing.
func TestMoveMetricsCountOnlyCommits(t *testing.T) {
	c, l, ls := threeManual(t, nil)
	startMove(t, l, ls, "alice@example.com", "b1", "b2")
	if _, err := l.Assign(t.Context(), "bob@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.leaderMove(t.Context(), MoveRequest{User: "bob@example.com", To: "b2"}); err != nil {
		t.Fatal(err)
	}
	var f *Node
	for _, n := range c.nodes {
		if n != l {
			f = n
		}
	}
	waitUntil(t, 5*time.Second, "both moves on the follower", func() bool { return len(f.fsm.Moves()) == 2 })
	f.fsm.mu.Lock()
	f.fsm.put("bob@example.com", Assignment{Backend: "b2", Epoch: 1, State: StateActive})
	f.fsm.mu.Unlock()
	fls := newLeaderState(f, time.Now().Add(-time.Hour), 0)
	f.runMoves(t.Context(), fls, time.Now())
	if n := testutil.CollectAndCount(f.m.mv.steps); n != 0 {
		t.Fatalf("%d step durations observed with no commit", n)
	}
	if got := testutil.ToFloat64(f.m.mv.moves.WithLabelValues(moveCancelled)); got != 0 {
		t.Fatalf("%v cancellations counted with no commit", got)
	}
}

// brokenAdmin is a backend whose doveadm never answers.
type brokenAdmin struct{}

func (brokenAdmin) Kick(context.Context, route.Backend, string) (int, error) {
	return 0, errors.New("connection refused")
}

func (brokenAdmin) Who(context.Context, route.Backend, string) (int, error) {
	return 0, errors.New("connection refused")
}

// A move at its kick step activates once its old backend is dead and down, instead of
// kicking that backend until the kick deadline.
func TestKickStepEndsWhenTheOldBackendIsDead(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = brokenAdmin{} })
	if _, err := n.Assign(t.Context(), "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(t.Context(), MoveRequest{User: "alice@example.com", To: "b2"}); err != nil {
		t.Fatal(err)
	}
	if m := stopToNext(t, n, ls, "alice@example.com"); m.Step != StepKick {
		t.Fatalf("move at %s, want kick", m.Step)
	}
	markDead(t, n)
	waitUntil(t, 5*time.Second, "the move activated without the kick", func() bool {
		return moveOf(t, n, "alice@example.com").Step == StepActivate
	})
}

// A move that rolled back starts again at once when its old backend is dead and down,
// without waiting out moves.retry_after.
func TestRolledBackMoveOffADeadBackendRunsAtOnce(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = brokenAdmin{} })
	m := startMove(t, n, ls, "alice@example.com", "b1", "b2")
	n.rollback(t.Context(), m, time.Now(), "the test rolls it back")
	if m := moveOf(t, n, "alice@example.com"); m.Step != StepQueued || !m.NotBefore.After(time.Now().Add(time.Minute)) {
		t.Fatalf("after the rollback: %+v", m)
	}
	markDead(t, n)
	n.runMoves(t.Context(), ls, time.Now())
	if m := moveOf(t, n, "alice@example.com"); m.Step != StepStop {
		t.Fatalf("a rolled back move off a dead backend is at %s, want stop", m.Step)
	}
}

// A move off a dead backend that rolled back takes its turn by when it was queued, so
// it starts before the failover moves queued after it, though its retry time is later.
func TestRolledBackMoveOffADeadBackendKeepsItsTurn(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Admin = brokenAdmin{}
		o.Moves = config.Moves{MaxParallel: 1}
	})
	m := startMove(t, n, ls, "zoe@example.com", "b1", "b2")
	n.rollback(t.Context(), m, time.Now(), "the test rolls it back")
	if _, err := n.Assign(t.Context(), "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	markDead(t, n)
	if q, err := n.queueMoves(t.Context(), []MoveRequest{{User: "alice@example.com", To: "b2", Reason: ReasonFailover}}, time.Now()); err != nil || q != 1 {
		t.Fatalf("queued %d %v", q, err)
	}
	n.runMoves(t.Context(), ls, time.Now())
	if m := moveOf(t, n, "zoe@example.com"); m.Step != StepStop {
		t.Fatalf("zoe's move, queued first, is at %s, want stop", m.Step)
	}
	if m := moveOf(t, n, "alice@example.com"); m.Step != StepQueued {
		t.Fatalf("alice's failover move, queued later, is at %s, want queued", m.Step)
	}
}

// A queued move whose target left the configuration is canceled, counted and logged,
// and the user stays where it is.
func TestQueuedMoveToATargetThatLeftTheConfigurationIsCancelled(t *testing.T) {
	c, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	now := time.Now()
	mustCommit(t, n, opBackendAdd, backendCmd{ID: "b9", Address: "192.0.2.19", Weight: 1, At: now})
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b9", Value: HealthUp, At: now})
	if _, err := n.Assign(t.Context(), "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if q, err := n.queueMoves(t.Context(), []MoveRequest{{User: "alice@example.com", To: "b9", Reason: ReasonRebalance}}, now); err != nil || q != 1 {
		t.Fatalf("queued %d %v", q, err)
	}
	mustCommit(t, n, opBackendConf, backendCmd{ID: "b9", Source: SourceCLI, At: now})
	if r, _ := n.fsm.Backend("b9"); r.Present || r.Health != HealthUp {
		t.Fatalf("b9 %+v, want up and gone", r)
	}
	n.runMoves(t.Context(), ls, time.Now())
	if m, ok := n.fsm.Move("alice@example.com"); ok {
		t.Fatalf("a move to a backend that left the configuration stays: %+v", m)
	}
	if a, _ := n.fsm.Get("alice@example.com"); a.Backend != "b1" || a.State != StateActive {
		t.Fatalf("alice %+v, want active on b1", a)
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveCancelled)); got != 1 {
		t.Fatalf("canceled moves %v, want 1", got)
	}
	if !strings.Contains(c.logs[0].String(), `msg="a queued move was canceled; its target left the configuration" component=cluster user=alice@example.com from=b1 to=b9`) {
		t.Fatal("no line for the canceled move")
	}
}

// The queued moves off a dead backend start before every other queued move, though
// the others were queued earlier.
func TestMovesOffADeadBackendStartFirst(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.Moves = config.Moves{MaxParallel: 1}
	})
	layout(t, n, []string{"b1", "b2", "b3"})
	ctx := t.Context()
	for u, b := range map[string]string{"aaron@example.com": "b2", "zoe@example.com": "b1"} {
		if _, err := n.Assign(ctx, u, b); err != nil {
			t.Fatal(err)
		}
	}
	early := time.Now().Add(-time.Hour)
	if q, err := n.queueMoves(ctx, []MoveRequest{{User: "aaron@example.com", To: "b3", Reason: ReasonRebalance}}, early); err != nil || q != 1 {
		t.Fatalf("queued %d %v", q, err)
	}
	markDead(t, n)
	if q, err := n.queueMoves(ctx, []MoveRequest{{User: "zoe@example.com", To: "b2", Reason: ReasonFailover}}, time.Now()); err != nil || q != 1 {
		t.Fatalf("queued %d %v", q, err)
	}
	n.runMoves(ctx, ls, time.Now())
	if m := moveOf(t, n, "zoe@example.com"); m.Step != StepStop {
		t.Fatalf("zoe's move off the dead backend is at %s, want stop", m.Step)
	}
	if m := moveOf(t, n, "aaron@example.com"); m.Step != StepQueued {
		t.Fatalf("aaron's rebalance, queued an hour earlier, is at %s, want queued", m.Step)
	}
}

// A drain, flush or rebalance move whose target the user's database fields rule out,
// as RouteWant saw them after the move was queued, is canceled before it starts, and
// the user stays. An admin move and a move the fields allow start.
func TestBulkMoveTheFieldsRuleOutIsCancelled(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	ctx := t.Context()
	users := []string{"alice@example.com", "bob@example.com", "carol@example.com", "dave@example.com", "erin@example.com"}
	for _, u := range users {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	reqs := make([]MoveRequest, 0, 4)
	for u, reason := range map[string]string{"alice@example.com": ReasonRebalance, "bob@example.com": ReasonDrain, "carol@example.com": ReasonFlush, "dave@example.com": ReasonFlush} {
		reqs = append(reqs, MoveRequest{User: u, To: "b2", Reason: reason})
	}
	if q, err := n.queueMoves(ctx, reqs, time.Now()); err != nil || q != 4 {
		t.Fatalf("queued %d %v", q, err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: "erin@example.com", To: "b2"}); err != nil {
		t.Fatal(err)
	}
	for u, w := range map[string]wantReq{
		"alice@example.com": {Backend: "b1"},
		"bob@example.com":   {Group: "archive"},
		"carol@example.com": {Backend: "b3"},
		"dave@example.com":  {Backend: "b2"},
		"erin@example.com":  {Backend: "b1"},
	} {
		w.User = u
		if _, err := n.leaderWant(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
	n.runMoves(ctx, ls, time.Now())
	for _, u := range []string{"alice@example.com", "bob@example.com", "carol@example.com"} {
		if m, ok := n.fsm.Move(u); ok {
			t.Errorf("%s's move to b2, which its fields rule out, stays: %+v", u, m)
		}
		if a, _ := n.fsm.Get(u); a.Backend != "b1" || a.State != StateActive {
			t.Errorf("%s %+v, want active on b1", u, a)
		}
	}
	for _, u := range []string{"dave@example.com", "erin@example.com"} {
		if m := moveOf(t, n, u); m.Step != StepStop {
			t.Errorf("%s's move is at %s, want stop", u, m.Step)
		}
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveCancelled)); got != 3 {
		t.Fatalf("canceled moves %v, want 3", got)
	}
}

// A queued failover move whose target the user's database fields rule out, as RouteWant
// saw them after the move was queued, is canceled before it starts, and the user stays.
// A failover move the fields allow starts.
func TestFailoverMoveTheFieldsRuleOutIsCancelled(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	ctx := t.Context()
	users := []string{"alice@example.com", "bob@example.com", "carol@example.com", "dave@example.com"}
	for _, u := range users {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	markDead(t, n)
	reqs := make([]MoveRequest, 0, len(users))
	for _, u := range users {
		reqs = append(reqs, MoveRequest{User: u, To: "b2", Reason: ReasonFailover})
	}
	if q, err := n.queueMoves(ctx, reqs, time.Now()); err != nil || q != 4 {
		t.Fatalf("queued %d %v", q, err)
	}
	for u, w := range map[string]wantReq{
		"alice@example.com": {Backend: "b1"},
		"bob@example.com":   {Group: "archive"},
		"carol@example.com": {Backend: "b2"},
	} {
		w.User = u
		if _, err := n.leaderWant(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
	n.runMoves(ctx, ls, time.Now())
	for _, u := range []string{"alice@example.com", "bob@example.com"} {
		if m, ok := n.fsm.Move(u); ok {
			t.Errorf("%s's failover move to b2, which its fields rule out, stays: %+v", u, m)
		}
		if a, _ := n.fsm.Get(u); a.Backend != "b1" || a.State != StateActive {
			t.Errorf("%s %+v, want active on b1", u, a)
		}
	}
	for _, u := range []string{"carol@example.com", "dave@example.com"} {
		if m := moveOf(t, n, u); m.Step != StepStop {
			t.Errorf("%s's failover move is at %s, want stop", u, m.Step)
		}
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveCancelled)); got != 2 {
		t.Fatalf("canceled moves %v, want 2", got)
	}
}

// A start applies only to the queued move the leader read: when an admin's move takes
// its place first, the start is refused and the admin's move starts on the next pass,
// with a line that names it.
func TestMoveStartLeavesAMoveThatTookThePlaceOfTheOneItRead(t *testing.T) {
	var node *Node
	var armed atomic.Bool
	errs := make(chan error, 1)
	c, n, ls := manualLeader(t, func(o *Options) {
		o.Backends, o.Admin = fourBackends, &fakeAdmin{}
		o.beforeApply = func(cmd command) {
			if cmd.Op == opMoveStart && cmd.User == "alice@example.com" && armed.CompareAndSwap(true, false) {
				_, err := node.leaderMove(context.Background(), MoveRequest{User: "alice@example.com", To: "b4"})
				errs <- err
			}
		}
	})
	node = n
	ctx := t.Context()
	if _, err := n.Assign(ctx, "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if q, err := n.queueMoves(ctx, []MoveRequest{{User: "alice@example.com", To: "b2", Reason: ReasonDrain}}, time.Now()); err != nil || q != 1 {
		t.Fatalf("queued %d %v", q, err)
	}
	armed.Store(true)
	n.runMoves(ctx, ls, time.Now())
	if armed.Load() {
		t.Fatal("the pass made no start for the admin's move to race")
	}
	if err := <-errs; err != nil {
		t.Fatalf("the admin's move: %v", err)
	}
	if m := moveOf(t, n, "alice@example.com"); m.Step != StepQueued || m.To != "b4" || m.Reason != ReasonAdmin {
		t.Fatalf("alice's move after a start that named the drain move it read: %+v", m)
	}
	if strings.Contains(c.logs[0].String(), `msg="move started" component=cluster user=alice@example.com`) {
		t.Fatal("a start the FSM refused was logged as started")
	}
	n.runMoves(ctx, ls, time.Now())
	if m := moveOf(t, n, "alice@example.com"); m.Step != StepStop || m.To != "b4" {
		t.Fatalf("alice's admin move on the next pass: %+v", m)
	}
	if !strings.Contains(c.logs[0].String(), `msg="move started" component=cluster user=alice@example.com from=b1 to=b4 reason=admin`) {
		t.Fatal("no line naming the admin's move that started")
	}
}

// A move that copies the user's mail activates only after its final sync, so the
// shortcut a dead old backend gives a move does not apply to it: at its kick step it
// rolls back, and the cancel of moves that need a copy from a dead backend takes it.
func TestAMoveThatCopiesTakesNoShortcutOffADeadBackend(t *testing.T) {
	fs := &fakeSyncer{}
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.Syncer = fs
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"}}
	})
	fs.n = n
	layout(t, n, []string{"b1", "b2"}, []string{"b3"})
	listeners(t, n, []string{"b1", "b2"}, []string{"b3"})
	ctx := t.Context()
	const alice = "alice@example.com"
	if _, err := n.Assign(ctx, alice, "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "b3"}); err != nil {
		t.Fatal(err)
	}
	n.runMoves(ctx, ls, time.Now())
	waitUntil(t, 5*time.Second, "alice's copy", func() bool { return n.copied(ls, moveOf(t, n, alice)) })
	n.runMoves(ctx, ls, time.Now())
	m := moveOf(t, n, alice)
	if m.Step != StepStop {
		t.Fatalf("alice's move %+v, want step 1 after its copy", m)
	}
	longDead(t, n, "b1")
	waitUntil(t, 5*time.Second, "this proxy's own ack", func() bool { return n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) })
	n.runMoves(ctx, ls, time.Now())
	waitUntil(t, 5*time.Second, "alice's move back in the queue", func() bool {
		m, ok := n.fsm.Move(alice)
		return ok && m.Step == StepQueued
	})
	if a, _ := n.fsm.Get(alice); a.Backend != "b1" || a.State != StateActive {
		t.Fatalf("alice %+v, want active on b1: a move that copies never activates without its final sync", a)
	}
	n.cancelDeadCopies(ctx, ls, time.Now())
	if m, ok := n.fsm.Move(alice); ok {
		t.Fatalf("alice's move %+v stays, though its copy needs the dead b1", m)
	}
}

// A drain, flush or rebalance plan lists every user it leaves where it is, with the
// reason: a move it already has, no backend of the group to take it, database fields
// that pin it elsewhere or put it in another group, and a move that would need a copy
// from its backend while that is confirmed dead.
func TestPlanListsEveryUserItLeaves(t *testing.T) {
	_, n, _ := manualLeader(t, func(o *Options) {
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13"},
			{ID: "s1", Address: "192.0.2.31", Group: "spare"}}
	})
	layout(t, n, []string{"b1", "b2"}, []string{"b3"}, []string{"s1"})
	ctx := t.Context()
	toB2, toB3 := usersPicking(4, "b2", "b3", "b2"), usersPicking(1, "b2", "b3", "b3")
	busy, pinned, grouped, plain, dead := toB2[0], toB2[1], toB2[2], toB2[3], toB3[0]
	const lone = "lone@example.com"
	for _, u := range []string{busy, pinned, grouped, plain, dead} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := n.Assign(ctx, lone, "s1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.queueMoves(ctx, []MoveRequest{{User: busy, To: "b2", Reason: ReasonAdmin}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	for u, w := range map[string]wantReq{pinned: {Backend: "b3"}, grouped: {Group: "spare"}} {
		w.User = u
		if _, err := n.leaderWant(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "s1", Value: AdminMaintenance})
	longDead(t, n, "b1")
	plan, skipped := n.planMoves([]string{"b1", "s1"}, ReasonFlush)
	if len(plan) != 1 || plan[0].User != plain || plan[0].To != "b2" {
		t.Errorf("plan %+v, want %s alone, to b2", plan, plain)
	}
	want := map[string]string{
		busy:    "its move to b2 is queued",
		lone:    `no up and active backend in group "spare" can take it`,
		pinned:  "its database fields pin it to b3",
		grouped: `its database fields put it in group "spare"`,
		dead:    "the move needs a copy from backend b1, which is confirmed dead",
	}
	got := map[string]string{}
	for _, s := range skipped {
		got[s.User] = s.Reason
	}
	if !maps.Equal(got, want) {
		t.Errorf("skipped %v, want %v", got, want)
	}
}
