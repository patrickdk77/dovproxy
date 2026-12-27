package cluster

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/config"
	"dovproxy/internal/route"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// fakeAdmin answers kick and who; left is the process count who reports per user.
type fakeAdmin struct {
	mu      sync.Mutex
	kicks   []string
	whos    int
	left    map[string]int
	kickErr error
}

func (f *fakeAdmin) Kick(_ context.Context, b route.Backend, user string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.kickErr != nil {
		err := f.kickErr
		f.kickErr = nil
		return 0, err
	}
	f.kicks = append(f.kicks, b.ID+":"+user)
	return 1, nil
}

func (f *fakeAdmin) Who(_ context.Context, b route.Backend, user string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.whos++
	return f.left[user], nil
}

func (f *fakeAdmin) kicked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.kicks...)
}

func (f *fakeAdmin) setLeft(user string, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.left == nil {
		f.left = map[string]int{}
	}
	f.left[user] = n
}

// fakeConfirmer reports dead or err and counts its calls.
type fakeConfirmer struct {
	mu    sync.Mutex
	dead  bool
	err   error
	calls int
}

func (f *fakeConfirmer) Name() string         { return "command" }
func (f *fakeConfirmer) Retry() time.Duration { return time.Hour }
func (f *fakeConfirmer) Confirm(context.Context, string, time.Time, time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.dead, f.err
}

func (f *fakeConfirmer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

var threeBackends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}, {ID: "b3", Address: "192.0.2.13", Group: "archive"}}

// manualLeader starts one proxy whose leader loop the test drives, with a settled
// leader state.
func manualLeader(t *testing.T, set func(*Options)) (*testCluster, *Node, *leaderState) {
	t.Helper()
	c := newTestCluster(t, 1)
	n := c.start(0, c.clusterConfig(0, c.peerList(1), 1), func(o *Options) {
		o.manual = true
		o.Backends = threeBackends
		if set != nil {
			set(o)
		}
	})
	c.waitLeases(0)
	waitUntil(t, 5*time.Second, "leader state", func() bool { return n.ls.Load() != nil })
	ls := n.ls.Load()
	ls.since = time.Now().Add(-time.Hour)
	return c, n, ls
}

func mustCommit(t *testing.T, n *Node, op string, b backendCmd) {
	t.Helper()
	if err := n.commitB(t.Context(), op, b); err != nil {
		t.Fatalf("%s: %v", op, err)
	}
}

func moveOf(t *testing.T, n *Node, user string) Move {
	t.Helper()
	m, ok := n.fsm.Move(user)
	if !ok {
		t.Fatalf("%s has no move", user)
	}
	return m
}

func startMove(t *testing.T, n *Node, ls *leaderState, user, from, to string) Move {
	t.Helper()
	if _, err := n.Assign(t.Context(), user, from); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(t.Context(), MoveRequest{User: user, To: to}); err != nil {
		t.Fatal(err)
	}
	n.runMoves(t.Context(), ls, time.Now())
	m := moveOf(t, n, user)
	if m.Step != StepStop {
		t.Fatalf("move %+v did not start", m)
	}
	return m
}

func TestMoveRunsAllSteps(t *testing.T) {
	adm := &fakeAdmin{}
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = adm })
	m := startMove(t, n, ls, "alice@example.com", "b1", "b2")
	if a, _ := n.fsm.Get("alice@example.com"); a.State != StateMoving || a.Backend != "b1" || a.Epoch != 2 {
		t.Fatalf("assignment in step 1: %+v", a)
	}
	waitUntil(t, 5*time.Second, "this proxy's own ack", func() bool { return n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) })
	n.runMoves(t.Context(), ls, time.Now())
	waitUntil(t, 5*time.Second, "the kick step to activate", func() bool {
		m, ok := n.fsm.Move("alice@example.com")
		return ok && m.Step == StepActivate
	})
	if k := adm.kicked(); len(k) != 1 || k[0] != "b1:alice@example.com" {
		t.Fatalf("kicks %v", k)
	}
	if a, _ := n.fsm.Get("alice@example.com"); a != (Assignment{"b2", 3, StateActive}) {
		t.Fatalf("assignment after activate: %+v", a)
	}
	n.runMoves(t.Context(), ls, time.Now())
	if _, ok := n.fsm.Move("alice@example.com"); ok {
		t.Fatal("the move did not finish with no fence agent on b2")
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveDone)); got != 1 {
		t.Fatalf("moves done %v", got)
	}
	if got := testutil.CollectAndCount(n.m.mv.steps); got != 3 {
		t.Fatalf("%d step duration series, want stop, kick and activate", got)
	}
}

func TestMoveWaitsForEveryProxyAck(t *testing.T) {
	adm := &fakeAdmin{}
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = adm })
	m := startMove(t, n, ls, "alice@example.com", "b1", "b2")
	n.recordLease("p9", n.fsm.Applied(), n.grantTTL())
	waitUntil(t, 5*time.Second, "this proxy's own ack", func() bool {
		ls.mu.Lock()
		defer ls.mu.Unlock()
		return ls.acks[m.User][n.self()] >= m.Epoch
	})
	n.runMoves(t.Context(), ls, time.Now())
	if moveOf(t, n, m.User).Step != StepStop {
		t.Fatal("the move left step 1 before p9, which holds a lease, acked")
	}
	ls.recordAck("p9", m.User, m.Epoch-1)
	n.runMoves(t.Context(), ls, time.Now())
	if moveOf(t, n, m.User).Step != StepStop {
		t.Fatal("an ack for an older epoch counted")
	}
	ls.recordAck("p9", m.User, m.Epoch)
	n.runMoves(t.Context(), ls, time.Now())
	if s := moveOf(t, n, m.User).Step; s != StepKick && s != StepActivate {
		t.Fatalf("the move is at %s after every ack", s)
	}
}

func TestMoveCountsAnExpiredProxyLeaseAsAcked(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	m := startMove(t, n, ls, "alice@example.com", "b1", "b2")
	n.lmu.Lock()
	n.leases["p9"] = leaseRecord{renewed: time.Now().Add(-time.Minute)}
	n.lmu.Unlock()
	waitUntil(t, 5*time.Second, "the acks", func() bool { return n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) })
}

func TestMoveRollsBackWhenAnAckIsLate(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	m := startMove(t, n, ls, "alice@example.com", "b1", "b2")
	n.recordLease("p9", n.fsm.Applied(), n.grantTTL())
	late := m.Deadline.Add(time.Millisecond)
	n.lmu.Lock()
	n.leases["p9"] = leaseRecord{renewed: late, until: late.Add(n.ttl())}
	n.lmu.Unlock()
	n.runMoves(t.Context(), ls, late)
	a, _ := n.fsm.Get(m.User)
	if a != (Assignment{"b1", 3, StateActive}) {
		t.Fatalf("after the stop deadline: %+v", a)
	}
	rm := moveOf(t, n, m.User)
	if rm.Step != StepQueued || rm.Tries != 1 || !rm.NotBefore.Equal(late.Add(n.settings().Moves.RetryAfter)) {
		t.Fatalf("rolled back move %+v", rm)
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveRolledBack)); got != 1 {
		t.Fatalf("rolled back %v", got)
	}
	ls.recordAck("p9", m.User, m.Epoch)
	n.runMoves(t.Context(), ls, late)
	if moveOf(t, n, m.User).Step != StepQueued {
		t.Fatal("the rolled back move started again before retry_after")
	}
	n.lmu.Lock()
	delete(n.leases, "p9")
	n.lmu.Unlock()
	n.runMoves(t.Context(), ls, rm.NotBefore)
	if s := moveOf(t, n, m.User).Step; s != StepStop {
		t.Fatalf("the move did not run again after retry_after: %s", s)
	}
}

func TestMoveWaitsForTheOldFenceAgent(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseValid, At: time.Now()})
	ls.mu.Lock()
	ls.agents["b1"] = &agentRecord{renewed: time.Now(), until: time.Now().Add(n.ttl())}
	ls.mu.Unlock()
	m := startMove(t, n, ls, "alice@example.com", "b1", "b2")
	waitUntil(t, 5*time.Second, "this proxy's own ack", func() bool { return n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) })
	n.runMoves(t.Context(), ls, time.Now())
	if moveOf(t, n, m.User).Step != StepStop {
		t.Fatal("the move left step 1 before b1's fence agent reached the step's index")
	}
	ls.mu.Lock()
	ls.agents["b1"].index = m.Index - 1
	ls.mu.Unlock()
	n.runMoves(t.Context(), ls, time.Now())
	if moveOf(t, n, m.User).Step != StepStop {
		t.Fatal("an agent copy one index short counted")
	}
	ls.mu.Lock()
	ls.agents["b1"].index = m.Index
	ls.mu.Unlock()
	n.runMoves(t.Context(), ls, time.Now())
	if moveOf(t, n, m.User).Step == StepStop {
		t.Fatal("the agent's ack did not count")
	}
}

func TestMoveCountsAnExpiredAgentAsAcked(t *testing.T) {
	_, n, ls := manualLeader(t, nil)
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseValid, At: time.Now()})
	ls.mu.Lock()
	ls.agents["b1"] = &agentRecord{renewed: time.Now().Add(-time.Minute), until: time.Now().Add(-time.Minute).Add(n.ttl())}
	ls.mu.Unlock()
	if !n.agentAcked(ls, "b1", 1<<40, time.Now()) {
		t.Fatal("an agent whose lease ran out holds a move")
	}
	ls.mu.Lock()
	ls.agents["b1"].renewed, ls.agents["b1"].until = time.Now(), time.Now().Add(n.ttl())
	ls.mu.Unlock()
	if n.agentAcked(ls, "b1", 1<<40, time.Now()) {
		t.Fatal("an agent with a valid lease and an old copy acked")
	}
}

func TestMoveRollsBackWhenProcessesStay(t *testing.T) {
	adm := &fakeAdmin{kickErr: errors.New("doveadm down")}
	adm.setLeft("alice@example.com", 1)
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Admin = adm
		o.Moves = config.Moves{Deadline: config.MoveDeadlines{Kick: 1500 * time.Millisecond}}
	})
	m := startMove(t, n, ls, "alice@example.com", "b1", "b2")
	waitUntil(t, 5*time.Second, "this proxy's own ack", func() bool { return n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) })
	n.runMoves(t.Context(), ls, time.Now())
	waitUntil(t, 5*time.Second, "the rollback", func() bool { return moveOf(t, n, m.User).Step == StepQueued })
	if a, _ := n.fsm.Get(m.User); a != (Assignment{"b1", 3, StateActive}) {
		t.Fatalf("after the kick deadline: %+v", a)
	}
	if k := adm.kicked(); len(k) != 1 {
		t.Fatalf("kicks %v: a failed kick is not tried again", k)
	}
}

func TestMoveFinishesOnTheNewAgentsAck(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b2", Value: LeaseValid, At: time.Now()})
	ls.mu.Lock()
	ls.agents["b2"] = &agentRecord{renewed: time.Now(), until: time.Now().Add(n.ttl())}
	ls.mu.Unlock()
	m := startMove(t, n, ls, "alice@example.com", "b1", "b2")
	waitUntil(t, 5*time.Second, "this proxy's own ack", func() bool { return n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) })
	n.runMoves(t.Context(), ls, time.Now())
	waitUntil(t, 5*time.Second, "activate", func() bool { return moveOf(t, n, m.User).Step == StepActivate })
	act := moveOf(t, n, m.User)
	ls.mu.Lock()
	ls.agents["b2"].renewed, ls.agents["b2"].until = time.Now(), time.Now().Add(n.ttl())
	ls.mu.Unlock()
	n.runMoves(t.Context(), ls, time.Now())
	if _, ok := n.fsm.Move(m.User); !ok {
		t.Fatal("the move finished before b2's agent acked")
	}
	ls.mu.Lock()
	ls.agents["b2"].index = act.Index
	ls.mu.Unlock()
	n.runMoves(t.Context(), ls, time.Now())
	if _, ok := n.fsm.Move(m.User); ok {
		t.Fatal("the move did not finish on b2's ack")
	}
}

func TestMoveActivateDeadlineFinishes(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b2", Value: LeaseValid, At: time.Now()})
	ls.mu.Lock()
	ls.agents["b2"] = &agentRecord{renewed: time.Now().Add(time.Hour), until: time.Now().Add(time.Hour).Add(n.ttl())}
	ls.mu.Unlock()
	m := startMove(t, n, ls, "alice@example.com", "b1", "b2")
	waitUntil(t, 5*time.Second, "this proxy's own ack", func() bool { return n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) })
	n.runMoves(t.Context(), ls, time.Now())
	waitUntil(t, 5*time.Second, "activate", func() bool { return moveOf(t, n, m.User).Step == StepActivate })
	n.runMoves(t.Context(), ls, moveOf(t, n, m.User).Deadline.Add(time.Millisecond))
	if _, ok := n.fsm.Move(m.User); ok {
		t.Fatal("the move did not finish at the activate deadline")
	}
}

func TestNewLeaderWaitsOneTTL(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	if _, err := n.Assign(t.Context(), "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(t.Context(), MoveRequest{User: "alice@example.com", To: "b2"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ls.since = now
	n.runMoves(t.Context(), ls, now.Add(n.ttl()-time.Millisecond))
	if moveOf(t, n, "alice@example.com").Step != StepQueued {
		t.Fatal("a new leader moved within one TTL")
	}
	n.runMoves(t.Context(), ls, now.Add(n.ttl()))
	if moveOf(t, n, "alice@example.com").Step != StepStop {
		t.Fatal("a new leader did not move after one TTL")
	}
}

// A new leader waits out the longest lease TTL an earlier leader's term entry carried
// before it moves anyone, though its own TTL is shorter.
func TestNewLeaderWaitsTheLongestLeaseTTL(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	long := 3 * n.ttl()
	if _, _, err := n.apply(t.Context(), command{Op: opTerm, TTLMillis: long.Milliseconds()}); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Assign(t.Context(), "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderMove(t.Context(), MoveRequest{User: "alice@example.com", To: "b2"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ls.since = now
	n.runMoves(t.Context(), ls, now.Add(long-time.Millisecond))
	if moveOf(t, n, "alice@example.com").Step != StepQueued {
		t.Fatalf("a new leader with a %s TTL moved before %s, the longest TTL a term entry carried", n.ttl(), long)
	}
	n.runMoves(t.Context(), ls, now.Add(long))
	if moveOf(t, n, "alice@example.com").Step != StepStop {
		t.Fatal("a new leader did not move once the longest TTL had passed")
	}
}

func TestMovesCapAndPauseOnStall(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.Moves = config.Moves{MaxParallel: 2}
	})
	users := []string{"u1@example.com", "u2@example.com", "u3@example.com"}
	for _, u := range users {
		if _, err := n.Assign(t.Context(), u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseValid, At: time.Now()})
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b1", Value: StorageFailing, At: time.Now()})
	reqs := make([]MoveRequest, 0, len(users))
	for _, u := range users {
		reqs = append(reqs, MoveRequest{User: u, To: "b2", Reason: ReasonFlush})
	}
	if q, err := n.queueMoves(t.Context(), reqs, time.Now()); err != nil || q != 3 {
		t.Fatalf("queued %d %v", q, err)
	}
	n.runMoves(t.Context(), ls, time.Now())
	for _, m := range n.fsm.Moves() {
		if m.Running() {
			t.Fatal("a move started while a backend's storage check fails")
		}
	}
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b1", Value: StorageOK, At: time.Now()})
	n.runMoves(t.Context(), ls, time.Now())
	running := 0
	for _, m := range n.fsm.Moves() {
		if m.Running() {
			running++
		}
	}
	if running != 2 {
		t.Fatalf("%d moves run, want moves.max_parallel 2", running)
	}
}

func TestMoveWithoutKick(t *testing.T) {
	adm := &fakeAdmin{}
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = adm })
	if _, err := n.Assign(t.Context(), "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: time.Now()})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: time.Now()})
	mustCommit(t, n, opBackendDead, backendCmd{ID: "b1", Value: "manual"})
	if _, err := n.queueMoves(t.Context(), []MoveRequest{{User: "alice@example.com", To: "b2", Reason: ReasonAdmin}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	n.runMoves(t.Context(), ls, time.Now())
	m := moveOf(t, n, "alice@example.com")
	waitUntil(t, 5*time.Second, "this proxy's own ack", func() bool { return n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) })
	n.runMoves(t.Context(), ls, time.Now())
	if s := moveOf(t, n, "alice@example.com").Step; s != StepActivate {
		t.Fatalf("a move without the kick is at %s", s)
	}
	if len(adm.kicked()) != 0 {
		t.Fatal("a move without the kick kicked")
	}
}

// threeManual starts three proxies whose leader loops the test drives.
func threeManual(t *testing.T, set func(*Options)) (*testCluster, *Node, *leaderState) {
	t.Helper()
	c := newTestCluster(t, 3)
	peers := c.peerList(3)
	for i := range 3 {
		c.start(i, c.clusterConfig(i, peers, 3), func(o *Options) {
			o.manual = true
			o.Backends = threeBackends
			o.Probe = config.Probe{Interval: time.Second, FailRounds: 3}
			if set != nil {
				set(o)
			}
		})
	}
	c.waitLeases(0, 1, 2)
	l := c.leader()
	waitUntil(t, 5*time.Second, "leader state", func() bool { return l.ls.Load() != nil })
	ls := l.ls.Load()
	ls.since = time.Now().Add(-time.Hour)
	return c, l, ls
}

func probeRounds(ls *leaderState, proxy, backend string, up bool, rounds int) {
	for range rounds {
		ls.recordProbes(proxy, map[string]bool{backend: up}, time.Now())
	}
}

func health(t *testing.T, n *Node, id string) string {
	t.Helper()
	r, _ := n.fsm.Backend(id)
	return r.Health
}

func TestBackendDownRule(t *testing.T) {
	_, n, ls := threeManual(t, nil)
	probeRounds(ls, "p1", "b1", false, 3)
	n.evalHealth(t.Context(), ls, time.Now())
	if health(t, n, "b1") != HealthUp {
		t.Fatal("one proxy of three marked b1 down")
	}
	probeRounds(ls, "p2", "b1", false, 2)
	n.evalHealth(t.Context(), ls, time.Now())
	if health(t, n, "b1") != HealthUp {
		t.Fatal("two rounds marked b1 down with fail_rounds 3")
	}
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseValid, At: time.Now()})
	probeRounds(ls, "p2", "b1", false, 1)
	n.evalHealth(t.Context(), ls, time.Now())
	if health(t, n, "b1") != HealthUp {
		t.Fatal("b1 went down while its fence lease is valid and its storage passes")
	}
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b1", Value: StorageFailing, At: time.Now()})
	n.evalHealth(t.Context(), ls, time.Now())
	if health(t, n, "b1") != HealthDown {
		t.Fatal("b1 stayed up: a majority sees it down and its storage check fails")
	}
	probeRounds(ls, "p1", "b2", false, 3)
	probeRounds(ls, "p2", "b2", false, 3)
	n.evalHealth(t.Context(), ls, time.Now().Add(4*time.Second))
	if health(t, n, "b2") != HealthUp {
		t.Fatal("stale probe reports marked b2 down")
	}
	n.evalHealth(t.Context(), ls, time.Now())
	if health(t, n, "b2") != HealthDown {
		t.Fatal("b2 with no fence agent stayed up though a majority sees it down")
	}
}

func TestBackendUpRule(t *testing.T) {
	_, n, ls := threeManual(t, nil)
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: time.Now()})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: time.Now()})
	probeRounds(ls, "p1", "b1", true, 1)
	probeRounds(ls, "p2", "b1", true, 1)
	n.evalHealth(t.Context(), ls, time.Now())
	if health(t, n, "b1") != HealthDown {
		t.Fatal("b1 came up while its fence lease is expired")
	}
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseValid, At: time.Now()})
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b1", Value: StorageFailing, At: time.Now()})
	n.evalHealth(t.Context(), ls, time.Now())
	if health(t, n, "b1") != HealthDown {
		t.Fatal("b1 came up while its storage check fails")
	}
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b1", Value: StorageOK, At: time.Now()})
	n.evalHealth(t.Context(), ls, time.Now())
	if health(t, n, "b1") != HealthUp {
		t.Fatal("b1 stayed down with its probes, lease and storage check passing")
	}
	if got, ok := n.majorityUp(ls, time.Now()); !ok || len(got) != 1 || got[0] != "b1" {
		t.Fatalf("majority up %v %v", got, ok)
	}
}

func TestAgentRenewalsReachTheTable(t *testing.T) {
	var flushes []string
	var mu sync.Mutex
	_, n, ls := manualLeader(t, func(o *Options) {
		o.OnFlush = func(b, r string) {
			mu.Lock()
			flushes = append(flushes, b+":"+r)
			mu.Unlock()
		}
	})
	now := time.Now()
	stalled := now.Add(-3 * time.Second)
	ls.mu.Lock()
	ls.agents["b1"] = &agentRecord{renewed: now, until: now.Add(n.ttl()), report: AgentReport{ID: "b1", Dovecot: "100",
		Storage: StorageReport{State: StorageReportStalled, Since: stalled}}}
	ls.mu.Unlock()
	n.evalAgents(t.Context(), ls, now)
	r, _ := n.fsm.Backend("b1")
	if r.Lease != LeaseValid || r.Storage != StorageFailing || !r.StorageSince.Equal(stalled) || r.Dovecot != "100" {
		t.Fatalf("row %+v", r)
	}
	ls.mu.Lock()
	ls.agents["b1"].report = AgentReport{ID: "b1", Dovecot: "200", Storage: StorageReport{State: StorageReportOK}}
	ls.mu.Unlock()
	n.evalAgents(t.Context(), ls, now)
	if r, _ = n.fsm.Backend("b1"); r.Storage != StorageOK || r.Dovecot != "200" {
		t.Fatalf("row %+v", r)
	}
	later := now.Add(2 * n.ttl())
	n.evalAgents(t.Context(), ls, later)
	if r, _ = n.fsm.Backend("b1"); r.Lease != LeaseExpired || !r.LeaseSince.Equal(now.Add(n.ttl())) {
		t.Fatalf("an expired agent lease: %+v", r)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(flushes) != 2 || flushes[0] != "b1:storage" || flushes[1] != "b1:restart" {
		t.Fatalf("flushes %v", flushes)
	}
}

// deadBackend puts b1 down with its fence lease expired at since and alice on it.
func deadBackend(t *testing.T, n *Node, since time.Time) {
	t.Helper()
	if _, err := n.Assign(t.Context(), "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: since})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: since})
}

func TestFailoverNeedsTheMarginAndTheConfirmer(t *testing.T) {
	conf := &fakeConfirmer{dead: true}
	_, n, ls := manualLeader(t, func(o *Options) { o.Confirmer = conf })
	since := time.Now()
	deadBackend(t, n, since)
	n.evalFailover(t.Context(), ls, since.Add(2*n.ttl()-time.Millisecond))
	if conf.count() != 0 {
		t.Fatal("the confirmer ran before the lease had been expired for two TTLs")
	}
	n.evalFailover(t.Context(), ls, since.Add(2*n.ttl()))
	waitUntil(t, 5*time.Second, "the confirmer's answer", func() bool {
		n.evalFailover(t.Context(), ls, since.Add(2*n.ttl()))
		r, _ := n.fsm.Backend("b1")
		return r.Dead
	})
	if conf.count() != 1 {
		t.Fatalf("confirmer calls %d", conf.count())
	}
	r, _ := n.fsm.Backend("b1")
	if !r.Dead || r.DeadBy != "command" {
		t.Fatalf("b1 %+v", r)
	}
	m := moveOf(t, n, "alice@example.com")
	if m.To != "b2" || m.Reason != ReasonFailover {
		t.Fatalf("failover move %+v", m)
	}
	if got := testutil.ToFloat64(n.m.mv.failovers.WithLabelValues("command")); got != 1 {
		t.Fatalf("failovers %v", got)
	}
}

func TestFailoverWaitsWhenTheConfirmerCannotSettle(t *testing.T) {
	conf := &fakeConfirmer{err: errors.New("hung node")}
	_, n, ls := manualLeader(t, func(o *Options) { o.Confirmer = conf })
	since := time.Now().Add(-time.Hour)
	deadBackend(t, n, since)
	n.evalFailover(t.Context(), ls, time.Now())
	waitUntil(t, 5*time.Second, "the confirmer's run", func() bool { return conf.count() == 1 })
	for range 3 {
		n.evalFailover(t.Context(), ls, time.Now())
		time.Sleep(20 * time.Millisecond)
	}
	if conf.count() != 1 {
		t.Fatalf("confirmer calls %d, want one before its retry time", conf.count())
	}
	if _, ok := n.fsm.Move("alice@example.com"); ok {
		t.Fatal("a move without confirmation")
	}
	if _, err := n.BackendOp(t.Context(), "confirm-dead", "b1", adminReq()); err != nil {
		t.Fatal(err)
	}
	n.evalFailover(t.Context(), ls, time.Now())
	if _, ok := n.fsm.Move("alice@example.com"); !ok {
		t.Fatal("no move after confirm-dead")
	}
	if got := testutil.ToFloat64(n.m.mv.failovers.WithLabelValues("manual")); got != 1 {
		t.Fatalf("manual failovers %v", got)
	}
}

func TestManualConfirmerNeverRuns(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Failover = config.Failover{Confirm: config.ConfirmManual} })
	deadBackend(t, n, time.Now().Add(-time.Hour))
	n.evalFailover(t.Context(), ls, time.Now())
	if r, _ := n.fsm.Backend("b1"); r.Dead {
		t.Fatal("manual confirmed a backend dead")
	}
}

func TestStorageWideStallMovesNobody(t *testing.T) {
	conf := &fakeConfirmer{dead: true}
	_, n, ls := manualLeader(t, func(o *Options) { o.Confirmer = conf })
	deadBackend(t, n, time.Now().Add(-time.Hour))
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b1", Value: StorageFailing, At: time.Now()})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b2", Value: LeaseValid, At: time.Now()})
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b2", Value: StorageFailing, At: time.Now()})
	n.evalFailover(t.Context(), ls, time.Now())
	if conf.count() != 0 {
		t.Fatal("the fence command ran during a storage-wide stall")
	}
	if _, ok := n.fsm.Move("alice@example.com"); ok {
		t.Fatal("a move during a storage-wide stall")
	}
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b2", Value: StorageOK, At: time.Now()})
	waitUntil(t, 5*time.Second, "b1 confirmed dead once only its storage fails", func() bool {
		n.evalFailover(t.Context(), ls, time.Now())
		r, _ := n.fsm.Backend("b1")
		return r.Dead
	})
	if conf.count() != 1 {
		t.Fatalf("confirmer calls %d", conf.count())
	}
	n.evalFailover(t.Context(), ls, time.Now())
	n.runMoves(t.Context(), ls, time.Now())
	if m := moveOf(t, n, "alice@example.com"); m.Step != StepStop {
		t.Fatalf("alice's failover move %+v did not start: b1's failing storage, from an agent whose lease expired, still pauses the moves", m)
	}
}

func TestMaintenanceBackendDoesNotFailOver(t *testing.T) {
	conf := &fakeConfirmer{dead: true}
	_, n, ls := manualLeader(t, func(o *Options) { o.Confirmer = conf })
	deadBackend(t, n, time.Now().Add(-time.Hour))
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b1", Value: AdminMaintenance})
	n.evalFailover(t.Context(), ls, time.Now())
	if conf.count() != 0 {
		t.Fatal("a backend in maintenance failed over")
	}
}

func TestFirstContactWaitsForTheAgent(t *testing.T) {
	_, n, ls := manualLeader(t, nil)
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseValid, At: time.Now()})
	ls.mu.Lock()
	ls.agents["b1"] = &agentRecord{renewed: time.Now(), until: time.Now().Add(n.ttl())}
	ls.mu.Unlock()
	go func() {
		time.Sleep(300 * time.Millisecond)
		ls.mu.Lock()
		ls.agents["b1"].index = 1 << 40
		ls.mu.Unlock()
	}()
	start := time.Now()
	b, _, err := n.RouteWant(t.Context(), "alice@example.com", route.Want{Backend: "b1"})
	if err != nil || b.ID != "b1" {
		t.Fatalf("route %v %v", b, err)
	}
	if took := time.Since(start); took < 250*time.Millisecond {
		t.Fatalf("first contact answered after %s, before b1's agent had the assignment", took)
	}
}

func TestAckWaitsForLMTP(t *testing.T) {
	var mu sync.Mutex
	inFlight := 1
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.InFlight = func(string) int {
			mu.Lock()
			defer mu.Unlock()
			return inFlight
		}
	})
	m := startMove(t, n, ls, "alice@example.com", "b1", "b2")
	time.Sleep(time.Second)
	if n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) {
		t.Fatal("this proxy acked with an LMTP transaction in flight for alice")
	}
	mu.Lock()
	inFlight = 0
	mu.Unlock()
	waitUntil(t, 5*time.Second, "the ack", func() bool { return n.proxiesAcked(ls, m.User, m.Epoch, time.Now()) })
}
