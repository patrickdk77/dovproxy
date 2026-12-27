package cluster

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/admin"
)

func TestBackendOpsThroughAFollower(t *testing.T) {
	adm := &fakeAdmin{}
	var mu sync.Mutex
	flushes, kicks := map[string]int{}, map[string]int{}
	c := newTestCluster(t, 3)
	peers := c.peerList(3)
	for i := range 3 {
		c.start(i, c.clusterConfig(i, peers, 3), func(o *Options) {
			o.Backends, o.Admin, o.manual = threeBackends, adm, true
			o.OnFlush = func(b, r string) {
				mu.Lock()
				flushes[b+":"+r]++
				mu.Unlock()
			}
			o.OnKick = func(u string) {
				mu.Lock()
				kicks[u]++
				mu.Unlock()
			}
		})
	}
	c.waitLeases(0, 1, 2)
	_, f := c.follower()
	ctx := t.Context()
	listeners(t, c.leader(), []string{"b1", "b2"}, []string{"b3"})
	var se *admin.StatusError
	if _, err := f.BackendOp(ctx, "add", "b4", admin.BackendRequest{Address: "192.0.2.14", Group: "archive", Weight: 2}); err != nil {
		t.Fatal(err)
	}
	bs, _ := f.Backends(ctx)
	if i := slices.IndexFunc(bs, func(b admin.BackendInfo) bool { return b.ID == "b4" }); i < 0 || bs[i].Source != SourceCLI || bs[i].Weight != 2 || bs[i].Group != "archive" {
		t.Fatalf("backends %+v", bs)
	}
	for _, op := range []string{"maintenance", "drain", "activate"} {
		if _, err := f.BackendOp(ctx, op, "b4", admin.BackendRequest{}); err != nil {
			t.Fatal(op, err)
		}
		r, _ := f.fsm.Backend("b4")
		want := map[string]string{"maintenance": AdminMaintenance, "drain": AdminDraining, "activate": AdminActive}[op]
		if r.Admin != want {
			t.Fatalf("after %s: %s", op, r.Admin)
		}
	}
	if _, err := f.BackendOp(ctx, "weight", "b4", admin.BackendRequest{Weight: 3}); err != nil {
		t.Fatal(err)
	}
	if r, _ := f.fsm.Backend("b4"); r.Weight != 3 {
		t.Fatalf("weight %v", r.Weight)
	}
	if _, err := f.BackendOp(ctx, "confirm-dead", "b4", admin.BackendRequest{}); !errors.As(err, &se) || se.Code != http.StatusBadRequest {
		t.Fatalf("confirm-dead of an up backend: %v", err)
	}
	if _, err := f.BackendOp(ctx, "flush-cache", "b2", admin.BackendRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Assign(ctx, "alice@example.com", "b4"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.BackendOp(ctx, "remove", "b4", admin.BackendRequest{}); !errors.As(err, &se) || !strings.Contains(err.Error(), "users") {
		t.Fatalf("remove of a backend with users: %v", err)
	}
	if _, err := f.BackendOp(ctx, "remove", "b9", admin.BackendRequest{}); !errors.As(err, &se) || se.Code != http.StatusNotFound {
		t.Fatalf("remove of an unknown backend: %v", err)
	}
	res, err := f.BackendOp(ctx, "drain", "b4", admin.BackendRequest{Flush: true})
	if err != nil || len(res.Moves) != 1 || res.Moves[0] != (admin.PlannedMove{User: "alice@example.com", From: "b4", To: "b3"}) || res.Queued != 1 {
		t.Fatalf("drain with flush: %+v %v", res, err)
	}
	k, err := f.KickUser(ctx, "Alice@Example.com")
	if err != nil || k.Kicked != 1 || k.User != "alice@example.com" {
		t.Fatalf("kick %+v %v", k, err)
	}
	waitUntil(t, 5*time.Second, "the signals on every proxy", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return flushes["b2:flush"] == 3 && kicks["alice@example.com"] == 3
	})
	if got := adm.kicked(); len(got) != 1 || got[0] != "b4:alice@example.com" {
		t.Fatalf("doveadm kicks %v", got)
	}
}

func TestMoveUserAndRebalance(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	var se *admin.StatusError
	if _, err := n.MoveUser(ctx, "nobody@example.com", "b2"); !errors.As(err, &se) || se.Code != http.StatusNotFound {
		t.Fatalf("move of an unassigned user: %v", err)
	}
	if _, err := n.Assign(ctx, "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.MoveUser(ctx, "alice@example.com", "b1"); !errors.As(err, &se) || se.Code != http.StatusBadRequest {
		t.Fatalf("move to the same backend: %v", err)
	}
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b2", Value: AdminDraining})
	if _, err := n.MoveUser(ctx, "alice@example.com", "b2"); !errors.As(err, &se) || !strings.Contains(err.Error(), "draining") {
		t.Fatalf("move to a draining backend: %v", err)
	}
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b2", Value: AdminActive})
	m, err := n.MoveUser(ctx, "alice@example.com", "b2")
	if err != nil || m.Step != StepQueued || m.From != "b1" || m.To != "b2" || m.Reason != ReasonAdmin {
		t.Fatalf("move %+v %v", m, err)
	}
	users := make([]string, 0, 30)
	for i := range 30 {
		users = append(users, strings.Repeat("x", i)+"@example.com")
	}
	if _, err = n.Import(ctx, "b1", users); err != nil {
		t.Fatal(err)
	}
	dry, err := n.Rebalance(ctx, true)
	if err != nil || !dry.DryRun || dry.Queued != 0 || len(dry.Moves) == 0 {
		t.Fatalf("dry run %+v %v", dry, err)
	}
	for _, p := range dry.Moves {
		if p.From != "b1" || p.To != "b2" {
			t.Fatalf("planned %+v: users without a group move only between b1 and b2", p)
		}
		if p.User == "alice@example.com" {
			t.Fatal("the plan lists alice, whose move is queued already")
		}
	}
	if len(dry.Skipped) != 1 || dry.Skipped[0].User != "alice@example.com" || !strings.Contains(dry.Skipped[0].Reason, "move to b2 is queued") {
		t.Fatalf("skipped %+v, want alice and her queued move", dry.Skipped)
	}
	if len(n.fsm.Moves()) != 1 {
		t.Fatal("a dry run queued moves")
	}
	real, err := n.Rebalance(ctx, false)
	if err != nil || real.Queued != len(dry.Moves) || len(real.Moves) != len(dry.Moves) {
		t.Fatalf("rebalance queued %d of %d planned: %v", real.Queued, len(real.Moves), err)
	}
}

// A drain -flush of the only active backend of a group moves nobody and lists each of
// its users with the reason, so it never reads as done while they remain.
func TestDrainListsUsersNoBackendCanTake(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	if _, err := n.Assign(ctx, "alice@example.com", "b3"); err != nil {
		t.Fatal(err)
	}
	res, err := n.BackendOp(ctx, "drain", "b3", admin.BackendRequest{Flush: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Moves) != 0 || len(res.Skipped) != 1 || res.Skipped[0].User != "alice@example.com" ||
		!strings.Contains(res.Skipped[0].Reason, `no up and active backend in group "archive"`) {
		t.Fatalf("drain -flush of the only archive backend: %+v", res)
	}
}

// A user move whose request the FSM skipped, because a failover pass sent the queued
// move it read elsewhere first, fails with a conflict, through a follower too, and
// leaves the failover move as it is. Run again, it takes that move's place.
func TestUserMoveSaysWhenAnotherMoveTookThePlaceOfTheOneItRead(t *testing.T) {
	var lead atomic.Pointer[Node]
	var armed atomic.Bool
	errs := make(chan error, 1)
	c := newTestCluster(t, 3)
	peers := c.peerList(3)
	for i := range 3 {
		c.start(i, c.clusterConfig(i, peers, 3), func(o *Options) {
			o.Backends, o.Admin, o.manual = fourBackends, &fakeAdmin{}, true
			o.beforeApply = func(cmd command) {
				if cmd.Op != opMoveQueue || len(cmd.M.Queue) != 1 || cmd.M.Queue[0].Reason != ReasonAdmin || !armed.CompareAndSwap(true, false) {
					return
				}
				l := lead.Load()
				m, _ := l.fsm.Move("alice@example.com")
				_, _, err := l.queueReqs(context.Background(), []MoveRequest{{User: "alice@example.com", To: "b4", Reason: ReasonFailover, Replaces: m.Created}}, time.Now(), true)
				errs <- err
			}
		})
	}
	c.waitLeases(0, 1, 2)
	l := c.leader()
	lead.Store(l)
	_, f := c.follower()
	ctx := t.Context()
	if _, err := l.Assign(ctx, "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if q, err := l.queueMoves(ctx, []MoveRequest{{User: "alice@example.com", To: "b2", Reason: ReasonFailover}}, time.Now().Add(-time.Minute)); err != nil || q != 1 {
		t.Fatalf("queued %d %v", q, err)
	}
	armed.Store(true)
	var se *admin.StatusError
	_, err := f.MoveUser(ctx, "alice@example.com", "b2")
	if armed.Load() {
		t.Fatalf("the admin's request made no commit for the redirect to race: %v", err)
	}
	if rerr := <-errs; rerr != nil {
		t.Fatalf("the redirect: %v", rerr)
	}
	if !errors.As(err, &se) || se.Code != http.StatusConflict || err.Error() != "the user's queued move changed; run the move again" {
		t.Fatalf("a user move the FSM skipped: %v", err)
	}
	if m := moveOf(t, l, "alice@example.com"); m.To != "b4" || m.Reason != ReasonFailover {
		t.Fatalf("alice's move after the redirect: %+v", m)
	}
	m, err := f.MoveUser(ctx, "alice@example.com", "b2")
	if err != nil || m.To != "b2" || m.Reason != ReasonAdmin {
		t.Fatalf("the user move run again: %+v %v", m, err)
	}
}

// windowLeader starts a manual leader on four backends that runs the function a test
// stores in window just before it commits the next request of a user move.
func windowLeader(t *testing.T) (*Node, *atomic.Pointer[func()]) {
	t.Helper()
	window := &atomic.Pointer[func()]{}
	_, n, _ := manualLeader(t, func(o *Options) {
		o.Backends, o.Admin = fourBackends, &fakeAdmin{}
		o.beforeApply = func(cmd command) {
			if cmd.Op != opMoveQueue || !cmd.M.Replace || len(cmd.M.Queue) != 1 {
				return
			}
			if f := window.Swap(nil); f != nil {
				(*f)()
			}
		}
	})
	for _, u := range []string{"alice", "bob", "carol", "dave", "erin"} {
		if _, err := n.Assign(t.Context(), u+"@example.com", "b1"); err != nil {
			t.Fatal(err)
		}
	}
	return n, window
}

// queueFor queues user's move to backend to, in place of the user's queued move.
func queueFor(t *testing.T, n *Node, user, to, reason string) {
	t.Helper()
	m, _ := n.fsm.Move(user)
	if q, _, err := n.queueReqs(context.Background(), []MoveRequest{{User: user, To: to, Reason: reason, Replaces: m.Created}}, time.Now(), true); err != nil || q != 1 {
		t.Errorf("queueing %s's move to %s: %d %v", user, to, q, err)
	}
}

// startFor starts user's queued move.
func startFor(t *testing.T, n *Node, user string) {
	t.Helper()
	m, _ := n.fsm.Move(user)
	now := time.Now()
	if _, err := n.commitM(context.Background(), opMoveStart, user, moveCmd{At: now, Deadline: now.Add(time.Minute), Created: m.Created}); err != nil {
		t.Errorf("starting %s's move: %v", user, err)
	}
}

// inWindow runs during just before move's request commits, and fails the test when
// move made no commit for it.
func inWindow[T any](t *testing.T, window *atomic.Pointer[func()], during func(), move func() (T, error)) (T, error) {
	t.Helper()
	window.Store(&during)
	v, err := move()
	if window.Load() != nil {
		t.Fatalf("the move made no commit to race: %v", err)
	}
	return v, err
}

func isConflict(err error, text string) bool {
	var se *admin.StatusError
	return errors.As(err, &se) && se.Code == http.StatusConflict && err.Error() == text
}

// A user move whose request the FSM skipped, because a failover move of the user to the
// same backend was queued between its read and its commit, fails with a conflict and
// leaves the failover move as it is. Run again, it takes that move's place. A
// database-field request still answers as the failover move, and an admin's request
// that loses to an admin move, or to a move to its backend that started, answers as
// that move.
func TestUserMoveSaysWhenAMoveToItsBackendTookThePlaceOfTheOneItRead(t *testing.T) {
	n, window := windowLeader(t)
	ctx := t.Context()
	alice, bob, carol, dave, erin := "alice@example.com", "bob@example.com", "carol@example.com", "dave@example.com", "erin@example.com"
	queueFor(t, n, bob, "b4", ReasonFailover)
	queueFor(t, n, erin, "b2", ReasonFailover)
	for _, u := range []string{alice, bob} {
		_, err := inWindow(t, window, func() { queueFor(t, n, u, "b2", ReasonFailover) }, func() (admin.MoveInfo, error) {
			return n.MoveUser(ctx, u, "b2")
		})
		if !isConflict(err, "the user's queued move changed; run the move again") {
			t.Errorf("%s's user move after a failover move to b2 took the place of the one it read: %v", u, err)
		}
		if m := moveOf(t, n, u); m.To != "b2" || m.Reason != ReasonFailover || m.Step != StepQueued {
			t.Errorf("%s's move after the conflict: %+v", u, m)
		}
		if m, err := n.MoveUser(ctx, u, "b2"); err != nil || m.To != "b2" || m.Reason != ReasonAdmin {
			t.Errorf("%s's user move run again: %+v %v", u, m, err)
		}
	}
	resp, err := inWindow(t, window, func() { queueFor(t, n, carol, "b2", ReasonFailover) }, func() (moveResp, error) {
		return n.leaderMove(ctx, MoveRequest{User: carol, To: "b2", Reason: ReasonWant})
	})
	if err != nil || resp.Move.To != "b2" || resp.Move.Reason != ReasonFailover {
		t.Errorf("carol's database-field request after a failover move to b2 took its place: %+v %v", resp.Move, err)
	}
	m, err := inWindow(t, window, func() {
		if _, lerr := n.leaderMove(ctx, MoveRequest{User: dave, To: "b2"}); lerr != nil {
			t.Errorf("the other user move of dave: %v", lerr)
		}
	}, func() (admin.MoveInfo, error) { return n.MoveUser(ctx, dave, "b2") })
	if err != nil || m.To != "b2" || m.Reason != ReasonAdmin {
		t.Errorf("dave's user move after another user move to b2 took its place: %+v %v", m, err)
	}
	m, err = inWindow(t, window, func() { startFor(t, n, erin) }, func() (admin.MoveInfo, error) {
		return n.MoveUser(ctx, erin, "b2")
	})
	if err != nil || m.To != "b2" || m.Reason != ReasonFailover || m.Step != StepStop {
		t.Errorf("erin's user move after the failover move to b2 it read started: %+v %v", m, err)
	}
}

// An admin's user move while the user's move to another backend runs fails with a
// conflict that names that backend, whether the move started before the request read it
// or just before it committed, and leaves the running move as it is. A user move to the
// backend the running move goes to, and a database-field request, answer as the running
// move.
func TestUserMoveWhileAMoveElsewhereRunsIsAConflict(t *testing.T) {
	n, window := windowLeader(t)
	ctx := t.Context()
	alice, bob := "alice@example.com", "bob@example.com"
	const running = "the user's move to b4 is already running; run the move again once it finishes"
	queueFor(t, n, alice, "b4", ReasonDrain)
	startFor(t, n, alice)
	if _, err := n.MoveUser(ctx, alice, "b2"); !isConflict(err, running) {
		t.Errorf("a user move to b2 while alice's move to b4 runs: %v", err)
	}
	if m := moveOf(t, n, alice); m.To != "b4" || m.Reason != ReasonDrain || m.Step != StepStop {
		t.Errorf("alice's move after the conflict: %+v", m)
	}
	if m, err := n.MoveUser(ctx, alice, "b4"); err != nil || m.To != "b4" || m.Step != StepStop {
		t.Errorf("a user move to b4 while alice's move to b4 runs: %+v %v", m, err)
	}
	if resp, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "b2", Reason: ReasonWant}); err != nil || resp.Move.To != "b4" {
		t.Errorf("a database-field request for b2 while alice's move to b4 runs: %+v %v", resp.Move, err)
	}
	queueFor(t, n, bob, "b4", ReasonDrain)
	_, err := inWindow(t, window, func() { startFor(t, n, bob) }, func() (admin.MoveInfo, error) {
		return n.MoveUser(ctx, bob, "b2")
	})
	if !isConflict(err, running) {
		t.Errorf("a user move to b2 whose read found bob's queued move to b4, which started before it committed: %v", err)
	}
	if m := moveOf(t, n, bob); m.To != "b4" || m.Step != StepStop {
		t.Errorf("bob's move after the conflict: %+v", m)
	}
}
