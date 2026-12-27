package cluster

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/config"
	"dovproxy/internal/route"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// gateConfirmer answers dead once release closes; until then a run waits.
type gateConfirmer struct {
	release chan struct{}
	calls   atomic.Int32
}

func (g *gateConfirmer) Name() string         { return "command" }
func (g *gateConfirmer) Retry() time.Duration { return 0 }
func (g *gateConfirmer) Confirm(ctx context.Context, _ string, _, _ time.Time) (bool, error) {
	g.calls.Add(1)
	select {
	case <-g.release:
		return true, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// failingConfirmer cannot settle anything and may be asked again at once.
type failingConfirmer struct{ calls atomic.Int32 }

func (f *failingConfirmer) Name() string         { return "command" }
func (f *failingConfirmer) Retry() time.Duration { return 0 }
func (f *failingConfirmer) Confirm(context.Context, string, time.Time, time.Time) (bool, error) {
	f.calls.Add(1)
	return false, errors.New("BMC unreachable")
}

// A confirmer that takes its time never holds the leader loop, and only one run is in
// flight for a backend.
func TestSlowConfirmerDoesNotHoldTheLeader(t *testing.T) {
	conf := &gateConfirmer{release: make(chan struct{})}
	_, n, ls := manualLeader(t, func(o *Options) { o.Confirmer = conf })
	deadBackend(t, n, time.Now().Add(-time.Hour))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 5 {
			n.evalFailover(t.Context(), ls, time.Now())
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(conf.release)
		t.Fatal("evalFailover waited for the confirmer")
	}
	waitUntil(t, 5*time.Second, "the confirmer's run", func() bool { return conf.calls.Load() == 1 })
	n.evalFailover(t.Context(), ls, time.Now())
	if got := conf.calls.Load(); got != 1 {
		t.Fatalf("%d runs in flight for b1", got)
	}
	close(conf.release)
	waitUntil(t, 5*time.Second, "b1 confirmed dead", func() bool {
		n.evalFailover(t.Context(), ls, time.Now())
		r, _ := n.fsm.Backend("b1")
		return r.Dead
	})
}

// A confirmer that keeps failing the same way is logged once.
func TestConfirmerFailureLoggedOnce(t *testing.T) {
	conf := &failingConfirmer{}
	c, n, ls := manualLeader(t, func(o *Options) { o.Confirmer = conf })
	deadBackend(t, n, time.Now().Add(-time.Hour))
	waitUntil(t, 5*time.Second, "five runs", func() bool {
		n.evalFailover(t.Context(), ls, time.Now())
		return conf.calls.Load() >= 5
	})
	n.evalFailover(t.Context(), ls, time.Now())
	if got := strings.Count(c.logs[0].String(), "the confirmer could not settle"); got != 1 {
		t.Fatalf("%d warnings for one failure repeated", got)
	}
}

// The down rule logs a backend down only once the commit went through: a proxy that is
// not the leader commits nothing and logs nothing.
func TestHealthLoggedAfterTheCommit(t *testing.T) {
	c, l, _ := threeManual(t, nil)
	var f *Node
	fi := 0
	for i, n := range c.nodes {
		if n != l {
			f, fi = n, i
		}
	}
	fls := newLeaderState(f, time.Now(), 0)
	probeRounds(fls, "p1", "b1", false, 3)
	probeRounds(fls, "p2", "b1", false, 3)
	probeRounds(fls, "p3", "b1", false, 3)
	f.evalHealth(t.Context(), fls, time.Now())
	if health(t, f, "b1") != HealthUp {
		t.Fatal("a follower marked b1 down")
	}
	if strings.Contains(c.logs[fi].String(), "backend marked down") {
		t.Fatal("a follower logged a down mark it could not commit")
	}
}

// A failover counts when the leader moves the backend's users, not when an admin
// confirms it dead: a backend that comes back first never failed over.
func TestFailoverCountsWhenItRuns(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Failover.Confirm = "manual" })
	deadBackend(t, n, time.Now())
	if _, err := n.BackendOp(t.Context(), "confirm-dead", "b1", adminReq()); err != nil {
		t.Fatal(err)
	}
	n.evalFailover(t.Context(), ls, time.Now())
	if got := testutil.ToFloat64(n.m.mv.failovers.WithLabelValues("manual")); got != 0 {
		t.Fatalf("manual failovers %v before the margin passed", got)
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthUp, At: time.Now()})
	n.evalFailover(t.Context(), ls, time.Now().Add(time.Hour))
	if got := testutil.ToFloat64(n.m.mv.failovers.WithLabelValues("manual")); got != 0 {
		t.Fatalf("manual failovers %v for a backend that came back", got)
	}
	if _, ok := n.fsm.Move("alice@example.com"); ok {
		t.Fatal("a move off a backend that came back")
	}
}

// confirm-dead needs a down backend whose fence agent's lease expired. Within the
// failover margin it says when the users move.
func TestConfirmDeadNeedsAnExpiredLease(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: time.Now()})
	var se *admin.StatusError
	if _, err := n.BackendOp(ctx, "confirm-dead", "b1", adminReq()); !errors.As(err, &se) || se.Code != http.StatusBadRequest || !strings.Contains(err.Error(), "no fence agent") {
		t.Fatalf("confirm-dead with no agent: %v", err)
	}
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseValid, At: time.Now()})
	if _, err := n.BackendOp(ctx, "confirm-dead", "b1", adminReq()); err == nil || !strings.Contains(err.Error(), "still holds its lease") {
		t.Fatalf("confirm-dead with a valid lease: %v", err)
	}
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: time.Now()})
	res, err := n.BackendOp(ctx, "confirm-dead", "b1", adminReq())
	if err != nil || !strings.Contains(res.Note, "two lease TTLs") {
		t.Fatalf("confirm-dead within the margin: %+v %v", res, err)
	}
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b2", Value: LeaseExpired, At: time.Now().Add(-time.Hour)})
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b2", Value: HealthDown, At: time.Now()})
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthUp, At: time.Now()})
	if res, err := n.BackendOp(ctx, "confirm-dead", "b2", adminReq()); err != nil || res.Note != "" {
		t.Fatalf("confirm-dead past the margin: %+v %v", res, err)
	}
}

// onceConfirmer answers dead on its first run and cannot settle any other.
type onceConfirmer struct {
	release chan struct{}
	calls   atomic.Int32
}

func (o *onceConfirmer) Name() string         { return "command" }
func (o *onceConfirmer) Retry() time.Duration { return 0 }
func (o *onceConfirmer) Confirm(ctx context.Context, _ string, _, _ time.Time) (bool, error) {
	if o.calls.Add(1) > 1 {
		return false, errors.New("cannot tell")
	}
	select {
	case <-o.release:
		return true, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// A confirmer's answer counts only for the down period it was asked about: a backend
// that came up and went down again while the run was in flight is asked again.
func TestConfirmerAnswerBelongsToItsDownPeriod(t *testing.T) {
	conf := &onceConfirmer{release: make(chan struct{})}
	_, n, ls := manualLeader(t, func(o *Options) { o.Confirmer = conf })
	deadBackend(t, n, time.Now().Add(-time.Hour))
	n.evalFailover(t.Context(), ls, time.Now())
	waitUntil(t, 5*time.Second, "the first run", func() bool { return conf.calls.Load() == 1 })
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthUp, At: time.Now()})
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: time.Now().Add(-time.Minute)})
	close(conf.release)
	time.Sleep(100 * time.Millisecond)
	waitUntil(t, 5*time.Second, "a run for the new down period", func() bool {
		n.evalFailover(t.Context(), ls, time.Now())
		return conf.calls.Load() >= 2
	})
	n.evalFailover(t.Context(), ls, time.Now())
	if r, _ := n.fsm.Backend("b1"); r.Dead {
		t.Fatal("an answer for an earlier down period confirmed b1 dead")
	}
}

var fourBackends = append(slices.Clone(threeBackends), config.StaticBackend{ID: "b4", Address: "192.0.2.14"})

// longDead puts b down long enough ago for the failover margin, with an expired lease
// and a dead mark.
func longDead(t *testing.T, n *Node, b string) {
	t.Helper()
	at := time.Now().Add(-time.Hour)
	mustCommit(t, n, opBackendHealth, backendCmd{ID: b, Value: HealthDown, At: at})
	mustCommit(t, n, opBackendLease, backendCmd{ID: b, Value: LeaseExpired, At: at})
	mustCommit(t, n, opBackendDead, backendCmd{ID: b, Value: "manual"})
}

// A failover sends a queued move whose target went down to another backend of the
// group, and leaves an admin move to a backend that still takes users.
func TestFailoverRedirectsAQueuedMoveWhoseTargetWentDown(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Backends = fourBackends })
	layout(t, n, []string{"b1", "b2", "b3", "b4"})
	ctx := t.Context()
	for _, u := range []string{"alice@example.com", "carol@example.com"} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: "carol@example.com", To: "b3"}); err != nil {
		t.Fatal(err)
	}
	longDead(t, n, "b1")
	if _, err := n.queueMoves(ctx, []MoveRequest{{User: "alice@example.com", To: "b2", Reason: ReasonFailover}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	n.evalFailover(ctx, ls, time.Now())
	if m := moveOf(t, n, "alice@example.com"); m.To != "b2" {
		t.Fatalf("alice's move to b2, which is up, went to %s", m.To)
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b2", Value: HealthDown, At: time.Now()})
	n.evalFailover(ctx, ls, time.Now())
	if m := moveOf(t, n, "alice@example.com"); m.To != "b4" || m.Step != StepQueued || m.Reason != ReasonFailover {
		t.Fatalf("alice's move after b2 went down: %+v, want a queued failover move to b4", m)
	}
	if m := moveOf(t, n, "carol@example.com"); m.To != "b3" || m.Reason != ReasonAdmin {
		t.Fatalf("carol's admin move to b3: %+v", m)
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveCancelled)); got != 1 {
		t.Fatalf("canceled moves %v, want the one replaced", got)
	}
}

// A user whose database fields pin it to the dead backend stays there with the temp
// failure until the backend is back or an admin moves it; the other users move.
func TestFailoverLeavesUsersPinnedToTheDeadBackend(t *testing.T) {
	_, n, ls := manualLeader(t, nil)
	ctx := t.Context()
	for _, u := range []string{"alice@example.com", "bob@example.com"} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := n.leaderWant(ctx, wantReq{User: "alice@example.com", Backend: "b1"}); err != nil {
		t.Fatal(err)
	}
	longDead(t, n, "b1")
	n.evalFailover(ctx, ls, time.Now())
	if _, ok := n.fsm.Move("alice@example.com"); ok {
		t.Fatal("failover moved a user pinned to the dead backend")
	}
	if m := moveOf(t, n, "bob@example.com"); m.To != "b2" {
		t.Fatalf("bob's failover move %+v", m)
	}
	if _, _, err := n.RouteWant(ctx, "alice@example.com", route.Want{Backend: "b1"}); !errors.Is(err, route.ErrPinUnavailable) {
		t.Fatalf("alice's login: %v", err)
	}
	if _, err := n.MoveUser(ctx, "alice@example.com", "b2"); err != nil {
		t.Fatalf("an admin move of the pinned user: %v", err)
	}
}

// A failover counts once a move is queued: not for a backend with no user to move, and
// not again when a new leader sends the same down period's moves elsewhere.
func TestFailoverCountsOnlyQueuedMoves(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Backends = fourBackends })
	ctx := t.Context()
	count := func() float64 { return testutil.ToFloat64(n.m.mv.failovers.WithLabelValues("manual")) }
	longDead(t, n, "b4")
	n.evalFailover(ctx, ls, time.Now())
	if got := count(); got != 0 {
		t.Fatalf("failovers %v for a backend with no users", got)
	}
	if _, err := n.Assign(ctx, "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	longDead(t, n, "b1")
	n.evalFailover(ctx, ls, time.Now())
	if got, m := count(), moveOf(t, n, "alice@example.com"); got != 1 || m.To != "b2" {
		t.Fatalf("failovers %v, alice's move %+v", got, m)
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b4", Value: HealthUp, At: time.Now()})
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b2", Value: HealthDown, At: time.Now()})
	fresh := newLeaderState(n, time.Now(), ls.term)
	n.evalFailover(ctx, fresh, time.Now())
	if got, m := count(), moveOf(t, n, "alice@example.com"); got != 1 || m.To != "b4" {
		t.Fatalf("after a new leader sent the move to b4: failovers %v, alice's move %+v", got, m)
	}
}

// A confirmer run still in flight when the backend comes up and goes down again holds
// back the next run, so one backend never has two runs at once.
func TestConfirmerRunCarriesOverANewDownPeriod(t *testing.T) {
	conf := &gateConfirmer{release: make(chan struct{})}
	_, n, ls := manualLeader(t, func(o *Options) { o.Confirmer = conf })
	deadBackend(t, n, time.Now().Add(-time.Hour))
	n.evalFailover(t.Context(), ls, time.Now())
	waitUntil(t, 5*time.Second, "the first run", func() bool { return conf.calls.Load() == 1 })
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthUp, At: time.Now()})
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: time.Now().Add(-time.Minute)})
	for range 5 {
		n.evalFailover(t.Context(), ls, time.Now())
	}
	time.Sleep(100 * time.Millisecond)
	if got := conf.calls.Load(); got != 1 {
		t.Fatalf("%d runs for b1 while the first was in flight", got)
	}
	close(conf.release)
	waitUntil(t, 5*time.Second, "a run for the new down period", func() bool {
		n.evalFailover(t.Context(), ls, time.Now())
		return conf.calls.Load() == 2
	})
}

// The storage and restart lines are logged only once their commit went through: a
// proxy that is not the leader commits nothing and logs nothing.
func TestAgentReportsLoggedAfterTheCommit(t *testing.T) {
	c, l, _ := threeManual(t, nil)
	mustCommit(t, l, opBackendDovecot, backendCmd{ID: "b1", Value: "100"})
	mustCommit(t, l, opBackendStorage, backendCmd{ID: "b2", Value: StorageFailing, At: time.Now()})
	var f *Node
	fi := 0
	for i, n := range c.nodes {
		if n != l {
			f, fi = n, i
		}
	}
	waitUntil(t, 5*time.Second, "the rows on the follower", func() bool {
		r1, _ := f.fsm.Backend("b1")
		r2, _ := f.fsm.Backend("b2")
		return r1.Dovecot == "100" && r2.Storage == StorageFailing
	})
	fls := newLeaderState(f, time.Now(), 0)
	now := time.Now()
	fls.agents["b1"] = &agentRecord{renewed: now, until: now.Add(f.ttl()), report: AgentReport{ID: "b1", Storage: StorageReport{State: StorageReportFailed}, Dovecot: "200"}}
	fls.agents["b2"] = &agentRecord{renewed: now, until: now.Add(f.ttl()), report: AgentReport{ID: "b2", Storage: StorageReport{State: StorageReportOK}}}
	f.evalAgents(t.Context(), fls, now)
	for _, line := range []string{"storage check fails", "storage check passes again", "Dovecot restarted"} {
		if strings.Contains(c.logs[fi].String(), line) {
			t.Errorf("a follower logged %q for a commit it could not make", line)
		}
	}
	ls := l.ls.Load()
	ls.mu.Lock()
	ls.agents["b1"], ls.agents["b2"] = fls.agents["b1"], fls.agents["b2"]
	ls.mu.Unlock()
	l.evalAgents(t.Context(), ls, now)
	li := slices.Index(c.nodes, l)
	for _, line := range []string{"storage check fails", "storage check passes again", "Dovecot restarted"} {
		if !strings.Contains(c.logs[li].String(), line) {
			t.Errorf("the leader did not log %q", line)
		}
	}
}

// confirm-dead refuses a backend in maintenance or removed, which never fails over,
// and says why the users wait when the storage stalls or the group has no backend to
// take them.
func TestConfirmDeadSaysWhyNothingMoves(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	at := time.Now().Add(-time.Hour)
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: at})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: at})
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b1", Value: AdminMaintenance})
	if _, err := n.BackendOp(ctx, "confirm-dead", "b1", adminReq()); err == nil || !strings.Contains(err.Error(), "never fails over") {
		t.Fatalf("confirm-dead of a backend in maintenance: %v", err)
	}
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b1", Value: AdminActive})
	if _, err := n.BackendOp(ctx, "remove", "b1", adminReq()); err != nil {
		t.Fatal(err)
	}
	if _, err := n.BackendOp(ctx, "confirm-dead", "b1", adminReq()); err == nil || !strings.Contains(err.Error(), "never fails over") {
		t.Fatalf("confirm-dead of a removed backend: %v", err)
	}
	for _, b := range []string{"b2", "b3"} {
		mustCommit(t, n, opBackendHealth, backendCmd{ID: b, Value: HealthDown, At: at})
		mustCommit(t, n, opBackendLease, backendCmd{ID: b, Value: LeaseExpired, At: at})
	}
	res, err := n.BackendOp(ctx, "confirm-dead", "b2", adminReq())
	if err != nil || !strings.Contains(res.Note, `its users whose database fields send them nowhere else wait until a backend in group ""`) {
		t.Fatalf("confirm-dead with no backend in the group to take the users: %+v %v", res, err)
	}
	layout(t, n, []string{"b2", "b3"})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b2", Value: LeaseValid, At: time.Now()})
	for _, b := range []string{"b2", "b3"} {
		mustCommit(t, n, opBackendStorage, backendCmd{ID: b, Value: StorageFailing, At: time.Now()})
	}
	res, err = n.BackendOp(ctx, "confirm-dead", "b3", adminReq())
	if err != nil || !strings.Contains(res.Note, "storage check fails on every backend") {
		t.Fatalf("confirm-dead during a storage stall: %+v %v", res, err)
	}
}

// A failover move queued before the user's database fields were seen to pin it to the
// dead backend is canceled once they are; the other users' moves stay.
func TestFailoverCancelsTheQueuedMoveOfAUserPinnedToTheDeadBackend(t *testing.T) {
	_, n, ls := manualLeader(t, nil)
	ctx := t.Context()
	for _, u := range []string{"alice@example.com", "bob@example.com"} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	longDead(t, n, "b1")
	n.evalFailover(ctx, ls, time.Now())
	for _, u := range []string{"alice@example.com", "bob@example.com"} {
		if m := moveOf(t, n, u); m.To != "b2" || m.Step != StepQueued {
			t.Fatalf("%s's failover move %+v", u, m)
		}
	}
	if _, err := n.leaderWant(ctx, wantReq{User: "alice@example.com", Backend: "b1"}); err != nil {
		t.Fatal(err)
	}
	n.evalFailover(ctx, ls, time.Now())
	if m, ok := n.fsm.Move("alice@example.com"); ok {
		t.Fatalf("alice, pinned to the dead backend, kept her failover move %+v", m)
	}
	if m := moveOf(t, n, "bob@example.com"); m.To != "b2" || m.Step != StepQueued {
		t.Fatalf("bob's failover move %+v", m)
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveCancelled)); got != 1 {
		t.Fatalf("canceled moves %v, want alice's", got)
	}
}

// A failover sends a user where its database fields say: to the backend they pin it
// to while that backend takes users, and to a backend of their group. A user they
// send nowhere that can take it keeps the temp failure, and its queued failover move
// to a place they rule out is canceled, while one to the backend they pin it to stays.
func TestFailoverFollowsTheUsersFields(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Backends = fourBackends })
	layout(t, n, []string{"b1", "b2", "b3", "b4"})
	ctx := t.Context()
	fields := map[string]wantReq{
		"carol@example.com": {Backend: "b3"},
		"dave@example.com":  {Group: "archive"},
		"erin@example.com":  {Group: "spare"},
		"frank@example.com": {Backend: "b9"},
		"gina@example.com":  {Backend: "b2"},
	}
	for _, u := range []string{"alice@example.com", "carol@example.com", "dave@example.com", "erin@example.com", "frank@example.com", "gina@example.com"} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := n.queueMoves(ctx, []MoveRequest{{User: "erin@example.com", To: "b2", Reason: ReasonFailover}, {User: "gina@example.com", To: "b2", Reason: ReasonFailover}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	for u, w := range fields {
		w.User = u
		if _, err := n.leaderWant(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b2", Value: AdminMaintenance})
	longDead(t, n, "b1")
	n.evalFailover(ctx, ls, time.Now())
	if m := moveOf(t, n, "alice@example.com"); m.To != "b4" {
		t.Fatalf("alice, with no fields, moves to %s, want b4, the only up and active backend of b1's group", m.To)
	}
	for u, to := range map[string]string{"carol@example.com": "b3", "dave@example.com": "b3"} {
		if m := moveOf(t, n, u); m.To != to || m.Reason != ReasonFailover {
			t.Errorf("%s's failover move %+v, want one to %s", u, m, to)
		}
	}
	for _, u := range []string{"erin@example.com", "frank@example.com"} {
		if m, ok := n.fsm.Move(u); ok {
			t.Errorf("%s, with no backend its fields allow that takes users, has the move %+v", u, m)
		}
	}
	if m := moveOf(t, n, "gina@example.com"); m.To != "b2" || m.Step != StepQueued || m.Reason != ReasonFailover {
		t.Errorf("gina's queued failover move to b2, the backend she is pinned to: %+v", m)
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveCancelled)); got != 1 {
		t.Errorf("canceled moves %v, want erin's", got)
	}
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b2", Value: AdminDraining})
	n.evalFailover(ctx, ls, time.Now())
	if m := moveOf(t, n, "gina@example.com"); m.To != "b2" {
		t.Fatalf("gina's move once her pinned backend takes users again %+v", m)
	}
}

// confirm-dead's note counts the users whose database fields pin them to the backend,
// who stay there.
func TestConfirmDeadCountsUsersPinnedToTheBackend(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	for _, u := range []string{"alice@example.com", "bob@example.com", "carol@example.com"} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().Add(-time.Hour)
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: at})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: at})
	if res, err := n.BackendOp(ctx, "confirm-dead", "b1", adminReq()); err != nil || res.Note != "" {
		t.Fatalf("confirm-dead with no pinned user: %+v %v", res, err)
	}
	if _, err := n.leaderWant(ctx, wantReq{User: "alice@example.com", Backend: "b1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := n.leaderWant(ctx, wantReq{User: "bob@example.com", Backend: "b2"}); err != nil {
		t.Fatal(err)
	}
	res, err := n.BackendOp(ctx, "confirm-dead", "b1", adminReq())
	if want := "b1 is confirmed dead; 1 user whose database fields pin them to it stays"; err != nil || res.Note != want {
		t.Fatalf("confirm-dead with one user pinned to b1: %+v %v, want the note %q", res, err, want)
	}
	if _, err := n.leaderWant(ctx, wantReq{User: "carol@example.com", Backend: "b1"}); err != nil {
		t.Fatal(err)
	}
	if res, err := n.BackendOp(ctx, "confirm-dead", "b1", adminReq()); err != nil || !strings.HasSuffix(res.Note, "; 2 users whose database fields pin them to it stay") {
		t.Fatalf("confirm-dead with two users pinned to b1: %+v %v", res, err)
	}
}

// A valid lease that clears a dead mark says so, with who set the mark.
func TestValidLeaseLogsTheClearedDeadMark(t *testing.T) {
	c, n, ls := manualLeader(t, nil)
	longDead(t, n, "b1")
	now := time.Now()
	ls.mu.Lock()
	ls.agents["b1"] = &agentRecord{renewed: now, until: now.Add(n.ttl())}
	ls.agents["b2"] = &agentRecord{renewed: now, until: now.Add(n.ttl())}
	ls.mu.Unlock()
	n.evalAgents(t.Context(), ls, now)
	if r, _ := n.fsm.Backend("b1"); r.Dead || r.Lease != LeaseValid {
		t.Fatalf("b1 %+v, want a valid lease and no dead mark", r)
	}
	var lines []string
	for _, l := range strings.Split(c.logs[0].String(), "\n") {
		if strings.Contains(l, `msg="backend's fence agent holds a lease again and its dead mark is cleared"`) {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "backend=b1 dead_by=manual") {
		t.Fatalf("the lines for the cleared dead mark, want one for b1 only: %q", lines)
	}
}

// A failover leaves a dead backend's user whose fields send it nowhere that takes
// users, and cancels its queued drain, flush or rebalance move when the fields rule out
// the target; a bulk move to the backend they pin it to stays.
func TestFailoverCancelsABulkMoveTheFieldsRuleOut(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Backends = fourBackends })
	ctx := t.Context()
	for _, u := range []string{"alice@example.com", "bob@example.com", "carol@example.com"} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	reqs := []MoveRequest{
		{User: "alice@example.com", To: "b2", Reason: ReasonDrain},
		{User: "bob@example.com", To: "b2", Reason: ReasonFlush},
		{User: "carol@example.com", To: "b2", Reason: ReasonRebalance},
	}
	if q, err := n.queueMoves(ctx, reqs, time.Now()); err != nil || q != 3 {
		t.Fatalf("queued %d %v", q, err)
	}
	for u, w := range map[string]wantReq{"alice@example.com": {Backend: "b1"}, "bob@example.com": {Group: "spare"}, "carol@example.com": {Backend: "b2"}} {
		w.User = u
		if _, err := n.leaderWant(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b2", Value: AdminMaintenance})
	longDead(t, n, "b1")
	n.evalFailover(ctx, ls, time.Now())
	for _, u := range []string{"alice@example.com", "bob@example.com"} {
		if m, ok := n.fsm.Move(u); ok {
			t.Errorf("%s, whose fields rule out b2, keeps the move %+v", u, m)
		}
	}
	if m := moveOf(t, n, "carol@example.com"); m.To != "b2" || m.Reason != ReasonRebalance || m.Step != StepQueued {
		t.Errorf("carol's rebalance to b2, the backend she is pinned to: %+v", m)
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveCancelled)); got != 2 {
		t.Errorf("canceled moves %v, want alice's and bob's", got)
	}
}

// An admin's move to the backend a user's queued move already goes to takes its place
// unless that move is the admin's own; a database-field move leaves it as it is.
func TestAdminMoveTakesOverAQueuedMoveToTheSameBackend(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	for _, u := range []string{"alice@example.com", "bob@example.com"} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	reqs := []MoveRequest{{User: "alice@example.com", To: "b2", Reason: ReasonFailover}, {User: "bob@example.com", To: "b2", Reason: ReasonRebalance}}
	if q, err := n.queueMoves(ctx, reqs, time.Now().Add(-time.Minute)); err != nil || q != 2 {
		t.Fatalf("queued %d %v", q, err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: "bob@example.com", To: "b2", Reason: ReasonWant}); err != nil {
		t.Fatal(err)
	}
	if m := moveOf(t, n, "bob@example.com"); m.Reason != ReasonRebalance {
		t.Fatalf("a database-field move to the same backend took the place of bob's rebalance: %+v", m)
	}
	resp, err := n.leaderMove(ctx, MoveRequest{User: "alice@example.com", To: "b2"})
	if err != nil || resp.Move.Reason != ReasonAdmin || resp.Move.To != "b2" {
		t.Fatalf("an admin move to b2 over alice's failover move to b2: %+v %v", resp, err)
	}
	if m := moveOf(t, n, "alice@example.com"); m.Reason != ReasonAdmin || !m.Created.Equal(resp.Move.Created) {
		t.Fatalf("alice's move %+v", m)
	}
	if again, err := n.leaderMove(ctx, MoveRequest{User: "alice@example.com", To: "b2"}); err != nil || !again.Move.Created.Equal(resp.Move.Created) {
		t.Fatalf("a second admin move to b2: %+v %v", again, err)
	}
	if got := testutil.ToFloat64(n.m.mv.moves.WithLabelValues(moveCancelled)); got != 1 {
		t.Fatalf("canceled moves %v, want the failover move replaced", got)
	}
}

// A failover pass cancels or redirects only the queued move it read: an admin's move
// that takes its place between the pass's read and its commit stays.
func TestFailoverSparesAMoveThatTookThePlaceOfTheOneItRead(t *testing.T) {
	var node *Node
	var cancelArmed, redirectArmed atomic.Bool
	errs := make(chan error, 2)
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Backends = fourBackends
		o.beforeApply = func(c command) {
			switch {
			case c.Op == opMoveCancel && c.User == "alice@example.com" && cancelArmed.CompareAndSwap(true, false):
				_, err := node.leaderMove(context.Background(), MoveRequest{User: "alice@example.com", To: "b4"})
				errs <- err
			case c.Op == opMoveQueue && c.M.Replace && len(c.M.Queue) == 1 && c.M.Queue[0].Reason == ReasonFailover && redirectArmed.CompareAndSwap(true, false):
				_, err := node.leaderMove(context.Background(), MoveRequest{User: "bob@example.com", To: "b3"})
				errs <- err
			}
		}
	})
	layout(t, n, []string{"b1", "b2", "b3", "b4"})
	node = n
	ctx := t.Context()
	for _, u := range []string{"alice@example.com", "bob@example.com"} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	reqs := []MoveRequest{{User: "alice@example.com", To: "b4", Reason: ReasonFailover}, {User: "bob@example.com", To: "b2", Reason: ReasonFailover}}
	if q, err := n.queueMoves(ctx, reqs, time.Now().Add(-time.Minute)); err != nil || q != 2 {
		t.Fatalf("queued %d %v", q, err)
	}
	if _, err := n.leaderWant(ctx, wantReq{User: "alice@example.com", Backend: "b1"}); err != nil {
		t.Fatal(err)
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b2", Value: HealthDown, At: time.Now()})
	longDead(t, n, "b1")
	cancelArmed.Store(true)
	redirectArmed.Store(true)
	n.evalFailover(ctx, ls, time.Now())
	if cancelArmed.Load() || redirectArmed.Load() {
		t.Fatal("the pass made no cancel or no redirect for the admin's move to race")
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("the admin's move: %v", err)
		}
	}
	for u, to := range map[string]string{"alice@example.com": "b4", "bob@example.com": "b3"} {
		if m, ok := n.fsm.Move(u); !ok || m.Reason != ReasonAdmin || m.To != to {
			t.Errorf("%s's admin move to %s, made after the pass read the failover move: %+v %v", u, to, m, ok)
		}
	}
}

// A valid lease that clears a dead mark set after the leader read the table still
// says so.
func TestValidLeaseLogsAMarkSetAfterTheLeaderLooked(t *testing.T) {
	var node *Node
	var armed atomic.Bool
	errs := make(chan error, 1)
	c, n, ls := manualLeader(t, func(o *Options) {
		o.beforeApply = func(cmd command) {
			if cmd.Op == opBackendLease && cmd.B.ID == "b1" && cmd.B.Value == LeaseValid && armed.CompareAndSwap(true, false) {
				errs <- node.commitB(context.Background(), opBackendDead, backendCmd{ID: "b1", Value: "manual"})
			}
		}
	})
	node = n
	at := time.Now().Add(-time.Hour)
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: at})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: at})
	now := time.Now()
	ls.mu.Lock()
	ls.agents["b1"] = &agentRecord{renewed: now, until: now.Add(n.ttl())}
	ls.mu.Unlock()
	armed.Store(true)
	n.evalAgents(t.Context(), ls, now)
	if err := <-errs; err != nil {
		t.Fatalf("confirm-dead between the read and the lease commit: %v", err)
	}
	if r, _ := n.fsm.Backend("b1"); r.Dead || r.Lease != LeaseValid {
		t.Fatalf("b1 %+v, want a valid lease and no dead mark", r)
	}
	if !strings.Contains(c.logs[0].String(), `msg="backend's fence agent holds a lease again and its dead mark is cleared" component=cluster backend=b1 dead_by=manual`) {
		t.Fatal("no line for the dead mark the lease cleared")
	}
}

// confirm-dead's note counts the users whose database fields send them to another
// backend that takes no users, or to another group with no backend to take them.
func TestConfirmDeadCountsUsersWhoseFieldsSendThemNowhere(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	for _, u := range []string{"alice@example.com", "bob@example.com", "carol@example.com", "dave@example.com"} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().Add(-time.Hour)
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: at})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: at})
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b3", Value: AdminMaintenance})
	for u, w := range map[string]wantReq{"alice@example.com": {Group: "spare"}, "carol@example.com": {Backend: "b2"}, "dave@example.com": {}} {
		w.User = u
		if _, err := n.leaderWant(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
	res, err := n.BackendOp(ctx, "confirm-dead", "b1", adminReq())
	if want := "b1 is confirmed dead; 1 user waits for the backend or group their database fields send them to"; err != nil || res.Note != want {
		t.Fatalf("confirm-dead with one user in a group with no backend: %+v %v, want the note %q", res, err, want)
	}
	if _, err = n.leaderWant(ctx, wantReq{User: "bob@example.com", Backend: "b3"}); err != nil {
		t.Fatal(err)
	}
	res, err = n.BackendOp(ctx, "confirm-dead", "b1", adminReq())
	if want := "b1 is confirmed dead; 2 users wait for the backend or group their database fields send them to"; err != nil || res.Note != want {
		t.Fatalf("confirm-dead with a second user pinned to a backend in maintenance: %+v %v, want the note %q", res, err, want)
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b2", Value: HealthDown, At: time.Now()})
	res, err = n.BackendOp(ctx, "confirm-dead", "b1", adminReq())
	if want := "; 3 users wait for the backend or group their database fields send them to"; err != nil || !strings.Contains(res.Note, `wait until a backend in group ""`) || !strings.HasSuffix(res.Note, want) {
		t.Fatalf("confirm-dead with b2 down, which carol is pinned to and dave's group has: %+v %v, want the group note and %q", res, err, want)
	}
}

// confirm-dead's note leaves out the users whose move failover keeps: a move that runs,
// and an admin move whose target takes users. An admin move to a backend in
// maintenance doesn't keep its user.
func TestConfirmDeadLeavesOutUsersWhoseMoveFailoverKeeps(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	ctx := t.Context()
	listeners(t, n, []string{"b1", "b2"}, []string{"b3"})
	startMove(t, n, ls, "carol@example.com", "b1", "b2")
	for _, u := range []string{"alice@example.com", "bob@example.com", "dave@example.com", "erin@example.com", "frank@example.com"} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	for u, to := range map[string]string{"alice@example.com": "b2", "bob@example.com": "b2", "frank@example.com": "b3"} {
		if _, err := n.leaderMove(ctx, MoveRequest{User: u, To: to}); err != nil {
			t.Fatal(err)
		}
	}
	for u, w := range map[string]wantReq{
		"alice@example.com": {Backend: "b3"},
		"bob@example.com":   {Backend: "b1"},
		"carol@example.com": {Backend: "b1"},
		"dave@example.com":  {Backend: "b1"},
		"erin@example.com":  {Backend: "b3"},
		"frank@example.com": {Backend: "b1"},
	} {
		w.User = u
		if _, err := n.leaderWant(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().Add(-time.Hour)
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: at})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: at})
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b3", Value: AdminMaintenance})
	res, err := n.BackendOp(ctx, "confirm-dead", "b1", adminReq())
	want := "b1 is confirmed dead; 2 users whose database fields pin them to it stay; 1 user waits for the backend or group their database fields send them to"
	if err != nil || res.Note != want {
		t.Fatalf("confirm-dead with dave and frank pinned to b1 and erin waiting for b3: %+v %v, want the note %q", res, err, want)
	}
}

// A failover leaves a user pinned to a backend that left the configuration, though
// that backend is still up and in the table for the users it has.
func TestFailoverLeavesAUserPinnedToABackendThatLeftTheConfiguration(t *testing.T) {
	_, n, ls := manualLeader(t, nil)
	ctx := t.Context()
	now := time.Now()
	mustCommit(t, n, opBackendAdd, backendCmd{ID: "b9", Address: "192.0.2.19", Weight: 1, At: now})
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b9", Value: HealthUp, At: now})
	for u, b := range map[string]string{"alice@example.com": "b1", "ivan@example.com": "b9"} {
		if _, err := n.Assign(ctx, u, b); err != nil {
			t.Fatal(err)
		}
	}
	mustCommit(t, n, opBackendConf, backendCmd{ID: "b9", Source: SourceCLI, At: now})
	if r, ok := n.fsm.Backend("b9"); !ok || r.Present || r.Health != HealthUp {
		t.Fatalf("b9 %+v %v, want up, gone and still in the table", r, ok)
	}
	if _, err := n.leaderWant(ctx, wantReq{User: "alice@example.com", Backend: "b9"}); err != nil {
		t.Fatal(err)
	}
	longDead(t, n, "b1")
	n.evalFailover(ctx, ls, time.Now())
	if m, ok := n.fsm.Move("alice@example.com"); ok {
		t.Fatalf("alice, pinned to b9, which left the configuration, has the move %+v", m)
	}
}

// A storage report's error goes into the leader's line cut to reportTextLog bytes, so
// an agent can't make the leader log a body-sized error twice a second.
func TestStorageFailureLineCutsALongError(t *testing.T) {
	c, l, _ := threeManual(t, nil)
	ls := l.ls.Load()
	now := time.Now()
	long := strings.Repeat("e", 1<<16)
	ls.mu.Lock()
	ls.agents["b2"] = &agentRecord{renewed: now, until: now.Add(l.ttl()), report: AgentReport{ID: "b2", Storage: StorageReport{State: StorageReportFailed, Error: long}}}
	ls.mu.Unlock()
	l.evalAgents(t.Context(), ls, now)
	logs := c.logs[slices.Index(c.nodes, l)].String()
	if !strings.Contains(logs, "storage check fails") {
		t.Fatal("the leader did not log the failing storage check")
	}
	if strings.Contains(logs, strings.Repeat("e", reportTextLog+1)) {
		t.Fatalf("the storage failure line carries more than %d bytes of the error", reportTextLog)
	}
	if !strings.Contains(logs, strings.Repeat("e", reportTextLog)) {
		t.Fatalf("the storage failure line lost the first %d bytes of the error", reportTextLog)
	}
}

// Failover follows a user's database fields only among the backends failover may use:
// the dead backend's pool, and the pool's mirror when no backend of the pool can take
// the users. A user pinned to, or grouped with, backends of another pool keeps the temp
// failure.
func TestFailoverFieldsStayWithinThePoolAndItsMirror(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pools  [][]string
		mirror bool
		moves  map[string]string
	}{
		{"pool", [][]string{{"b1", "b2"}, {"b3"}, {"m1"}}, false,
			map[string]string{"alice@example.com": "b2", "erin@example.com": "b2"}},
		{"mirror", [][]string{{"b1"}, {"b2"}, {"b3"}, {"m1"}}, true,
			map[string]string{"alice@example.com": "m1", "gina@example.com": "m1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, n, ls := manualLeader(t, func(o *Options) {
				o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"},
					{ID: "b3", Address: "192.0.2.13", Group: "archive"}, {ID: "m1", Address: "192.0.2.21"}}
			})
			layout(t, n, tc.pools...)
			if tc.mirror {
				commitClaim(t, n, "sp", "sm", "b1")
				commitClaim(t, n, "sm", "sp", "m1")
			}
			ctx := t.Context()
			fields := map[string]wantReq{
				"carol@example.com": {Backend: "b3"},
				"dave@example.com":  {Group: "archive"},
				"erin@example.com":  {Backend: "b2"},
				"gina@example.com":  {Backend: "m1"},
			}
			users := []string{"alice@example.com", "carol@example.com", "dave@example.com", "erin@example.com", "gina@example.com"}
			for _, u := range users {
				if _, err := n.Assign(ctx, u, "b1"); err != nil {
					t.Fatal(err)
				}
			}
			for u, w := range fields {
				w.User = u
				if _, err := n.leaderWant(ctx, w); err != nil {
					t.Fatal(err)
				}
			}
			longDead(t, n, "b1")
			n.evalFailover(ctx, ls, time.Now())
			for _, u := range users {
				m, busy := n.fsm.Move(u)
				switch to, want := tc.moves[u]; {
				case want && (!busy || m.To != to || m.Reason != ReasonFailover):
					t.Errorf("%s: move %+v, want a failover to %s", u, m, to)
				case !want && busy:
					t.Errorf("%s: move %+v, want none: its fields send it outside b1's pool and mirror", u, m)
				}
			}
		})
	}
}

// An admin's move of a user off a confirmed-dead backend to its pool's mirror copies
// nothing, as a failover there doesn't, so the admin's move stands. Asked for after the
// failover was queued, it takes the failover's place; started before the backend was
// confirmed dead, its copy stops and it goes back to the queue instead of being
// canceled. A move to a backend in another pool still needs a copy from the dead
// backend and is refused.
func TestAnAdminMoveTakesTheQueuedFailoversPlace(t *testing.T) {
	fs := &fakeSyncer{script: []string{"block"}}
	_, n, ls := manualLeader(t, func(o *Options) {
		o.Syncer = fs
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b3", Address: "192.0.2.13"},
			{ID: "m1", Address: "192.0.2.21"}}
	})
	fs.n = n
	layout(t, n, []string{"b1"}, []string{"b3"}, []string{"m1"})
	listeners(t, n, []string{"m1"})
	commitClaim(t, n, "sp", "sm", "b1")
	commitClaim(t, n, "sm", "sp", "m1")
	ctx := t.Context()
	const alice, bob = "alice@example.com", "bob@example.com"
	for _, u := range []string{alice, bob} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: bob, To: "m1"}); err != nil {
		t.Fatal(err)
	}
	if m := moveOf(t, n, bob); !n.betweenPools(m) {
		t.Fatalf("bob's move to the mirror off a live backend copies nothing: %+v", m)
	}
	n.runMoves(ctx, ls, time.Now())
	waitUntil(t, 5*time.Second, "bob's copy", func() bool { m, _ := n.fsm.Move(bob); return m.Step == StepCopy })
	longDead(t, n, "b1")
	n.cancelDeadCopies(ctx, ls, time.Now())
	n.evalFailover(ctx, ls, time.Now())
	if m := moveOf(t, n, alice); m.Reason != ReasonFailover || m.To != "m1" {
		t.Fatalf("failover queued %+v, want a move to the mirror", m)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "b3"}); err == nil || !strings.Contains(err.Error(), deadCopyReason("b1")) {
		t.Fatalf("an admin move to another pool: %v", err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: alice, To: "m1"}); err != nil {
		t.Fatalf("an admin move to the mirror: %v", err)
	}
	for range 2 {
		n.cancelDeadCopies(ctx, ls, time.Now())
		n.evalFailover(ctx, ls, time.Now())
		for _, u := range []string{alice, bob} {
			if m, busy := n.fsm.Move(u); !busy || m.To != "m1" || m.Reason != ReasonAdmin || m.Running() || n.betweenPools(m) {
				t.Fatalf("%s: %+v %v, want the admin's queued move to m1, which copies nothing", u, m, busy)
			}
		}
	}
	n.runMoves(ctx, ls, time.Now())
	if m := moveOf(t, n, alice); m.Step != StepStop {
		t.Fatalf("alice's move did not start: %+v", m)
	}
}
