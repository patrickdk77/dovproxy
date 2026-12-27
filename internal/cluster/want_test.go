package cluster

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/config"
	"dovproxy/internal/route"
)

func adminReq() admin.BackendRequest { return admin.BackendRequest{} }

func TestRouteWantAssignsWithinTheGroupOrThePin(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	for i := range 40 {
		u := fmt.Sprintf("arch%d@example.com", i)
		b, e, err := n.RouteWant(ctx, u, route.Want{Group: "archive"})
		if err != nil || b.ID != "b3" || e != 1 {
			t.Fatalf("%s in group archive: %v %d %v", u, b, e, err)
		}
		b, err = n.Route(fmt.Sprintf("plain%d@example.com", i))
		if err != nil || b.ID == "b3" {
			t.Fatalf("a user with no group landed on %v %v", b, err)
		}
	}
	if b, _, err := n.RouteWant(ctx, "pinned@example.com", route.Want{Backend: "b2"}); err != nil || b.ID != "b2" {
		t.Fatalf("pinned: %v %v", b, err)
	}
	if _, _, err := n.RouteWant(ctx, "nogroup@example.com", route.Want{Group: "missing"}); !errors.Is(err, errNoBackend) {
		t.Fatalf("a group with no backend: %v", err)
	}
}

func TestRouteWantPinUnavailable(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b1", Value: HealthDown, At: time.Now()})
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b2", Value: AdminMaintenance})
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b3", Value: StorageFailing, At: time.Now()})
	for _, pin := range []string{"b1", "b2", "b3", "b9"} {
		if _, _, err := n.RouteWant(ctx, "u@example.com", route.Want{Backend: pin}); !errors.Is(err, route.ErrPinUnavailable) {
			t.Errorf("pin to %s: %v", pin, err)
		}
	}
	if _, ok := n.fsm.Get("u@example.com"); ok {
		t.Fatal("a refused pin assigned the user")
	}
}

func TestRouteWantRequestsTheMove(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	listeners(t, n, []string{"b1", "b2"}, []string{"b3"})
	if _, err := n.Assign(ctx, "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if b, e, err := n.RouteWant(ctx, "alice@example.com", route.Want{Backend: "b1"}); err != nil || b.ID != "b1" || e != 1 {
		t.Fatalf("a pin that matches: %v %d %v", b, e, err)
	}
	if _, _, err := n.RouteWant(ctx, "alice@example.com", route.Want{Backend: "b2"}); !errors.Is(err, route.ErrMoving) {
		t.Fatalf("a pin to another backend: %v", err)
	}
	if m := moveOf(t, n, "alice@example.com"); m.To != "b2" || m.Reason != ReasonWant {
		t.Fatalf("move %+v", m)
	}
	if _, err := n.Assign(ctx, "bob@example.com", "b2"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := n.RouteWant(ctx, "bob@example.com", route.Want{Group: "archive"}); !errors.Is(err, route.ErrMoving) {
		t.Fatalf("outside the group: %v", err)
	}
	if m := moveOf(t, n, "bob@example.com"); m.To != "b3" {
		t.Fatalf("move %+v", m)
	}
	if _, err := n.Route("bob@example.com"); err != nil {
		t.Fatalf("a caller without fields routes a user whose move is queued: %v", err)
	}
}

func TestRouteWaitsForAMovingUser(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	m := startMove(t, n, ls, "alice@example.com", "b1", "b2")
	if _, _, err := n.Local().RouteEpoch(m.User); !errors.Is(err, route.ErrMoving) {
		t.Fatalf("the local router routes a moving user: %v", err)
	}
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		b, _, err := n.RouteWant(t.Context(), m.User, route.Want{})
		if err == nil && b.ID != "b2" {
			err = fmt.Errorf("routed to %s", b.ID)
		}
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	if _, err := n.commitM(t.Context(), opMoveKick, m.User, moveCmd{At: time.Now(), Deadline: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if _, err := n.commitM(t.Context(), opMoveActivate, m.User, moveCmd{At: time.Now(), Deadline: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("a login routed before the new backend's agent acked the move: %v", err)
	default:
	}
	if _, err := n.commitM(t.Context(), opMoveDone, m.User, moveCmd{At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || time.Since(start) > movingWait {
		t.Fatalf("a login during a move that finishes in time: %v after %s", err, time.Since(start))
	}
	m2 := startMove(t, n, ls, "bob@example.com", "b1", "b2")
	start = time.Now()
	if _, err := n.Route(m2.User); !errors.Is(err, route.ErrMoving) || time.Since(start) < movingWait {
		t.Fatalf("a login during a move that does not finish: %v after %s", err, time.Since(start))
	}
}

func TestRouteRefusesBackendStates(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	for _, u := range []string{"m@example.com", "d@example.com", "s@example.com"} {
		if _, err := n.Assign(ctx, u, map[string]string{"m@example.com": "b1", "d@example.com": "b2", "s@example.com": "b3"}[u]); err != nil {
			t.Fatal(err)
		}
	}
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b1", Value: AdminMaintenance})
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b2", Value: HealthDown, At: time.Now()})
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b3", Value: StorageFailing, At: time.Now()})
	for u, want := range map[string]error{"m@example.com": errMaintenance, "d@example.com": errDown, "s@example.com": errStorage} {
		if _, err := n.Route(u); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", u, err, want)
		}
	}
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b1", Value: AdminDraining})
	if b, err := n.Route("m@example.com"); err != nil || b.ID != "b1" {
		t.Fatalf("a draining backend's user: %v %v", b, err)
	}
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b2", Value: HealthUp, At: time.Now()})
	if b, err := n.Route("new@example.com"); err != nil || b.ID == "b1" {
		t.Fatalf("a new user landed on a draining backend: %v %v", b, err)
	}
}

// A pin to a backend that left the configuration gives the temp failure to a user that
// sits elsewhere, instead of a move the leader refuses; a user on that backend keeps
// routing there.
func TestPinToAGoneBackend(t *testing.T) {
	c, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	for u, b := range map[string]string{"alice@example.com": "b1", "bob@example.com": "b2"} {
		if _, err := n.Assign(ctx, u, b); err != nil {
			t.Fatal(err)
		}
	}
	n.SetBackends([]config.StaticBackend{threeBackends[0], threeBackends[2]})
	n.reconcileBackends(ctx)
	if r, _ := n.fsm.Backend("b2"); r.Present {
		t.Fatal("b2 is still in the configuration")
	}
	if _, _, err := n.RouteWant(ctx, "alice@example.com", route.Want{Backend: "b2"}); !errors.Is(err, route.ErrPinUnavailable) {
		t.Fatalf("alice pinned to the gone b2: %v", err)
	}
	if _, ok := n.fsm.Move("alice@example.com"); ok || strings.Contains(c.logs[0].String(), "could not request the move") {
		t.Fatal("a login pinned to a gone backend asked for a move")
	}
	if b, _, err := n.RouteWant(ctx, "bob@example.com", route.Want{Backend: "b2"}); err != nil || b.ID != "b2" {
		t.Fatalf("bob on the gone b2, pinned to it: %v %v", b, err)
	}
}
