package fanout

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/route"
)

// heldRouter routes as its countingRouter does and notes each user that f counts while
// it is routed. Its RouteNow finds moving@example.com in a move.
type heldRouter struct {
	*countingRouter
	f    *route.InFlight
	mu   sync.Mutex
	held []string
}

func (r *heldRouter) Route(u string) (route.Backend, error) {
	if r.f.Count(u) > 0 {
		r.mu.Lock()
		r.held = append(r.held, u)
		r.mu.Unlock()
	}
	return r.countingRouter.Route(u)
}

func (r *heldRouter) RouteNow(u string) (route.Backend, error) {
	if u == "moving@example.com" {
		return route.Backend{}, route.ErrMoving
	}
	return r.countingRouter.Route(u)
}

// Hold covers each user from the route right before its command to the command's end,
// and no route runs under it. Every hold ends after the command. A user whose hold
// finds it in a move gets the temp failure of a user being moved, and its command does
// not run.
func TestRunHoldsEachCommand(t *testing.T) {
	f := &route.InFlight{}
	r := &heldRouter{countingRouter: &countingRouter{n: map[string]int{}, slowStarted: make(chan struct{})}, f: f}
	var mu sync.Mutex
	during := map[string]int{}
	results := map[string]error{}
	users := []string{"slow@example.com", "a@example.com", "moved@example.com", "gone@example.com", "moving@example.com"}
	hold := func(u string, b route.Backend) (func(), bool) { return f.HoldAt(r, u, b) }
	Run(t.Context(), Options[int]{Router: r, PerBackend: 1, Hold: hold, Do: func(_ context.Context, u string, _ route.Backend) (int, error) {
		mu.Lock()
		during[u] = f.Count(u)
		mu.Unlock()
		if u == "slow@example.com" {
			close(r.slowStarted)
			time.Sleep(300 * time.Millisecond)
		}
		return 0, nil
	}}, users, func(res Result[int]) { results[res.User] = res.Err })
	for _, u := range users[:3] {
		if during[u] != 1 {
			t.Errorf("%s counted %d during its command, want 1", u, during[u])
		}
	}
	if _, ran := during["moving@example.com"]; ran || !errors.As(results["moving@example.com"], new(*TempError)) ||
		!errors.Is(results["moving@example.com"], route.ErrMoving) {
		t.Errorf("a user being moved: ran %v, result %v", ran, results["moving@example.com"])
	}
	for _, u := range users {
		if n := f.Count(u); n != 0 {
			t.Errorf("%s still counted %d after the run", u, n)
		}
	}
	if len(r.held) != 0 {
		t.Errorf("routed while counted: %q", r.held)
	}
}
