package frontend

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/route"
)

// movedAfterRoute gives b to the first route and finds the user in a move at every
// later one: Route waits as the cluster's route waits for a move, and RouteNow refuses
// at once. checking closes when a later route starts.
type movedAfterRoute struct {
	b        route.Backend
	n        atomic.Int32
	once     sync.Once
	checking chan struct{}
}

func (r *movedAfterRoute) later() bool {
	if r.n.Add(1) == 1 {
		return false
	}
	r.once.Do(func() { close(r.checking) })
	return true
}

func (r *movedAfterRoute) Route(string) (route.Backend, error) {
	if !r.later() {
		return r.b, nil
	}
	time.Sleep(5 * time.Second)
	return route.Backend{}, route.ErrMoving
}

func (r *movedAfterRoute) RouteNow(string) (route.Backend, error) {
	if !r.later() {
		return r.b, nil
	}
	return route.Backend{}, route.ErrMoving
}

// A login whose route check after the backend login finds the user in a move fails at
// once. The check holds the session's lock, so it must not wait for the move: a
// CheckRoute on the session, which a change of the table runs, returns at once while
// the check runs.
func TestRouteCheckAfterTheBackendLoginDoesNotWait(t *testing.T) {
	r := &movedAfterRoute{b: route.Backend{ID: "b1", Address: "127.0.0.1"}, checking: make(chan struct{})}
	h := newHarness(t, "imap", labUsers, func(d *Deps, _ *Config) { d.Router = r })
	var static route.Static
	static.Set(labUsers, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	c := h.dial()
	c.line()
	s := <-h.sessions
	start := time.Now()
	c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	select {
	case <-r.checking:
	case <-time.After(5 * time.Second):
		t.Fatal("the login never checked its route after the backend login")
	}
	checked := time.Now()
	s.CheckRoute(&static)
	if d := time.Since(checked); d > time.Second {
		t.Errorf("CheckRoute waited %s for the login's route check", d)
	}
	if l := c.line(); l != "a NO [UNAVAILABLE] Account is temporarily unavailable." {
		t.Errorf("login: %q", l)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the login took %s to fail", d)
	}
	if h.backend.find("P2 AUTHENTICATE") == "" {
		t.Error("the backend login never ran")
	}
}
