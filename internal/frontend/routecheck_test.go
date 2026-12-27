package frontend

import (
	"net"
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

// flipRouter gives b until moved is set and then finds the user in a move.
type flipRouter struct {
	b     route.Backend
	moved atomic.Bool
}

func (r *flipRouter) Route(string) (route.Backend, error) { return r.RouteNow("") }

func (r *flipRouter) RouteNow(string) (route.Backend, error) {
	if r.moved.Load() {
		return route.Backend{}, route.ErrMoving
	}
	return r.b, nil
}

const fenceRefusal = "P2 NO [UNAVAILABLE] Internal error occurred. Refer to server log for more information."

// A login the old backend's fence refuses during the user's move gets the proxy's temp
// failure, not the backend's reply. The route is checked once the reconnects are over:
// here the move shows only after the first refusal.
func TestBackendRefusalDuringAMoveIsATempFailure(t *testing.T) {
	r := &flipRouter{b: route.Backend{ID: "b1", Address: "127.0.0.1"}}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	sb := &scriptBackend{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			sb.mu.Lock()
			sb.conns++
			second := sb.conns == 2
			sb.mu.Unlock()
			if second {
				r.moved.Store(true)
			}
			go sb.serveScript(c, "imap", fenceRefusal)
		}
	}()
	h := scriptHarness(t, "imap", ln.Addr().(*net.TCPAddr).Port, 1, func(d *Deps, _ *Config) { d.Router = r })
	cl := greetLogin(t, h, "imap")
	if l := cl.line(); l != "a NO [UNAVAILABLE] Account is temporarily unavailable." {
		t.Errorf("login: %q", l)
	}
	if n := sb.count(); n != 2 {
		t.Errorf("%d backend connections, want 2", n)
	}
}

// A refusal with no move in between keeps the backend's reply.
func TestBackendRefusalWithoutAMoveKeepsItsReply(t *testing.T) {
	_, port := newScriptBackend(t, "imap", fenceRefusal)
	r := &flipRouter{b: route.Backend{ID: "b1", Address: "127.0.0.1"}}
	h := scriptHarness(t, "imap", port, 1, func(d *Deps, _ *Config) { d.Router = r })
	cl := greetLogin(t, h, "imap")
	if l := cl.line(); l != "a NO [UNAVAILABLE] Internal error occurred. Refer to server log for more information." {
		t.Errorf("login: %q", l)
	}
}
