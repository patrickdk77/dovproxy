package frontend

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/route"
)

// loginCountEnv is a session cache test env whose logins count in f, and that records
// alice's count at each backend login.
func loginCountEnv(t *testing.T) (*cacheEnv, *route.InFlight, func() []int) {
	t.Helper()
	f := &route.InFlight{}
	e := newCacheEnvOpts(t, time.Minute, poolCfg, nil, func(d *Deps, _ *Config) { d.Logins = f })
	var mu sync.Mutex
	var during []int
	e.be.onLogin.Store(func() {
		mu.Lock()
		during = append(during, f.Count("alice@example.com"))
		mu.Unlock()
	})
	return e, f, func() []int {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(during)
	}
}

// A login counts for its user from its route to the end of its backend login, and on
// every path through the session cache nothing stays counted once the client has its
// reply: a fresh login, a held login waiting for its first command, a held login that
// takes the parked connection, and one that has to dial again.
func TestLoginCountEndsOnEveryPath(t *testing.T) {
	const alice = "alice@example.com"
	e, f, during := loginCountEnv(t)
	after := func(what string) {
		t.Helper()
		if n := f.Count(alice); n != 0 {
			t.Fatalf("%s: alice still counts %d", what, n)
		}
	}
	e.parkOne(t)
	after("a fresh login")
	c := e.login(t, "127.0.0.1", alice, "lab-alice-pass")
	after("a held login waiting for its first command")
	c.cmd("2 ENABLE QRESYNC", "2")
	after("a held login on the parked connection")
	if got := during(); !slices.Equal(got, []int{1}) {
		t.Errorf("alice counted %v at the backend logins, want [1]", got)
	}

	e, f, during = loginCountEnv(t)
	e.parkOne(t)
	e.be.slowDone.Store(int64(150 * time.Millisecond))
	c = e.login(t, "127.0.0.1", alice, "lab-alice-pass")
	c.send("2 ENABLE QRESYNC\r\n")
	waitUntil(t, func() bool { return e.be.has(1, "DONE") == 1 })
	e.router.Set(cacheUsers, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	if got := c.until("2 "); !strings.HasPrefix(got[len(got)-1], "2 OK ") || e.be.nconns() != 2 {
		t.Fatalf("the held login that dialed again: %q, %d backend connections", got, e.be.nconns())
	}
	after("a held login that dialed again")
	if got := during(); !slices.Equal(got, []int{1, 1}) {
		t.Errorf("alice counted %v at the backend logins, want [1 1]", got)
	}

	e.router.Set(map[string]string{}, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	c = e.h.dialFrom("127.0.0.1")
	c.line()
	c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); strings.HasPrefix(l, "1 OK") {
		t.Fatalf("a login with no route: %q", l)
	}
	after("a login whose route failed")
}
