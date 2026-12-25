package doveadm

import (
	"slices"
	"strings"
	"sync"
	"testing"

	"dovproxy/internal/route"
)

// countingRouter routes as r does and records, at each route of a user, how many of the
// user's commands f counts in progress.
type countingRouter struct {
	r  route.Router
	f  *route.InFlight
	mu sync.Mutex
	at map[string][]int
}

func (c *countingRouter) Route(user string) (route.Backend, error) {
	c.mu.Lock()
	c.at[route.NormalizeUser(user)] = append(c.at[route.NormalizeUser(user)], c.f.Count(user))
	c.mu.Unlock()
	return c.r.Route(user)
}

func (c *countingRouter) routes(user string) []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]int(nil), c.at[user]...)
}

// arrivals records, for each user a command names when it reaches a backend, how many
// of the user's commands f counts in progress.
type arrivals struct {
	f  *route.InFlight
	mu sync.Mutex
	at map[string][]int
}

func (a *arrivals) note(cmd string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, u := range []string{"alice@example.com", "bob@example.com"} {
		if strings.Contains(cmd, u) {
			a.at[u] = append(a.at[u], a.f.Count(u))
		}
	}
}

func (a *arrivals) of(user string) []int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]int(nil), a.at[user]...)
}

// countingProxy is a proxy for alice on mail1 and bob on mail2 whose config counts the
// commands in progress in f. The userdb knows them and the users more names.
func countingProxy(t *testing.T, httpAPI bool, more ...string) (*testProxy, *route.InFlight, *countingRouter, *arrivals) {
	t.Helper()
	f := &route.InFlight{}
	got := &arrivals{f: f, at: map[string][]int{}}
	a, b := httpBackends()
	for _, fb := range []*fakeBackend{a, b} {
		tcp, hf := fb.tcp, fb.http
		fb.tcp = func(line string) []string { got.note(line); return tcp(line) }
		fb.http = func(cmd string) string { got.note(cmd); return hf(cmd) }
	}
	users := map[string]string{"alice@example.com": "mail1", "bob@example.com": "mail2"}
	tp := newServingProxy(t, httpAPI, users, a, b)
	db, _ := userdbWith(t, append([]string{"alice@example.com", "bob@example.com"}, more...)...)
	cr := &countingRouter{r: tp.routes, f: f, at: map[string][]int{}}
	nc := *tp.cfg
	nc.Router, nc.Users, nc.InFlight = cr, db, f
	tp.p.SetConfig(&nc)
	return tp, f, cr, got
}

// wantCounted wants user's command counted from the check of its route to its
// backend's answer, uncounted at every route before that check, and the count back to
// zero after it.
func wantCounted(t *testing.T, path, user string, f *route.InFlight, cr *countingRouter, got *arrivals) {
	t.Helper()
	r, a := cr.routes(user), got.of(user)
	if len(r) < 2 || slices.ContainsFunc(r[:len(r)-1], func(n int) bool { return n != 0 }) || r[len(r)-1] != 1 ||
		len(a) != 1 || a[0] != 1 || f.Count(user) != 0 {
		t.Errorf("%s: %s counted %v at its routes and %v at its backend, %d after", path, user, r, a, f.Count(user))
	}
}

// Each doveadm command the proxy runs for a user counts for that user from the check
// after its route to its backend's answer, over TCP, over HTTP, through the fan-out and
// through the client.
func TestCommandsCountTheirUserWhileTheyRun(t *testing.T) {
	t.Run("tcp", func(t *testing.T) {
		tp, f, cr, got := countingProxy(t, false)
		c := tp.dial(t)
		c.login(4)
		c.send(mailboxListLine + "\n")
		c.expect(hdr + "INBOX\t\n+\n")
		wantCounted(t, "tcp", "alice@example.com", f, cr, got)
	})
	t.Run("http", func(t *testing.T) {
		tp, f, cr, got := countingProxy(t, true)
		tp.post(t, `[["mailboxList",{"user":"alice@example.com"},"t1"]]`)
		wantCounted(t, "http", "alice@example.com", f, cr, got)
	})
	t.Run("http fan-out", func(t *testing.T) {
		tp, f, cr, got := countingProxy(t, true)
		tp.post(t, `[["mailboxList",{"allUsers":true},"all"]]`)
		for _, u := range []string{"alice@example.com", "bob@example.com"} {
			wantCounted(t, "http fan-out", u, f, cr, got)
		}
	})
	t.Run("client", func(t *testing.T) {
		tp, f, cr, got := countingProxy(t, false)
		if _, err := runCommand(t, tp.p.Client(), Request{User: "alice@example.com", Args: []string{"mailbox", "list"}}); err != nil {
			t.Fatal(err)
		}
		wantCounted(t, "client", "alice@example.com", f, cr, got)
	})
	t.Run("client fan-out", func(t *testing.T) {
		tp, f, cr, got := countingProxy(t, false)
		if _, err := runCommand(t, tp.p.Client(), Request{All: true, Args: []string{"mailbox", "list"}}); err != nil {
			t.Fatal(err)
		}
		for _, u := range []string{"alice@example.com", "bob@example.com"} {
			wantCounted(t, "client fan-out", u, f, cr, got)
		}
	})
}

// A command whose route fails takes no count and leaves none, over TCP, over HTTP and
// through the client.
func TestRouteFailureLeavesNoCount(t *testing.T) {
	const carol = "carol@example.com"
	tp, f, cr, _ := countingProxy(t, true, carol)
	if out, err := runCommand(t, tp.p.Client(), Request{User: carol, Args: []string{"mailbox", "list"}}); err != nil || len(out) != 1 || !strings.HasPrefix(out[0].Error, "no route") {
		t.Fatalf("client: %+v %v", out, err)
	}
	tp.post(t, `[["mailboxList",{"user":"carol@example.com"},"t1"]]`)
	if r := cr.routes(carol); len(r) != 2 || r[0] != 0 || r[1] != 0 || f.Count(carol) != 0 {
		t.Errorf("carol counted %v at her routes, %d after", r, f.Count(carol))
	}
	tcp, f, cr, _ := countingProxy(t, false, carol)
	c := tcp.dial(t)
	c.login(4)
	c.send("x\tproxy-ttl=5\tcarol@example.com\tmailbox list\t--\n")
	c.expect(hdr + "\n-TEMPFAIL\n")
	if r := cr.routes(carol); len(r) != 1 || r[0] != 0 || f.Count(carol) != 0 {
		t.Errorf("tcp: carol counted %v at her route, %d after", r, f.Count(carol))
	}
}
