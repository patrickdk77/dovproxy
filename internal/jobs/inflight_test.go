package jobs

import (
	"context"
	"slices"
	"sync"
	"testing"

	"dovproxy/internal/doveadm"
	"dovproxy/internal/jobstate"
	"dovproxy/internal/route"
)

// countingDoveadm runs commands as its fakeDoveadm does and records, at each command,
// how many of the user's commands f counts in progress.
type countingDoveadm struct {
	*fakeDoveadm
	f  *route.InFlight
	mu sync.Mutex
	at map[string][]int
}

func (d *countingDoveadm) RunWith(ctx context.Context, cmds *doveadm.Commands, b route.Backend, user string, args []string) (*doveadm.Reply, error) {
	d.mu.Lock()
	d.at[user] = append(d.at[user], d.f.Count(user))
	d.mu.Unlock()
	return d.fakeDoveadm.RunWith(ctx, cmds, b, user, args)
}

// countingRouter routes as its fakeRouter does and records, at each route, how many of
// the user's commands f counts in progress.
type countingRouter struct {
	*fakeRouter
	f  *route.InFlight
	mu sync.Mutex
	at map[string][]int
}

func (r *countingRouter) Route(user string) (route.Backend, error) {
	r.mu.Lock()
	r.at[user] = append(r.at[user], r.f.Count(user))
	r.mu.Unlock()
	return r.fakeRouter.Route(user)
}

// A job's command for a user counts for the user from the check after the route right
// before it to the backend's answer, and no route before that check runs counted.
func TestJobCommandsCountTheirUser(t *testing.T) {
	c := &fakeCluster{st: &jobstate.State{}, leader: "p1"}
	f := &route.InFlight{}
	d := &countingDoveadm{fakeDoveadm: &fakeDoveadm{}, f: f, at: map[string][]int{}}
	r := &countingRouter{fakeRouter: &fakeRouter{}, f: f, at: map[string][]int{}}
	users := []string{"a1@example.com", "b1@example.com"}
	s := &Scheduler{Store: view{c, "p1"}, Log: quiet}
	cfg := newCfg(t, users, d.fakeDoveadm, nil, mustJob(t, "purge", "0 3 * * *", 1))
	cfg.Router, cfg.Doveadm, cfg.InFlight = r, d, f
	s.SetConfig(cfg)
	if _, err := (view{c, "p1"}).StartJob(t.Context(), "purge"); err != nil {
		t.Fatal(err)
	}
	s.tick(t.Context())
	waitFor(t, "the run to end", ended(c, "purge", 1))
	s.stopAll()
	for _, u := range users {
		d.mu.Lock()
		ran := append([]int(nil), d.at[u]...)
		d.mu.Unlock()
		r.mu.Lock()
		routed := append([]int(nil), r.at[u]...)
		r.mu.Unlock()
		if len(routed) < 2 || slices.ContainsFunc(routed[:len(routed)-1], func(n int) bool { return n != 0 }) || routed[len(routed)-1] != 1 ||
			len(ran) != 1 || ran[0] != 1 || f.Count(u) != 0 {
			t.Errorf("%s counted %v at its routes and %v at its command, %d after", u, routed, ran, f.Count(u))
		}
	}
}
