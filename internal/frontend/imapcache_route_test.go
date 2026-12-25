package frontend

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/cache"
	"dovproxy/internal/metrics"
	"dovproxy/internal/route"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// failingRouter refuses every user and counts the lookups.
type failingRouter struct{ routes, epochs atomic.Int32 }

func (r *failingRouter) Route(string) (route.Backend, error) {
	r.routes.Add(1)
	return route.Backend{}, errors.New("first contact: no leader")
}

func (r *failingRouter) RouteEpoch(string) (route.Backend, uint64, error) {
	r.epochs.Add(1)
	return route.Backend{}, 0, errors.New("first contact: no leader")
}

// A cache-source login whose route fails gets the temp failure from that one lookup;
// it does not route again for a dial.
func TestCachedLoginRoutesOnce(t *testing.T) {
	fr := &failingRouter{}
	e := newCacheEnvOpts(t, time.Minute, poolCfg, nil, func(d *Deps, _ *Config) { d.Router = fr })
	c := e.h.dialFrom("127.0.0.1")
	c.line()
	c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); l != "1 NO [UNAVAILABLE] Account is temporarily unavailable." {
		t.Fatalf("login: %q", l)
	}
	if r, ep := fr.routes.Load(), fr.epochs.Load(); r != 0 || ep != 1 {
		t.Fatalf("%d Route and %d RouteEpoch lookups for one login, want 0 and 1", r, ep)
	}
}

// movedRouter routes as the static router does, but once moved is set it gives b1 that
// address and keeps the epoch.
type movedRouter struct {
	*route.Static
	moved atomic.Pointer[string]
}

func (r *movedRouter) Route(user string) (route.Backend, error) {
	b, _, err := r.RouteEpoch(user)
	return b, err
}

func (r *movedRouter) RouteEpoch(user string) (route.Backend, uint64, error) {
	b, ep, err := r.Static.RouteEpoch(user)
	if a := r.moved.Load(); a != nil && err == nil && b.ID == "b1" {
		b.Address = *a
	}
	return b, ep, err
}

// A held login whose backend gets a new address before the first command, with the
// epoch kept, keeps its session: the connection parked to the old address goes, and
// the command runs on a fresh dial to the new one. The checkout counts an address miss
// and no reuse of a parked connection.
func TestHeldLoginFollowsAnAddressChange(t *testing.T) {
	var mr *movedRouter
	e, m := meteredCacheEnv(t, func(d *Deps, _ *Config) {
		mr = &movedRouter{Static: d.Router.(*route.Static)}
		d.Router = mr
	})
	moved, _ := startIMAPFakeOn(t, net.JoinHostPort("127.0.0.2", strconv.Itoa(e.port)))
	e.parkOne(t)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	if e.be.nconns() != 1 || moved.nconns() != 0 {
		t.Fatalf("the login dialed: %d connections to the old address, %d to the new", e.be.nconns(), moved.nconns())
	}
	addr := "127.0.0.2"
	mr.moved.Store(&addr)
	if got := c.cmd("2 ENABLE QRESYNC", "2"); got[0] != "* ENABLED QRESYNC" {
		t.Fatalf("ENABLE after the address changed: %q", got)
	}
	if got := c.cmd("3 NOOP", "3"); got[0] != "3 OK NOOP completed." {
		t.Fatalf("NOOP: %q", got)
	}
	waitUntil(t, e.be.allEnded)
	if e.be.nconns() != 1 || moved.nconns() != 1 || moved.has(1, "2 ENABLE QRESYNC") != 1 || e.pool.Len() != 0 {
		t.Fatalf("old address: %d connections; new address: %d connections, %q; %d parked", e.be.nconns(), moved.nconns(), moved.all(), e.pool.Len())
	}
	for _, r := range []string{"hit", "epoch", "address"} {
		if v, want := testutil.ToFloat64(m.Checkouts.WithLabelValues("b1", r)), map[string]float64{"address": 1}[r]; v != want {
			t.Errorf("checkouts{%s} %v, want %v", r, v, want)
		}
	}
	if n := metrics.SampleCount(m.ParkedSeconds.WithLabelValues("b1")); n != 0 {
		t.Errorf("parked duration observations %d, want 0", n)
	}
}

// A login that routes to a backend's new address gets the new server's login reply,
// not the one a connection parked to the old address got: it dials at once.
func TestLoginAtANewAddressGetsItsOwnReply(t *testing.T) {
	var mr *movedRouter
	e := newCacheEnvOpts(t, time.Minute, poolCfg, nil, func(d *Deps, _ *Config) {
		mr = &movedRouter{Static: d.Router.(*route.Static)}
		d.Router = mr
	})
	moved, _ := startIMAPFakeOn(t, net.JoinHostPort("127.0.0.2", strconv.Itoa(e.port)))
	moved.capExtra.Store(" XNEW")
	e.parkOne(t)
	addr := "127.0.0.2"
	mr.moved.Store(&addr)
	c := e.h.dialFrom("127.0.0.1")
	c.line()
	c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); !strings.HasPrefix(l, "1 OK [CAPABILITY ") || !strings.Contains(l, " XNEW]") {
		t.Fatalf("login reply %q, want the new address's", l)
	}
	if got := c.cmd("2 NOOP", "2"); got[0] != "2 OK NOOP completed." {
		t.Fatalf("NOOP: %q", got)
	}
	if moved.nconns() != 1 || e.pool.Len() != 1 || e.stats.Snapshot().Kills[cache.KillReply] != 0 {
		t.Fatalf("%d connections to the new address, %d parked, kills %v", moved.nconns(), e.pool.Len(), e.stats.Snapshot().Kills)
	}
}
