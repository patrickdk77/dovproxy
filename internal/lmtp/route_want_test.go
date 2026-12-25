package lmtp

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
)

// wantRouter routes by RouteWant: a pin to one of pins, the static route without one,
// and an error for the users in fail.
type wantRouter struct {
	*route.Static
	pins  map[string]route.Backend
	mu    sync.Mutex
	wants map[string]route.Want
	fail  map[string]error
}

func (r *wantRouter) RouteWant(_ context.Context, user string, w route.Want) (route.Backend, uint64, error) {
	r.mu.Lock()
	r.wants[user] = w
	r.mu.Unlock()
	if err := r.fail[user]; err != nil {
		return route.Backend{}, 0, err
	}
	if b, ok := r.pins[w.Backend]; ok {
		return b, 1, nil
	}
	b, err := r.Route(user)
	return b, 1, err
}

// A recipient routes by RouteWant with the backend and group its userdb fields ask for,
// as logins and doveadm do, and a routing error, such as the cluster's lack of a lease,
// is the temp failure.
func TestRcptRoutesByTheUserdbFields(t *testing.T) {
	a, b := newFakeBackend(t, "dovecot-0"), newFakeBackend(t, "dovecot-1")
	h, d := setupHarness(t, threeRoutes, threeUsers, a, b)
	h.ud.fields = map[string][]userdb.Field{"alice@example.com": {{Key: "dovproxy_backend", Value: "dovecot-1"}, {Key: "dovproxy_group", Value: "g1"}}}
	wr := &wantRouter{Static: d.Router.(*route.Static), pins: map[string]route.Backend{"dovecot-1": {ID: "dovecot-1", Address: "192.0.2.12"}}, wants: map[string]route.Want{},
		fail: map[string]error{"carol@example.com": errors.New("cluster: no lease")}}
	d.Router = wr
	h.start(d)
	rr := h.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>", "RCPT TO:<carol@example.com>")
	if rr[0] != "250 2.1.5 OK\r\n" || rr[1] != "451 4.3.0 <carol@example.com> Temporary internal error\r\n" {
		t.Fatalf("RCPT replies %q", rr)
	}
	h.expect("QUIT", "221 2.0.0 Bye\r\n")
	<-h.done
	if w := wr.wants["alice@example.com"]; w != (route.Want{Backend: "dovecot-1", Group: "g1"}) {
		t.Errorf("alice's want %+v", w)
	}
	b.waitLines("QUIT", 1)
	if !strings.Contains(strings.Join(b.got(), "\n"), "RCPT TO:<alice@example.com>") || len(a.got()) != 0 {
		t.Errorf("dovecot-0 got %q, dovecot-1 got %q", a.got(), b.got())
	}
}
