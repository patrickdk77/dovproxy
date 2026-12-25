package cluster

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/config"
	"dovproxy/internal/route"
)

// A backend that leaves the configuration with users keeps them but takes no new ones,
// and leaves the table once its last user moved away.
func TestGoneBackendTakesNoNewUsers(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	ctx := t.Context()
	if _, err := n.Assign(ctx, "bob@example.com", "b2"); err != nil {
		t.Fatal(err)
	}
	n.SetBackends([]config.StaticBackend{threeBackends[0], threeBackends[2]})
	n.reconcileBackends(ctx)
	if r, ok := n.fsm.Backend("b2"); !ok || r.Present {
		t.Fatalf("b2 after it left the config: %+v %v", r, ok)
	}
	for i := range 20 {
		u := fmt.Sprintf("u%d@example.com", i)
		b, err := n.Route(u)
		if err != nil || b.ID != "b1" {
			t.Fatalf("first contact of %s: %v %v, want b1, the only present backend of the group", u, b, err)
		}
	}
	if _, err := n.MoveUser(ctx, "u1@example.com", "b2"); err == nil || !strings.Contains(err.Error(), "left the configuration") {
		t.Fatalf("a move to a gone backend: %v", err)
	}
	if b, _, err := n.RouteWant(ctx, "pinned@example.com", route.Want{Backend: "b2"}); err == nil {
		t.Fatalf("a first contact pinned to a gone backend landed on %v", b)
	}
	if b, err := n.Route("bob@example.com"); err != nil || b.ID != "b2" {
		t.Fatalf("bob on the gone backend: %v %v", b, err)
	}
	if _, err := n.leaderMove(ctx, MoveRequest{User: "bob@example.com", To: "b1"}); err != nil {
		t.Fatal(err)
	}
	m := stopToNext(t, n, ls, "bob@example.com")
	waitUntil(t, 5*time.Second, "bob's move activated", func() bool {
		m = moveOf(t, n, "bob@example.com")
		return m.Step == StepActivate
	})
	n.runMoves(ctx, ls, time.Now())
	if _, ok := n.fsm.Move("bob@example.com"); ok {
		t.Fatal("bob's move did not finish")
	}
	n.reconcileBackends(ctx)
	if r, ok := n.fsm.Backend("b2"); ok {
		t.Fatalf("a gone backend with no users left stays: %+v", r)
	}
}

// A new backend starts down and comes up once a majority of proxies probe it up.
func TestNewBackendComesUpOnAMajorityOfProbes(t *testing.T) {
	_, n, ls := threeManual(t, nil)
	n.SetBackends(append(threeBackends, config.StaticBackend{ID: "b4", Address: "192.0.2.14"}))
	n.reconcileBackends(t.Context())
	if h := health(t, n, "b4"); h != HealthDown {
		t.Fatalf("a new backend is %s before any probe", h)
	}
	probeRounds(ls, "p1", "b4", true, 1)
	n.evalHealth(t.Context(), ls, time.Now())
	if h := health(t, n, "b4"); h != HealthDown {
		t.Fatal("one proxy's probe brought b4 up")
	}
	probeRounds(ls, "p2", "b4", true, 1)
	n.evalHealth(t.Context(), ls, time.Now())
	if h := health(t, n, "b4"); h != HealthUp {
		t.Fatal("b4 stayed down with a majority probing it up")
	}
}

// The leader answers that it does not know which backends a majority sees up until it
// holds fresh reports from a majority of the members, so the proxy judges its
// readiness by its own probes meanwhile.
func TestMajorityUnknownUntilAMajorityReports(t *testing.T) {
	_, n, ls := threeManual(t, nil)
	all := map[string]bool{"b1": true, "b2": true, "b3": true}
	n.ReportProbes(t.Context(), all)
	if ids, ok := n.MajorityUp(); ok {
		t.Fatalf("majority up %v from one report of three members", ids)
	}
	other := "p1"
	if n.self() == other {
		other = "p2"
	}
	ls.recordProbes(other, all, time.Now())
	n.ReportProbes(t.Context(), all)
	if ids, ok := n.MajorityUp(); !ok || len(ids) != 3 {
		t.Fatalf("majority up %v %v with two reports", ids, ok)
	}
}

// A DNS name with no SRV records left has no backends, and the other names still
// apply in the same reconcile.
func TestDNSNameWithNoRecords(t *testing.T) {
	c := newTestCluster(t, 1)
	cl := c.clusterConfig(0, c.peerList(1), 1)
	r := &dnsResolver{srv: map[string][]*net.SRV{
		"_imap._tcp.mail.example": {{Target: "dovecot-0.mail.example.", Port: 143}},
		"_imap._tcp.arch.example": {{Target: "arch-0.arch.example.", Port: 143}},
	}, hosts: map[string][]string{"dovecot-0.mail.example": {"192.0.2.31"}, "arch-0.arch.example": {"192.0.2.41"}, "arch-1.arch.example": {"192.0.2.42"}}}
	n := c.start(0, cl, func(o *Options) {
		o.Backends, o.Resolver = nil, r
		o.DNS = config.BackendDNSList{{Name: "mail.example"}, {Name: "arch.example", Group: "archive"}}
	})
	waitUntil(t, 20*time.Second, "the DNS backends", func() bool { return len(n.fsm.BackendRows()) == 2 })
	c.waitLeases(0)
	r.mu.Lock()
	r.nx = map[string]bool{"_imap._tcp.mail.example": true}
	r.srv["_imap._tcp.arch.example"] = append(r.srv["_imap._tcp.arch.example"], &net.SRV{Target: "arch-1.arch.example.", Port: 143})
	r.mu.Unlock()
	n.reconcileBackends(t.Context())
	if _, ok := n.fsm.Backend("dovecot-0"); ok {
		t.Fatal("the backend of a name with no SRV records stays")
	}
	if _, ok := n.fsm.Backend("arch-1"); !ok {
		t.Fatal("a name with no records stopped another name's new backend from joining")
	}
}

// Two targets whose first labels give one ID: the second is left out with a warning
// that names both, once.
func TestDNSDuplicateIDsAreLogged(t *testing.T) {
	c := newTestCluster(t, 1)
	cl := c.clusterConfig(0, c.peerList(1), 1)
	r := &dnsResolver{srv: map[string][]*net.SRV{
		"_imap._tcp.mail.example": {{Target: "dovecot-0.mail.example.", Port: 143}},
		"_imap._tcp.arch.example": {{Target: "dovecot-0.arch.example.", Port: 143}},
	}, hosts: map[string][]string{"dovecot-0.mail.example": {"192.0.2.31"}, "dovecot-0.arch.example": {"192.0.2.41"}}}
	n := c.start(0, cl, func(o *Options) {
		o.Backends, o.Resolver = nil, r
		o.DNS = config.BackendDNSList{{Name: "mail.example"}, {Name: "arch.example", Group: "archive"}}
	})
	waitUntil(t, 20*time.Second, "the DNS backend", func() bool { return len(n.fsm.BackendRows()) == 1 })
	c.waitLeases(0)
	n.reconcileBackends(t.Context())
	n.reconcileBackends(t.Context())
	log := c.logs[0].String()
	if got := strings.Count(log, "two backend.dns targets give one backend ID"); got != 1 ||
		!strings.Contains(log, "kept=dovecot-0.mail.example left_out=dovecot-0.arch.example") {
		t.Fatalf("%d warnings:\n%s", got, lastLines(log, 20))
	}
}
