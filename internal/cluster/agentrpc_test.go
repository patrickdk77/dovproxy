package cluster

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/config"

	"github.com/hashicorp/raft"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/prometheus/common/expfmt"
)

func (c *testCluster) agentClient(t *testing.T) *AgentClient {
	t.Helper()
	cl := c.opts[0].Config
	tl, err := LoadTLS(&cl)
	if err != nil {
		t.Fatal(err)
	}
	cl.Raft.Peers = c.peerList(len(c.nodes))
	ac := NewAgentClient(cl, tl, nil, c.opts[0].Log)
	t.Cleanup(ac.Close)
	return ac
}

func reportOf(r AgentReport) func() AgentReport { return func() AgentReport { return r } }

func TestAgentLeaseAndWatch(t *testing.T) {
	c, n, ls := manualLeader(t, nil)
	ac := c.agentClient(t)
	ctx := t.Context()
	if _, err := n.Assign(ctx, "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ac.Renew(ctx, reportOf(AgentReport{ID: "b9"})); err == nil || !strings.Contains(err.Error(), "not in the table") {
		t.Fatalf("renewal for an unknown backend: %v", err)
	}
	idx, ttl, _, err := ac.Renew(ctx, reportOf(AgentReport{ID: "b1", Dovecot: "42", Storage: StorageReport{State: StorageReportOK}}))
	if err != nil || idx == 0 || ttl != n.ttl() {
		t.Fatalf("renew %d %s %v, want the leader's TTL %s", idx, ttl, err, n.ttl())
	}
	ls.mu.Lock()
	rec := ls.agents["b1"]
	ls.mu.Unlock()
	if rec == nil || time.Since(rec.renewed) > time.Second || rec.report.Dovecot != "42" {
		t.Fatalf("the leader's record %+v", rec)
	}
	w, err := ac.Watch(ctx, WatchRequest{ID: "b1"})
	if err != nil || !w.Reset || len(w.Users) != 1 || w.Users[0].User != "alice@example.com" || w.Index < idx {
		t.Fatalf("first watch %+v %v", w, err)
	}
	got := make(chan WatchResponse, 1)
	go func() {
		r, _ := ac.Watch(ctx, WatchRequest{ID: "b1", Index: w.Index})
		got <- r
	}()
	waitUntil(t, 5*time.Second, "the watch's index at the leader", func() bool {
		ls.mu.Lock()
		defer ls.mu.Unlock()
		return ls.agents["b1"].index == w.Index
	})
	if _, err = n.Assign(ctx, "bob@example.com", "b2"); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-got:
		if r.Reset || len(r.Users) != 1 || r.Users[0] != (AgentUser{User: "bob@example.com", Backend: "b2", Epoch: 1, State: StateActive}) {
			t.Fatalf("delta %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the watch did not return on a change")
	}
	start := time.Now()
	r, err := ac.Watch(ctx, WatchRequest{ID: "b1", Index: n.fsm.Applied()})
	if err != nil || len(r.Users) != 0 || time.Since(start) < n.ttl()/2-100*time.Millisecond {
		t.Fatalf("an idle watch: %+v %v after %s", r, err, time.Since(start))
	}
}

// A renewal tells the agent when the table holds its lease as expired and the
// leader's record of its lease has ended or is missing, so an agent whose clock stood
// still self-fences. A backend whose lease the table does not hold as expired gets no
// flag, whether or not the leader has a record of its agent. Neither does a renewal
// after one that counted while the table still holds the lease as expired, or the
// agent would self-fence twice.
func TestRenewalSaysTheLeaseExpired(t *testing.T) {
	c, n, ls := manualLeader(t, nil)
	ac := c.agentClient(t)
	ctx := t.Context()
	renew := func(what string, want bool) {
		t.Helper()
		if _, _, expired, err := ac.Renew(ctx, reportOf(AgentReport{ID: "b1"})); err != nil || expired != want {
			t.Fatalf("%s: expired %v %v, want %v", what, expired, err, want)
		}
	}
	if _, _, expired, err := ac.Renew(ctx, reportOf(AgentReport{ID: "b2"})); err != nil || expired {
		t.Fatalf("a first renewal with no record and no lease in the table: expired %v %v", expired, err)
	}
	renew("a first renewal", false)
	n.evalAgents(ctx, ls, time.Now())
	renew("a renewal of a valid lease", false)
	ls.mu.Lock()
	until := ls.agents["b1"].until
	ls.mu.Unlock()
	time.Sleep(time.Until(until) + 50*time.Millisecond)
	n.evalAgents(ctx, ls, time.Now())
	if r, _ := n.fsm.Backend("b1"); r.Lease != LeaseExpired {
		t.Fatalf("the table holds b1's lease as %q once the leader's record ended", r.Lease)
	}
	renew("a renewal once the leader's record ended", true)
	renew("a renewal after one that counted, while the table still holds the lease as expired", false)
	n.ls.Store(newLeaderState(n, time.Now(), ls.term))
	renew("a renewal to a leader with no record, while the table holds the lease as expired", true)
	n.ls.Store(ls)
	n.evalAgents(ctx, ls, time.Now())
	renew("a renewal once the lease is valid again", false)
}

func TestAgentClientFindsTheLeader(t *testing.T) {
	c := newTestCluster(t, 3)
	c.startStatic(3, 3)
	c.waitLeases(0, 1, 2)
	if l := c.leader(); l == c.nodes[0] {
		to := c.nodes[1]
		if err := waitFuture(t.Context(), l.raft().LeadershipTransferToServer(raft.ServerID(to.self()), raft.ServerAddress(to.cfg.Load().Raft.Listen))); err != nil {
			t.Fatal(err)
		}
	}
	waitUntil(t, 10*time.Second, "a leader other than the first peer", func() bool {
		l := c.leader()
		return l != nil && l != c.nodes[0] && l.ls.Load() != nil && l.ls.Load().term == l.raft().CurrentTerm()
	})
	ac := c.agentClient(t)
	for range 3 {
		if _, _, _, err := ac.Renew(t.Context(), reportOf(AgentReport{ID: "b1"})); err != nil {
			t.Fatal(err)
		}
	}
	l := c.leader()
	ls := l.ls.Load()
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if ls.agents["b1"] == nil {
		t.Fatal("the leader has no renewal from b1's agent")
	}
}

func TestLeaseWithTheAgentsRules(t *testing.T) {
	var applied uint64
	var mu sync.Mutex
	l := NewLease(func() time.Duration { return time.Second }, func(context.Context) (uint64, time.Duration, error) { return 5, 0, nil },
		func(ctx context.Context, idx uint64) error {
			for {
				mu.Lock()
				ok := applied >= idx
				mu.Unlock()
				if ok {
					return nil
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(10 * time.Millisecond):
				}
			}
		}, nil)
	if ok, _, _ := l.Valid(time.Now()); ok {
		t.Fatal("a new lease is valid")
	}
	if l.k.once(t.Context()) {
		t.Fatal("a renewal counted before the copy reached the commit index")
	}
	mu.Lock()
	applied = 5
	mu.Unlock()
	if !l.k.once(t.Context()) {
		t.Fatal("a renewal did not count")
	}
	if ok, _, _ := l.Valid(time.Now()); !ok {
		t.Fatal("the lease is not valid after a renewal")
	}
}

// dnsResolver answers from its maps. A name in nx gets the error net.Resolver gives a
// name with no record of the type asked.
type dnsResolver struct {
	mu    sync.Mutex
	srv   map[string][]*net.SRV
	hosts map[string][]string
	nx    map[string]bool
	err   error
}

func (r *dnsResolver) LookupSRV(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return "", nil, r.err
	}
	q := "_" + service + "._" + proto + "." + name
	if r.nx[q] {
		return "", nil, &net.DNSError{Err: "no such host", Name: q, IsNotFound: true}
	}
	return "", slices.Clone(r.srv[q]), nil
}

func (r *dnsResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hosts[host], nil
}

func TestDNSBackends(t *testing.T) {
	c := newTestCluster(t, 1)
	cl := c.clusterConfig(0, c.peerList(1), 1)
	r := &dnsResolver{srv: map[string][]*net.SRV{
		"_imap._tcp.mail.example": {{Target: "dovecot-0.mail.example.", Port: 143}, {Target: "dovecot-1.mail.example.", Port: 143}},
		"_imap._tcp.arch.example": {{Target: "arch-0.arch.example.", Port: 143}},
	}, hosts: map[string][]string{"dovecot-0.mail.example": {"192.0.2.31"}, "dovecot-1.mail.example": {"192.0.2.33", "192.0.2.32"}, "arch-0.arch.example": {"192.0.2.41"}}}
	n := c.start(0, cl, func(o *Options) {
		o.Backends, o.Resolver = nil, r
		o.DNS = config.BackendDNSList{{Name: "mail.example"}, {Name: "arch.example", Group: "archive"}}
	})
	waitUntil(t, 20*time.Second, "the DNS backends", func() bool { return len(n.fsm.BackendRows()) == 3 })
	for _, w := range []BackendRow{{ID: "arch-0", Address: "192.0.2.41", Group: "archive"}, {ID: "dovecot-0", Address: "192.0.2.31"}, {ID: "dovecot-1", Address: "192.0.2.32"}} {
		got, _ := n.fsm.Backend(w.ID)
		if got.Address != w.Address || got.Group != w.Group || got.Source != SourceDNS || got.Weight != 1 {
			t.Errorf("%s: %+v", w.ID, got)
		}
	}
	c.waitLeases(0)
	if _, err := n.Assign(t.Context(), "alice@example.com", "dovecot-1"); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.err = fmt.Errorf("SERVFAIL")
	r.mu.Unlock()
	n.reconcileBackends(t.Context())
	if len(n.fsm.BackendRows()) != 3 {
		t.Fatal("a failed lookup changed the table")
	}
	r.mu.Lock()
	r.err = nil
	r.nx = map[string]bool{"_imap._tcp.mail.example": true}
	r.mu.Unlock()
	n.reconcileBackends(t.Context())
	if _, ok := n.fsm.Backend("dovecot-0"); ok {
		t.Fatal("a DNS backend with no users stays after its record went")
	}
	if got, ok := n.fsm.Backend("dovecot-1"); !ok || got.Present {
		t.Fatalf("a DNS backend with users that left DNS: %+v %v", got, ok)
	}
	idx := n.fsm.Applied()
	n.reconcileBackends(t.Context())
	if n.fsm.Applied() != idx {
		t.Fatal("a reconcile with nothing new committed an entry")
	}
	r.mu.Lock()
	r.srv["_imap._tcp.arch.example"] = append(r.srv["_imap._tcp.arch.example"], &net.SRV{Target: "arch-1.arch.example.", Port: 143})
	r.mu.Unlock()
	n.reconcileBackends(t.Context())
	if _, ok := n.fsm.Backend("arch-0"); !ok || len(n.fsm.BackendRows()) != 2 {
		t.Fatalf("a target with no address changed the table: %+v", n.fsm.BackendRows())
	}
}

func TestBackendMetrics(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	mustCommit(t, n, opBackendHealth, backendCmd{ID: "b2", Value: HealthDown, At: time.Now()})
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: "b3", Value: AdminDraining})
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseValid, At: time.Now()})
	want := `
# HELP dovproxy_backend_health 1 for each backend's health in the cluster's table, 0 for the other: up or down.
# TYPE dovproxy_backend_health gauge
dovproxy_backend_health{backend="b1",health="down"} 0
dovproxy_backend_health{backend="b1",health="up"} 1
dovproxy_backend_health{backend="b2",health="down"} 1
dovproxy_backend_health{backend="b2",health="up"} 0
dovproxy_backend_health{backend="b3",health="down"} 0
dovproxy_backend_health{backend="b3",health="up"} 1
`
	if err := testutil.CollectAndCompare(n.m, strings.NewReader(want), "dovproxy_backend_health"); err != nil {
		t.Fatal(err)
	}
	for _, kv := range []struct{ name, labels string }{
		{"dovproxy_backend_admin_state", `backend="b3",state="draining"`},
		{"dovproxy_backend_lease", `backend="b1",state="valid"`},
		{"dovproxy_backend_lease", `backend="b2",state="none"`},
	} {
		out, err := testutil.CollectAndFormat(n.m, expfmt.TypeTextPlain, kv.name)
		if err != nil || !strings.Contains(string(out), kv.name+"{"+kv.labels+"} 1") {
			t.Errorf("%s{%s} is not 1:\n%s %v", kv.name, kv.labels, out, err)
		}
	}
}

// The client forgets a leader that does not answer, and a peer that takes connections
// but never finishes the handshake costs one attempt its share of the time only.
func TestAgentClientOutlastsADeadLeader(t *testing.T) {
	c, _, _ := manualLeader(t, nil)
	ac := c.agentClient(t)
	bh, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort("127.0.0.9", strconv.Itoa(c.port[1])))
	if err != nil {
		t.Skipf("no second loopback address: %v", err)
	}
	var held []net.Conn
	var hmu sync.Mutex
	go func() {
		for {
			conn, err := bh.Accept()
			if err != nil {
				return
			}
			hmu.Lock()
			held = append(held, conn)
			hmu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = bh.Close()
		hmu.Lock()
		for _, conn := range held {
			_ = conn.Close()
		}
		hmu.Unlock()
	})
	dead := bh.Addr().String()
	live := ac.cfg.Raft.Peers
	ac.cfg.Raft.Peers = append([]config.ClusterPeer{{ID: "p9", Address: net.JoinHostPort("127.0.0.9", strconv.Itoa(c.port[0]))}}, live...)
	ac.mu.Lock()
	ac.leader, ac.peers = dead, 2
	ac.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	start := time.Now()
	if _, _, _, err := ac.Renew(ctx, reportOf(AgentReport{ID: "b1"})); err != nil {
		t.Fatalf("a renewal with a dead leader cached: %v after %s", err, time.Since(start))
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the renewal took %s of its 4s", took)
	}
	ac.cfg.Raft.Peers = ac.cfg.Raft.Peers[:1]
	ac.mu.Lock()
	ac.leader = dead
	ac.mu.Unlock()
	ctx, cancel = context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, _, _, err := ac.Renew(ctx, reportOf(AgentReport{ID: "b1"})); err == nil {
		t.Fatal("a renewal with no live peer")
	}
	ac.mu.Lock()
	defer ac.mu.Unlock()
	if ac.leader != "" {
		t.Fatalf("the client kept %s, a leader that did not answer", ac.leader)
	}
}

// A renewal on the kept-alive connection to a leader that stopped answering ends at
// its share of the time, which leaves the rest to the other peers.
func TestAgentRenewalOutlastsAHungLeaderConnection(t *testing.T) {
	c, _, _ := manualLeader(t, nil)
	ac := c.agentClient(t)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort("127.0.0.9", strconv.Itoa(c.port[1])))
	if err != nil {
		t.Skipf("no second loopback address: %v", err)
	}
	cert, err := tls.LoadX509KeyPair(c.pem.cert, c.pem.key)
	if err != nil {
		t.Fatal(err)
	}
	hang := make(chan struct{})
	var calls, conns atomic.Int32
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) > 1 {
				select {
				case <-hang:
				case <-r.Context().Done():
				}
				return
			}
			_ = json.NewEncoder(w).Encode(leaseResp{CommitIndex: 1, TTLMillis: 2000})
		}),
		ConnState: func(_ net.Conn, s http.ConnState) {
			if s == http.StateNew {
				conns.Add(1)
			}
		},
	}
	serveTest(t, srv, tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}))
	t.Cleanup(func() {
		close(hang)
		_ = srv.Close()
	})
	ac.cfg.Raft.Peers = append([]config.ClusterPeer{{ID: "p9", Address: net.JoinHostPort("127.0.0.9", strconv.Itoa(c.port[0]))}}, ac.cfg.Raft.Peers...)
	ac.mu.Lock()
	ac.leader, ac.peers = ln.Addr().String(), 2
	ac.mu.Unlock()
	if _, _, _, err := ac.Renew(t.Context(), reportOf(AgentReport{ID: "b1"})); err != nil || calls.Load() != 1 {
		t.Fatalf("the first renewal, from the peer that still answers: %v, %d requests", err, calls.Load())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	start := time.Now()
	if _, _, _, err := ac.Renew(ctx, reportOf(AgentReport{ID: "b1"})); err != nil {
		t.Fatalf("a renewal with a hung leader connection: %v after %s", err, time.Since(start))
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the renewal took %s of its 4s", took)
	}
	if calls.Load() != 2 || conns.Load() != 1 {
		t.Fatalf("the hung peer got %d requests on %d connections, want the second on the kept-alive one", calls.Load(), conns.Load())
	}
}

// fakePeer serves the RPC port on host with the cluster's certificate: it answers a
// renewal after delay, or with not_leader when it does not lead.
func fakePeer(t *testing.T, c *testCluster, host string, leads bool, delay time.Duration) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort(host, strconv.Itoa(c.port[1])))
	if err != nil {
		t.Skipf("no loopback address %s: %v", host, err)
	}
	cert, err := tls.LoadX509KeyPair(c.pem.cert, c.pem.key)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !leads {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(rpcErr{Error: "not the leader", Code: codeNotLeader})
			return
		}
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		_ = json.NewEncoder(w).Encode(leaseResp{CommitIndex: 1, TTLMillis: 2000})
	})}
	serveTest(t, srv, tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}))
	t.Cleanup(func() { _ = srv.Close() })
}

// The leader the agent found last gets half the time a renewal has, so a leader that
// answers slowly still renews the lease when the other peers answer not_leader.
func TestAgentRenewalWaitsForASlowLeader(t *testing.T) {
	c, _, _ := manualLeader(t, nil)
	ac := c.agentClient(t)
	hosts := []string{"127.0.0.9", "127.0.0.10", "127.0.0.11", "127.0.0.12", "127.0.0.13"}
	peers := make([]config.ClusterPeer, 0, len(hosts))
	for i, h := range hosts {
		fakePeer(t, c, h, i == 0, 1200*time.Millisecond)
		peers = append(peers, config.ClusterPeer{ID: fmt.Sprintf("q%d", i), Address: net.JoinHostPort(h, strconv.Itoa(c.port[0]))})
	}
	ac.cfg.Raft.Peers = peers
	ac.mu.Lock()
	ac.leader, ac.peers = net.JoinHostPort(hosts[0], strconv.Itoa(c.port[1])), len(hosts)
	ac.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	start := time.Now()
	if _, _, _, err := ac.Renew(ctx, reportOf(AgentReport{ID: "b1"})); err != nil {
		t.Fatalf("a renewal with a leader that answers in 1.2s of 4s and four peers: %v after %s", err, time.Since(start))
	}
}

// With one peer, the leader the agent found last gets the whole time a renewal has,
// since no other address is left to try.
func TestAgentRenewalGivesTheOnlyPeerTheWholeTime(t *testing.T) {
	c, _, _ := manualLeader(t, nil)
	ac := c.agentClient(t)
	host := "127.0.0.14"
	fakePeer(t, c, host, true, 2600*time.Millisecond)
	ac.cfg.Raft.Peers = []config.ClusterPeer{{ID: "q0", Address: net.JoinHostPort(host, strconv.Itoa(c.port[0]))}}
	ac.mu.Lock()
	ac.leader, ac.peers = net.JoinHostPort(host, strconv.Itoa(c.port[1])), 1
	ac.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	start := time.Now()
	if _, _, _, err := ac.Renew(ctx, reportOf(AgentReport{ID: "b1"})); err != nil {
		t.Fatalf("a renewal with one peer that answers in 2.6s of 4s: %v after %s", err, time.Since(start))
	}
}

// An agent whose copy is from a table that started over, so its index is above
// anything the new table applied, gets the whole new copy, and the leader records the
// index of that copy, not the old one.
func TestWatchAfterTheTableStartedOver(t *testing.T) {
	c := newTestCluster(t, 1)
	cl := c.clusterConfig(0, c.peerList(1), 1)
	cl.Raft.Store, cl.Raft.DataDir = config.RaftStoreMemory, ""
	c.start(0, cl, nil)
	c.waitLeases(0)
	for i := range 20 {
		if _, err := c.nodes[0].Assign(t.Context(), fmt.Sprintf("old%d@example.com", i), "b1"); err != nil {
			t.Fatal(err)
		}
	}
	ac := c.agentClient(t)
	w, err := ac.Watch(t.Context(), WatchRequest{ID: "b1"})
	if err != nil || !w.Reset || len(w.Users) != 20 {
		t.Fatalf("first watch %+v %v", w, err)
	}
	c.stop(0)
	n := c.start(0, cl, nil)
	c.waitLeases(0)
	if _, err = n.Assign(t.Context(), "new@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	if a := n.fsm.Applied(); a >= w.Index {
		t.Fatalf("the new table applied %d, the old one %d", a, w.Index)
	}
	var r WatchResponse
	waitUntil(t, 10*time.Second, "a watch on the new leader", func() bool {
		r, err = ac.Watch(t.Context(), WatchRequest{ID: "b1", Index: w.Index})
		return err == nil
	})
	if !r.Reset || len(r.Users) != 1 || r.Users[0].User != "new@example.com" || r.Index > n.fsm.Applied() {
		t.Fatalf("watch with the old table's index %d: %+v", w.Index, r)
	}
	ls := n.ls.Load()
	ls.mu.Lock()
	idx := ls.agents["b1"].index
	ls.mu.Unlock()
	if idx >= w.Index {
		t.Fatalf("the leader records index %d for the agent, the old table's", idx)
	}
}

// An agent's first watch to a leader gets a whole copy, even with an index the leader
// has applied, and its next watch only the changes after it.
func TestFirstWatchToALeaderIsAReset(t *testing.T) {
	c := newTestCluster(t, 1)
	cl := c.clusterConfig(0, c.peerList(1), 1)
	cl.Raft.Store, cl.Raft.DataDir = config.RaftStoreMemory, ""
	n := c.start(0, cl, nil)
	c.waitLeases(0)
	if _, err := n.Assign(t.Context(), "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	ac := c.agentClient(t)
	idx := n.fsm.Applied()
	w, err := ac.Watch(t.Context(), WatchRequest{ID: "b1", Index: idx})
	if err != nil || !w.Reset || len(w.Users) != 1 || w.Users[0].User != "alice@example.com" || w.Index < idx {
		t.Fatalf("the first watch, with the applied index %d: %+v %v", idx, w, err)
	}
	got := make(chan WatchResponse, 1)
	go func() {
		r, _ := ac.Watch(t.Context(), WatchRequest{ID: "b1", Index: w.Index})
		got <- r
	}()
	ls := n.ls.Load()
	waitUntil(t, 5*time.Second, "the next watch's index at the leader", func() bool {
		ls.mu.Lock()
		defer ls.mu.Unlock()
		return ls.agents["b1"].index == w.Index
	})
	if _, err = n.Assign(t.Context(), "bob@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-got:
		if r.Reset || len(r.Users) != 1 || r.Users[0].User != "bob@example.com" {
			t.Fatalf("the next watch: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the next watch did not return on a change")
	}
}

// A leader that can't confirm its leadership with a majority answers every watch that
// would get a whole copy with an error, not a copy that could be older than the agent's:
// the agent's first watch to it, a watch with an index above the one it applied, and a
// later watch that asks for the whole copy.
// The leader lease of 1 s keeps the leader in office while the watch waits for the
// check, and the watch goes out once the heartbeats sent before the cut are answered,
// since raft counts those for the check too.
func TestWatchResetNeedsTheLeadershipCheck(t *testing.T) {
	c := newTestCluster(t, 3)
	cut := newPeerCut(t, c, 3)
	peers := c.peerList(3)
	for i := range 3 {
		c.start(i, c.clusterConfig(i, peers, 3), func(o *Options) {
			o.mapAddr = cut.mapAddr(i)
			o.tune = func(rc *raft.Config) {
				fastRaft(rc)
				rc.HeartbeatTimeout, rc.ElectionTimeout, rc.LeaderLeaseTimeout = time.Second, time.Second, time.Second
			}
		})
	}
	c.waitLeases(0, 1, 2)
	cutOff := func(what string, prime bool, index func(*Node) uint64) {
		t.Helper()
		l := -1
		waitUntil(t, 20*time.Second, "a leader with its leader state", func() bool {
			for i, n := range c.nodes {
				if n.isLeader() && n.ls.Load() != nil {
					l = i
					return true
				}
			}
			return false
		})
		n := c.nodes[l]
		if prime {
			if w, err := n.agentWatch(t.Context(), WatchRequest{ID: "b1"}); err != nil || !w.Reset {
				t.Fatalf("%s: the agent's first watch: %+v %v", what, w, err)
			}
		}
		for j := range 3 {
			if j != l {
				cut.cut(l, j)
				defer cut.heal(l, j)
			}
		}
		time.Sleep(200 * time.Millisecond)
		w, err := n.agentWatch(t.Context(), WatchRequest{ID: "b1", Index: index(n)})
		if !errors.Is(err, errNotLeader) || !strings.Contains(err.Error(), "leadership check failed") {
			t.Errorf("%s: a leader cut off from the others answered %+v %v", what, w, err)
		}
	}
	cutOff("the agent's first watch, with the applied index", false, func(n *Node) uint64 { return n.fsm.Applied() })
	cutOff("a watch with an index above the applied one", true, func(*Node) uint64 { return 1 << 40 })
	cutOff("a later watch that asks for the whole copy", true, func(*Node) uint64 { return 0 })
}

// Three of five voters on memory go at once, right after their leader committed an
// assignment the other two never got. The agent's copy holds it, at an index the new
// leader reaches with the entries it writes when it takes over. The agent's first
// watch to the new leader gets a whole copy without it, and its next watch no reset.
func TestWatchAfterAMajorityLossDropsTheLostEntries(t *testing.T) {
	c := newTestCluster(t, 5)
	cut := newPeerCut(t, c, 5)
	peers := c.peerList(5)
	start := func(i int) {
		cl := c.clusterConfig(i, peers, 5)
		cl.Raft.Store, cl.Raft.DataDir, cl.Raft.Bootstrap = config.RaftStoreMemory, "", []string{"p1"}
		c.start(i, cl, func(o *Options) { o.mapAddr = cut.mapAddr(i) })
	}
	for i := range 5 {
		start(i)
	}
	waitUntil(t, 30*time.Second, "five voters under p1, on every proxy", func() bool {
		if !c.nodes[0].isLeader() {
			return false
		}
		for _, n := range c.nodes {
			m := members(t, n)
			if len(m) != 5 {
				c.nodes[0].Reload(c.nodes[0].o.Config, Settings{Backends: testBackends}, nil)
				return false
			}
			for _, s := range m {
				if s != raft.Voter {
					return false
				}
			}
		}
		return true
	})
	c.waitLeases(0, 1, 2, 3, 4)
	waitUntil(t, 10*time.Second, "p4 and p5 to hold p1's log", func() bool {
		last := c.nodes[0].raft().LastIndex()
		return c.nodes[3].raft().LastIndex() == last && c.nodes[4].raft().LastIndex() == last
	})
	cut.cut(0, 3)
	cut.cut(0, 4)
	const lost = "lost@example.com"
	if _, err := c.nodes[0].Assign(t.Context(), lost, "b1"); err != nil {
		t.Fatal(err)
	}
	ac := c.agentClient(t)
	w, err := ac.Watch(t.Context(), WatchRequest{ID: "b1"})
	holds := func(r WatchResponse) bool {
		return slices.ContainsFunc(r.Users, func(u AgentUser) bool { return u.User == lost })
	}
	if err != nil || !w.Reset || !holds(w) {
		t.Fatalf("the agent's copy from p1: %+v %v", w, err)
	}
	for i := range 3 {
		c.stop(i)
	}
	cut.heal(0, 3)
	cut.heal(0, 4)
	for i := range 3 {
		start(i)
	}
	var l *Node
	waitUntil(t, 30*time.Second, "p4 or p5 to lead", func() bool {
		for _, n := range c.nodes[3:] {
			if n.isLeader() && n.ls.Load() != nil {
				l = n
				return true
			}
		}
		return false
	})
	if _, ok := l.fsm.Get(lost); ok {
		t.Fatal("the new leader holds the assignment the lost voters held")
	}
	if a := l.fsm.Applied(); a < w.Index {
		t.Fatalf("the new leader applied %d, below the agent's index %d; the test needs a copy it reaches", a, w.Index)
	}
	var r WatchResponse
	waitUntil(t, 10*time.Second, "a watch on the new leader", func() bool {
		r, err = ac.Watch(t.Context(), WatchRequest{ID: "b1", Index: w.Index})
		return err == nil
	})
	if !r.Reset || holds(r) {
		t.Fatalf("the first watch to the new leader, with the agent's index %d: %+v", w.Index, r)
	}
	if next, err := ac.Watch(t.Context(), WatchRequest{ID: "b1", Index: r.Index}); err != nil || next.Reset {
		t.Fatalf("the next watch to the new leader: %+v %v", next, err)
	}
}
