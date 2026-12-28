package cluster

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/config"

	"github.com/hashicorp/raft"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func (c *testCluster) startStatic(n, voters int) {
	peers := c.peerList(n)
	for i := range n {
		c.start(i, c.clusterConfig(i, peers, voters), nil)
	}
}

func (c *testCluster) follower() (int, *Node) {
	for i, n := range c.nodes {
		if n != nil && !n.isLeader() {
			return i, n
		}
	}
	c.t.Fatal("no follower")
	return 0, nil
}

func members(t *testing.T, n *Node) map[string]raft.ServerSuffrage {
	t.Helper()
	cf := n.raft().GetConfiguration()
	if err := cf.Error(); err != nil {
		t.Fatal(err)
	}
	out := map[string]raft.ServerSuffrage{}
	for _, s := range cf.Configuration().Servers {
		out[string(s.ID)] = s.Suffrage
	}
	return out
}

// Every proxy routes a new user to the backend the leader picked, and the table
// survives a restart of every proxy.
func TestStaticClusterRoutesAUserToOneBackend(t *testing.T) {
	c := newTestCluster(t, 3)
	c.startStatic(3, 3)
	c.waitLeases(0, 1, 2)
	i, f := c.follower()
	b, epoch, err := f.RouteEpoch("Alice@Example.com")
	if err != nil {
		t.Fatal(err)
	}
	if epoch != 1 {
		t.Fatalf("epoch %d", epoch)
	}
	if got := testutil.ToFloat64(c.nodes[i].m.assignRequests.WithLabelValues("assigned")); got != 1 {
		t.Fatalf("assignment requests assigned = %v", got)
	}
	want, _ := Pick("alice@example.com", []Candidate{{"b1", 1}, {"b2", 1}})
	if b.ID != want {
		t.Fatalf("routed to %s, rendezvous picks %s", b.ID, want)
	}
	for j, n := range c.nodes {
		got, ep, err := n.RouteEpoch("alice@example.com")
		if err != nil || got != b || ep != 1 {
			t.Fatalf("p%d routes %v %d %v", j+1, got, ep, err)
		}
	}
	for j := range c.nodes {
		c.stop(j)
	}
	for j := range 3 {
		c.start(j, c.opts[j].Config, nil)
	}
	c.waitLeases(0, 1, 2)
	for j, n := range c.nodes {
		got, ep, err := n.Local().RouteEpoch("alice@example.com")
		if err != nil || got != b || ep != 1 {
			t.Fatalf("after the restart p%d routes %v %d %v", j+1, got, ep, err)
		}
		if a := testutil.ToFloat64(n.m.assignRequests.WithLabelValues("assigned")); a != 0 {
			t.Fatalf("p%d asked the leader again after the restart", j+1)
		}
	}
}

func TestDNSBootstrapWaitsForTheVoters(t *testing.T) {
	c := newTestCluster(t, 3)
	r := &fakeResolver{}
	recs := make([]*net.SRV, 3)
	for i := range 3 {
		recs[i] = &net.SRV{Target: fmt.Sprintf("p%d.raft.example.", i+1), Port: port16(t, c.port[0])}
	}
	r.set(recs[:2]...)
	mapAddr := func(a string) string {
		host, port, _ := net.SplitHostPort(a)
		id, _, _ := strings.Cut(host, ".")
		n, _ := strconv.Atoi(strings.TrimPrefix(id, "p"))
		return net.JoinHostPort(peerHost(n-1), port)
	}
	for i := range 3 {
		cl := c.clusterConfig(i, nil, 3)
		cl.Raft.DNS, cl.Raft.Bootstrap = "raft.example", []string{"p1", "p2", "p3"}
		c.start(i, cl, func(o *Options) {
			o.Resolver = r
			o.mapAddr = mapAddr
		})
	}
	time.Sleep(1500 * time.Millisecond)
	if c.leader() != nil {
		t.Fatal("a leader with two of the three voters known")
	}
	if ok, why := c.nodes[2].LeaseValid(); ok || !strings.Contains(why, "own peer entry") {
		t.Fatalf("p3 lease %v %q", ok, why)
	}
	r.set(recs...)
	c.waitLeases(0, 1, 2)
	m := members(t, c.leader())
	if len(m) != 3 || m["p1"] != raft.Voter || m["p3"] != raft.Voter {
		t.Fatalf("members %v", m)
	}
	if _, err := c.nodes[1].Route("bob@example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestReconcileAddsPromotesAndRemoves(t *testing.T) {
	c := newTestCluster(t, 3)
	c.startStatic(3, 2)
	waitUntil(t, 20*time.Second, "p3 as a non-voter", func() bool {
		l := c.leader()
		return l != nil && members(t, l)["p3"] == raft.Nonvoter && len(members(t, l)) == 3
	})
	if ld := c.leader(); ld == c.nodes[2] {
		t.Fatal("p3 leads though it is outside the bootstrap set")
	}
	c.waitLeases(0, 1, 2)
	for i := range c.nodes {
		cl := c.opts[i].Config
		cl.Raft.Voters = 3
		c.nodes[i].Reload(cl, Settings{Backends: testBackends}, nil)
	}
	waitUntil(t, 10*time.Second, "p3 as a voter", func() bool {
		l := c.leader()
		return l != nil && members(t, l)["p3"] == raft.Voter
	})
	ld := c.leader()
	keep := c.peerList(3)
	var drop int
	for i, n := range c.nodes {
		if n != ld {
			drop = i
		}
	}
	keep = append(keep[:drop], keep[drop+1:]...)
	for i, n := range c.nodes {
		if i != drop {
			cl := c.opts[i].Config
			cl.Raft.Peers, cl.Raft.Voters = keep, 3
			n.Reload(cl, Settings{Backends: testBackends}, nil)
		}
	}
	waitUntil(t, 10*time.Second, fmt.Sprintf("p%d removed", drop+1), func() bool {
		l := c.leader()
		_, in := members(t, l)[fmt.Sprintf("p%d", drop+1)]
		return l != nil && !in
	})
}

// A new leader commits an entry, so the other proxies' FSMs reach its commit index and
// their leases count again after the old leader is gone.
func TestLeasesCountAgainAfterTheLeaderDies(t *testing.T) {
	c := newTestCluster(t, 3)
	c.startStatic(3, 3)
	c.waitLeases(0, 1, 2)
	if _, err := c.nodes[0].Route("carol@example.net"); err != nil {
		t.Fatal(err)
	}
	var dead int
	for i, n := range c.nodes {
		if n.isLeader() {
			dead = i
		}
	}
	c.stop(dead)
	time.Sleep(2500 * time.Millisecond)
	var alive []int
	for i := range c.nodes {
		if i != dead {
			alive = append(alive, i)
		}
	}
	c.waitLeases(alive...)
	for _, i := range alive {
		if _, err := c.nodes[i].Route("carol@example.net"); err != nil {
			t.Fatalf("p%d: %v", i+1, err)
		}
	}
}

// Without quorum every lease lapses within one TTL; open routes stay in the local table,
// and the leases come back with quorum.
func TestLeaseLapsesWithoutQuorum(t *testing.T) {
	c := newTestCluster(t, 3)
	c.startStatic(3, 3)
	c.waitLeases(0, 1, 2)
	b, err := c.nodes[2].Route("dave@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.nodes[2].RouteNow("dave@example.com"); err != nil || got != b {
		t.Fatalf("route now with a lease: %v %v", got, err)
	}
	c.stop(0)
	c.stop(1)
	stopped := time.Now()
	waitUntil(t, 3*time.Second, "p3's lease to lapse", func() bool {
		ok, _ := c.nodes[2].LeaseValid()
		return !ok
	})
	if d := time.Since(stopped); d > 2*time.Second+500*time.Millisecond {
		t.Fatalf("the lease lapsed %s after quorum went, TTL 2s", d)
	}
	if _, err := c.nodes[2].Route("dave@example.com"); !errors.Is(err, ErrNoLease) {
		t.Fatalf("route without a lease: %v", err)
	}
	if _, err := c.nodes[2].RouteNow("dave@example.com"); !errors.Is(err, ErrNoLease) {
		t.Fatalf("route now without a lease: %v", err)
	}
	if got, err := c.nodes[2].Local().Route("dave@example.com"); err != nil || got != b {
		t.Fatalf("local route %v %v", got, err)
	}
	if got := testutil.ToFloat64(c.nodes[2].m.renewFailures.WithLabelValues(failNoLeader)) +
		testutil.ToFloat64(c.nodes[2].m.renewFailures.WithLabelValues(failRPC)); got == 0 {
		t.Fatal("no renew failures counted")
	}
	c.start(0, c.opts[0].Config, nil)
	c.start(1, c.opts[1].Config, nil)
	c.waitLeases(0, 1, 2)
}

func TestFirstContactNeedsAReachableBackend(t *testing.T) {
	c := newTestCluster(t, 1)
	cl := c.clusterConfig(0, c.peerList(1), 1)
	up := map[string]bool{}
	n := c.start(0, cl, func(o *Options) { o.Reachable = func(id string) bool { return up[id] } })
	c.waitLeases(0)
	if _, err := n.Route("erin@example.com"); !errors.Is(err, errNoBackend) {
		t.Fatalf("route with no reachable backend: %v", err)
	}
	if got := testutil.ToFloat64(n.m.assignRequests.WithLabelValues("no_backend")); got != 1 {
		t.Fatalf("no_backend = %v", got)
	}
	up["b2"] = true
	if b, err := n.Route("erin@example.com"); err != nil || b.ID != "b2" {
		t.Fatalf("route %v %v", b, err)
	}
	n.SetBackends([]config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}})
	waitUntil(t, 5*time.Second, "b2 marked as gone from the config", func() bool {
		r, ok := n.fsm.Backend("b2")
		return ok && !r.Present
	})
	if b, err := n.Route("erin@example.com"); err != nil || b.ID != "b2" {
		t.Fatalf("a backend that left the config while users are on it stops routing them: %v %v", b, err)
	}
}

func TestAdminWritesGoThroughTheLeader(t *testing.T) {
	c := newTestCluster(t, 3)
	c.startStatic(3, 3)
	c.waitLeases(0, 1, 2)
	_, f := c.follower()
	ctx := t.Context()
	u, err := f.Assign(ctx, "Frank@example.com", "b2")
	if err != nil || u.Backend != "b2" || u.Epoch != 1 || u.User != "frank@example.com" {
		t.Fatalf("assign %+v %v", u, err)
	}
	if got, ok, _ := f.User(ctx, "frank@example.com"); !ok || got.Backend != "b2" {
		t.Fatalf("the follower does not show its own write: %+v %v", got, ok)
	}
	var se *admin.StatusError
	if _, aerr := f.Assign(ctx, "frank@example.com", "b1"); !errors.As(aerr, &se) || se.Code != http.StatusBadRequest || !strings.Contains(aerr.Error(), "use user move") {
		t.Fatalf("assign of an assigned user to another backend: %v", aerr)
	}
	if u, err = f.Assign(ctx, "frank@example.com", "b2"); err != nil || u.Backend != "b2" || u.Epoch != 1 {
		t.Fatalf("assign to the same backend %+v %v", u, err)
	}
	if _, aerr := f.Assign(ctx, "frank@example.com", "b9"); !errors.As(aerr, &se) || se.Code != http.StatusBadRequest {
		t.Fatalf("assign to an unknown backend: %v", aerr)
	}
	users := make([]string, 0, 2501)
	users = append(users, "frank@example.com")
	for i := range 2500 {
		users = append(users, fmt.Sprintf("user%d@example.com", i))
	}
	res, err := f.Import(ctx, "b1", users)
	if err != nil || res != (admin.ImportResult{Assigned: 2500, Already: 1, Elsewhere: 1}) {
		t.Fatalf("import %+v %v", res, err)
	}
	if got, _ := f.Users(ctx, "b1"); len(got) != 2500 {
		t.Fatalf("b1 has %d users", len(got))
	}
	st, err := f.Status(ctx)
	if err != nil || st.Leader == "" || st.Leader == st.ID || st.LeasesError != "" || len(st.Leases) != 3 || !st.Lease.Valid || st.Users != 2501 {
		t.Fatalf("status %+v %v", st, err)
	}
	peers, err := f.Peers(ctx)
	if err != nil || len(peers) != 3 || !peers[0].Member {
		t.Fatalf("peers %+v %v", peers, err)
	}
	if err := f.RemovePeer(ctx, "p9"); !errors.As(err, &se) || se.Code != http.StatusNotFound {
		t.Fatalf("remove an unknown peer: %v", err)
	}
}

func TestPeerRemoveWithDNS(t *testing.T) {
	c := newTestCluster(t, 3)
	r := &fakeResolver{}
	for i := range 3 {
		r.recs = append(r.recs, &net.SRV{Target: fmt.Sprintf("p%d.raft.example.", i+1), Port: port16(t, c.port[0])})
	}
	mapAddr := func(a string) string {
		host, port, _ := net.SplitHostPort(a)
		n, _ := strconv.Atoi(strings.TrimPrefix(strings.SplitN(host, ".", 2)[0], "p"))
		return net.JoinHostPort(peerHost(n-1), port)
	}
	for i := range 3 {
		cl := c.clusterConfig(i, nil, 3)
		cl.Raft.DNS, cl.Raft.Bootstrap = "raft.example", []string{"p1", "p2", "p3"}
		c.start(i, cl, func(o *Options) { o.Resolver, o.mapAddr = r, mapAddr })
	}
	c.waitLeases(0, 1, 2)
	victim, caller := -1, -1
	for i, n := range c.nodes {
		switch {
		case n.isLeader():
		case victim < 0:
			victim = i
		default:
			caller = i
		}
	}
	var left []*net.SRV
	for i, rec := range r.recs {
		if i != victim {
			left = append(left, rec)
		}
	}
	r.set(left...)
	c.leader().Reload(c.leader().o.Config, Settings{Backends: testBackends}, nil)
	time.Sleep(500 * time.Millisecond)
	if len(members(t, c.leader())) != 3 {
		t.Fatal("a peer left DNS and the cluster removed it by itself")
	}
	id := fmt.Sprintf("p%d", victim+1)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := c.nodes[caller].RemovePeer(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, in := members(t, c.nodes[caller])[id]; in {
		t.Fatalf("%s is still a member on the proxy that removed it", id)
	}
}

func TestMutualTLS(t *testing.T) {
	c := newTestCluster(t, 1)
	n := c.start(0, c.clusterConfig(0, c.peerList(1), 1), nil)
	c.waitLeases(0)
	other := newCA(t, c.dir, "other")
	addr := n.rpcLn.Addr().String()
	get := func(cfg *tls.Config) error {
		cl := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}
		res, err := httpGet(t.Context(), cl, "https://"+addr+"/v1/leases")
		if err != nil {
			return err
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("status %s", res.Status)
		}
		return nil
	}
	state := func(f pemFiles) *tlsState {
		cl := config.Cluster{TLS: config.ClusterTLS{CAFile: f.ca, CertFile: f.cert, KeyFile: f.key}}
		tl, err := LoadTLS(&cl)
		if err != nil {
			t.Fatal(err)
		}
		s := &tlsState{}
		s.cur.Store(tl)
		return s
	}
	if err := get(state(c.pem).client()); err != nil {
		t.Fatalf("a peer with the cluster's certificate: %v", err)
	}
	if err := get(clientOf(n)); err == nil {
		t.Fatal("a client with no certificate got an answer")
	}
	foreign := &tlsState{}
	foreign.cur.Store(&TLS{pool: state(c.pem).cur.Load().pool, cert: state(other).cur.Load().cert})
	if err := get(foreign.client()); err == nil {
		t.Fatal("a client whose certificate chains to another CA got an answer")
	}
	mixed := state(other)
	mixed.cur.Store(&TLS{pool: mixed.cur.Load().pool, cert: c.nodes[0].tls.cur.Load().cert})
	if err := get(mixed.client()); err == nil {
		t.Fatal("a client that trusts another CA accepted the server")
	}
}

func TestLoadTLSNamesTheKey(t *testing.T) {
	dir := t.TempDir()
	a, b := newCA(t, dir, "a"), newCA(t, dir, "b")
	cases := []struct {
		tls  config.ClusterTLS
		want string
	}{
		{config.ClusterTLS{CAFile: dir + "/none", CertFile: a.cert, KeyFile: a.key}, "cluster.tls.ca_file"},
		{config.ClusterTLS{CAFile: a.key, CertFile: a.cert, KeyFile: a.key}, "cluster.tls.ca_file"},
		{config.ClusterTLS{CAFile: a.ca, CertFile: dir + "/none", KeyFile: a.key}, "cluster.tls.cert_file"},
		{config.ClusterTLS{CAFile: a.ca, CertFile: a.key, KeyFile: a.key}, "cluster.tls.cert_file"},
		{config.ClusterTLS{CAFile: a.ca, CertFile: a.cert, KeyFile: dir + "/none"}, "cluster.tls.key_file"},
		{config.ClusterTLS{CAFile: a.ca, CertFile: a.cert, KeyFile: b.key}, "cluster.tls.key_file"},
		{config.ClusterTLS{CAFile: a.ca, CertFile: b.cert, KeyFile: b.key}, "cluster.tls.cert_file"},
	}
	for _, cs := range cases {
		cl := config.Cluster{TLS: cs.tls}
		if _, err := LoadTLS(&cl); err == nil || !strings.HasPrefix(err.Error(), cs.want+":") {
			t.Errorf("%+v: %v, want an error naming %s", cs.tls, err, cs.want)
		}
	}
	cl := config.Cluster{TLS: config.ClusterTLS{CAFile: a.ca, CertFile: a.cert, KeyFile: a.key}}
	if tl, err := LoadTLS(&cl); err != nil || tl == nil {
		t.Fatal(err)
	}
	if tl, err := LoadTLS(&config.Cluster{}); err != nil || tl != nil {
		t.Fatalf("no files: %v %v", tl, err)
	}
}

func TestSingleProxyWithoutTLS(t *testing.T) {
	dir := t.TempDir()
	cl := config.Cluster{ID: "p1", Raft: config.ClusterRaft{Listen: "127.0.0.1:1", Store: config.RaftStoreDir, DataDir: dir,
		Peers: []config.ClusterPeer{{ID: "p1", Address: "192.0.2.21:7000"}}, Voters: 5},
		RPC: config.ClusterRPC{Listen: "127.0.0.1:1"}, Lease: config.ClusterLease{TTL: 2 * time.Second}}
	n, err := New(Options{Config: cl, Backends: testBackends, Log: slog.New(slog.NewTextHandler(&syncBuf{}, nil)), tune: fastRaft})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	n.Start()
	if n.rpcLn != nil || n.raftLn != nil {
		t.Fatal("a single proxy without TLS bound a listener")
	}
	waitUntil(t, 10*time.Second, "the lease", func() bool { ok, _ := n.LeaseValid(); return ok })
	waitUntil(t, 10*time.Second, "the backends in the table", func() bool { return len(n.fsm.BackendRows()) == len(testBackends) })
	for _, b := range testBackends {
		if err := n.commitB(t.Context(), opBackendHealth, backendCmd{ID: b.ID, Value: HealthUp, At: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := n.Route("alice@example.com"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if st, err := n.Status(ctx); err != nil || st.State != "leader" || len(st.Leases) != 1 {
		t.Fatalf("status %+v %v", st, err)
	}
	grown := cl
	grown.Raft.Peers = append(slices.Clone(cl.Raft.Peers), config.ClusterPeer{ID: "p2", Address: "192.0.2.22:7000"}, config.ClusterPeer{ID: "p3", Address: "192.0.2.23:7000"})
	n.Reload(grown, Settings{Backends: testBackends}, nil)
	dns := cl
	dns.Raft.Peers, dns.Raft.DNS = nil, "raft.example"
	n.Reload(dns, Settings{Backends: testBackends}, nil)
	time.Sleep(300 * time.Millisecond)
	if p := n.cfg.Load().Raft.Peers; len(p) != 1 || n.cfg.Load().Raft.DNS != "" {
		t.Fatalf("a reload that needs a restart changed the peers: %v %q", p, n.cfg.Load().Raft.DNS)
	}
	if m := members(t, n); len(m) != 1 {
		t.Fatalf("members %v", m)
	}
}

func TestHandOffMovesLeadership(t *testing.T) {
	c := newTestCluster(t, 3)
	c.startStatic(3, 3)
	c.waitLeases(0, 1, 2)
	old := c.leader()
	old.HandOff()
	waitUntil(t, 5*time.Second, "another leader", func() bool {
		l := c.leader()
		return l != nil && l != old
	})
}

// The leader's own lease and the renewals it grants need a leadership check: a leader
// cut off from its voters grants no renewal and loses its lease within the TTL though
// Raft keeps it leader for longer.
func TestLeaderLeaseNeedsTheLeadershipCheck(t *testing.T) {
	c := newTestCluster(t, 3)
	peers := c.peerList(3)
	slow := func(o *Options) {
		o.tune = func(rc *raft.Config) {
			rc.HeartbeatTimeout, rc.ElectionTimeout, rc.LeaderLeaseTimeout = 3*time.Second, 3*time.Second, 3*time.Second
			rc.CommitTimeout = 20 * time.Millisecond
		}
	}
	for i := range 3 {
		cl := c.clusterConfig(i, peers, 3)
		cl.Lease.TTL = time.Second
		c.start(i, cl, slow)
	}
	waitUntil(t, 30*time.Second, "every lease", func() bool {
		for _, n := range c.nodes {
			if ok, _ := n.LeaseValid(); !ok {
				return false
			}
		}
		return true
	})
	l := c.leader()
	for i, n := range c.nodes {
		if n != l {
			c.stop(i)
		}
	}
	stopped := time.Now()
	status := make(chan int, 1)
	go func() {
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: l.tls.client()}, Timeout: time.Second}
		res, err := httpPost(t.Context(), hc, "https://"+l.rpcLn.Addr().String()+"/v1/lease", "application/json", strings.NewReader(`{"id":"p9"}`))
		if err != nil {
			status <- 0
			return
		}
		_ = res.Body.Close()
		status <- res.StatusCode
	}()
	limit := l.ttl() + 500*time.Millisecond
	waitUntil(t, time.Until(stopped.Add(limit)), "the leader's lease to lapse", func() bool {
		ok, _ := l.LeaseValid()
		return !ok
	})
	lapsed := time.Since(stopped)
	if !l.isLeader() {
		t.Skipf("raft stepped down after %s, before the lease lapsed; the check proves nothing this run", lapsed)
	}
	if lapsed > limit {
		t.Fatalf("the leader's lease lapsed %s after its voters went, more than the TTL plus 500ms", lapsed)
	}
	select {
	case code := <-status:
		if code == http.StatusOK {
			t.Fatal("the leader granted another proxy a renewal without its voters")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the renewal request did not end")
	}
	t.Logf("the lease lapsed %s after the voters went, while raft still had this proxy as leader", lapsed.Round(10*time.Millisecond))
}

func TestClusterMetrics(t *testing.T) {
	c := newTestCluster(t, 1)
	n := c.start(0, c.clusterConfig(0, c.peerList(1), 1), nil)
	c.waitLeases(0)
	if _, err := n.Route("alice@example.com"); err != nil {
		t.Fatal(err)
	}
	other := "b1"
	if mustRoute(t, n) == "b1" {
		other = "b2"
	}
	want := map[string]float64{
		`dovproxy_assignments{backend="` + other + `"}`:           0,
		`dovproxy_raft_state{state="leader"}`:                     1,
		`dovproxy_raft_state{state="follower"}`:                   0,
		`dovproxy_raft_leader{leader="p1"}`:                       1,
		`dovproxy_raft_peers{suffrage="voter"}`:                   1,
		`dovproxy_raft_peers{suffrage="nonvoter"}`:                0,
		`dovproxy_lease_valid`:                                    1,
		`dovproxy_assignment_requests_total{result="assigned"}`:   1,
		`dovproxy_lease_renew_failures_total{reason="late"}`:      0,
		`dovproxy_assignments{backend="` + mustRoute(t, n) + `"}`: 1,
	}
	mfs, err := c.reg[0].Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			name := mf.GetName()
			if len(m.GetLabel()) > 0 {
				name += fmt.Sprintf(`{%s="%s"}`, m.GetLabel()[0].GetName(), m.GetLabel()[0].GetValue())
			}
			switch {
			case m.Gauge != nil:
				got[name] = m.GetGauge().GetValue()
			case m.Counter != nil:
				got[name] = m.GetCounter().GetValue()
			}
		}
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s = %v (present %v), want %v", k, g, ok, v)
		}
	}
	if got["dovproxy_raft_commit_index"] < 2 || got["dovproxy_raft_applied_index"] < 2 {
		t.Errorf("commit %v applied %v", got["dovproxy_raft_commit_index"], got["dovproxy_raft_applied_index"])
	}
}

func mustRoute(t *testing.T, n *Node) string {
	b, err := n.Local().Route("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	return b.ID
}

// A leader removed by hand from a static cluster steps down but keeps its Raft running,
// so the next leader adds it back from the list and it gets a lease again.
func TestRemovedStaticLeaderComesBack(t *testing.T) {
	c := newTestCluster(t, 3)
	c.startStatic(3, 3)
	c.waitLeases(0, 1, 2)
	victim, caller := -1, -1
	for i, n := range c.nodes {
		if n.isLeader() {
			victim = i
		} else {
			caller = i
		}
	}
	id := fmt.Sprintf("p%d", victim+1)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := c.nodes[caller].RemovePeer(ctx, id); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 10*time.Second, "a leader that adds "+id+" back as a voter", func() bool {
		l := c.leader()
		if l == nil || l == c.nodes[victim] {
			return false
		}
		if members(t, l)[id] == raft.Nonvoter {
			l.Reload(l.o.Config, Settings{Backends: testBackends}, nil)
		}
		return members(t, l)[id] == raft.Voter
	})
	time.Sleep(2500 * time.Millisecond)
	c.waitLeases(victim)
}
