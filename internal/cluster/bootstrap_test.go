package cluster

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/config"

	"github.com/hashicorp/raft"
)

// writeSnapshot puts a snapshot holding data, taken at index 5 with p1 as the only
// voter, into cl's data directory.
func writeSnapshot(t *testing.T, cl config.Cluster, data []byte) {
	t.Helper()
	snaps, err := raft.NewFileSnapshotStore(cl.Raft.DataDir, 2, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	_, trans := raft.NewInmemTransport("")
	sink, err := snaps.Create(raft.SnapshotVersionMax, 5, 1, raftConfiguration([]Peer{{"p1", cl.Raft.Peers[0].Address}}), 1, trans)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
}

// Two proxies with empty disks, added to the lists of a running three-proxy cluster with
// a bootstrap list that names them, join that cluster and never bootstrap one of their
// own.
func TestNewPeersJoinTheRunningCluster(t *testing.T) {
	c := newTestCluster(t, 5)
	all := c.peerList(5)
	for i := 2; i < 5; i++ {
		c.start(i, c.clusterConfig(i, all[2:], 5), nil)
	}
	c.waitLeases(2, 3, 4)
	alice, err := c.nodes[3].Route("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		cl := c.clusterConfig(i, all, 5)
		cl.Raft.Bootstrap = []string{"p1", "p2", "p3"}
		c.start(i, cl, nil)
	}
	waitUntil(t, 10*time.Second, "p1 and p2 to decide", func() bool {
		return strings.Contains(c.logs[0].String(), "waiting to be added") && strings.Contains(c.logs[1].String(), "waiting to be added")
	})
	for i := 2; i < 5; i++ {
		cl := c.opts[i].Config
		cl.Raft.Peers = all
		c.nodes[i].Reload(cl, Settings{Backends: testBackends}, nil)
	}
	waitUntil(t, 30*time.Second, "p1 and p2 as voters", func() bool {
		for i := range 2 {
			r := c.nodes[i].raft()
			if r == nil {
				continue
			}
			if _, id := r.LeaderWithID(); id == "p1" || id == "p2" || r.State() == raft.Leader {
				t.Fatalf("p%d knows leader %q in state %s: a second cluster", i+1, id, r.State())
			}
		}
		l := c.leader()
		if l == nil {
			return false
		}
		m := members(t, l)
		return len(m) == 5 && m["p1"] == raft.Voter && m["p2"] == raft.Voter
	})
	for i := range 2 {
		if l := c.logs[i].String(); strings.Contains(l, "bootstrapped the cluster") || !strings.Contains(l, "a peer already has raft state") {
			t.Fatalf("p%d log:\n%s", i+1, lastLines(l, 30))
		}
	}
	c.waitLeases(0, 1, 2, 3, 4)
	for i := range 2 {
		if b, err := c.nodes[i].Local().Route("alice@example.com"); err != nil || b != alice {
			t.Fatalf("p%d routes alice to %v %v, the cluster to %v", i+1, b, err, alice)
		}
	}
}

// A proxy whose Raft fails to start tries again, and starts once the cause is gone.
func TestRaftStartIsRetried(t *testing.T) {
	c := newTestCluster(t, 1)
	cl := c.clusterConfig(0, c.peerList(1), 1)
	writeSnapshot(t, cl, []byte("not a snapshot"))
	n := c.start(0, cl, nil)
	waitUntil(t, 10*time.Second, "the start to fail", func() bool {
		_, why := n.LeaseValid()
		return strings.Contains(why, "raft failed to start")
	})
	dir := filepath.Join(cl.Raft.DataDir, "snapshots")
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) != 1 {
		t.Fatalf("snapshots %v %v", ents, err)
	}
	if err := os.RemoveAll(filepath.Join(dir, ents[0].Name())); err != nil {
		t.Fatal(err)
	}
	c.waitLeases(0)
	if _, err := n.Route("alice@example.com"); err != nil {
		t.Fatal(err)
	}
}

// New starts no Raft, so nothing restores a snapshot into the table, and no callback
// runs, before Start.
func TestNewStartsNothingBeforeStart(t *testing.T) {
	c := newTestCluster(t, 1)
	cl := c.clusterConfig(0, c.peerList(1), 1)
	data, _ := json.Marshal(snapshotData{Index: 5, Generation: 1, Users: map[string]Assignment{"alice@example.com": {Backend: "b2", Epoch: 1, State: StateActive}}})
	writeSnapshot(t, cl, data)
	tl, err := LoadTLS(&cl)
	if err != nil {
		t.Fatal(err)
	}
	var resets atomic.Int32
	n, err := New(Options{Config: cl, Backends: testBackends, TLS: tl, Log: slog.New(slog.NewTextHandler(&syncBuf{}, nil)), tune: fastRaft,
		OnReset: func() { resets.Add(1) }})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	time.Sleep(300 * time.Millisecond)
	if resets.Load() != 0 || n.raft() != nil || n.TableLen() != 0 {
		t.Fatalf("before Start: %d resets, raft %v, %d users", resets.Load(), n.raft() != nil, n.TableLen())
	}
	n.Start()
	waitUntil(t, 10*time.Second, "the lease", func() bool { ok, _ := n.LeaseValid(); return ok })
	if a, ok := n.fsm.Get("alice@example.com"); resets.Load() != 1 || !ok || a.Backend != "b2" {
		t.Fatalf("after Start: %d resets, alice %+v %v", resets.Load(), a, ok)
	}
}

// Raft's log lines carry its own component and the node's lines carry the cluster's,
// never both.
func TestRaftLinesCarryOneComponent(t *testing.T) {
	c := newTestCluster(t, 1)
	c.start(0, c.clusterConfig(0, c.peerList(1), 1), nil)
	c.waitLeases(0)
	var raftLines, nodeLines int
	for _, l := range strings.Split(c.logs[0].String(), "\n") {
		switch n := strings.Count(l, " component="); {
		case n > 1:
			t.Fatalf("a line with %d component keys: %s", n, l)
		case strings.Contains(l, " component=raft"):
			raftLines++
		case strings.Contains(l, " component=cluster"):
			nodeLines++
		}
	}
	if raftLines == 0 || nodeLines == 0 {
		t.Fatalf("%d raft lines, %d cluster lines:\n%s", raftLines, nodeLines, c.logs[0].String())
	}
}

// Only a proxy that cluster.raft.bootstrap names bootstraps; the others wait to be
// added.
func TestOnlyListedProxiesBootstrap(t *testing.T) {
	c := newTestCluster(t, 3)
	peers := c.peerList(3)
	for i := range 3 {
		cl := c.clusterConfig(i, peers, 1)
		c.start(i, cl, nil)
	}
	c.waitLeases(0, 1, 2)
	if l := c.logs[0].String(); !strings.Contains(l, "bootstrapped the cluster") {
		t.Fatalf("p1 log:\n%s", lastLines(l, 30))
	}
	for i := 1; i < 3; i++ {
		if l := c.logs[i].String(); !strings.Contains(l, "not in cluster.raft.bootstrap; waiting to be added") || strings.Contains(l, "bootstrapped the cluster") {
			t.Fatalf("p%d log:\n%s", i+1, lastLines(l, 30))
		}
	}
}

// statePeer answers GET /v1/raft-state at peer i's RPC address in the way its mode
// says: "down" binds no listener, "hang" never answers, "other CA" serves a certificate
// another CA signed, "500" answers an error, and "false" and "true" answer.
type statePeer struct {
	t       *testing.T
	addr    string
	tls     tlsState
	cluster *TLS
	mode    atomic.Pointer[string]
	srv     *http.Server
}

func newStatePeer(t *testing.T, c *testCluster, i int, mode string) *statePeer {
	t.Helper()
	cl := config.Cluster{TLS: config.ClusterTLS{CAFile: c.pem.ca, CertFile: c.pem.cert, KeyFile: c.pem.key}}
	tl, err := LoadTLS(&cl)
	if err != nil {
		t.Fatal(err)
	}
	p := &statePeer{t: t, addr: net.JoinHostPort(peerHost(i), strconv.Itoa(c.port[1])), cluster: tl}
	p.tls.cur.Store(tl)
	if mode == "other CA" {
		o := newCA(t, t.TempDir(), "other")
		ocl := config.Cluster{TLS: config.ClusterTLS{CAFile: o.ca, CertFile: o.cert, KeyFile: o.key}}
		ot, err := LoadTLS(&ocl)
		if err != nil {
			t.Fatal(err)
		}
		p.tls.cur.Store(ot)
	}
	p.mode.Store(&mode)
	if mode != "down" {
		p.listen()
	}
	return p
}

func (p *statePeer) listen() {
	p.t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(p.t.Context(), "tcp", p.addr)
	if err != nil {
		p.t.Fatal(err)
	}
	p.srv = &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second}
	serveTest(p.t, p.srv, tls.NewListener(ln, p.tls.server()))
	p.t.Cleanup(func() { _ = p.srv.Close() })
}

// set changes the mode; from "down" it binds the listener, and from "other CA" it serves
// the cluster's certificate.
func (p *statePeer) set(mode string) {
	p.t.Helper()
	old := *p.mode.Load()
	p.mode.Store(&mode)
	p.tls.cur.Store(p.cluster)
	if old == "down" {
		p.listen()
	}
}

func (p *statePeer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch *p.mode.Load() {
	case "hang":
		<-r.Context().Done()
	case "500":
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(rpcErr{Error: "the store read failed"})
	case "true":
		_ = json.NewEncoder(w).Encode(stateResp{ExistingState: true})
	case "later":
		_ = json.NewEncoder(w).Encode(stateResp{ExistingState: true, LastTerm: 7, LastIndex: 900})
	default:
		_ = json.NewEncoder(w).Encode(stateResp{})
	}
}

const silentP2 = "the peers [p2] did not say whether they have raft state"

// A listed proxy on an empty disk bootstraps only once every other known peer has
// answered that it has no Raft state, listed or not. A peer that gives no answer keeps
// it waiting: one it cannot reach, one that never answers, one whose certificate another
// CA signed, and one that answers with an error.
func TestBootstrapWaitsForEveryKnownPeer(t *testing.T) {
	for _, voters := range []int{2, 1} {
		for _, mode := range []string{"down", "hang", "other CA", "500"} {
			name := map[int]string{2: "listed ", 1: "unlisted "}[voters] + mode
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				c := newTestCluster(t, 2)
				p := newStatePeer(t, c, 1, mode)
				c.start(0, c.clusterConfig(0, c.peerList(2), voters), nil)
				waitUntil(t, 10*time.Second, "the reason", func() bool { return strings.Contains(c.logs[0].String(), silentP2) })
				time.Sleep(2*discoverEvery + 500*time.Millisecond)
				l := c.logs[0].String()
				if strings.Contains(l, "bootstrapped the cluster") || strings.Count(l, silentP2) != 1 || !strings.Contains(l, `errors="p2: `) {
					t.Fatalf("p1 log while p2 gave no answer:\n%s", lastLines(l, 30))
				}
				if c.nodes[0].hasStateNow(t) {
					t.Fatal("p1 has Raft state while p2 gave no answer")
				}
				p.set("false")
				waitUntil(t, 10*time.Second, "the bootstrap", func() bool {
					return strings.Contains(c.logs[0].String(), "bootstrapped the cluster")
				})
			})
		}
	}
}

func (n *Node) hasStateNow(t *testing.T) bool {
	t.Helper()
	has, err := n.hasState()
	if err != nil {
		t.Fatal(err)
	}
	return has
}

// A known peer outside cluster.raft.bootstrap that answers that it has no Raft state
// lets the bootstrap go ahead, and one that answers that it has stops it.
func TestBootstrapAndUnlistedPeers(t *testing.T) {
	for _, tc := range []struct{ p3, want string }{
		{"false", "bootstrapped the cluster"},
		{"true", "a peer already has raft state; waiting to be added"},
	} {
		t.Run(tc.p3, func(t *testing.T) {
			t.Parallel()
			c := newTestCluster(t, 3)
			newStatePeer(t, c, 1, "false")
			newStatePeer(t, c, 2, tc.p3)
			c.start(0, c.clusterConfig(0, c.peerList(3), 2), nil)
			waitUntil(t, 10*time.Second, tc.want, func() bool { return strings.Contains(c.logs[0].String(), tc.want) })
			l := c.logs[0].String()
			if tc.p3 == "true" && (strings.Contains(l, "bootstrapped the cluster") || !strings.Contains(l, "peer=p3")) {
				t.Fatalf("p1 log:\n%s", lastLines(l, 30))
			}
		})
	}
}

// peerStates records an error for every peer it cannot ask, whether the address or the
// request fails, while the asks it already started write theirs.
func TestPeerStatesRecordsEveryFailure(t *testing.T) {
	c := newTestCluster(t, 3)
	cl := c.clusterConfig(0, c.peerList(3), 1)
	tl, err := LoadTLS(&cl)
	if err != nil {
		t.Fatal(err)
	}
	n, err := New(Options{Config: cl, Backends: testBackends, TLS: tl, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	known := []Peer{{"p1", cl.Raft.Listen}, {"p2", c.peerList(2)[1].Address}, {"p3", "no port"}, {"p4", "no port either"}}
	has, failed := n.peerStates(known)
	if len(has) != 0 || len(failed) != 3 || failed["p2"] == nil || !strings.Contains(fmt.Sprint(failed["p3"]), "bad peer address") || failed["p4"] == nil {
		t.Fatalf("has %v, failed %v", has, failed)
	}
}

// A proxy whose stores gain a Raft term and no log while it waits for a listed peer,
// as a vote whose candidate went away leaves, drops the term, keeps the vote, and
// bootstraps once every peer answers that it has no state. One whose stores gain a log entry logs that it did
// not bootstrap.
func TestStateBeforeBootstrap(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		gain       func(*Node) error
		boot       bool
	}{
		{"term", "a raft term with no log appeared before bootstrap; dropped it",
			func(n *Node) error {
				if err := n.store.SetUint64(keyLastVoteTerm, 5); err != nil {
					return err
				}
				return n.store.SetUint64(keyCurrentTerm, 5)
			}, true},
		{"log", "raft state appeared before bootstrap; waiting to be added",
			func(n *Node) error { return n.logs.StoreLog(&raft.Log{Index: 1, Term: 1, Type: raft.LogCommand}) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newTestCluster(t, 2)
			p := newStatePeer(t, c, 1, "500")
			n := c.start(0, c.clusterConfig(0, c.peerList(2), 2), nil)
			waitUntil(t, 10*time.Second, "the reason", func() bool { return strings.Contains(c.logs[0].String(), silentP2) })
			if err := tc.gain(n); err != nil {
				t.Fatal(err)
			}
			p.set("false")
			waitUntil(t, 10*time.Second, tc.want, func() bool { return strings.Contains(c.logs[0].String(), tc.want) })
			if tc.boot {
				if v, err := n.store.GetUint64(keyLastVoteTerm); err != nil || v != 5 {
					t.Fatalf("the vote's term after the drop: %d %v", v, err)
				}
				waitUntil(t, 10*time.Second, "the bootstrap", func() bool { return strings.Contains(c.logs[0].String(), "bootstrapped the cluster") })
				return
			}
			time.Sleep(discoverEvery + 500*time.Millisecond)
			if l := c.logs[0].String(); strings.Contains(l, "bootstrapped the cluster") {
				t.Fatalf("p1 log:\n%s", lastLines(l, 30))
			}
		})
	}
}

// A bootstrap proxy that hears that a peer has Raft state keeps asking, and says so
// once. Once no peer has any, which a peer with the memory store reaches by a restart,
// it bootstraps.
func TestBootstrapAsksAgainAfterAPeerHadState(t *testing.T) {
	c := newTestCluster(t, 2)
	p := newStatePeer(t, c, 1, "true")
	c.start(0, c.clusterConfig(0, c.peerList(2), 1), nil)
	const has = "a peer already has raft state; waiting to be added"
	waitUntil(t, 10*time.Second, "the wait", func() bool { return strings.Contains(c.logs[0].String(), has) })
	time.Sleep(2*discoverEvery + 500*time.Millisecond)
	p.set("false")
	waitUntil(t, 10*time.Second, "the bootstrap", func() bool { return strings.Contains(c.logs[0].String(), "bootstrapped the cluster") })
	if l := c.logs[0].String(); strings.Count(l, has) != 1 {
		t.Fatalf("p1 log:\n%s", lastLines(l, 30))
	}
}
