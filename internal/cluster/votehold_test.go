package cluster

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/config"

	"github.com/hashicorp/raft"
)

// Three voters; p1 keeps its Raft state on disk, p2 and p3 in memory. p1 leads and
// loses its link to p3, and p1 and p2 commit assignments p3 never gets. p2 and then p1
// go down, and p2 comes back empty. p3, whose log lacks those assignments, must not get
// p2's vote. Once p1 is back it leads with p2's vote, and every assignment is still
// there.
func TestEmptyProxyHoldsItsVoteFromAStaleCandidate(t *testing.T) {
	c := newTestCluster(t, 3)
	cut := newPeerCut(t, c, 3)
	peers := c.peerList(3)
	start := func(i int) {
		cl := c.clusterConfig(i, peers, 3)
		cl.Raft.Bootstrap = []string{"p1"}
		if i > 0 {
			cl.Raft.Store, cl.Raft.DataDir = config.RaftStoreMemory, ""
		}
		c.start(i, cl, func(o *Options) { o.mapAddr = cut.mapAddr(i) })
	}
	for i := range 3 {
		start(i)
	}
	waitUntil(t, 30*time.Second, "three voters under p1, on every proxy", func() bool {
		if !c.nodes[0].isLeader() {
			return false
		}
		for _, n := range c.nodes {
			if m := members(t, n); len(m) != 3 || m["p2"] != raft.Voter || m["p3"] != raft.Voter {
				c.nodes[0].Reload(c.nodes[0].o.Config, Settings{Backends: testBackends}, nil)
				return false
			}
		}
		return true
	})
	c.waitLeases(0, 1, 2)
	cut.cut(0, 2)
	users := make([]string, 0, 5)
	for i := range 5 {
		u := fmt.Sprintf("cut%d@example.com", i)
		if _, err := c.nodes[0].Assign(t.Context(), u, "b2"); err != nil {
			t.Fatal(err)
		}
		users = append(users, u)
	}
	waitUntil(t, 10*time.Second, "p2 to apply the assignments", func() bool {
		for _, u := range users {
			if _, ok := c.nodes[1].fsm.Get(u); !ok {
				return false
			}
		}
		return true
	})
	if _, ok := c.nodes[2].fsm.Get(users[0]); ok {
		t.Fatal("p3 got an assignment across the cut")
	}
	c.stop(1)
	c.stop(0)
	mark := len(c.logs[1].String())
	start(1)
	for end := time.Now().Add(6 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if c.nodes[2].isLeader() {
			t.Fatalf("p3 leads without the assignments p1 and p2 committed; p2 after its restart:\n%s", lastLines(c.logSince(1, mark), 30))
		}
	}
	start(0)
	waitUntil(t, 20*time.Second, "p1 to lead again", c.nodes[0].isLeader)
	for _, i := range []int{0, 1} {
		waitUntil(t, 10*time.Second, fmt.Sprintf("p%d to hold every assignment", i+1), func() bool {
			for _, u := range users {
				if a, ok := c.nodes[i].fsm.Get(u); !ok || a.Backend != "b2" {
					return false
				}
			}
			return true
		})
	}
	waitUntil(t, 10*time.Second, "p2's hold to end", func() bool { return strings.Contains(c.logSince(1, mark), "vote hold over") })
	if lg := c.logSince(1, mark); !strings.Contains(lg, "holding votes until") || !strings.Contains(lg, "vote hold: refused a vote request") {
		t.Fatalf("p2 after its restart:\n%s", lastLines(lg, 30))
	}
}

// Every proxy starts with no Raft state, one after another, a second and a half apart,
// and cluster.raft.bootstrap names all three. In every order the cluster forms: the
// configuration entry of a proxy that bootstrapped is the last entry any peer reports,
// so the peers holding their votes let its vote requests through.
func TestFreshClusterFormsWithStaggeredStarts(t *testing.T) {
	for _, order := range [][]int{{0, 1, 2}, {1, 0, 2}, {2, 1, 0}} {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			t.Parallel()
			c := newTestCluster(t, 3)
			peers := c.peerList(3)
			for k, i := range order {
				if k > 0 {
					time.Sleep(1500 * time.Millisecond)
				}
				cl := c.clusterConfig(i, peers, 3)
				cl.Raft.Store, cl.Raft.DataDir = config.RaftStoreMemory, ""
				c.start(i, cl, nil)
			}
			c.waitLeases(0, 1, 2)
			for i := range 3 {
				waitUntil(t, 10*time.Second, fmt.Sprintf("p%d's hold to end", i+1), func() bool {
					l := c.logs[i].String()
					return strings.Contains(l, "holding votes until") && strings.Contains(l, "vote hold over")
				})
			}
		})
	}
}

// Three voters on memory and p4, a proxy beyond voters, that first reports a later
// last entry than any voter has, as one that kept the table while the voters came back
// empty does, and then none, as after its own restart. Every voter's round saw p4's
// entry. Once p4 has lost it, the next round decides, and the voters elect a leader of
// a new table.
func TestHoldFollowsTheLastCompleteRound(t *testing.T) {
	c := newTestCluster(t, 4)
	p4 := newStatePeer(t, c, 3, "later")
	peers := c.peerList(4)
	for i := range 3 {
		cl := c.clusterConfig(i, peers, 3)
		cl.Raft.Store, cl.Raft.DataDir = config.RaftStoreMemory, ""
		c.start(i, cl, nil)
	}
	for i := range 3 {
		waitUntil(t, 10*time.Second, fmt.Sprintf("p%d to hear of p4's state", i+1), func() bool {
			l := c.logs[i].String()
			return strings.Contains(l, "holding votes until") && strings.Contains(l, "a peer already has raft state")
		})
	}
	time.Sleep(2*discoverEvery + time.Second)
	p4.set("false")
	c.waitLeases(0, 1, 2)
}

// capLogs fails every log write that reaches past max.
type capLogs struct {
	raft.LogStore
	max atomic.Uint64
}

func (c *capLogs) StoreLog(l *raft.Log) error { return c.StoreLogs([]*raft.Log{l}) }

func (c *capLogs) StoreLogs(logs []*raft.Log) error {
	if len(logs) > 0 && logs[len(logs)-1].Index > c.max.Load() {
		return errors.New("test: a log write past the cap")
	}
	return c.LogStore.StoreLogs(logs)
}

// Three voters; p1 keeps its Raft state on disk, p2 and p3 in memory, and p1 sends one
// entry at a time. p1 leads and loses its link to p3, and p1 and p2 commit assignments
// p3 never gets. p2 comes back empty, and p1 brings it up to one entry past p3's log,
// where p2's log writes fail. Once p2 has had a complete round, p1 loses its link to p2
// too, and p2's writes work again. p2's own log is behind the entry p1 reported in that
// round, so p2 must not stand for election, though p3 would give it its vote. p2 logs
// once that p1 does not answer. Once the link is back, p1 leads with every assignment.
func TestHeldProxyStandsForNoElectionBehindTheRound(t *testing.T) {
	c := newTestCluster(t, 3)
	cut := newPeerCut(t, c, 3)
	peers := c.peerList(3)
	start := func(i int, set func(*Options)) {
		cl := c.clusterConfig(i, peers, 3)
		cl.Raft.Bootstrap = []string{"p1"}
		if i > 0 {
			cl.Raft.Store, cl.Raft.DataDir = config.RaftStoreMemory, ""
		}
		c.start(i, cl, func(o *Options) {
			o.mapAddr = cut.mapAddr(i)
			o.tune = func(rc *raft.Config) {
				fastRaft(rc)
				rc.MaxAppendEntries = 1
			}
			if set != nil {
				set(o)
			}
		})
	}
	for i := range 3 {
		start(i, nil)
	}
	waitUntil(t, 30*time.Second, "three voters under p1, on every proxy", func() bool {
		if !c.nodes[0].isLeader() {
			return false
		}
		for _, n := range c.nodes {
			if m := members(t, n); len(m) != 3 || m["p2"] != raft.Voter || m["p3"] != raft.Voter {
				c.nodes[0].Reload(c.nodes[0].o.Config, Settings{Backends: testBackends}, nil)
				return false
			}
		}
		return true
	})
	c.waitLeases(0, 1, 2)
	cut.cut(0, 2)
	users := make([]string, 0, 5)
	for i := range 5 {
		u := fmt.Sprintf("behind%d@example.com", i)
		if _, err := c.nodes[0].Assign(t.Context(), u, "b2"); err != nil {
			t.Fatal(err)
		}
		users = append(users, u)
	}
	waitUntil(t, 10*time.Second, "p2 to apply the assignments", func() bool {
		_, ok := c.nodes[1].fsm.Get(users[len(users)-1])
		return ok
	})
	if _, ok := c.nodes[2].fsm.Get(users[0]); ok {
		t.Fatal("p3 got an assignment across the cut")
	}
	at := c.nodes[2].raft().LastIndex() + 1
	if last := c.nodes[0].raft().LastIndex(); last <= at {
		t.Fatalf("p1's log ends at %d, not past %d", last, at)
	}
	c.stop(1)
	capped := &capLogs{}
	capped.max.Store(at)
	mark := len(c.logs[1].String())
	start(1, func(o *Options) {
		o.logs = func(s raft.LogStore) raft.LogStore {
			capped.LogStore = s
			return capped
		}
	})
	waitUntil(t, 30*time.Second, fmt.Sprintf("p2's log to reach %d", at), func() bool {
		r := c.nodes[1].raft()
		return r != nil && r.LastIndex() == at
	})
	round := regexp.MustCompile(`refused a vote request" .* highest_term=[1-9]`)
	waitUntil(t, 10*time.Second, "a complete round on p2", func() bool { return round.MatchString(c.logSince(1, mark)) })
	cut.cut(0, 1)
	capped.max.Store(math.MaxUint64)
	marks := []int{len(c.logs[1].String()), len(c.logs[2].String())}
	for end := time.Now().Add(6 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if c.nodes[1].isLeader() || c.nodes[2].isLeader() {
			t.Fatalf("p2 or p3 leads without the assignments p1 and p2 committed; p2 after its restart:\n%s", lastLines(c.logSince(1, mark), 30))
		}
	}
	for i, m := range marks {
		if lg := c.logSince(i+1, m); strings.Contains(lg, `msg="election won"`) {
			t.Fatalf("p%d won an election without the assignments p1 and p2 committed:\n%s", i+2, lastLines(lg, 30))
		}
	}
	if n := strings.Count(c.logSince(1, mark), `the round does not count" component=cluster peers=[p1]`); n != 1 {
		t.Fatalf("p2 logged %d times that p1 does not answer:\n%s", n, lastLines(c.logSince(1, mark), 30))
	}
	cut.heal(0, 1)
	waitUntil(t, 20*time.Second, "p1 to lead again", c.nodes[0].isLeader)
	waitUntil(t, 10*time.Second, "p2 to hold every assignment", func() bool {
		for _, u := range users {
			if a, ok := c.nodes[1].fsm.Get(u); !ok || a.Backend != "b2" {
				return false
			}
		}
		return true
	})
	waitUntil(t, 10*time.Second, "p2's hold to end", func() bool { return strings.Contains(c.logSince(1, mark), "vote hold over") })
}

// The hold passes a vote request only from a candidate that answered in the last
// complete round and whose last entry is not below any that round reported, and sends
// this proxy's own pre-vote requests only on the same terms. Before any complete
// round it refuses all of them.
func TestVoteHoldComparesWithTheRound(t *testing.T) {
	c := newTestCluster(t, 1)
	cl := c.clusterConfig(0, c.peerList(1), 1)
	tl, err := LoadTLS(&cl)
	if err != nil {
		t.Fatal(err)
	}
	n, err := New(Options{Config: cl, Backends: testBackends, TLS: tl, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	_, tr := raft.NewInmemTransport("")
	h := newVoteHold(n, tr)
	refused := func(id string, pos logPos, pre bool) bool {
		t.Helper()
		ch := make(chan raft.RPCResponse, 1)
		hdr := raft.RPCHeader{ID: []byte(id)}
		var cmd any = &raft.RequestVoteRequest{RPCHeader: hdr, Term: 9, LastLogTerm: pos.term, LastLogIndex: pos.index}
		if pre {
			cmd = &raft.RequestPreVoteRequest{RPCHeader: hdr, Term: 9, LastLogTerm: pos.term, LastLogIndex: pos.index}
		}
		if !h.refuse(raft.RPC{Command: cmd, RespChan: ch}) {
			return false
		}
		r := <-ch
		switch resp := r.Response.(type) {
		case *raft.RequestVoteResponse:
			if pre || resp.Granted || resp.Term != 9 || r.Error != nil {
				t.Fatalf("refusal %+v %v", resp, r.Error)
			}
		case *raft.RequestPreVoteResponse:
			if !pre || resp.Granted || resp.Term != 9 || r.Error != nil {
				t.Fatalf("refusal %+v %v", resp, r.Error)
			}
		default:
			t.Fatalf("refusal %T", r.Response)
		}
		return true
	}
	sent := func(pos logPos) bool {
		t.Helper()
		var resp raft.RequestPreVoteResponse
		err := h.RequestPreVote("p2", "nowhere", &raft.RequestPreVoteRequest{Term: 4, LastLogTerm: pos.term, LastLogIndex: pos.index}, &resp)
		if err == nil && (resp.Granted || resp.Term != 4) {
			t.Fatalf("own pre-vote refusal %+v", resp)
		}
		return err != nil
	}
	if !refused("p2", logPos{9, 99}, false) || !refused("p2", logPos{9, 99}, true) || sent(logPos{9, 99}) {
		t.Fatal("a request passed before any complete round")
	}
	h.mu.Lock()
	h.top, h.peers = logPos{3, 50}, map[string]bool{"p2": true}
	h.mu.Unlock()
	for _, tc := range []struct {
		id      string
		pos     logPos
		refused bool
	}{
		{"p2", logPos{3, 49}, true},
		{"p2", logPos{2, 99}, true},
		{"p2", logPos{3, 50}, false},
		{"p2", logPos{4, 1}, false},
		{"p3", logPos{9, 99}, true},
	} {
		for _, pre := range []bool{false, true} {
			if got := refused(tc.id, tc.pos, pre); got != tc.refused {
				t.Errorf("%s at %v, pre-vote %v: refused %v", tc.id, tc.pos, pre, got)
			}
		}
	}
	for _, tc := range []struct {
		pos  logPos
		sent bool
	}{{logPos{3, 49}, false}, {logPos{2, 99}, false}, {logPos{3, 50}, true}, {logPos{4, 1}, true}} {
		if got := sent(tc.pos); got != tc.sent {
			t.Errorf("own pre-vote at %v: sent %v", tc.pos, got)
		}
	}
}
