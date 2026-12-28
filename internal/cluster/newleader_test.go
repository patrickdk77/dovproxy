package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// gatedLogs fails every log write while fail is set, and every write that holds a term
// entry while term is set. Raft still answers heartbeats and votes, which need no log
// write.
type gatedLogs struct {
	raft.LogStore
	fail, term atomic.Bool
}

func (g *gatedLogs) StoreLog(l *raft.Log) error { return g.StoreLogs([]*raft.Log{l}) }

func (g *gatedLogs) StoreLogs(ls []*raft.Log) error {
	if g.fail.Load() {
		return errors.New("log writes fail")
	}
	if g.term.Load() {
		for _, l := range ls {
			if l.Type == raft.LogCommand && bytes.Contains(l.Data, []byte(`"op":"term"`)) {
				return errors.New("term entries fail")
			}
		}
	}
	return g.LogStore.StoreLogs(ls)
}

// gate is an Options change that puts g in front of the log store.
func (g *gatedLogs) gate(o *Options) {
	o.logs = func(s raft.LogStore) raft.LogStore {
		g.LogStore = s
		return g
	}
}

// startUnderP1 starts n proxies with the lease TTLs ttls, of which p1 alone bootstraps,
// and waits until the others are voters under p1 on every proxy. set changes peer i's
// options.
func (c *testCluster) startUnderP1(ttls []time.Duration, set func(i int, o *Options)) {
	c.t.Helper()
	peers := c.peerList(len(ttls))
	for i, ttl := range ttls {
		cl := c.clusterConfig(i, peers, len(ttls))
		cl.Raft.Bootstrap = []string{"p1"}
		cl.Lease.TTL = ttl
		c.start(i, cl, func(o *Options) {
			if set != nil {
				set(i, o)
			}
		})
	}
	waitUntil(c.t, 30*time.Second, "every proxy a voter under p1, on every proxy", func() bool {
		l := c.nodes[0]
		if !l.isLeader() {
			return false
		}
		for _, n := range c.nodes {
			m := members(c.t, n)
			if len(m) != len(ttls) {
				l.Reload(l.o.Config, Settings{Backends: testBackends}, nil)
				return false
			}
			for _, s := range m {
				if s != raft.Voter {
					l.Reload(l.o.Config, Settings{Backends: testBackends}, nil)
					return false
				}
			}
		}
		return true
	})
}

// A new leader whose commit index lags behind an entry the old leader committed grants
// no lease, its own or another proxy's, and answers no first contact, until its Barrier
// returns. p1 leads and tells its followers of a commit only with the next entry; p3
// cannot write its log, so alice's entry commits on p1 and p2 alone, and p2, which leads
// after p1 stops, cannot commit anything until p3 can write again.
func TestNewLeaderWaitsForItsBarrier(t *testing.T) {
	c := newTestCluster(t, 3)
	peers := c.peerList(3)
	gate := &gatedLogs{}
	for i := range 3 {
		cl := c.clusterConfig(i, peers, 3)
		cl.Raft.Bootstrap = []string{"p1"}
		c.start(i, cl, func(o *Options) {
			switch i {
			case 0:
				o.tune = func(rc *raft.Config) {
					fastRaft(rc)
					rc.CommitTimeout = time.Minute
				}
			case 2:
				o.logs = func(s raft.LogStore) raft.LogStore {
					gate.LogStore = s
					return gate
				}
			}
		})
	}
	waitUntil(t, 30*time.Second, "p2 and p3 as voters under p1, on every proxy", func() bool {
		l := c.nodes[0]
		if !l.isLeader() {
			return false
		}
		for _, n := range c.nodes {
			m := members(t, n)
			if len(m) != 3 || m["p2"] != raft.Voter || m["p3"] != raft.Voter {
				l.Reload(l.o.Config, Settings{Backends: testBackends}, nil)
				return false
			}
		}
		return true
	})
	gate.fail.Store(true)
	if _, err := c.nodes[0].Assign(t.Context(), "alice@example.com", "b2"); err != nil {
		t.Fatal(err)
	}
	committed := c.nodes[0].fsm.Applied()
	c.stop(0)
	l, f := c.nodes[1], c.nodes[2]
	waitUntil(t, 10*time.Second, "p2 to lead", l.isLeader)
	led := time.Now()
	if ci := l.raft().CommitIndex(); ci >= committed {
		t.Fatalf("p2 leads with commit index %d, alice's entry is %d: nothing lags", ci, committed)
	}
	time.Sleep(l.ttl() + 500*time.Millisecond)
	for time.Since(led) < 2*l.ttl()+time.Second {
		if ok, _ := l.LeaseValid(); ok {
			t.Fatalf("p2 holds a lease while its commit index %d lags behind %d", l.raft().CommitIndex(), committed)
		}
		time.Sleep(20 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, _, err := f.renew(ctx); !errors.Is(err, errNotLeader) {
		t.Fatalf("p3's renewal with the lagging leader: %v", err)
	}
	var resp assignResp
	if err := f.post(ctx, "/v1/assign", assignReq{User: "bob@example.com"}, &resp, time.Time{}); !errors.Is(err, errNotLeader) {
		t.Fatalf("a first contact with the lagging leader: %v %+v", err, resp)
	}
	if !l.isLeader() || l.raft().CommitIndex() >= committed {
		t.Fatalf("p2 leader %v commit %d: the lag ended during the checks", l.isLeader(), l.raft().CommitIndex())
	}
	if got := testutil.ToFloat64(l.m.renewFailures.WithLabelValues(failNoLeader)); got == 0 {
		t.Error("the lagging leader's refusals of its own lease were not counted as no_leader")
	}
	gate.fail.Store(false)
	c.waitLeases(1, 2)
	if a, ok := l.fsm.Get("alice@example.com"); !ok || a.Backend != "b2" {
		t.Fatalf("p2's table after its barrier: %+v %v", a, ok)
	}
}

// A first contact keeps trying while the leader the proxy knows does not answer, and
// lands with the next leader.
func TestFirstContactOutlastsADeadLeader(t *testing.T) {
	c := newTestCluster(t, 3)
	peers := c.peerList(3)
	slow := func(o *Options) {
		o.tune = func(rc *raft.Config) {
			rc.HeartbeatTimeout, rc.ElectionTimeout, rc.LeaderLeaseTimeout = 2*time.Second, 2*time.Second, time.Second
			rc.CommitTimeout = 20 * time.Millisecond
		}
	}
	for i := range 3 {
		cl := c.clusterConfig(i, peers, 3)
		cl.Lease.TTL = 8 * time.Second
		c.start(i, cl, slow)
	}
	c.waitLeases(0, 1, 2)
	dead := -1
	for i, n := range c.nodes {
		if n.isLeader() {
			dead = i
		}
	}
	c.stop(dead)
	f := c.nodes[(dead+1)%3]
	if _, id := f.raft().LeaderWithID(); string(id) != c.opts[dead].Config.ID {
		t.Fatalf("p%d already knows leader %q, not the stopped p%d", (dead+1)%3+1, id, dead+1)
	}
	b, err := f.Route("erin@example.com")
	if err != nil {
		t.Fatalf("first contact after the leader stopped: %v", err)
	}
	if _, id := f.raft().LeaderWithID(); string(id) == c.opts[dead].Config.ID || id == "" {
		t.Fatalf("leader %q after the first contact", id)
	}
	if b.ID != "b1" && b.ID != "b2" {
		t.Fatalf("routed to %+v", b)
	}
}

func TestLeaderErrors(t *testing.T) {
	for _, e := range []error{raft.ErrNotLeader, raft.ErrLeadershipLost, raft.ErrLeadershipTransferInProgress} {
		if !errors.Is(leaderErr(e), errNotLeader) {
			t.Errorf("%v is not a not-leader error", e)
		}
	}
	other := errors.New("disk full")
	if got := leaderErr(other); !errors.Is(got, other) || got.Error() != other.Error() {
		t.Errorf("leaderErr(%v) = %v", other, got)
	}
}

// A follower whose own TTL is longer holds its lease for the leader's TTL, and renews
// it often enough to keep it.
func TestFollowerLeaseKeepsToTheLeadersTTL(t *testing.T) {
	c := newTestCluster(t, 2)
	peers := c.peerList(2)
	c.start(0, c.clusterConfig(0, peers, 1), nil)
	cl := c.clusterConfig(1, peers, 1)
	cl.Lease.TTL = 30 * time.Second
	f := c.start(1, cl, nil)
	c.waitLeases(0, 1)
	for end := time.Now().Add(3 * c.nodes[0].ttl()); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		ok, until, why := f.keeper.lease.valid(time.Now())
		if !ok {
			t.Fatalf("p2's lease lapsed between renewals: %s", why)
		}
		if left := time.Until(until); left > c.nodes[0].ttl() {
			t.Fatalf("p2's lease runs %s more with the leader's 2s TTL", left.Round(time.Millisecond))
		}
	}
}

// A new leader grants no lease and answers no first contact until its term entry
// commits, though its Barrier did. p3 cannot write a term entry, so p2, which leads
// after p1 stops, commits its Barrier and not its term entry. p3 also cannot write while
// p1 commits alice's entry, so its log lags and p2 wins the election.
func TestNewLeaderWaitsForItsTermEntry(t *testing.T) {
	c := newTestCluster(t, 3)
	gate := &gatedLogs{}
	c.startUnderP1([]time.Duration{2 * time.Second, 2 * time.Second, 2 * time.Second}, func(i int, o *Options) {
		if i == 2 {
			gate.gate(o)
		}
	})
	c.waitLeases(0, 1, 2)
	gate.fail.Store(true)
	if _, err := c.nodes[0].Assign(t.Context(), "alice@example.com", "b2"); err != nil {
		t.Fatal(err)
	}
	committed := c.nodes[0].fsm.Applied()
	c.stop(0)
	l, f := c.nodes[1], c.nodes[2]
	waitUntil(t, 10*time.Second, "p2 to lead", l.isLeader)
	gate.term.Store(true)
	gate.fail.Store(false)
	waitUntil(t, 20*time.Second, "p2's Barrier to commit and its term entry to wait", func() bool {
		r := l.raft()
		return r.CommitIndex() > committed && r.LastIndex() > r.CommitIndex()
	})
	led := time.Now()
	time.Sleep(l.ttl() + 500*time.Millisecond)
	for time.Since(led) < 2*l.ttl()+time.Second {
		if ok, _ := l.LeaseValid(); ok {
			t.Fatalf("p2 holds a lease while its term entry at %d waits, commit index %d", l.raft().LastIndex(), l.raft().CommitIndex())
		}
		time.Sleep(20 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, _, err := f.renew(ctx); !errors.Is(err, errNotLeader) {
		t.Fatalf("p3's renewal with the leader whose term entry waits: %v", err)
	}
	var resp assignResp
	if err := f.post(ctx, "/v1/assign", assignReq{User: "bob@example.com"}, &resp, time.Time{}); !errors.Is(err, errNotLeader) {
		t.Fatalf("a first contact with the leader whose term entry waits: %v %+v", err, resp)
	}
	if r := l.raft(); !l.isLeader() || r.LastIndex() <= r.CommitIndex() {
		t.Fatalf("p2 leader %v last %d commit %d: the term entry committed during the checks", l.isLeader(), r.LastIndex(), r.CommitIndex())
	}
	gate.term.Store(false)
	c.waitLeases(1, 2)
}

// termTTLs is the TTLs, in milliseconds, of the term entries n's log holds for Raft term
// term.
func termTTLs(t *testing.T, n *Node, term uint64) []int64 {
	t.Helper()
	first, err := n.logs.FirstIndex()
	if err != nil {
		t.Fatal(err)
	}
	last, err := n.logs.LastIndex()
	if err != nil {
		t.Fatal(err)
	}
	var out []int64
	for i := first; i <= last; i++ {
		var l raft.Log
		if err := n.logs.GetLog(i, &l); err != nil {
			t.Fatal(err)
		}
		var c command
		if l.Term == term && l.Type == raft.LogCommand && json.Unmarshal(l.Data, &c) == nil && c.Op == opTerm {
			out = append(out, c.TTLMillis)
		}
	}
	return out
}

// Each new leader's term entry carries its lease TTL, and every proxy's table keeps the
// largest of them: a leader with a smaller TTL leaves it as it was, and grants its own.
func TestMaxLeaseTTLFollowsTheLeaders(t *testing.T) {
	c := newTestCluster(t, 3)
	c.startUnderP1([]time.Duration{3 * time.Second, 2 * time.Second, 4 * time.Second}, nil)
	c.waitLeases(0, 1, 2)
	check := func(l *Node) {
		t.Helper()
		waitUntil(t, 10*time.Second, l.self()+"'s term entry on every proxy", func() bool {
			if !l.leaderReady() {
				return false
			}
			ci := l.raft().CommitIndex()
			for _, n := range c.nodes {
				if n.fsm.Applied() < ci {
					return false
				}
			}
			return true
		})
		var want time.Duration
		for i, n := range c.nodes {
			if strings.Contains(c.logs[i].String(), "this proxy is the raft leader") {
				want = max(want, n.ttl())
			}
		}
		for i, n := range c.nodes {
			if got := n.fsm.MaxLeaseTTL(); got != want {
				t.Fatalf("with %s leading, p%d's MaxLeaseTTL is %s, want %s", l.self(), i+1, got, want)
			}
		}
		if got := termTTLs(t, l, l.raft().CurrentTerm()); len(got) != 1 || got[0] != l.ttl().Milliseconds() {
			t.Fatalf("%s's term entries carry the TTLs %v ms, want one with its own %s", l.self(), got, l.ttl())
		}
		waitUntil(t, 10*time.Second, l.self()+"'s lease records", func() bool { return len(l.leaseList()) == len(c.nodes) })
		for _, li := range l.leaseList() {
			if d := li.Until.Sub(li.Renewed); d != min(l.ttl(), want) {
				t.Fatalf("with %s leading, it granted %s's lease for %s, want %s", l.self(), li.ID, d, min(l.ttl(), want))
			}
		}
	}
	check(c.nodes[0])
	for _, to := range []int{1, 2} {
		id := c.opts[to].Config.ID
		waitUntil(t, 20*time.Second, id+" to lead", func() bool {
			if from := c.leader(); from != nil && from != c.nodes[to] {
				_ = from.raft().LeadershipTransferToServer(raft.ServerID(id), raft.ServerAddress(c.opts[to].Config.Raft.Listen)).Error()
			}
			return c.nodes[to].isLeader()
		})
		check(c.nodes[to])
	}
}

// A reload that raises the leader's TTL above the largest TTL in the table grants no
// longer lease, to a proxy or to a fence agent, until a term entry with the new TTL
// commits. p2 cannot write its log
// while the reload lands, so that entry waits, and p2's own TTL is longer than both.
func TestRaisedTTLIsCommittedBeforeItIsGranted(t *testing.T) {
	c := newTestCluster(t, 2)
	gate := &gatedLogs{}
	c.startUnderP1([]time.Duration{2 * time.Second, 30 * time.Second}, func(i int, o *Options) {
		if i == 1 {
			gate.gate(o)
		}
	})
	c.waitLeases(0, 1)
	l, f := c.nodes[0], c.nodes[1]
	waitUntil(t, 5*time.Second, "p2 to apply the leader's commit index", func() bool { return f.fsm.Applied() >= l.raft().CommitIndex() })
	gate.fail.Store(true)
	cl := c.opts[0].Config
	cl.Lease.TTL = 4 * time.Second
	l.Reload(cl, Settings{Backends: testBackends}, nil)
	const slack = 100 * time.Millisecond
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		for i, n := range c.nodes {
			ok, until, why := n.keeper.lease.valid(time.Now())
			if !ok {
				t.Fatalf("p%d's lease lapsed: %s", i+1, why)
			}
			if left := time.Until(until); left > 2*time.Second+slack {
				t.Fatalf("p%d's lease runs %s more before the raised TTL committed", i+1, left.Round(time.Millisecond))
			}
		}
		for _, li := range l.leaseList() {
			if d := li.Until.Sub(li.Renewed); d != 2*time.Second {
				t.Fatalf("the leader recorded %s's lease for %s", li.ID, d)
			}
		}
		if r, err := l.agentLease(t.Context(), AgentReport{ID: "b1"}); err != nil || r.TTLMillis != 2000 {
			t.Fatalf("a fence agent's renewal before the raised TTL committed: %+v %v", r, err)
		}
	}
	if got := l.fsm.MaxLeaseTTL(); got != 2*time.Second {
		t.Fatalf("MaxLeaseTTL %s before the raised TTL committed", got)
	}
	gate.fail.Store(false)
	waitUntil(t, 20*time.Second, "MaxLeaseTTL 4s on both", func() bool {
		return l.fsm.MaxLeaseTTL() == 4*time.Second && f.fsm.MaxLeaseTTL() == 4*time.Second
	})
	waitUntil(t, 10*time.Second, "4s leases", func() bool {
		for _, n := range c.nodes {
			if _, until, _ := n.keeper.lease.valid(time.Now()); time.Until(until) <= 2*time.Second+slack {
				return false
			}
		}
		return true
	})
}

// A write whose log write fails on the leader may be in the leader's store all the
// same, and may still commit, so its answer is lost rather than a failure.
func TestALeaderLogWriteFailureIsALostAnswer(t *testing.T) {
	c := newTestCluster(t, 3)
	gate := &gatedLogs{}
	c.startUnderP1([]time.Duration{2 * time.Second, 2 * time.Second, 2 * time.Second}, func(i int, o *Options) {
		if i == 0 {
			gate.gate(o)
		}
	})
	c.waitLeases(0, 1, 2)
	gate.fail.Store(true)
	if _, err := c.nodes[0].Assign(t.Context(), "pat@example.com", "b2"); err == nil || !strings.Contains(err.Error(), lostAnswer) {
		t.Fatalf("an assign whose log write failed on the leader: %v, want the lost answer", err)
	}
}
