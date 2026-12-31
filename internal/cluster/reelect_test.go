package cluster

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

// cutCluster is three proxies whose leader loops the test drives. p1 leads: its Raft
// timers are short and the others' long, so p1 also wins the election that follows a
// cut, with no other leader between. cut closes every Raft connection p2 and p3 have
// accepted, and every one they accept until the cut ends, so p1 reaches neither.
type cutCluster struct {
	*testCluster
	l     *Node
	isCut atomic.Bool
	mu    sync.Mutex
	conns []net.Conn
}

// cutListener is a follower's Raft listener that cut can close off.
type cutListener struct {
	net.Listener
	c *cutCluster
}

func (l *cutListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.c.mu.Lock()
	defer l.c.mu.Unlock()
	if l.c.isCut.Load() {
		_ = conn.Close()
	} else {
		l.c.conns = append(l.c.conns, conn)
	}
	return conn, nil
}

func newCutCluster(t *testing.T, set func(*Options)) *cutCluster {
	t.Helper()
	c := &cutCluster{testCluster: newTestCluster(t, 3)}
	peers := c.peerList(3)
	for i := range 3 {
		cl := c.clusterConfig(i, peers, 3)
		cl.Raft.Bootstrap = []string{"p1"}
		c.start(i, cl, func(o *Options) {
			o.manual = true
			o.Backends = threeBackends
			if i == 0 {
				o.tune = func(rc *raft.Config) {
					fastRaft(rc)
					rc.HeartbeatTimeout, rc.ElectionTimeout, rc.LeaderLeaseTimeout = time.Second, time.Second, time.Second
				}
			} else {
				ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", cl.Raft.Listen)
				if err != nil {
					t.Fatal(err)
				}
				o.raftLn = &cutListener{Listener: ln, c: c}
				o.tune = func(rc *raft.Config) {
					fastRaft(rc)
					rc.HeartbeatTimeout, rc.ElectionTimeout = 30*time.Second, 30*time.Second
				}
			}
			if set != nil {
				set(o)
			}
		})
	}
	c.l = c.nodes[0]
	waitUntil(t, 30*time.Second, "p1 leading with every proxy a voter", func() bool {
		if !c.l.isLeader() || c.l.ls.Load() == nil {
			return false
		}
		for _, n := range c.nodes {
			m := members(t, n)
			for _, s := range m {
				if s != raft.Voter {
					m = nil
				}
			}
			if len(m) != 3 {
				c.l.Reload(c.l.o.Config, Settings{Backends: threeBackends}, nil)
				return false
			}
		}
		return true
	})
	c.waitLeases(0, 1, 2)
	c.l.ls.Load().since = time.Now().Add(-time.Hour)
	return c
}

func (c *cutCluster) cut() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.isCut.Store(true)
	for _, conn := range c.conns {
		_ = conn.Close()
	}
	c.conns = nil
}

func (c *cutCluster) leases() int {
	c.l.lmu.Lock()
	defer c.l.lmu.Unlock()
	return len(c.l.leases)
}

// A leader that loses its quorum for a moment and wins the next election starts with no
// acks; every proxy sends its acks again because the Raft term changed.
func TestAcksResentWhenTheSameLeaderWinsAgain(t *testing.T) {
	c := newCutCluster(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	l, ls := c.l, c.l.ls.Load()
	m := startMove(t, l, ls, "alice@example.com", "b1", "b2")
	waitUntil(t, 10*time.Second, "every proxy's lease and ack", func() bool {
		return c.leases() == 3 && l.proxiesAcked(ls, m.User, m.Epoch, time.Now())
	})
	term := l.raft().CurrentTerm()
	c.cut()
	waitUntil(t, 10*time.Second, "p1 stepping down", func() bool { return !l.isLeader() })
	c.isCut.Store(false)
	waitUntil(t, 20*time.Second, "p1 leading again", func() bool {
		ls2 := l.ls.Load()
		return l.isLeader() && ls2 != nil && ls2 != ls
	})
	if got := l.raft().CurrentTerm(); got <= term {
		t.Fatalf("term %d after the cut, was %d", got, term)
	}
	for _, f := range c.nodes[1:] {
		waitUntil(t, 5*time.Second, f.self()+" following p1", func() bool {
			_, id := f.raft().LeaderWithID()
			return id == "p1"
		})
	}
	ls2 := l.ls.Load()
	ls2.since = time.Now().Add(-time.Hour)
	waitUntil(t, 10*time.Second, "every proxy's lease under the new term", func() bool { return c.leases() == 3 })
	waitUntil(t, 5*time.Second, "every proxy's ack to the leader that won again", func() bool {
		return l.proxiesAcked(ls2, m.User, m.Epoch, time.Now())
	})
}

// An agent's renewal goes through a leadership check: a leader cut off from its quorum
// grants none.
func TestAgentLeaseNeedsALeadershipCheck(t *testing.T) {
	c := newCutCluster(t, nil)
	l := c.l
	if _, err := l.agentLease(t.Context(), AgentReport{ID: "b1"}); err != nil {
		t.Fatal(err)
	}
	c.cut()
	time.Sleep(300 * time.Millisecond)
	if !l.isLeader() {
		t.Fatal("p1 stepped down before the check")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := l.agentLease(ctx, AgentReport{ID: "b1"}); err == nil {
		t.Fatal("a leader cut off from its quorum granted an agent's renewal")
	}
}

// An agent's renewal waits for the leader to commit its first entry of the term.
func TestAgentLeaseNeedsTheTermsFirstEntry(t *testing.T) {
	c, n, ls := manualLeader(t, nil)
	ac := c.agentClient(t)
	if ls.term != n.raft().CurrentTerm() {
		t.Fatal("the leader state's term is not the current term")
	}
	n.ls.Store(newLeaderState(n, time.Now(), ls.term-1))
	if _, _, _, err := ac.Renew(t.Context(), reportOf(AgentReport{ID: "b1"})); err == nil || !strings.Contains(err.Error(), "has not committed") {
		t.Fatalf("a renewal before the term's first entry: %v", err)
	}
	n.ls.Store(ls)
	if _, _, _, err := ac.Renew(t.Context(), reportOf(AgentReport{ID: "b1"})); err != nil {
		t.Fatal(err)
	}
}
