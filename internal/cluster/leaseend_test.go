package cluster

import (
	"testing"
	"time"
)

// A lease the leader granted a proxy under a longer TTL still holds after a reload
// lowers the TTL, and after a renewal under the lower one: a move waits for that
// proxy's ack until the longer lease has ended, and the lease list shows its end.
func TestALeaseOutlastsALowerTTL(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	m := startMove(t, n, ls, "alice@example.com", "b1", "b2")
	waitUntil(t, 5*time.Second, "this proxy's own ack", func() bool {
		ls.mu.Lock()
		defer ls.mu.Unlock()
		return ls.acks[m.User][n.self()] >= m.Epoch
	})
	old := n.ttl()
	granted := time.Now()
	n.recordLease("p9", n.fsm.Applied(), old)
	cl := *n.cfg.Load()
	cl.Lease.TTL = old / 4
	n.Reload(cl, *n.settings(), nil)
	n.recordLease("p9", n.fsm.Applied(), n.grantTTL())
	if n.proxiesAcked(ls, m.User, m.Epoch, granted.Add(old/2)) {
		t.Fatalf("p9 counts as acked half way through the %s lease it was granted before the TTL dropped to %s", old, n.ttl())
	}
	if !n.proxiesAcked(ls, m.User, m.Epoch, time.Now().Add(old)) {
		t.Fatal("p9 does not count as acked once its lease has ended")
	}
	for _, l := range n.leaseList() {
		if l.ID == "p9" && l.Until.Before(granted.Add(old)) {
			t.Fatalf("p9's lease ends at %s, before the %s granted at %s", l.Until, old, granted)
		}
	}
}

// A fence agent's lease the leader granted under a longer TTL still holds after a
// reload lowers the TTL: the agent does not count as acked, and its lease does not
// expire, until the longer lease has ended. A new leader holds an agent's lease as
// valid for newLeaderWait, not for its own lower TTL.
func TestAnAgentLeaseOutlastsALowerTTL(t *testing.T) {
	c, n, ls := manualLeader(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	ac := c.agentClient(t)
	old := n.ttl()
	granted := time.Now()
	if _, _, _, err := ac.Renew(t.Context(), reportOf(AgentReport{ID: "b1", Dovecot: "42"})); err != nil {
		t.Fatal(err)
	}
	n.evalAgents(t.Context(), ls, time.Now())
	if r, _ := n.fsm.Backend("b1"); r.Lease != LeaseValid {
		t.Fatalf("b1's lease %s after a renewal", r.Lease)
	}
	cl := *n.cfg.Load()
	cl.Lease.TTL = old / 4
	n.Reload(cl, *n.settings(), nil)
	idx := n.fsm.Applied() + 1
	at := granted.Add(old / 2)
	if n.agentAcked(ls, "b1", idx, at) {
		t.Fatalf("b1's agent counts as acked half way through the %s lease it was granted before the TTL dropped to %s", old, n.ttl())
	}
	n.evalAgents(t.Context(), ls, at)
	if r, _ := n.fsm.Backend("b1"); r.Lease != LeaseValid {
		t.Fatalf("b1's lease %s half way through the %s lease it was granted", r.Lease, old)
	}
	if !n.agentAcked(ls, "b1", idx, time.Now().Add(old)) {
		t.Fatal("b1's agent does not count as acked once its lease has ended")
	}
	now := time.Now()
	nls := newLeaderState(n, now, 0)
	if n.agentAcked(nls, "b1", idx, now.Add(old/2)) {
		t.Fatalf("a new leader with a TTL of %s counts b1's agent as acked before the %s lease an earlier leader can have granted ended", n.ttl(), n.newLeaderWait())
	}
}
