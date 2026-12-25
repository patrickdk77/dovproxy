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
