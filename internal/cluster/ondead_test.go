package cluster

import (
	"testing"
	"time"
)

// A proxy hands OnDead a backend once when its row turns dead, and once more when the
// row turns dead again after its mark was cleared.
func TestOnDeadWhenTheRowTurnsDead(t *testing.T) {
	got := make(chan string, 8)
	_, n, _ := manualLeader(t, func(o *Options) {
		o.Failover.Confirm = "manual"
		o.OnDead = func(id string) { got <- id }
	})
	none := func(what string) {
		t.Helper()
		select {
		case id := <-got:
			t.Fatalf("OnDead(%s) %s", id, what)
		case <-time.After(4 * ackEvery):
		}
	}
	one := func(what string) {
		t.Helper()
		select {
		case id := <-got:
			if id != "b1" {
				t.Fatalf("OnDead(%s) %s, want b1", id, what)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no OnDead %s", what)
		}
		none("twice " + what)
	}
	deadBackend(t, n, time.Now())
	none("for a backend that is down and not dead")
	if _, err := n.BackendOp(t.Context(), "confirm-dead", "b1", adminReq()); err != nil {
		t.Fatal(err)
	}
	one("after confirm-dead")
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseValid, At: time.Now()})
	if r, _ := n.fsm.Backend("b1"); r.Dead {
		t.Fatal("the lease left the dead mark")
	}
	none("when the dead mark was cleared")
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b1", Value: LeaseExpired, At: time.Now()})
	if _, err := n.BackendOp(t.Context(), "confirm-dead", "b1", adminReq()); err != nil {
		t.Fatal(err)
	}
	one("after the second confirm-dead")
}
