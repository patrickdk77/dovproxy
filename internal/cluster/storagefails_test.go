package cluster

import (
	"testing"
	"time"
)

// A user's pool counts as failing its storage check while a backend of the pool whose
// lease is valid fails it, and another pool's failure does not count.
func TestStorageFailsForTheUsersPools(t *testing.T) {
	_, n, _ := manualLeader(t, func(o *Options) { o.Backends = poolBackends })
	layout(t, n, []string{"b1", "b2"}, []string{"m1"})
	for u, b := range map[string]string{"alice@example.com": "b1", "bob@example.com": "m1"} {
		if _, err := n.Assign(t.Context(), u, b); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	for _, id := range []string{"b1", "b2", "m1"} {
		mustCommit(t, n, opBackendLease, backendCmd{ID: id, Value: LeaseValid, At: now})
	}
	alice, bob := []string{"alice@example.com"}, []string{"bob@example.com"}
	if n.StorageFailsFor(alice) || n.StorageFailsFor(bob) {
		t.Fatal("a failure before any storage check failed")
	}
	mustCommit(t, n, opBackendStorage, backendCmd{ID: "b2", Value: StorageFailing, At: now})
	if !n.StorageFailsFor(alice) {
		t.Error("b2 fails its storage check and alice's pool does not count as failing")
	}
	if n.StorageFailsFor(bob) {
		t.Error("bob's pool counts as failing for b2 in another pool")
	}
	if !n.StorageFailsFor([]string{"bob@example.com", "alice@example.com"}) {
		t.Error("a list with alice does not count as failing")
	}
	mustCommit(t, n, opBackendLease, backendCmd{ID: "b2", Value: LeaseExpired, At: now})
	if n.StorageFailsFor(alice) {
		t.Error("b2's storage state counts after its lease expired")
	}
}
