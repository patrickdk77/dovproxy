package cluster

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"dovproxy/internal/admin"
)

// A write's wait for this proxy to apply the leader's index ends after one lease TTL
// with a 503, also under a context that is never canceled.
func TestWaitIndexEndsAfterTheTTL(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	errc := make(chan error, 1)
	start := time.Now()
	go func() { errc <- n.waitIndex(context.WithoutCancel(t.Context()), ^uint64(0)) }()
	select {
	case err := <-errc:
		var se *admin.StatusError
		if !errors.As(err, &se) || se.Code != http.StatusServiceUnavailable {
			t.Fatalf("waitIndex: %v", err)
		}
		if d := time.Since(start); d < n.ttl() {
			t.Errorf("waitIndex gave up after %v, before the TTL %v", d, n.ttl())
		}
	case <-time.After(3 * n.ttl()):
		t.Fatalf("waitIndex still waiting after %v", 3*n.ttl())
	}
}
