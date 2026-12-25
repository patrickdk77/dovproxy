package cluster

import (
	"errors"
	"testing"
	"time"
)

// RouteNow refuses the user of a backend in maintenance or down, as Route does, from the
// local table and with no wait.
func TestRouteNowRefusesWhatRouteRefuses(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	const user = "alice@example.com"
	b, err := n.Route(user)
	if err != nil {
		t.Fatal(err)
	}
	if now, err := n.RouteNow(user); err != nil || now != b {
		t.Fatalf("RouteNow %v %v, want %v", now, err, b)
	}
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: b.ID, Value: AdminMaintenance})
	if _, err := n.RouteNow(user); !errors.Is(err, errMaintenance) {
		t.Errorf("RouteNow with %s in maintenance: %v", b.ID, err)
	}
	mustCommit(t, n, opBackendAdmin, backendCmd{ID: b.ID, Value: AdminActive})
	mustCommit(t, n, opBackendHealth, backendCmd{ID: b.ID, Value: HealthDown, At: time.Now()})
	if _, err := n.RouteNow(user); !errors.Is(err, errDown) {
		t.Errorf("RouteNow with %s down: %v", b.ID, err)
	}
}
