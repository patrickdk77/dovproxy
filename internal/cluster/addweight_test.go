package cluster

import (
	"errors"
	"net/http"
	"testing"

	"dovproxy/internal/admin"
)

// backend add refuses a negative weight with its own text, and takes a weight of 0 as
// the default of 1.
func TestBackendAddWeight(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	var se *admin.StatusError
	if _, err := n.BackendOp(ctx, "add", "b4", admin.BackendRequest{Address: "192.0.2.14", Weight: -1}); !errors.As(err, &se) || se.Code != http.StatusBadRequest || err.Error() != "weight must not be negative" {
		t.Fatalf("add with weight -1: %v", err)
	}
	if _, err := n.BackendOp(ctx, "add", "b4", admin.BackendRequest{Address: "192.0.2.14"}); err != nil {
		t.Fatal(err)
	}
	if r, ok := n.fsm.Backend("b4"); !ok || r.Weight != 1 {
		t.Fatalf("b4 added with weight 0: %+v %v", r, ok)
	}
}
