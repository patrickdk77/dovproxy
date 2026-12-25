package admin

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

type fakeOps struct {
	fakeCluster
	last string
}

func (f *fakeOps) Backends(context.Context) ([]BackendInfo, error) { return nil, nil }
func (f *fakeOps) BackendOp(_ context.Context, op, id string, req BackendRequest) (MovesResult, error) {
	f.last = op + " " + id + " " + req.Address
	if id == "b9" {
		return MovesResult{}, NotFound("backend %q is not in the table", id)
	}
	return MovesResult{Moves: []PlannedMove{}}, nil
}
func (f *fakeOps) MoveUser(_ context.Context, u, b string) (MoveInfo, error) {
	f.last = "move " + u + " " + b
	return MoveInfo{User: u, To: b}, nil
}
func (f *fakeOps) KickUser(_ context.Context, u string) (KickResult, error) {
	f.last = "kick " + u
	return KickResult{User: u}, nil
}
func (f *fakeOps) Rebalance(_ context.Context, dry bool) (MovesResult, error) {
	f.last = "rebalance"
	if dry {
		f.last += " dry"
	}
	return MovesResult{DryRun: dry}, nil
}

func TestBackendRoutes(t *testing.T) {
	e := newAPI(t, true)
	ops := &fakeOps{}
	e.a.Cluster = ops
	auth := "Bearer " + e.token
	for _, tc := range []struct {
		method, path, body string
		code               int
		last, reply        string
	}{
		{"GET", "/api/v1/backends", "", 200, "", "[]"},
		{"POST", "/api/v1/backends", `{"id":"b3","address":"192.0.2.13"}`, 200, "add b3 192.0.2.13", `"moves":[]`},
		{"DELETE", "/api/v1/backends/b3", "", 200, "remove b3 ", ""},
		{"POST", "/api/v1/backends/b3/drain", `{"flush":true}`, 200, "drain b3 ", ""},
		{"POST", "/api/v1/backends/b3/maintenance", "", 200, "maintenance b3 ", ""},
		{"POST", "/api/v1/backends/b9/activate", "", 404, "activate b9 ", "not in the table"},
		{"POST", "/api/v1/backends/b3/explode", "", 404, "", "unknown backend command"},
		{"POST", "/api/v1/backends/b3/weight", "{", 400, "", "bad request body"},
		{"POST", "/api/v1/users/alice@example.com/move", `{"backend":"b2"}`, 200, "move alice@example.com b2", `"to":"b2"`},
		{"POST", "/api/v1/users/alice@example.com/kick", "", 200, "kick alice@example.com", `"user":"alice@example.com"`},
		{"POST", "/api/v1/rebalance?dry_run=true", "", 200, "rebalance dry", `"dry_run":true`},
		{"POST", "/api/v1/rebalance", "", 200, "rebalance", ""},
	} {
		ops.last = ""
		code, body := e.do(t, tc.method, tc.path, auth, tc.body)
		if code != tc.code || ops.last != tc.last || !strings.Contains(body, tc.reply) {
			t.Errorf("%s %s: %d %q, called %q", tc.method, tc.path, code, body, ops.last)
		}
	}
	e.a.Cluster = &fakeCluster{}
	if code, body := e.do(t, "GET", "/api/v1/backends", auth, ""); code != http.StatusNotFound || !strings.Contains(body, "no backend commands") {
		t.Fatalf("a cluster without the commands: %d %s", code, body)
	}
	e.a.Cluster = nil
	if code, _ := e.do(t, "GET", "/api/v1/backends", auth, ""); code != http.StatusNotFound {
		t.Fatalf("no cluster: %d", code)
	}
}
