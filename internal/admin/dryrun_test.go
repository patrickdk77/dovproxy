package admin

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type rebalanceOps struct {
	fakeOps
	dry []bool
}

func (r *rebalanceOps) Rebalance(_ context.Context, dryRun bool) (MovesResult, error) {
	r.dry = append(r.dry, dryRun)
	return MovesResult{Moves: []PlannedMove{}, DryRun: dryRun}, nil
}

// dry_run takes every form strconv.ParseBool takes, and a value it refuses is a 400
// that moves nobody.
func TestRebalanceDryRunValues(t *testing.T) {
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ops := &rebalanceOps{}
	srv := httptest.NewServer((&Server{TokenFile: func() string { return tok }, Cluster: ops, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}).Handler())
	defer srv.Close()
	for q, want := range map[string]int{"": 200, "?dry_run=true": 200, "?dry_run=1": 200, "?dry_run=True": 200, "?dry_run=false": 200, "?dry_run=yes": 400, "?dry_run": 400} {
		ops.dry = nil
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/v1/rebalance"+q, nil)
		req.Header.Set("Authorization", "Bearer t")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%q: %d, want %d", q, res.StatusCode, want)
			continue
		}
		wantDry := strings.Contains(q, "=1") || strings.Contains(q, "=true") || strings.Contains(q, "=True")
		if want == 200 && (len(ops.dry) != 1 || ops.dry[0] != wantDry) {
			t.Errorf("%q: rebalance calls %v, want dry run %v", q, ops.dry, wantDry)
		}
		if want == 400 && len(ops.dry) != 0 {
			t.Errorf("%q: a refused value rebalanced", q)
		}
	}
}
