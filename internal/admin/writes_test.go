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
	"time"

	"dovproxy/internal/jobstate"
)

// holdingAPI answers every call once release is closed. Each call first hands the
// context it runs under to entered.
type holdingAPI struct {
	entered chan context.Context
	release chan struct{}
}

func (h *holdingAPI) hold(ctx context.Context) {
	select {
	case h.entered <- ctx:
	default:
	}
	<-h.release
}

func (h *holdingAPI) Status(ctx context.Context) (Status, error) { h.hold(ctx); return Status{}, nil }
func (h *holdingAPI) Peers(ctx context.Context) ([]Peer, error)  { h.hold(ctx); return nil, nil }
func (h *holdingAPI) RemovePeer(ctx context.Context, _ string) error {
	h.hold(ctx)
	return nil
}
func (h *holdingAPI) User(ctx context.Context, u string) (User, bool, error) {
	h.hold(ctx)
	return User{User: u}, true, nil
}
func (h *holdingAPI) Assign(ctx context.Context, u, b string) (User, error) {
	h.hold(ctx)
	return User{User: u, Backend: b}, nil
}
func (h *holdingAPI) Import(ctx context.Context, _ string, users []string) (ImportResult, error) {
	h.hold(ctx)
	return ImportResult{Assigned: len(users)}, nil
}
func (h *holdingAPI) Users(ctx context.Context, _ string) ([]string, error) {
	h.hold(ctx)
	return nil, nil
}
func (h *holdingAPI) Backends(ctx context.Context) ([]BackendInfo, error) {
	h.hold(ctx)
	return nil, nil
}
func (h *holdingAPI) BackendOp(ctx context.Context, _, _ string, _ BackendRequest) (MovesResult, error) {
	h.hold(ctx)
	return MovesResult{}, nil
}
func (h *holdingAPI) MoveUser(ctx context.Context, u, b string) (MoveInfo, error) {
	h.hold(ctx)
	return MoveInfo{User: u, To: b}, nil
}
func (h *holdingAPI) KickUser(ctx context.Context, _ string) (KickResult, error) {
	h.hold(ctx)
	return KickResult{}, nil
}
func (h *holdingAPI) Rebalance(ctx context.Context, _ bool) (MovesResult, error) {
	h.hold(ctx)
	return MovesResult{}, nil
}
func (h *holdingAPI) List(ctx context.Context) ([]JobInfo, error) { h.hold(ctx); return nil, nil }
func (h *holdingAPI) Start(ctx context.Context, _ string) (*jobstate.Run, error) {
	h.hold(ctx)
	return &jobstate.Run{}, nil
}
func (h *holdingAPI) History(ctx context.Context, _ string) ([]jobstate.Run, error) {
	h.hold(ctx)
	return nil, nil
}

// holdingJobs is holdingAPI's job side, whose Status is a job's.
type holdingJobs struct{ *holdingAPI }

func (j holdingJobs) Status(ctx context.Context, _ string) (JobInfo, error) {
	j.hold(ctx)
	return JobInfo{}, nil
}

// Every write runs to its end when its client goes away: the call keeps running under
// a context the client's close does not cancel. The reads end with the client.
func TestWritesOutliveTheClient(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("s3cret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		method, path, body string
		write              bool
	}{
		{"DELETE", "/api/v1/peers/p2", "", true},
		{"PUT", "/api/v1/users/alice@example.com", `{"backend":"b1"}`, true},
		{"POST", "/api/v1/import", `{"backend":"b1","users":["bob@example.com"]}`, true},
		{"POST", "/api/v1/import", `{"backend":"b1","userdb":true}`, true},
		{"POST", "/api/v1/backends", `{"id":"b3","address":"192.0.2.13"}`, true},
		{"DELETE", "/api/v1/backends/b3", "", true},
		{"POST", "/api/v1/backends/b1/drain", "", true},
		{"POST", "/api/v1/users/alice@example.com/move", `{"backend":"b2"}`, true},
		{"POST", "/api/v1/users/alice@example.com/kick", "", true},
		{"POST", "/api/v1/rebalance", "", true},
		{"POST", "/api/v1/jobs/purge/run", "", true},
		{"POST", "/api/v1/doveadm", `{"user":"alice@example.com","command":["expunge","mailbox","Trash","all"]}`, true},
		{"GET", "/api/v1/status", "", false},
		{"GET", "/api/v1/users/alice@example.com", "", false},
		{"GET", "/api/v1/backends", "", false},
		{"GET", "/api/v1/jobs", "", false},
	} {
		h := &holdingAPI{entered: make(chan context.Context, 1), release: make(chan struct{})}
		a := &Server{TokenFile: func() string { return path }, Cluster: h, Jobs: holdingJobs{h}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Userdb: func(ctx context.Context, fn func(string) error) error { h.hold(ctx); return fn("carol@example.com") },
			Doveadm: func(ctx context.Context, _ DoveadmRequest, _ func(), _ func(DoveadmResult)) error {
				h.hold(ctx)
				return nil
			}}
		reqCtx := make(chan context.Context, 1)
		api := a.Handler()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqCtx <- r.Context()
			api.ServeHTTP(w, r)
		}))
		ctx, cancel := context.WithCancel(t.Context())
		req, err := http.NewRequestWithContext(ctx, c.method, srv.URL+c.path, strings.NewReader(c.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer s3cret-token")
		done := make(chan struct{})
		go func() {
			defer close(done)
			if res, err := http.DefaultClient.Do(req); err == nil {
				_ = res.Body.Close()
			}
		}()
		var opCtx context.Context
		select {
		case opCtx = <-h.entered:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s %s never reached the cluster", c.method, c.path)
		}
		rctx := <-reqCtx
		cancel()
		<-done
		select {
		case <-rctx.Done():
		case <-time.After(5 * time.Second):
			t.Fatalf("%s %s: the server never saw the client go", c.method, c.path)
		}
		if gone := opCtx.Err() != nil; gone == c.write {
			t.Errorf("%s %s: the call's context ended %v once the client went", c.method, c.path, gone)
		}
		close(h.release)
		srv.Close()
	}
}
