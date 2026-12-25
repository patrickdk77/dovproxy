package admin

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/userdb"
	"dovproxy/internal/userdb/userdbtest"
)

type fakeCluster struct {
	imported []string
	backend  string
}

func (f *fakeCluster) Status(context.Context) (Status, error) {
	return Status{ID: "p1", State: "leader"}, nil
}
func (f *fakeCluster) Peers(context.Context) ([]Peer, error) { return []Peer{{ID: "p1"}}, nil }
func (f *fakeCluster) RemovePeer(_ context.Context, id string) error {
	if id != "p2" {
		return NotFound("peer %q is not a member", id)
	}
	return nil
}
func (f *fakeCluster) User(_ context.Context, u string) (User, bool, error) {
	return User{User: u, Backend: "b1", Epoch: 1, State: "active"}, u == "alice@example.com", nil
}
func (f *fakeCluster) Assign(_ context.Context, u, b string) (User, error) {
	return User{User: u, Backend: b, Epoch: 2, State: "active"}, nil
}
func (f *fakeCluster) Import(_ context.Context, b string, users []string) (ImportResult, error) {
	f.backend, f.imported = b, users
	return ImportResult{Assigned: len(users)}, nil
}
func (f *fakeCluster) Users(context.Context, string) ([]string, error) { return nil, nil }

type apiEnv struct {
	srv    *httptest.Server
	token  string
	c      *fakeCluster
	a      *Server
	reload int
	drain  chan struct{}
}

func newAPI(t *testing.T, withToken bool) *apiEnv {
	e := &apiEnv{c: &fakeCluster{}, drain: make(chan struct{}, 1)}
	path := ""
	if withToken {
		path = filepath.Join(t.TempDir(), "token")
		e.token = "s3cret-token"
		if err := os.WriteFile(path, []byte(e.token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e.a = &Server{TokenFile: func() string { return path }, Cluster: e.c, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Reload: func() error { e.reload++; return nil }, Drain: func() { e.drain <- struct{}{} }}
	e.srv = httptest.NewServer(e.a.Handler())
	t.Cleanup(e.srv.Close)
	return e
}

func (e *apiEnv) do(t *testing.T, method, path, auth, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), method, e.srv.URL+path, strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestNoTokenFileTurnsTheAPIOff(t *testing.T) {
	e := newAPI(t, false)
	for _, p := range []string{"/api/v1/status", "/api/v1/users/alice@example.com", "/api/v1/peers"} {
		if code, _ := e.do(t, "GET", p, "Bearer anything", ""); code != http.StatusNotFound {
			t.Errorf("%s: %d", p, code)
		}
	}
	if code, _ := e.do(t, "POST", "/api/v1/reload", "", ""); code != http.StatusNotFound || e.reload != 0 {
		t.Errorf("reload: %d, %d reloads", code, e.reload)
	}
}

func TestTokenCheck(t *testing.T) {
	e := newAPI(t, true)
	for _, auth := range []string{"", "Bearer wrong", "Bearer " + e.token + "x", "Basic " + e.token, e.token, "Bearer"} {
		code, body := e.do(t, "GET", "/api/v1/status", auth, "")
		if code != http.StatusUnauthorized || !strings.Contains(body, "bearer token") {
			t.Errorf("%q: %d %s", auth, code, body)
		}
	}
	for _, auth := range []string{"Bearer " + e.token, "bearer " + e.token} {
		if code, body := e.do(t, "GET", "/api/v1/status", auth, ""); code != http.StatusOK || !strings.Contains(body, `"id":"p1"`) {
			t.Errorf("%q: %d %s", auth, code, body)
		}
	}
	if err := os.Remove(e.a.TokenFile()); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.do(t, "GET", "/api/v1/status", "Bearer "+e.token, ""); code != http.StatusInternalServerError {
		t.Errorf("token file gone: %d", code)
	}
}

func TestEndpoints(t *testing.T) {
	e := newAPI(t, true)
	auth := "Bearer " + e.token
	cases := []struct {
		method, path, body string
		code               int
		want               string
	}{
		{"GET", "/api/v1/peers", "", 200, `"id":"p1"`},
		{"DELETE", "/api/v1/peers/p2", "", 200, "{}"},
		{"DELETE", "/api/v1/peers/p9", "", 404, `not a member`},
		{"GET", "/api/v1/users/alice@example.com", "", 200, `"backend":"b1"`},
		{"GET", "/api/v1/users/nobody@example.com", "", 404, `nobody@example.com has no assignment`},
		{"PUT", "/api/v1/users/bob@example.com", `{"backend":"b2"}`, 200, `"epoch":2`},
		{"PUT", "/api/v1/users/bob@example.com", `{`, 400, `bad request body`},
		{"GET", "/api/v1/backends/b1/users", "", 200, `{"backend":"b1","users":[]}`},
		{"POST", "/api/v1/import", `{"backend":"b1","users":["a@example.com","b@example.com"]}`, 200, `"assigned":2`},
		{"POST", "/api/v1/import", `{"backend":"b1","userdb":true}`, 503, `no auth-userdb client`},
		{"POST", "/api/v1/import", `{"backend":"b1","userdb":true,"users":["a@example.com"]}`, 400, `not both`},
		{"POST", "/api/v1/reload", "", 200, "{}"},
		{"POST", "/api/v1/proxy/drain", "", 202, "{}"},
		{"GET", "/api/v1/nothing", "", 404, ""},
	}
	for _, c := range cases {
		code, body := e.do(t, c.method, c.path, auth, c.body)
		if code != c.code || !strings.Contains(body, c.want) {
			t.Errorf("%s %s: %d %s", c.method, c.path, code, body)
		}
	}
	if e.reload != 1 {
		t.Errorf("%d reloads", e.reload)
	}
	<-e.drain
}

func TestImportFromTheUserdb(t *testing.T) {
	e := newAPI(t, true)
	udb := userdbtest.NewServer(t, map[string]userdb.Reply{"alice@example.com": {User: "alice@example.com"}, "bob@example.com": {User: "bob@example.com"}})
	c := &userdb.Client{Path: udb.Path, Timeout: 5 * time.Second}
	e.a.Userdb = func(ctx context.Context, fn func(string) error) error { return c.Iterate(ctx, "", fn) }
	code, body := e.do(t, "POST", "/api/v1/import", "Bearer "+e.token, `{"backend":"b2","userdb":true}`)
	var res ImportResult
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatalf("%d %s: %v", code, body, err)
	}
	if code != 200 || res.Assigned != 2 || e.c.backend != "b2" || !slices.Equal(e.c.imported, []string{"alice@example.com", "bob@example.com"}) {
		t.Fatalf("%d %s %v", code, body, e.c.imported)
	}
	if r := udb.Requests(); len(r) != 1 || !strings.HasPrefix(r[0], "LIST\t") || !strings.HasSuffix(r[0], "\tuser=*") {
		t.Fatalf("requests %q", r)
	}
	udb.Fail(true)
	e.c.imported = nil
	if code, body := e.do(t, "POST", "/api/v1/import", "Bearer "+e.token, `{"backend":"b2","userdb":true}`); code != 503 || !strings.Contains(body, "temporary failure") || e.c.imported != nil {
		t.Fatalf("failed iterate: %d %s %v", code, body, e.c.imported)
	}
}

func TestWithoutACluster(t *testing.T) {
	e := newAPI(t, true)
	e.a.Cluster = nil
	if code, body := e.do(t, "GET", "/api/v1/status", "Bearer "+e.token, ""); code != 404 || !strings.Contains(body, "without a cluster block") {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ := e.do(t, "POST", "/api/v1/reload", "Bearer "+e.token, ""); code != 200 {
		t.Fatalf("reload without a cluster: %d", code)
	}
}
