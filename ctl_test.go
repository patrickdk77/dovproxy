package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/userdb"
	"dovproxy/internal/userdb/userdbtest"
)

type ctlCluster struct {
	mu       sync.Mutex
	calls    []string
	imported []string
}

func (c *ctlCluster) note(s string) {
	c.mu.Lock()
	c.calls = append(c.calls, s)
	c.mu.Unlock()
}

func (c *ctlCluster) Status(context.Context) (admin.Status, error) {
	c.note("status")
	until := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return admin.Status{ID: "p2", State: "follower", Leader: "p1", LeaderAddress: "192.0.2.21:7000", Term: 4, CommitIndex: 40, AppliedIndex: 39,
		Lease: admin.Lease{Valid: true, Until: until}, Users: 12, Generation: 30,
		Peers:  []admin.Peer{{ID: "p1", Address: "192.0.2.21:7000", Suffrage: "voter", Member: true, Leader: true}, {ID: "p4", Address: "192.0.2.24:7000"}},
		Leases: []admin.LeaseInfo{{ID: "p1", Renewed: until, Until: until, Index: 40, Valid: true}}}, nil
}

func (c *ctlCluster) Peers(context.Context) ([]admin.Peer, error) {
	c.note("peers")
	return []admin.Peer{{ID: "p1", Address: "192.0.2.21:7000", Suffrage: "nonvoter", Member: true}}, nil
}

func (c *ctlCluster) RemovePeer(_ context.Context, id string) error {
	c.note("remove " + id)
	return nil
}

func (c *ctlCluster) User(_ context.Context, u string) (admin.User, bool, error) {
	c.note("user " + u)
	return admin.User{User: u, Backend: "b1", Epoch: 3, State: "active"}, u != "nobody@example.com", nil
}

func (c *ctlCluster) Assign(_ context.Context, u, b string) (admin.User, error) {
	c.note("assign " + u + " " + b)
	return admin.User{User: u, Backend: b, Epoch: 4, State: "active"}, nil
}

func (c *ctlCluster) Import(_ context.Context, b string, users []string) (admin.ImportResult, error) {
	c.note("import " + b)
	c.mu.Lock()
	c.imported = users
	c.mu.Unlock()
	return admin.ImportResult{Assigned: len(users), Already: 1, Elsewhere: 1}, nil
}

func (c *ctlCluster) Users(_ context.Context, b string) ([]string, error) {
	c.note("users " + b)
	return []string{"alice@example.com", "bob@example.com"}, nil
}

type ctlEnv struct {
	url, token string
	c          *ctlCluster
	reloads    int
	drained    chan struct{}
}

func newCtlEnv(t *testing.T) *ctlEnv {
	e := &ctlEnv{c: &ctlCluster{}, drained: make(chan struct{}, 1)}
	fake := userdbtest.NewServer(t, map[string]userdb.Reply{"carol@example.net": {User: "carol@example.net"}, "dave@example.com": {User: "dave@example.com"}})
	udb := &userdb.Client{Path: fake.Path, Timeout: 5 * time.Second}
	dir := t.TempDir()
	e.token = filepath.Join(dir, "token")
	if err := os.WriteFile(e.token, []byte("ctl-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &admin.Server{TokenFile: func() string { return e.token }, Cluster: e.c, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Reload: func() error { e.reloads++; return nil }, Drain: func() { e.drained <- struct{}{} },
		Userdb: func(ctx context.Context, fn func(string) error) error { return udb.Iterate(ctx, "", fn) }}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	e.url = srv.URL
	return e
}

func (e *ctlEnv) run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := runCtl(append([]string{"-server", e.url, "-token-file", e.token}, args...), strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func TestCtlCommands(t *testing.T) {
	e := newCtlEnv(t)
	routes := filepath.Join(t.TempDir(), "routes.yaml")
	if err := os.WriteFile(routes, []byte("Erin@example.com: b2\nfrank@example.com: b2\n\"*\": b1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		args  []string
		stdin string
		call  string
		want  []string
	}{
		{[]string{"status"}, "", "status", []string{"id             p2", "leader         p1 192.0.2.21:7000", "applied index  39", "lease          valid until 2026-01-02T",
			"table          12 users, generation 30", "p4  192.0.2.24:7000  -         false", "p1  true   2026-01-02T"}},
		{[]string{"peer", "list"}, "", "peers", []string{"p1  192.0.2.21:7000  nonvoter  true    false"}},
		{[]string{"peer", "remove", "p3"}, "", "remove p3", []string{"removed peer p3"}},
		{[]string{"user", "show", "alice@example.com"}, "", "user alice@example.com", []string{"alice@example.com backend=b1 epoch=3 state=active"}},
		{[]string{"user", "assign", "bob@example.com", "b2"}, "", "assign bob@example.com b2", []string{"bob@example.com backend=b2 epoch=4 state=active"}},
		{[]string{"users", "b1"}, "", "users b1", []string{"alice@example.com\nbob@example.com\n"}},
		{[]string{"user", "import", "--backend", "b2", "--stdin"}, "alice@example.com\n\n  bob@example.com \n", "import b2",
			[]string{"assigned 2 users to b2; 1 already had an assignment, 1 of them on another backend"}},
		{[]string{"user", "import", "--backend", "b2", "--file", routes}, "", "import b2", []string{"assigned 2 users to b2"}},
		{[]string{"user", "import", "--userdb", "--backend", "b1"}, "", "import b1", []string{"assigned 2 users to b1"}},
		{[]string{"reload"}, "", "", []string{"reloaded"}},
		{[]string{"proxy", "drain"}, "", "", []string{"draining"}},
	}
	for _, c := range cases {
		e.c.calls = nil
		code, out, errOut := e.run(t, c.stdin, c.args...)
		if code != 0 {
			t.Errorf("%v: exit %d: %s", c.args, code, errOut)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%v: output lacks %q:\n%s", c.args, w, out)
			}
		}
		if c.call != "" && !slices.Equal(e.c.calls, []string{c.call}) {
			t.Errorf("%v: calls %v", c.args, e.c.calls)
		}
		switch c.call {
		case "import b2":
			want := []string{"alice@example.com", "bob@example.com"}
			if strings.Contains(strings.Join(c.args, " "), "--file") {
				want = []string{"erin@example.com", "frank@example.com"}
			}
			if !slices.Equal(e.c.imported, want) {
				t.Errorf("%v: imported %v", c.args, e.c.imported)
			}
		case "import b1":
			if !slices.Equal(e.c.imported, []string{"carol@example.net", "dave@example.com"}) {
				t.Errorf("userdb import: %v", e.c.imported)
			}
		}
	}
	if e.reloads != 1 {
		t.Errorf("%d reloads", e.reloads)
	}
	<-e.drained
}

func TestCtlJSONAndFlagPlaces(t *testing.T) {
	e := newCtlEnv(t)
	code, out, _ := e.run(t, "", "user", "show", "alice@example.com", "-json")
	if code != 0 || strings.TrimSpace(out) != `{"user":"alice@example.com","backend":"b1","epoch":3,"state":"active"}` {
		t.Fatalf("%d %q", code, out)
	}
	var o bytes.Buffer
	if code := runCtl([]string{"status", "-server", e.url, "--token-file", e.token, "--json"}, nil, &o, io.Discard); code != 0 || !strings.HasPrefix(o.String(), `{"id":"p2"`) {
		t.Fatalf("flags after the command: %d %q", code, o.String())
	}
}

func TestCtlErrors(t *testing.T) {
	e := newCtlEnv(t)
	routes := filepath.Join(t.TempDir(), "routes.yaml")
	if err := os.WriteFile(routes, []byte("erin@example.com: b2\nfrank@example.com: b3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		args []string
		code int
		want string
	}{
		{[]string{"user", "show", "nobody@example.com"}, 1, "user nobody@example.com has no assignment (404 Not Found)"},
		{[]string{"user", "import", "--backend", "b2", "--file", routes}, 1, "routes 1 users to another backend than b2, so nothing was imported: frank@example.com: b3"},
		{[]string{"user", "import", "--backend", "b2"}, 1, "needs -backend and one of"},
		{[]string{"user", "import", "--stdin", "--userdb", "--backend", "b2"}, 1, "needs -backend and one of"},
		{[]string{"status", "--backend", "b2"}, 1, "go with user import only"},
		{[]string{"user", "assign", "bob@example.com"}, 2, "usage: dovproxyctl"},
		{[]string{"frobnicate"}, 2, "usage: dovproxyctl"},
		{nil, 2, "usage: dovproxyctl"},
	}
	for _, c := range cases {
		e.c.calls = nil
		code, _, errOut := e.run(t, "", c.args...)
		if code != c.code || !strings.Contains(errOut, c.want) {
			t.Errorf("%v: exit %d: %s", c.args, code, errOut)
		}
		if c.code != 0 && strings.HasPrefix(c.want, "routes") && len(e.c.calls) != 0 {
			t.Errorf("%v: sent %v", c.args, e.c.calls)
		}
	}
	var errb bytes.Buffer
	if code := runCtl([]string{"-server", e.url, "-token-file", filepath.Join(t.TempDir(), "none"), "status"}, nil, io.Discard, &errb); code != 1 || !strings.Contains(errb.String(), "-token-file") {
		t.Fatalf("a named token file that is missing: %d %s", code, errb.String())
	}
	errb.Reset()
	if code := runCtl([]string{"-server", e.url, "status"}, nil, io.Discard, &errb); code != 1 || !strings.Contains(errb.String(), "401") {
		t.Fatalf("no token: %d %s", code, errb.String())
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestCtlWriteError(t *testing.T) {
	e := newCtlEnv(t)
	for _, args := range [][]string{{"status"}, {"peer", "list"}, {"reload"}, {"--json", "user", "show", "alice@example.com"}} {
		var errb bytes.Buffer
		code := runCtl(append([]string{"-server", e.url, "-token-file", e.token}, args...), nil, failWriter{}, &errb)
		if code != 1 || errb.String() != "dovproxyctl: disk full\n" {
			t.Errorf("%v: exit %d: %q", args, code, errb.String())
		}
	}
}

func TestCtlJSONAnswerThatDoesNotDecode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := w.Write([]byte("nope")); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := runCtl([]string{"-server", srv.URL, "-token-file", tok, "--json", "status"}, nil, &out, &errb); code != 1 ||
		out.String() != "nope" || !strings.HasPrefix(errb.String(), "dovproxyctl: GET /api/v1/status: ") {
		t.Fatalf("%d %q %q", code, out.String(), errb.String())
	}
}

func TestCtlSendsTheToken(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		if _, err := w.Write([]byte("{}")); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runCtl([]string{"-server", srv.URL + "/", "-token-file", tok, "reload"}, nil, io.Discard, io.Discard); code != 0 || got != "Bearer abc" {
		t.Fatalf("%d %q", code, got)
	}
}
