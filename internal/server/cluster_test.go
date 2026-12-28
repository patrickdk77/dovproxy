package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/cache"
	"dovproxy/internal/cluster"
	"dovproxy/internal/config"
	"dovproxy/internal/frontend"
	"dovproxy/internal/porttest"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
	"dovproxy/internal/userdb/userdbtest"
)

// goneAdmin kicks nobody and finds no process left, as on a backend where the user
// has no session.
type goneAdmin struct{}

func (goneAdmin) Kick(context.Context, route.Backend, string) (int, error) { return 0, nil }
func (goneAdmin) Who(context.Context, route.Backend, string) (int, error)  { return 0, nil }

// waitTable waits until the leader has put every configured backend in the table.
func waitTable(t *testing.T, s *Server, ids ...string) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		have := s.cluster.BackendIDs()
		all := true
		for _, id := range ids {
			_, ok := have[id]
			all = all && ok
		}
		if all {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the backend table has %v, want %v", have, ids)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// probeUp reports ids up from this proxy, the cluster's one member, until the leader
// marks them up, as the prober's rounds do.
func probeUp(t *testing.T, s *Server, ids ...string) {
	t.Helper()
	res := map[string]bool{}
	for _, id := range ids {
		res[id] = true
	}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		s.cluster.ReportProbes(t.Context(), res)
		bs, _ := s.cluster.Backends(t.Context())
		up := 0
		for _, b := range bs {
			if res[b.ID] && b.Health == "up" {
				up++
			}
		}
		if up == len(ids) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("backends %+v, want %v up", bs, ids)
		}
	}
}

func clusterServer(t *testing.T, authPath, userdbPath, extra string, edits ...func(string) string) *Server {
	t.Helper()
	return clusterServerLog(t, authPath, userdbPath, extra, slog.New(slog.NewTextHandler(io.Discard, nil)), edits...)
}

func clusterServerLog(t *testing.T, authPath, userdbPath, extra string, log *slog.Logger, edits ...func(string) string) *Server {
	t.Helper()
	return clusterServerAdmin(t, authPath, userdbPath, extra, log, goneAdmin{}, edits...)
}

// clusterServerAdmin is clusterServerLog with adm as the server's BackendAdmin.
func clusterServerAdmin(t *testing.T, authPath, userdbPath, extra string, log *slog.Logger, adm cluster.BackendAdmin, edits ...func(string) string) *Server {
	t.Helper()
	dir := t.TempDir()
	conf, master, yaml := filepath.Join(dir, "dovecot.conf"), filepath.Join(dir, "master"), filepath.Join(dir, "dovproxy.yaml")
	mustWriteFile(t, conf, []byte("# lab\n"), 0o600)
	mustWriteFile(t, master, []byte("secret\n"), 0o600)
	doc := fmt.Sprintf("dovecot:\n  config: %s\n  doveconf: %s\n  auth:\n    client_socket: %s\n    userdb_socket: %[4]s\n    master_socket: %[4]s\nbackend:\n  static:\n    - id: b1\n      address: 127.0.0.1\n    - id: b2\n      address: 127.0.0.2\n  master:\n    user: dovproxy\n    password_file: %s\n"+
		"cluster:\n  id: p1\n  raft:\n    data_dir: %s\n    store: dir\n    peers:\n      - id: p1\n        address: 192.0.2.21:7000\n  lease:\n    ttl: 2s\n%s",
		conf, os.Args[0], authPath, userdbPath, master, filepath.Join(dir, "raft"), extra)
	for _, e := range edits {
		doc = e(doc)
	}
	mustWriteFile(t, yaml, []byte(doc), 0o600)
	s := &Server{ConfigPath: yaml, Log: log, BackendAdmin: adm}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.bound, s.sessions, s.reach = map[lnKey]*boundListener{}, map[*frontend.Session]struct{}{}, map[string]reachState{}
	cfg, err := config.Load(yaml)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.apply(cfg, fileFP(yaml), true, nil, ""); err != nil {
		t.Fatal(err)
	}
	s.readyOnce.Store(true)
	t.Cleanup(func() {
		s.mu.Lock()
		for _, bl := range s.bound {
			_ = bl.ln.Close()
		}
		s.mu.Unlock()
		s.cluster.Close()
		s.cancel()
	})
	return s
}

// imapLogin logs alice in through a session of s and returns the reply and the
// connection.
func imapLogin(t *testing.T, s *Server) (string, *bufio.Reader, net.Conn) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		if c, aerr := ln.Accept(); aerr == nil {
			frontend.Serve(s.ctx, s.deps.Load(), s.fcfg.Load(), frontend.Listener{Proto: "imap", Name: "imap"}, c)
		}
	}()
	cl, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	noError(t, cl.SetDeadline(time.Now().Add(15*time.Second)))
	r := bufio.NewReader(cl)
	mustReadLine(t, r)
	mustWriteString(t, cl, "a LOGIN alice@example.com x\r\n")
	l, _ := r.ReadString('\n')
	return l, r, cl
}

// With a cluster block the assignment table routes. Without a lease a login gets the
// temp failure, though a backend is reachable, and starts no first contact; a first
// contact assigns the user to a reachable backend; an admin assign to another backend is
// refused and leaves the user's session and parked connection alone; a move to another
// backend closes the user's open session and parked connections.
func TestClusterRoutesLoginsFromTheTable(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	edit, tlsLines := clusterTLS(t)
	s := clusterServer(t, authPath, aliceUserdb(t), tlsLines, edit)
	s.setReach("b1", true)
	if l, _, _ := imapLogin(t, s); l != "a NO [UNAVAILABLE] Account is temporarily unavailable.\r\n" {
		t.Fatalf("login without a lease: %q", l)
	}
	if n := firstContacts(t, s); n != 0 {
		t.Fatalf("a login without a lease started %v first contacts", n)
	}
	if why := strings.Join(s.Ready(t.Context()), "\n"); !strings.Contains(why, "lease: ") {
		t.Fatalf("ready without a lease: %q", why)
	}
	deadline := time.Now().Add(15 * time.Second)
	for ok, _ := s.cluster.LeaseValid(); !ok; ok, _ = s.cluster.LeaseValid() {
		if time.Now().After(deadline) {
			t.Fatal("no lease")
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, c := range s.readyChecks(t.Context()) {
		if c.name == "lease" && len(c.why) > 0 {
			t.Fatalf("lease check fails with a valid lease: %v", c.why)
		}
	}
	waitTable(t, s, "b1", "b2")
	poolBackends(t, s, "b1", "b2")
	probeUp(t, s, "b1", "b2")
	l, r, cl := imapLogin(t, s)
	if l != "a OK [CAPABILITY IMAP4rev1 SASL-IR ID] done\r\n" {
		t.Fatalf("login: %q", l)
	}
	if u, ok, _ := s.cluster.User(t.Context(), "alice@example.com"); !ok || u.Backend != "b1" || u.Epoch != 1 {
		t.Fatalf("table: %+v %v", u, ok)
	}
	if s.routeCount() != 1 {
		t.Fatalf("routes %d", s.routeCount())
	}
	bc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bc.Close() })
	br := bufio.NewReader(bc)
	mustReadLine(t, br)
	pc := s.pool.Reserve("parked", "alice@example.com", "", "b1", 1)
	pc.Attach("a OK Logged in", cache.Source{}, bc, br)
	if !s.pool.Park(pc, false) || s.pool.Len() != 1 {
		t.Fatalf("could not park a connection for alice on b1 at epoch 1: %d parked", s.pool.Len())
	}
	var se *admin.StatusError
	if _, err := s.cluster.Assign(t.Context(), "alice@example.com", "b2"); !errors.As(err, &se) || se.Code != http.StatusBadRequest || !strings.Contains(err.Error(), "use user move") {
		t.Fatalf("assign alice to b2: %v", err)
	}
	if u, ok, _ := s.cluster.User(t.Context(), "alice@example.com"); !ok || u.Backend != "b1" || u.Epoch != 1 {
		t.Fatalf("table after the refused assign: %+v %v", u, ok)
	}
	if n := s.pool.Len(); n != 1 {
		t.Errorf("%d connections parked for alice after a refused assign, want 1", n)
	}
	noError(t, cl.SetReadDeadline(time.Now().Add(time.Second)))
	mustWriteString(t, cl, "n NOOP\r\n")
	if l, err := r.ReadString('\n'); err != nil || l != "n OK done\r\n" {
		t.Errorf("the session on b1 after a refused assign: %q %v", l, err)
	}
	if _, err := s.cluster.MoveUser(t.Context(), "alice@example.com", "b2"); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if u, _, _ := s.cluster.User(t.Context(), "alice@example.com"); u.Backend == "b2" {
			break
		}
	}
	if n := s.pool.Len(); n != 0 {
		t.Errorf("%d connections still parked for alice after she moved to b2", n)
	}
	noError(t, cl.SetReadDeadline(time.Now().Add(3*time.Second)))
	if l, err := r.ReadString('\n'); !errors.Is(err, io.EOF) {
		t.Errorf("the session on b1 stayed open after alice moved to b2: %q %v", l, err)
	}
}

// firstContacts sums dovproxy_assignment_requests_total.
func firstContacts(t *testing.T, s *Server) float64 {
	t.Helper()
	mfs, err := s.metrics.Reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var n float64
	for _, mf := range mfs {
		if mf.GetName() == "dovproxy_assignment_requests_total" {
			for _, m := range mf.GetMetric() {
				n += m.GetCounter().GetValue()
			}
		}
	}
	return n
}

func TestReloadCannotAddTheClusterBlock(t *testing.T) {
	e := newTestServer(t)
	data, _ := os.ReadFile(e.s.ConfigPath)
	doc := strings.Replace(string(data), "routing:\n  file: "+e.routes+"\n",
		"cluster:\n  id: p1\n  raft:\n    data_dir: "+t.TempDir()+"\n    store: dir\n    peers:\n      - id: p1\n        address: 192.0.2.21:7000\n", 1)
	mustWriteFile(t, e.s.ConfigPath, []byte(doc), 0o600)
	if err := e.s.Reload("test"); err == nil || !strings.Contains(err.Error(), "takes a restart") {
		t.Fatalf("reload that adds a cluster block: %v", err)
	}
	if e.s.cluster != nil {
		t.Fatal("the reload started a cluster")
	}
}

// /healthz, /readyz and /metrics never need the token; the API does.
func TestAdminTokenGuardsOnlyTheAPI(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	tok := filepath.Join(t.TempDir(), "token")
	mustWriteFile(t, tok, []byte("tok\n"), 0o600)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(porttest.Free(t)))
	s := clusterServer(t, authPath, aliceUserdb(t), "admin:\n  listen: "+addr+"\n  token_file: "+tok+"\n")
	s.heartbeat.Store(time.Now().UnixNano())
	if err := s.startAdmin(addr); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.adminSrv.Close() })
	get := func(path, auth string) int {
		req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://"+addr+path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	for _, p := range []string{"/healthz", "/readyz", "/metrics"} {
		if code := get(p, ""); code == http.StatusUnauthorized || code == http.StatusNotFound {
			t.Errorf("%s without a token: %d", p, code)
		}
	}
	if code := get("/api/v1/status", ""); code != http.StatusUnauthorized {
		t.Errorf("API without a token: %d", code)
	}
	if code := get("/api/v1/status", "Bearer tok"); code != http.StatusOK {
		t.Errorf("API with the token: %d", code)
	}
}

// user import from the userdb lists the users of dovecot.auth.userdb_socket.
func TestUserImportFromTheAuthUserdb(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	udb := userdbtest.NewServer(t, map[string]userdb.Reply{"alice@example.com": {User: "alice@example.com"}, "Bob@example.com": {User: "Bob@example.com"}})
	tok := filepath.Join(t.TempDir(), "token")
	mustWriteFile(t, tok, []byte("tok\n"), 0o600)
	s := clusterServer(t, authPath, udb.Path, "admin:\n  token_file: "+tok+"\n")
	srv := httptest.NewServer(s.adminAPI())
	defer srv.Close()
	var res admin.ImportResult
	deadline := time.Now().Add(15 * time.Second)
	for {
		req, _ := http.NewRequestWithContext(t.Context(), "POST", srv.URL+"/api/v1/import", strings.NewReader(`{"backend":"b2","userdb":true}`))
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			if err = json.Unmarshal(body, &res); err != nil {
				t.Fatalf("import: %s: %v", body, err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("import: %s %s", resp.Status, body)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if res.Assigned != 2 {
		t.Fatalf("import %+v", res)
	}
	for _, u := range []string{"alice@example.com", "bob@example.com"} {
		if got, ok, _ := s.cluster.User(t.Context(), u); !ok || got.Backend != "b2" {
			t.Errorf("%s: %+v %v", u, got, ok)
		}
	}
	if r := udb.Requests(); len(r) == 0 || !strings.HasSuffix(r[len(r)-1], "\tuser=*") {
		t.Fatalf("requests %q", r)
	}
}
