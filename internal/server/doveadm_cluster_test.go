package server

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"dovproxy/internal/cluster"
	"dovproxy/internal/config"
	"dovproxy/internal/doveadm"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/porttest"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
	"dovproxy/internal/userdb/userdbtest"
)

// takeFirstContacts puts b1 and b2 in one pool and marks b1 up, so first contact picks
// b1.
func takeFirstContacts(t *testing.T, s *Server) {
	t.Helper()
	poolBackends(t, s, "b1", "b2")
	probeUp(t, s, "b1")
}

// With a cluster block a doveadm command routes as a login does: no lease is the temp
// failure, an unassigned user gets first contact, and the fan-out adds the assignment
// table's users to the userdb iterate.
func TestDoveadmRoutesThroughTheCluster(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	t.Setenv(fakeEnv+"_DOVEADM", strconv.Itoa(porttest.Free(t)))
	t.Setenv(fakeEnv+"_DOVEADMPASS", "pass")
	edit, tlsLines := clusterTLS(t)
	s := clusterServer(t, authPath, "/run/dovecot-auth/auth-userdb", tlsLines+"doveadm:\n  proxy: true\n", edit)
	cfg := s.doveadm.Config()
	if cfg == nil {
		t.Fatal("no doveadm config")
	}
	if _, err := cfg.Router.Route("bob@example.com"); !errors.Is(err, cluster.ErrNoLease) {
		t.Fatalf("route without a lease: %v", err)
	}
	s.setReach("b1", true)
	waitLease(t, s)
	takeFirstContacts(t, s)
	b, err := cfg.Router.Route("bob@example.com")
	if err != nil || b.ID != "b1" {
		t.Fatalf("route: %+v %v", b, err)
	}
	if u, ok, _ := s.cluster.User(t.Context(), "bob@example.com"); !ok || u.Backend != "b1" {
		t.Fatalf("first contact left no assignment: %+v %v", u, ok)
	}
	if got := cfg.Known(); !slices.Equal(got, []string{"bob@example.com"}) {
		t.Errorf("fan-out users from the table: %q", got)
	}
}

// A doveadm command for a user the auth-userdb does not know answers NOUSER and gives
// the user no assignment; a known user gets first contact.
func TestDoveadmUnknownUserGetsNoAssignment(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	t.Setenv(fakeEnv+"_DOVEADM", strconv.Itoa(porttest.Free(t)))
	t.Setenv(fakeEnv+"_DOVEADMPASS", "pass")
	udb := userdbtest.NewServer(t, map[string]userdb.Reply{"bob@example.com": {User: "bob@example.com"}})
	edit, tlsLines := clusterTLS(t)
	s := clusterServer(t, authPath, udb.Path, tlsLines+"doveadm:\n  proxy: true\n", edit)
	s.setReach("b1", true)
	waitLease(t, s)
	takeFirstContacts(t, s)
	run := func(user string) doveadm.Result {
		var out []doveadm.Result
		err := s.doveadm.Client().Command(t.Context(), doveadm.Request{User: user, Args: []string{"mailbox", "list"}}, func(r doveadm.Result) { out = append(out, r) })
		if err != nil || len(out) != 1 {
			t.Fatalf("%s: %+v %v", user, out, err)
		}
		return out[0]
	}
	if r := run("tpyo@example.com"); r.Status != "-NOUSER" || r.Backend != "" {
		t.Errorf("unknown user: %+v", r)
	}
	if u, ok, _ := s.cluster.User(t.Context(), "tpyo@example.com"); ok {
		t.Errorf("the unknown user got an assignment: %+v", u)
	}
	run("bob@example.com")
	if u, ok, _ := s.cluster.User(t.Context(), "bob@example.com"); !ok || u.Backend != "b1" {
		t.Errorf("a known user got no first contact: %+v %v", u, ok)
	}
	if got := s.doveadm.Config().Known(); !slices.Equal(got, []string{"bob@example.com"}) {
		t.Errorf("fan-out users from the table: %q", got)
	}
}

// Jobs reach the backends' doveadm servers only over a listener without ssl and
// haproxy, so a load with a job and no such listener fails.
func TestJobsNeedAPlainDoveadmListener(t *testing.T) {
	cfg := config.Defaults()
	cfg.Jobs.Entries = map[string]config.Job{"purge": {Schedule: "0 3 * * *", Command: []string{"purge"}, Users: "*", PerBackend: 4}}
	snap := func(ls ...doveconf.Listener) *doveconf.Snapshot {
		d := &doveconf.Doveadm{HAProxyTimeout: "3 secs"}
		for _, l := range ls {
			d.Listeners = append(d.Listeners, doveconf.DoveadmListener{Listener: l})
		}
		return &doveconf.Snapshot{Doveadm: d}
	}
	for _, ls := range [][]doveconf.Listener{nil, {{Port: 24245, SSL: true}}, {{Port: 24245, HAProxy: true}}} {
		if err := CheckDoveadm(&cfg, snap(ls...)); err == nil || !strings.Contains(err.Error(), "no doveadm inet_listener without ssl and haproxy") {
			t.Errorf("%+v: %v", ls, err)
		}
	}
	if err := CheckDoveadm(&cfg, snap(doveconf.Listener{Port: 24245, SSL: true}, doveconf.Listener{Port: 24246})); err != nil {
		t.Errorf("a plain listener: %v", err)
	}
	cfg.Jobs.Entries = nil
	if err := CheckDoveadm(&cfg, snap()); err != nil {
		t.Errorf("no jobs: %v", err)
	}
}

// With doveadm.proxy off, a load with a job takes an ssl doveadm listener next to a
// plain one, and the jobs reach the backends' doveadm servers on the plain one's port.
func TestJobsTakeThePlainDoveadmListenerNextToAnSSLOne(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	plain := porttest.Free(t)
	t.Setenv(fakeEnv+"_DOVEADM", strconv.Itoa(plain))
	t.Setenv(fakeEnv+"_DOVEADMSSL", strconv.Itoa(porttest.Free(t)))
	t.Setenv(fakeEnv+"_DOVEADMPASS", "pass")
	s := clusterServer(t, authPath, "/run/dovecot-auth/auth-userdb",
		"jobs:\n  purge:\n    schedule: \"0 3 * * *\"\n    command: [purge]\n    users: \"*\"\n")
	dc := s.doveadm.Config()
	if dc == nil || dc.TCPPort != plain {
		t.Fatalf("the jobs' doveadm config %+v, want TCP port %d", dc, plain)
	}
}

// A job alone makes the load read the backends' doveadm secrets but binds no doveadm
// listener.
func TestJobsReadTheDoveadmSecretsWithoutListening(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	t.Setenv(fakeEnv+"_DOVEADM", strconv.Itoa(porttest.Free(t)))
	t.Setenv(fakeEnv+"_DOVEADMPASS", "pass")
	runs := filepath.Join(t.TempDir(), "runs")
	t.Setenv(fakeEnv+"_LOG", runs)
	s := clusterServer(t, authPath, "/run/dovecot-auth/auth-userdb",
		"jobs:\n  purge:\n    schedule: \"0 3 * * *\"\n    command: [purge]\n    users: \"*\"\n")
	if b, _ := os.ReadFile(filepath.Clean(runs)); !strings.Contains(string(b), "-f protocol=doveadm") {
		t.Errorf("no doveadm run with a job: %q", b)
	}
	if s.doveadm.Config() == nil {
		t.Fatal("no doveadm config with a job")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.bound {
		if isDoveadm(k.proto) {
			t.Errorf("a job alone binds the doveadm listener %s", k.addr)
		}
	}
}

// doveadm.proxy and jobs look users up and list them through the auth-userdb socket,
// so a load with either and an empty dovecot.auth.userdb_socket fails.
func TestDoveadmNeedsAUserdbSocket(t *testing.T) {
	snap := &doveconf.Snapshot{Doveadm: &doveconf.Doveadm{HAProxyTimeout: "3 secs",
		Listeners: []doveconf.DoveadmListener{{Listener: doveconf.Listener{Port: 24245}}}}}
	for _, set := range []func(*config.Config){
		func(c *config.Config) { c.Doveadm.Proxy = true },
		func(c *config.Config) {
			c.Jobs.Entries = map[string]config.Job{"purge": {Schedule: "0 3 * * *", Command: []string{"purge"}, Users: "*", PerBackend: 4}}
		},
	} {
		cfg := config.Defaults()
		set(&cfg)
		if err := CheckDoveadm(&cfg, snap); err != nil {
			t.Errorf("with the socket: %v", err)
		}
		cfg.Dovecot.Auth.UserdbSocket = ""
		if err := CheckDoveadm(&cfg, snap); err == nil || !strings.Contains(err.Error(), "dovecot.auth.userdb_socket is empty") {
			t.Errorf("without the socket: %v", err)
		}
	}
}

// With a cluster block alone the load reads the backends' doveadm settings, and the
// leader kicks a user, for user kick and for moves, through the doveadm client when the
// server has no BackendAdmin of its own. The client copies mail for moves between pools
// too.
func TestClusterKicksThroughTheDoveadmClient(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	dport := porttest.Free(t)
	t.Setenv(fakeEnv+"_DOVEADM", strconv.Itoa(dport))
	t.Setenv(fakeEnv+"_DOVEADMPASS", "pass")
	dv := startDoveadmServer(t, dport, "pass")
	s := clusterServerAdmin(t, authPath, "/run/dovecot-auth/auth-userdb", "", slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if s.doveadm.Config() == nil {
		t.Fatal("a cluster block read no doveadm settings")
	}
	if _, ok := s.syncer().(*doveadm.Client); !ok {
		t.Errorf("the syncer is %T, not the doveadm client", s.syncer())
	}
	waitLease(t, s)
	if _, err := s.cluster.Assign(t.Context(), "bob@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	r, err := s.cluster.KickUser(t.Context(), "bob@example.com")
	if err != nil || r.Kicked != 1 || r.Error != "" {
		t.Fatalf("kick: %+v %v", r, err)
	}
	dv.mu.Lock()
	lines := slices.Clone(dv.lines)
	dv.mu.Unlock()
	if !slices.Equal(lines, []string{"\t\twho\t--\tbob@example.com", "\t\tkick\t--\tbob@example.com"}) {
		t.Fatalf("doveadm lines %q", lines)
	}
}

// LMTP routes recipients as logins do: through the cluster, whose lack of a lease is the
// recipient's temp failure, and by RouteWant with the user's fields.
func TestLMTPRoutesThroughTheCluster(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	s := clusterServer(t, authPath, "/run/dovecot-auth/auth-userdb", "")
	r := s.lmtp.deps.Load().Router
	if _, err := r.Route("bob@example.com"); !errors.Is(err, cluster.ErrNoLease) {
		t.Fatalf("route without a lease: %v", err)
	}
	waitLease(t, s)
	if _, err := s.cluster.Assign(t.Context(), "bob@example.com", "b2"); err != nil {
		t.Fatal(err)
	}
	probeUp(t, s, "b2")
	wr, ok := r.(route.WantRouter)
	if !ok {
		t.Fatalf("LMTP's router %T has no RouteWant", r)
	}
	if b, _, err := wr.RouteWant(t.Context(), "bob@example.com", route.Want{}); err != nil || b.ID != "b2" {
		t.Fatalf("route: %+v %v", b, err)
	}
	if b, _, err := wr.RouteWant(t.Context(), "bob@example.com", route.Want{Backend: "b1"}); err == nil {
		t.Fatalf("a pin to b1 routed to %+v", b)
	}
}

// With a cluster block who and kick through the doveadm proxy run on the cluster's
// backends at each call, a backend that backend add put in the table among them.
func TestDoveadmListsTheClusterBackends(t *testing.T) {
	t.Setenv(fakeEnv+"_DOVEADM", strconv.Itoa(porttest.Free(t)))
	t.Setenv(fakeEnv+"_DOVEADMPASS", "pass")
	s := clusterWithB3(t, "")
	cfg := s.doveadm.Config()
	if cfg == nil {
		t.Fatal("no doveadm config")
	}
	want := []route.Backend{{ID: "b1", Address: "127.0.0.1"}, {ID: "b2", Address: "127.0.0.2"}, {ID: "b3", Address: "192.0.2.13"}}
	if got := cfg.Backends(); !slices.Equal(got, want) {
		t.Errorf("doveadm backends %v, want %v", got, want)
	}
}
