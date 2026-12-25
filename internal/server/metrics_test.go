package server

import (
	"bufio"
	"context"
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

	"dovproxy/internal/authclient"
	"dovproxy/internal/config"
	"dovproxy/internal/frontend"
	"dovproxy/internal/metrics"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// gathered is the value of the series name with labels in reg, and whether it exists.
func gathered(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) (float64, bool) {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
	next:
		for _, m := range mf.GetMetric() {
			got := map[string]string{}
			for _, lp := range m.GetLabel() {
				got[lp.GetName()] = lp.GetValue()
			}
			for k, v := range labels {
				if got[k] != v {
					continue next
				}
			}
			switch {
			case m.Gauge != nil:
				return m.Gauge.GetValue(), true
			case m.Counter != nil:
				return m.Counter.GetValue(), true
			}
			return 0, true
		}
	}
	return 0, false
}

// meteredServer is a loaded server with backend b1 on 127.0.0.1 at the port of a fake
// backend that answers IDLE with "+ idling" and every other command with OK, and a
// client listener on 127.0.0.3 at that port. extra is appended to dovproxy.yaml.
func meteredServer(t *testing.T, extra ...string) (*Server, string) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	dir := t.TempDir()
	conf, routes, master, yaml := filepath.Join(dir, "dovecot.conf"), filepath.Join(dir, "routes.yaml"), filepath.Join(dir, "master"), filepath.Join(dir, "dovproxy.yaml")
	mustWriteFile(t, conf, []byte("# lab\n"), 0o600)
	mustWriteFile(t, routes, []byte("alice@example.com: b1\n"), 0o600)
	mustWriteFile(t, master, []byte("secret\n"), 0o600)
	mustWriteFile(t, yaml, []byte(fmt.Sprintf("dovecot:\n  config: %s\n  doveconf: %s\n  auth:\n    client_socket: %s\n    userdb_socket: %[4]s\n    master_socket: %[4]s\nbackend:\n  static:\n    - id: b1\n      address: 127.0.0.1\n  master:\n    user: dovproxy\n    password_file: %s\nrouting:\n  file: %s\ndrain:\n  delay: 0s\n  grace: 0s\nadmin:\n  listen: 127.0.0.1:0\n%s",
		conf, os.Args[0], authPath, aliceUserdb(t), master, routes, strings.Join(extra, ""))), 0o600)
	s := &Server{ConfigPath: yaml, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	t.Cleanup(s.cancel)
	s.bound, s.sessions, s.reach = map[lnKey]*boundListener{}, map[*frontend.Session]struct{}{}, map[string]reachState{}
	cfg, err := config.Load(yaml)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.apply(cfg, fileFP(yaml), true, nil, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.mu.Lock()
		for _, bl := range s.bound {
			_ = bl.ln.Close()
		}
		s.mu.Unlock()
	})
	return s, strconv.Itoa(port)
}

func TestMetricsConfigLoads(t *testing.T) {
	e := newTestServer(t)
	m := e.s.metrics
	if v := testutil.ToFloat64(m.ConfigLoads.WithLabelValues("ok")); v != 1 {
		t.Errorf("config loads{ok} %v after the first load, want 1", v)
	}
	if v := testutil.ToFloat64(m.DoveconfRuns); v < 1 {
		t.Errorf("doveconf runs %v, want at least 1", v)
	}
	if n := metrics.SampleCount(m.ConfigLoadSeconds); n != 1 {
		t.Errorf("load time observations %d, want 1", n)
	}
	mustWriteFile(t, e.conf, []byte("fail\n"), 0o600)
	e.s.checkWatched()
	if v := testutil.ToFloat64(m.ConfigLoads.WithLabelValues("failed")); v != 1 {
		t.Errorf("config loads{failed} %v after a failed load, want 1", v)
	}
	mustWriteFile(t, e.s.ConfigPath, []byte("backend: [\n"), 0o600)
	if err := e.s.Reload("test"); err == nil {
		t.Error("a dovproxy.yaml that does not parse reloaded")
	}
	if v := testutil.ToFloat64(m.ConfigLoads.WithLabelValues("failed")); v != 2 {
		t.Errorf("config loads{failed} %v after a dovproxy.yaml that does not parse, want 2", v)
	}
}

func TestMetricsListenerBinds(t *testing.T) {
	s, _ := meteredServer(t)
	if v := testutil.ToFloat64(s.metrics.ListenerBinds.WithLabelValues("ok")); v != 1 {
		t.Errorf("listener binds{ok} %v, want 1", v)
	}
	busy, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.3:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(busy.Addr().(*net.TCPAddr).Port))
	e2 := newTestServer(t)
	if v := testutil.ToFloat64(e2.s.metrics.ListenerBinds.WithLabelValues("failed")); v != 1 {
		t.Errorf("listener binds{failed} %v with the port taken, want 1", v)
	}
}

func TestMetricsReachability(t *testing.T) {
	e := newTestServer(t)
	m := e.s.metrics
	e.s.setReach("b1", true)
	if v := testutil.ToFloat64(m.BackendReachable.WithLabelValues("b1")); v != 1 {
		t.Errorf("reachable %v, want 1", v)
	}
	e.s.setReach("b1", false)
	if v := testutil.ToFloat64(m.BackendReachable.WithLabelValues("b1")); v != 0 {
		t.Errorf("reachable %v, want 0", v)
	}
	cfg := *e.s.cfg
	cfg.Backend.Static = []config.StaticBackend{{ID: "b2", Address: "192.0.2.12"}}
	if err := e.s.apply(&cfg, fileFP(e.s.ConfigPath), false, []byte("alice@example.com: b2\n"), "routes"); err != nil {
		t.Fatal(err)
	}
	if _, ok := gathered(t, m.Reg, "dovproxy_backend_reachable", map[string]string{"backend": "b1"}); ok {
		t.Error("a backend no longer configured kept its reachability series")
	}
}

func TestMetricsBackendProbe(t *testing.T) {
	s, _ := meteredServer(t)
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	s.probeBackends(cfg)
	m := s.metrics
	if v := testutil.ToFloat64(m.BackendProbes.WithLabelValues("b1", "ok")); v != 1 {
		t.Errorf("probes{ok} %v, want 1", v)
	}
	if n := metrics.SampleCount(m.BackendProbeSeconds.WithLabelValues("b1")); n != 1 {
		t.Errorf("probe time observations %d, want 1", n)
	}
	s.setReach("b1", false)
	c2 := *cfg
	c2.Backend.Static = []config.StaticBackend{{ID: "b1", Address: "127.0.0.2"}}
	s.probeBackends(&c2)
	if v := testutil.ToFloat64(m.BackendProbes.WithLabelValues("b1", "failed")); v != 1 {
		t.Errorf("probes{failed} %v, want 1", v)
	}
}

func TestMetricsReadiness(t *testing.T) {
	e := newTestServer(t)
	reg := e.s.metrics.Reg
	e.s.setReach("b1", true)
	if v, _ := gathered(t, reg, "dovproxy_ready", map[string]string{"check": "backends"}); v != 1 {
		t.Errorf("ready{backends} %v with b1 reachable, want 1", v)
	}
	if v, _ := gathered(t, reg, "dovproxy_ready", map[string]string{"check": "draining"}); v != 1 {
		t.Errorf("ready{draining} %v before a drain, want 1", v)
	}
	e.s.setReach("b1", false)
	e.s.draining.Store(true)
	if v, ok := gathered(t, reg, "dovproxy_ready", map[string]string{"check": "backends"}); v != 0 || !ok {
		t.Errorf("ready{backends} %v %v with no backend reachable, want 0", v, ok)
	}
	if v, ok := gathered(t, reg, "dovproxy_ready", map[string]string{"check": "draining"}); v != 0 || !ok {
		t.Errorf("ready{draining} %v %v while draining, want 0", v, ok)
	}
	if v, ok := gathered(t, reg, "dovproxy_ready", map[string]string{"check": "auth"}); v != 0 || !ok {
		t.Errorf("ready{auth} %v %v with no auth socket, want 0", v, ok)
	}
}

func TestMetricsAuthCacheEntries(t *testing.T) {
	e := newTestServer(t)
	e.s.authCache.SetTTL(time.Minute)
	e.s.authCache.Put(e.s.authCache.Key("PLAIN", nil, []string{"x"}), "alice@example.com", authclient.Reply{Kind: "OK"})
	if v, _ := gathered(t, e.s.metrics.Reg, "dovproxy_auth_cache_entries", nil); v != 1 {
		t.Errorf("auth cache entries %v, want 1", v)
	}
}

// During the grace period the gauge holds the logged-in sessions still open, a
// session that has not logged in left out, and it follows them down.
func TestMetricsDrainOpenSessions(t *testing.T) {
	s, port := meteredServer(t)
	s.mu.Lock()
	cfg := *s.cfg
	cfg.Drain.Grace = 20 * time.Second
	s.cfg = &cfg
	s.mu.Unlock()
	dial := func() (net.Conn, *bufio.Reader) {
		cl, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", "127.0.0.3:"+port)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cl.Close() })
		noError(t, cl.SetDeadline(time.Now().Add(20*time.Second)))
		r := bufio.NewReader(cl)
		mustReadLine(t, r)
		return cl, r
	}
	in, r := dial()
	mustWriteString(t, in, "a LOGIN alice@example.com x\r\n")
	if l, err := r.ReadString('\n'); l != "a OK [CAPABILITY IMAP4rev1 SASL-IR ID] done\r\n" {
		t.Fatalf("login: %q %v", l, err)
	}
	pre, _ := dial()
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}
	waitFor("both sessions", func() bool { return s.SessionCount() == 2 })
	if v := testutil.ToFloat64(s.metrics.DrainOpen); v != 0 {
		t.Errorf("drain open sessions %v before a drain, want 0", v)
	}
	done := make(chan struct{})
	go func() {
		s.Drain()
		close(done)
	}()
	waitFor("the gauge to show the logged-in session", func() bool { return testutil.ToFloat64(s.metrics.DrainOpen) == 1 })
	noError(t, in.Close())
	waitFor("the gauge to drop when the session ends", func() bool { return testutil.ToFloat64(s.metrics.DrainOpen) == 0 })
	select {
	case <-done:
		t.Fatal("the drain ended with a session open")
	default:
	}
	noError(t, pre.Close())
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the drain did not end once the sessions were gone")
	}
}

// A cache-source login held for its first command counts in the
// gauge, and once the drain's BYE has closed it after the grace period the gauge is 0.
func TestMetricsDrainHeldSession(t *testing.T) {
	s, port := meteredServer(t, "cache:\n  sources:\n    - 127.0.0.0/8\n")
	s.mu.Lock()
	cfg := *s.cfg
	cfg.Drain.Grace = 2 * time.Second
	s.cfg = &cfg
	s.mu.Unlock()
	login := func() (net.Conn, *bufio.Reader) {
		cl, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", "127.0.0.3:"+port)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cl.Close() })
		noError(t, cl.SetDeadline(time.Now().Add(20*time.Second)))
		r := bufio.NewReader(cl)
		mustReadLine(t, r)
		mustWriteString(t, cl, "a LOGIN alice@example.com x\r\n")
		if l, err := r.ReadString('\n'); l != "a OK [CAPABILITY IMAP4rev1 SASL-IR ID] done\r\n" {
			t.Fatalf("login: %q %v", l, err)
		}
		return cl, r
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}
	first, r := login()
	mustWriteString(t, first, "b LOGOUT\r\n")
	mustReadLine(t, r)
	mustReadLine(t, r)
	waitFor("the parked connection", func() bool { return s.pool.Len() == 1 })
	waitFor("the first session to end", func() bool { return s.SessionCount() == 0 })
	login()
	if v := testutil.ToFloat64(s.metrics.Checkouts.WithLabelValues("b1", "none")); v != 1 {
		t.Fatalf("checkouts{none} %v, want only the first login's, so the second is held", v)
	}
	done := make(chan struct{})
	go func() {
		s.Drain()
		close(done)
	}()
	waitFor("the gauge to show the held session", func() bool { return testutil.ToFloat64(s.metrics.DrainOpen) == 1 })
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the drain did not end")
	}
	if n := s.SessionCount(); n != 0 {
		t.Fatalf("%d sessions left after the drain", n)
	}
	if v := testutil.ToFloat64(s.metrics.DrainOpen); v != 0 {
		t.Errorf("drain open sessions %v after the drain's BYE closed the held session, want 0", v)
	}
}

// The endpoint serves the registry, every name with the dovproxy_ prefix.
func TestMetricsEndpoint(t *testing.T) {
	s, _ := meteredServer(t)
	if err := s.startAdmin("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.adminSrv.Close() })
	rec := httptest.NewRecorder()
	s.adminSrv.Handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	p := expfmt.NewTextParser(model.UTF8Validation)
	mfs, err := p.TextToMetricFamilies(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	for name := range mfs {
		if !strings.HasPrefix(name, "dovproxy_") {
			t.Errorf("metric without the dovproxy_ prefix: %s", name)
		}
	}
	for _, name := range []string{"dovproxy_build_info", "dovproxy_process_start_time_seconds"} {
		if mfs[name] == nil {
			t.Errorf("/metrics lacks %s", name)
		}
	}
	value := func(name, label, want string) float64 {
		for _, m := range mfs[name].GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == label && lp.GetValue() == want {
					return m.GetCounter().GetValue() + m.GetGauge().GetValue()
				}
			}
		}
		return -1
	}
	if v := value("dovproxy_config_loads_total", "result", "ok"); v != 1 {
		t.Errorf("config loads{ok} %v on /metrics, want 1", v)
	}
	if v := value("dovproxy_ready", "check", "listeners"); v != 1 {
		t.Errorf("ready{listeners} %v on /metrics, want 1", v)
	}
}
