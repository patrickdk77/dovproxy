package server

import (
	"bufio"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/cache"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// parkOn parks one connection to the fake backend at port for user on backend.
func parkOn(t *testing.T, s *Server, port int, user, backend string) {
	t.Helper()
	bc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bc.Close() })
	br := bufio.NewReader(bc)
	mustReadLine(t, br)
	pc := s.pool.Reserve("p-"+user+backend, user, "", backend, 1)
	pc.Attach("a OK Logged in", cache.Source{}, bc, br)
	if !s.pool.Park(pc, false) {
		t.Fatalf("could not park a connection for %s on %s", user, backend)
	}
}

func waitLease(t *testing.T, s *Server) {
	t.Helper()
	waitTable(t, s, "b1", "b2")
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if ok, _ := s.cluster.LeaseValid(); ok {
			return
		}
		if time.Now().After(end) {
			t.Fatal("no lease")
		}
	}
}

func TestFlushSignalsCloseParkedConnections(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	s := clusterServer(t, authPath, "/run/dovecot-auth/auth-userdb", "")
	waitLease(t, s)
	for u, b := range map[string]string{"alice@example.com": "b1", "bob@example.com": "b2"} {
		if _, err := s.cluster.Assign(t.Context(), u, b); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ signal, kill string }{
		{"storage", cache.KillStorage}, {"restart", cache.KillRestart}, {"flush", cache.KillFlush}, {"backend", cache.KillBackend},
	} {
		parkOn(t, s, port, "alice@example.com", "b1")
		parkOn(t, s, port, "bob@example.com", "b2")
		before := s.stats.Snapshot().Kills[tc.kill]
		s.onFlush("b1", tc.signal)
		if s.pool.Len() != 1 {
			t.Fatalf("%s: %d parked, want only b2's", tc.signal, s.pool.Len())
		}
		if got := s.stats.Snapshot().Kills[tc.kill]; got != before+1 {
			t.Fatalf("%s: %d kills with reason %s, want %d", tc.signal, got, tc.kill, before+1)
		}
		s.pool.FlushAll(cache.KillDrain)
	}
	parkOn(t, s, port, "alice@example.com", "b1")
	parkOn(t, s, port, "bob@example.com", "b2")
	putAuth(s, "alice@example.com", "bob@example.com")
	s.onKick("alice@example.com")
	if s.pool.Len() != 1 || s.stats.Snapshot().Kills[cache.KillKick] != 1 {
		t.Fatalf("kick: %d parked, %d kicks", s.pool.Len(), s.stats.Snapshot().Kills[cache.KillKick])
	}
	if n, d := s.authCache.Len(), testutil.ToFloat64(s.metrics.AuthCacheDrops.WithLabelValues("kick")); n != 1 || d != 1 {
		t.Fatalf("kick: %d auth cache entries left, %v counted as kick drops; want bob's left and alice's dropped", n, d)
	}
}

// putAuth gives each user one auth cache entry.
func putAuth(s *Server, users ...string) {
	s.authCache.SetTTL(time.Minute)
	for i, u := range users {
		s.authCache.Put([32]byte{byte(i + 1)}, u, authclient.Reply{})
	}
}

func TestReadinessFollowsTheMajorityUpSet(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	s := clusterServer(t, authPath, "/run/dovecot-auth/auth-userdb", "")
	waitLease(t, s)
	s.setReach("b2", true)
	if why := s.backendsReady(); why != nil {
		t.Fatalf("before the leader answered, one reachable backend is enough: %v", why)
	}
	s.cluster.ReportProbes(t.Context(), map[string]bool{"b1": true, "b2": false})
	if why := strings.Join(s.backendsReady(), ""); !strings.Contains(why, "reaches none of the backends a majority of proxies report up: b1") {
		t.Fatalf("readiness %q", why)
	}
	s.setReach("b1", true)
	if why := s.backendsReady(); why != nil {
		t.Fatalf("readiness with b1 reachable: %v", why)
	}
	s.cluster.ReportProbes(t.Context(), map[string]bool{"b1": false, "b2": false})
	if why := strings.Join(s.backendsReady(), ""); why != "no backend is up for a majority of proxies" {
		t.Fatalf("readiness %q", why)
	}
}
