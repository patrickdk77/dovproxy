package server

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/cache"
)

// parkedConn parks a connection for alice on b1 under the current epoch, against a
// backend that answers IDLE.
func parkedConn(t *testing.T, s *Server) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		t.Cleanup(func() { _ = c.Close() })
		r := bufio.NewReader(c)
		for {
			l, rerr := r.ReadString('\n')
			if rerr != nil {
				return
			}
			if tag, rest, _ := strings.Cut(l, " "); strings.HasPrefix(rest, "IDLE") {
				if _, werr := io.WriteString(c, "+ idling\r\n"); werr != nil {
					return
				}
				_ = tag
			}
		}
	}()
	nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nc.Close() })
	b, epoch, err := s.router.RouteEpoch("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	c := s.pool.Reserve("x", "alice@example.com", "", b.ID, epoch)
	c.Attach("OK Logged in", cache.Source{}, nc, bufio.NewReader(nc))
	if !s.pool.Park(c, false) {
		t.Fatal("park failed")
	}
}

func TestServerKillsParkedConnections(t *testing.T) {
	e := newTestServer(t)
	parkedConn(t, e.s)
	e.s.setReach("b1", true)
	if e.s.pool.Len() != 1 {
		t.Fatal("a reachable backend flushed the cache")
	}
	e.s.setReach("b1", false)
	if e.s.pool.Len() != 0 || e.s.stats.Snapshot().Kills[cache.KillBackend] != 1 {
		t.Fatal("a backend that left the up state kept its parked connections")
	}
	parkedConn(t, e.s)
	if err := e.s.reloadRoutes([]byte("alice@example.com: b1\nbob@example.com: b1\n")); err != nil {
		t.Fatal(err)
	}
	if e.s.pool.Len() != 0 || e.s.stats.Snapshot().Kills[cache.KillEpoch] != 1 {
		t.Fatal("a routing change kept parked connections of the old epoch")
	}
	parkedConn(t, e.s)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if e.s.pool.Len() != 0 || e.s.stats.Snapshot().Kills[cache.KillEpoch] != 2 {
		t.Fatal("a full reload kept parked connections of the old epoch")
	}
	parkedConn(t, e.s)
	e.s.Close()
	if e.s.pool.Len() != 0 || e.s.stats.Snapshot().Kills[cache.KillDrain] != 1 {
		t.Fatal("Close kept parked connections")
	}
}

// A routing load flushes the connections of older epochs and
// leaves one a session dialed at the new generation before the flush ran.
func TestRoutingLoadSparesNewGeneration(t *testing.T) {
	e := newTestServer(t)
	parkedConn(t, e.s)
	b, epoch, err := e.s.router.RouteEpoch("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	nc, sc := net.Pipe()
	t.Cleanup(func() { _ = nc.Close(); _ = sc.Close() })
	go func() {
		r := bufio.NewReader(sc)
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasSuffix(l, " IDLE\r\n") {
				if _, err := io.WriteString(sc, "+ idling\r\n"); err != nil {
					return
				}
			}
		}
	}()
	c := e.s.pool.Reserve("y", "alice@example.com", "", b.ID, epoch+1)
	c.Attach("OK Logged in", cache.Source{}, nc, bufio.NewReader(nc))
	if err := e.s.reloadRoutes([]byte("alice@example.com: b1\nbob@example.com: b1\n")); err != nil {
		t.Fatal(err)
	}
	if e.s.pool.Len() != 0 || e.s.stats.Snapshot().Kills[cache.KillEpoch] != 1 {
		t.Fatal("the routing load kept the parked connection of the old epoch")
	}
	if !e.s.pool.Park(c, false) {
		t.Fatal("the routing load flushed a connection of its own generation")
	}
}

// Drain closes the session cache first, before it stops accepting.
func TestDrainClosesSessionCache(t *testing.T) {
	e := newTestServer(t)
	e.s.mu.Lock()
	e.s.cfg.Drain.Delay, e.s.cfg.Drain.Grace = 2*time.Second, 0
	e.s.mu.Unlock()
	parkedConn(t, e.s)
	done := make(chan struct{})
	go func() {
		e.s.Drain()
		close(done)
	}()
	deadline := time.Now().Add(time.Second)
	for e.s.pool.Len() != 0 || e.s.stats.Snapshot().Kills[cache.KillDrain] != 1 {
		if time.Now().After(deadline) {
			t.Fatal("drain kept parked connections through its delay")
		}
		time.Sleep(10 * time.Millisecond)
	}
	<-done
}
