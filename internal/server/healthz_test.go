package server

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/porttest"
)

func startedServer(t *testing.T, hold string) (*Server, string) {
	t.Helper()
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_HOLD", hold)
	dir := t.TempDir()
	conf, routes := filepath.Join(dir, "dovecot.conf"), filepath.Join(dir, "routes.yaml")
	mustWriteFile(t, conf, []byte("# lab\n"), 0o600)
	mustWriteFile(t, routes, []byte("alice@example.com: b1\n"), 0o600)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(porttest.Free(t)))
	yaml := filepath.Join(dir, "dovproxy.yaml")
	mustWriteFile(t, yaml, fmt.Appendf(nil, "dovecot:\n  config: %s\n  doveconf: %s\nbackend:\n  static:\n    - id: b1\n      address: 192.0.2.11\n  master:\n    user: dovproxy\n    password_file: %s\nrouting:\n  file: %s\nadmin:\n  listen: %s\n",
		conf, os.Args[0], filepath.Join(dir, "master"), routes, addr), 0o600)
	s := &Server{ConfigPath: yaml, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return s, "http://" + addr + "/healthz"
}

func healthz(t *testing.T, url string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(body)
}

// A first load that takes longer than the stall limit is not a stalled event loop
// once Start returns.
func TestHealthzRightAfterASlowStart(t *testing.T) {
	hold := filepath.Join(t.TempDir(), "hold")
	s, url := startedServer(t, hold)
	started := make(chan error, 1)
	go func() { started <- s.Start(t.Context()) }()
	eventually(t, "the first load to reach its held doveconf run", func() bool { return exists(hold + ".started") })
	time.Sleep(11 * time.Second)
	mustWriteFile(t, hold, nil, 0o600)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if code, body := healthz(t, url); code != http.StatusOK || body != "ok\n" {
		t.Fatalf("/healthz right after a slow start: %d %q", code, body)
	}
}

// The heartbeat stops while s.mu or s.smu stays locked, and goes on once it is free.
func TestHeartbeatStopsOnAStuckLock(t *testing.T) {
	s, url := startedServer(t, "")
	if err := s.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	for _, c := range []struct {
		name string
		mu   *sync.Mutex
	}{{"s.mu", &s.mu}, {"s.smu", &s.smu}} {
		c.mu.Lock()
		time.Sleep(100 * time.Millisecond)
		before := s.heartbeat.Load()
		time.Sleep(2500 * time.Millisecond)
		after := s.heartbeat.Load()
		c.mu.Unlock()
		if after != before {
			t.Errorf("the heartbeat went on while %s was locked", c.name)
		}
		eventually(t, "the heartbeat after "+c.name+" is free", func() bool { return s.heartbeat.Load() != after })
	}
	if code, body := healthz(t, url); code != http.StatusOK {
		t.Fatalf("/healthz: %d %q", code, body)
	}
}
