package server

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/config"
	"dovproxy/internal/porttest"
)

// fakeBackendPort listens on 127.0.0.1 and runs serve on each connection, then closes
// it. It returns the port and the count of connections accepted.
func fakeBackendPort(t *testing.T, serve func(net.Conn)) (int, *atomic.Int32) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go func() {
				defer func() { _ = c.Close() }()
				if serve != nil {
					serve(c)
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &n
}

func closedPort(t *testing.T) int {
	t.Helper()
	return porttest.Free(t)
}

// probeEnv loads a config whose imap-login listener has port login, and whose service
// health-check has an inet_listener with the settings in health when there are any.
func probeEnv(t *testing.T, login int, health ...string) *testEnv {
	t.Helper()
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(login))
	t.Setenv(fakeEnv+"_HEALTH", "")
	if len(health) > 0 {
		t.Setenv(fakeEnv+"_HEALTH", "    "+strings.Join(health, "\n    ")+"\n")
	}
	return newTestServer(t)
}

// probe runs one probe round of b1 at 127.0.0.1 with a 300 ms timeout and returns its
// reachability and how long the round took.
func (e *testEnv) probe() (bool, time.Duration) {
	e.s.rmu.Lock()
	e.s.reach = map[string]reachState{}
	e.s.rmu.Unlock()
	e.s.mu.Lock()
	cfg := *e.s.cfg
	e.s.mu.Unlock()
	cfg.Backend.Static = []config.StaticBackend{{ID: "b1", Address: "127.0.0.1"}}
	cfg.Backend.Probe.Interval = 300 * time.Millisecond
	start := time.Now()
	e.s.probeBackends(&cfg)
	took := time.Since(start)
	e.s.rmu.Lock()
	defer e.s.rmu.Unlock()
	return e.s.reach["b1"].ok, took
}

// checkProbeLog wants one probe line per load, each with want.
func checkProbeLog(t *testing.T, e *testEnv, want string) {
	t.Helper()
	loads := e.log.count(`msg="configuration loaded"`)
	if n := e.log.count(`msg="backend probe `); n != loads {
		t.Errorf("%d backend probe lines for %d loads", n, loads)
	}
	if n := e.log.count(want); n != loads {
		t.Errorf("%d of %d loads logged %q", n, loads, want)
	}
}

func pong(reply string) func(net.Conn) {
	return func(c net.Conn) {
		if l, _ := bufio.NewReader(c).ReadString('\n'); l == "PING\n" {
			_, _ = io.WriteString(c, reply)
		}
	}
}

// With a health-check listener only its PONG counts. The reachable rows run with a
// closed login port and the others with one that accepts, so each row fails where the
// probe connects to the login port.
func TestHealthCheckProbe(t *testing.T) {
	var serve atomic.Pointer[func(net.Conn)]
	hc, pings := fakeBackendPort(t, func(c net.Conn) {
		if f := serve.Load(); f != nil && *f != nil {
			(*f)(c)
		}
	})
	login, logins := fakeBackendPort(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	health := "port = " + strconv.Itoa(hc)
	closed := probeEnv(t, closedPort(t), health)
	open := probeEnv(t, login, health)
	stall := 1500 * time.Millisecond
	for _, tc := range []struct {
		name  string
		serve func(net.Conn)
		want  bool
	}{
		{"PONG", pong("PONG\n"), true},
		{"PONG with CRLF", pong("PONG\r\n"), true},
		{"no reply", func(c net.Conn) { _, _ = bufio.NewReader(c).ReadString('\n') }, false},
		{"a wrong reply", pong("PANG\n"), false},
		{"a closed connection", nil, false},
		{"a stall past the timeout", func(c net.Conn) {
			if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
				return
			}
			time.Sleep(stall)
			_, _ = io.WriteString(c, "PONG\n")
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := open
			if tc.want {
				e = closed
			}
			serve.Store(&tc.serve)
			pings.Store(0)
			logins.Store(0)
			ok, took := e.probe()
			if ok != tc.want {
				t.Errorf("reachable %v, want %v", ok, tc.want)
			}
			if took >= stall {
				t.Errorf("the probe took %v with a 300 ms timeout", took)
			}
			if pings.Load() != 1 || logins.Load() != 0 {
				t.Errorf("%d connections to the health-check port and %d to the login port, want 1 and 0", pings.Load(), logins.Load())
			}
		})
	}
	checkProbeLog(t, closed, `msg="backend probe sends PING to service health-check" port=`+strconv.Itoa(hc)+"\n")
	checkProbeLog(t, open, `msg="backend probe sends PING to service health-check" port=`+strconv.Itoa(hc)+"\n")
}

// When the probe can't use the health-check listener, the login port's banner counts,
// and the health-check port that would answer PONG gets nothing.
func TestProbeFallsBackToLoginPort(t *testing.T) {
	for _, tc := range []struct {
		name   string
		health []string
		svc    string
		why    string
	}{
		{"no listener", nil, "", "service health-check has no inet_listener"},
		{"haproxy = yes", []string{"haproxy = yes"}, "", "inet_listener health-check of service health-check has haproxy = yes"},
		{"ssl = yes", []string{"ssl = yes"}, "", "inet_listener health-check of service health-check has ssl = yes"},
		{"listen in the listener", []string{"listen = 127.0.0.1"}, "", "service health-check sets listen for inet_listener health-check"},
		{"listen in the service", []string{}, "  listen = 127.0.0.1\n", "service health-check sets listen for inet_listener health-check"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(fakeEnv+"_HEALTHSVC", tc.svc)
			hc, pings := fakeBackendPort(t, pong("PONG\n"))
			login, logins := fakeBackendPort(t, func(c net.Conn) {
				if _, err := io.WriteString(c, "* OK ready\r\n"); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, c)
			})
			var health []string
			if tc.health != nil {
				health = append([]string{"port = " + strconv.Itoa(hc)}, tc.health...)
			}
			e := probeEnv(t, login, health...)
			ok, _ := e.probe()
			if !ok {
				t.Error("the backend counts as unreachable")
			}
			for end := time.Now().Add(time.Second); logins.Load() == 0 && time.Now().Before(end); {
				time.Sleep(10 * time.Millisecond)
			}
			if logins.Load() != 1 || pings.Load() != 0 {
				t.Errorf("%d connections to the login port and %d to the health-check port, want 1 and 0", logins.Load(), pings.Load())
			}
			checkProbeLog(t, e, `msg="backend probe reads the banner on every login port" ports="imap=`+strconv.Itoa(login)+`" reason="`+tc.why+`"`+"\n")
		})
	}
}

// A login port that accepts but sends no banner, or the wrong one, leaves the backend
// unreachable.
func TestProbeNeedsTheBanner(t *testing.T) {
	for _, greet := range []string{"", "+OK POP3 ready\r\n", "* BYE shutting down\r\n"} {
		login, _ := fakeBackendPort(t, func(c net.Conn) {
			if _, err := io.WriteString(c, greet); err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, c)
		})
		e := probeEnv(t, login)
		if ok, _ := e.probe(); ok {
			t.Errorf("the backend counts as reachable with the greeting %q", greet)
		}
	}
}

func TestBannerOfEachProtocol(t *testing.T) {
	for _, tc := range []struct {
		proto, greet string
		ok           bool
	}{
		{"imap", "* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", true},
		{"pop3", "+OK Dovecot ready.\r\n", true},
		{"sieve", "\"IMPLEMENTATION\" \"Dovecot Pigeonhole\"\r\n\"SIEVE\" \"fileinto\"\r\nOK \"Dovecot ready.\"\r\n", true},
		{"sieve", "\"IMPLEMENTATION\" \"Dovecot Pigeonhole\"\r\nNO \"busy\"\r\n", false},
		{"pop3", "-ERR busy\r\n", false},
	} {
		port, _ := fakeBackendPort(t, func(c net.Conn) {
			if _, err := io.WriteString(c, tc.greet); err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, c)
		})
		if got := bannerProbe(nil, "dovecot-1", "127.0.0.1", map[string]int{tc.proto: port}, time.Second); got != tc.ok {
			t.Errorf("%s %q: %v, want %v", tc.proto, tc.greet, got, tc.ok)
		}
	}
}

// With no plain health-check or login listener the load says the probe has no port.
func TestProbeWithNoPort(t *testing.T) {
	t.Setenv(fakeEnv+"_PORT", "")
	t.Setenv(fakeEnv+"_HEALTH", "")
	e := newTestServer(t)
	if ok, _ := e.probe(); ok {
		t.Error("the backend counts as reachable")
	}
	checkProbeLog(t, e, `msg="backend probe has no plain login port, so every backend counts as unreachable" reason="service health-check has no inet_listener"`+"\n")
}
