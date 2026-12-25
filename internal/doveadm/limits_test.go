package doveadm

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/metrics"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func setVar[T any](t *testing.T, p *T, v T) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// A client that sends nothing before login is closed after preLoginTimeout.
func TestTCPPreLoginTimeout(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	nc := *tp.cfg
	nc.PreLogin = 200 * time.Millisecond
	tp.p.SetConfig(&nc)
	c := tp.dial(t)
	start := time.Now()
	if !c.closed() {
		t.Fatal("an idle client before login stays connected")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("closed after %s", d)
	}
}

// doveadm_allowed_commands: Dovecot closes a TCP client that sends another command and
// answers unAuthorized over HTTP.
func TestAllowedCommands(t *testing.T) {
	a, b := httpBackends()
	for _, httpAPI := range []bool{false, true} {
		tp := newServingProxy(t, httpAPI, testUsers, a, b)
		nc := *tp.cfg
		inner := nc.Secrets
		nc.Secrets = func(local, remote netip.Addr) Secrets {
			s := inner(local, remote)
			if local.String() == "127.0.0.1" {
				s.Allowed = []string{"mailbox list"}
			}
			return s
		}
		tp.p.SetConfig(&nc)
		if !httpAPI {
			c := tp.dial(t)
			c.login(4)
			c.send("x\tproxy-ttl=5\talice@example.com\tmailbox list\t--\n")
			c.expect(hdr + "INBOX\t\n+\n")
			c.send("\t\twho\n")
			if !c.closed() {
				t.Error("a command outside doveadm_allowed_commands left the connection open")
			}
			continue
		}
		out := tp.post(t, `[["mailboxList",{"user":"alice@example.com"},"a"],["kick",{"mask":["x"]},"k"]]`)
		if !strings.HasSuffix(out, `,["error",{"type":"unAuthorized","exitCode":0},"k"]]`) || !strings.HasPrefix(out, `[["doveadmResponse"`) {
			t.Errorf("HTTP: %s", out)
		}
	}
}

// Over HTTP doveadm_allowed_commands holds a command's own name, which
// doveadm_http_server_command_execute checks. Under extra_mail_commands [quota-get]
// the list "quota get" lets quotaGet, quota-get and quota get through, and the list
// "quota-get" answers each of them unAuthorized, as the doveadm server does with each
// list.
func TestHTTPAllowedCommandsHoldTheCommandsName(t *testing.T) {
	a, b := httpBackends()
	ran := func(id string) string {
		return `["doveadmResponse",[{"mailbox":"INBOX"},{"mailbox":"a"}],"` + id + `"]`
	}
	refused := func(id string) string { return `["error",{"type":"unAuthorized","exitCode":0},"` + id + `"]` }
	for _, c := range []struct {
		allowed, want string
		posts         int
	}{
		{"quota get", "[" + ran("c") + "," + ran("d") + "," + ran("s") + "]", 3},
		{"quota-get", "[" + refused("c") + "," + refused("d") + "," + refused("s") + "]", 0},
	} {
		tp := newHTTPProxy(t, testUsers, a, b)
		nc := *tp.cfg
		nc.Commands = NewCommands([]string{"quota-get"})
		inner := nc.Secrets
		nc.Secrets = func(local, remote netip.Addr) Secrets {
			s := inner(local, remote)
			if local.String() == "127.0.0.1" {
				s.Allowed = []string{c.allowed}
			}
			return s
		}
		tp.p.SetConfig(&nc)
		before := len(a.posts()) + len(b.posts())
		body := `[["quotaGet",{"user":"alice@example.com"},"c"],["quota-get",{"user":"alice@example.com"},"d"],["quota get",{"user":"alice@example.com"},"s"]]`
		if out := tp.post(t, body); out != c.want {
			t.Errorf("%q: %s", c.allowed, out)
		}
		if n := len(a.posts()) + len(b.posts()) - before; n != c.posts {
			t.Errorf("%q: %d backend requests", c.allowed, n)
		}
		if c.posts == 0 {
			if n := testutil.ToFloat64(tp.p.Metrics.Commands.WithLabelValues("quota get", "refused")); n != 3 {
				t.Errorf("%q: %v refusals of quota get", c.allowed, n)
			}
		}
	}
}

// The HTTP write deadline reaches the connection through statusWriter.
func TestHTTPWriteDeadlineApplies(t *testing.T) {
	var err error
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err = http.NewResponseController(&statusWriter{ResponseWriter: w}).SetWriteDeadline(time.Now().Add(time.Minute))
	}))
	defer srv.Close()
	req, rerr := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if rerr != nil {
		t.Fatal(rerr)
	}
	resp, gerr := http.DefaultClient.Do(req)
	if gerr != nil {
		t.Fatal(gerr)
	}
	if cerr := resp.Body.Close(); cerr != nil {
		t.Error(cerr)
	}
	if err != nil {
		t.Errorf("SetWriteDeadline: %v", err)
	}
}

// Over HTTP only mail commands route by user or fan out; the rest get unknownMethod, or
// invalidRequest for a parameter the command does not have, and reach no backend.
func TestHTTPNonMailCommands(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	out := tp.post(t, `[["indexerAdd",{"user":"a*","mailbox":"INBOX"},"x"],["reload",{"allUsers":true},"r"],["nosuch",{"user":"*"},"n"],["authTest",{"user":"*","password":"x"},"t"]]`)
	want := `[["error",{"type":"unknownMethod","exitCode":0},"x"],["error",{"type":"invalidRequest","exitCode":0},"r"],` +
		`["error",{"type":"unknownMethod","exitCode":0},"n"],["error",{"type":"unknownMethod","exitCode":0},"t"]]`
	if out != want {
		t.Errorf("got  %s\nwant %s", out, want)
	}
	if n := len(a.posts()) + len(b.posts()); n != 0 {
		t.Errorf("%d backend requests", n)
	}
}

// A backend's 400 with a text body ends the request with that 400, after the commands
// before it ran.
func TestHTTPBackendRefusal(t *testing.T) {
	a, b := httpBackends()
	inner := a.http
	a.http = func(cmd string) string {
		if strings.Contains(cmd, `"verbose":"yes"`) {
			return "HTTP400 Parameter `verbose' must be `true' or `false', not `yes'"
		}
		return inner(cmd)
	}
	tp := newHTTPProxy(t, testUsers, a, b)
	tp.cfg.Commands = NewCommands([]string{"example optimize"})
	resp, body := tp.do(t, http.MethodPost, "/doveadm/v1", basicOK,
		`[["mailboxList",{"user":"bob@example.com"},"b"],["exampleOptimize",{"user":"alice@example.com","verbose":"yes"},"a"]]`)
	if resp.StatusCode != http.StatusBadRequest || body != "Parameter `verbose' must be `true' or `false', not `yes'\r\n" {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
	if len(b.posts()) != 1 {
		t.Errorf("the command before the refused one did not run: %q", b.posts())
	}
}

// A backend's refusal of who or kick ends the request with its 400, as for the other
// commands, and a fan-out stops sending at the first refusal.
func TestHTTPRefusalOfWhoAndInAFanout(t *testing.T) {
	a, b := httpBackends()
	refuse := func(inner func(string) string) func(string) string {
		return func(cmd string) string {
			if strings.Contains(cmd, `"yes"`) {
				return "HTTP400 Parameter `separate-connections' must be `true' or `false', not `yes'"
			}
			return inner(cmd)
		}
	}
	a.http, b.http = refuse(a.http), refuse(b.http)
	tp := newHTTPProxy(t, testUsers, a, b)
	want := "Parameter `separate-connections' must be `true' or `false', not `yes'\r\n"
	resp, body := tp.do(t, http.MethodPost, "/doveadm/v1", basicOK, `[["who",{"passdbField":"yes"},"w"]]`)
	if resp.StatusCode != http.StatusBadRequest || body != want {
		t.Errorf("who: %d %q", resp.StatusCode, body)
	}

	users := map[string]string{}
	names := make([]string, 0, 40)
	for i := range 40 {
		n := fmt.Sprintf("user%02d@example.com", i)
		users[n], names = "mail1", append(names, n)
	}
	db, _ := userdbWith(t, names...)
	nc := *tp.cfg
	nc.Users = db
	nc.Commands = NewCommands([]string{"example optimize"})
	tp.p.SetConfig(&nc)
	tp.router.Set(users, nc.Backends())
	a.delay = 50 * time.Millisecond
	before := len(a.posts())
	resp, body = tp.do(t, http.MethodPost, "/doveadm/v1", basicOK, `[["exampleOptimize",{"user":"user*","flag":"yes"},"m"]]`)
	if resp.StatusCode != http.StatusBadRequest || body != want {
		t.Errorf("fan-out: %d %q", resp.StatusCode, body)
	}
	if n := len(a.posts()) - before; n > 2*FanoutPerBackend {
		t.Errorf("the fan-out sent %d of 40 requests, past the first refusal", n)
	}
}

// An answer stays in memory up to spoolMem; a larger one goes to a temporary file, or
// stays in memory with one log line when the proxy cannot make the file.
func TestHTTPAnswerSpool(t *testing.T) {
	a, b := httpBackends()
	var logs syncBuffer
	testLogOut = &logs
	tp := newHTTPProxy(t, testUsers, a, b)
	testLogOut = nil
	one := `[["mailboxList",{"user":"alice@example.com"},"a"]]`
	oneOut := `[["doveadmResponse",[{"mailbox":"INBOX"},{"mailbox":"a"}],"a"]]`
	file := `[["mailboxList",{"userFile":"alice@example.com\nbob@example.com"},"f"]]`
	fileOut := `[["doveadmResponse",[{"username":"alice@example.com","mailbox":"INBOX"},{"username":"alice@example.com","mailbox":"a"},` +
		`{"username":"bob@example.com","mailbox":"INBOX"},{"username":"bob@example.com","mailbox":"bb"}],"f"]]`
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	if out := tp.post(t, one); out != oneOut {
		t.Errorf("one user without a temporary directory: %s", out)
	}
	if out := tp.post(t, file); out != fileOut {
		t.Errorf("user file without a temporary directory: %s", out)
	}
	setVar(t, &spoolMem, 16)
	if out := tp.post(t, one); out != oneOut {
		t.Errorf("an answer over the memory limit without a temporary directory: %s", out)
	}
	if n := strings.Count(logs.String(), "keeping an answer in memory"); n != 1 {
		t.Errorf("%d log lines for one answer kept in memory:\n%s", n, logs.String())
	}
	if out := tp.post(t, file); out != fileOut {
		t.Errorf("a user file's answer over the memory limit without a temporary directory: %s", out)
	}
	// The user file's rows and its answer are two spools, each written more than once.
	if n := strings.Count(logs.String(), "keeping an answer in memory"); n != 3 {
		t.Errorf("%d log lines for three spools kept in memory:\n%s", n, logs.String())
	}
	t.Setenv("TMPDIR", t.TempDir())
	if out := tp.post(t, one); out != oneOut {
		t.Errorf("one user from a temporary file: %s", out)
	}
	if out := tp.post(t, file); out != fileOut {
		t.Errorf("user file from temporary files: %s", out)
	}
}

// An answer larger than the proxy takes is a permanent failure, not a temp failure the
// client would retry.
func TestHTTPTooLargeAnswer(t *testing.T) {
	a, b := httpBackends()
	inner := a.http
	a.http = func(cmd string) string {
		if strings.Contains(cmd, "dave@example.com") {
			return `["doveadmResponse",[{"mailbox":"` + strings.Repeat("x", 400) + `"}],"m"]`
		}
		return inner(cmd)
	}
	tp := newHTTPProxy(t, testUsers, a, b)
	db, _ := userdbWith(t, "alice@example.com", "bob@example.com")
	nc := *tp.cfg
	nc.Users = db
	tp.p.SetConfig(&nc)
	setVar(t, &maxBody, 300)
	if out := tp.post(t, `[["mailboxList",{"user":"dave@example.com"},"m"]]`); out != `[["error",{"type":"exitCode","exitCode":1},"m"]]` {
		t.Errorf("one user: %s", out)
	}
	if out := tp.post(t, `[["mailboxList",{"user":"*example.com"},"m"]]`); out != `[["error",{"type":"exitCode","exitCode":1},"m"]]` {
		t.Errorf("fan-out: %s", out)
	}
}

func TestSanitize(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"Basic", 128, "Basic"},
		{"a\x01b\xffc", 128, "a?b?c"},
		{strings.Repeat("x", 200), 128, strings.Repeat("x", 125) + "..."},
		{strings.Repeat("x", 127) + "\xc3\xa9", 128, strings.Repeat("x", 125) + "..."},
	} {
		if got := sanitize(c.in, c.max); got != c.want {
			t.Errorf("sanitize(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A connection served after Close is closed and starts no HTTP server.
func TestCloseBeforeTheFirstHTTPConnection(t *testing.T) {
	p := &Proxy{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	p.SetConfig(&Config{Secrets: func(netip.Addr, netip.Addr) Secrets { return Secrets{} }})
	p.Close()
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	done := make(chan struct{})
	go func() {
		p.Serve(context.Background(), server, true, false)
		close(done)
	}()
	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(client).ReadByte(); err == nil {
		t.Error("the connection got an answer")
	}
	<-done
	p.hmu.Lock()
	defer p.hmu.Unlock()
	if p.http != nil {
		t.Error("an HTTP server started after Close")
	}
}

// Doveadm connections count as every listener's do, by local port, and PROXY headers by
// result.
func TestDoveadmConnectionMetrics(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	m := metrics.New()
	p := &Proxy{Log: tp.p.Log, Conns: m}
	p.SetConfig(tp.cfg)
	ln := listenOn(t, "127.0.0.1", 0)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.Serve(context.Background(), c, false, false)
		}
	}()
	nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, c: nc, r: bufio.NewReader(nc)}
	c.login(4)
	ps := strings.TrimPrefix(ln.Addr().String(), "127.0.0.1:")
	if got := testutil.ToFloat64(m.ConnsByPort.WithLabelValues(ps, "doveadm")); got != 1 {
		t.Errorf("connections by port %s: %v", ps, got)
	}
	if got := testutil.ToFloat64(m.ListenerConns.WithLabelValues(ps, "doveadm")); got != 1 {
		t.Errorf("open connections: %v", got)
	}
	if err := c.c.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for testutil.ToFloat64(m.ListenerConns.WithLabelValues(ps, "doveadm")) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the closed connection still counts as open")
		}
		time.Sleep(10 * time.Millisecond)
	}
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	go p.Serve(context.Background(), server, false, true)
	deadline = time.Now().Add(5 * time.Second)
	for testutil.ToFloat64(m.ProxyHeaders.WithLabelValues("doveadm", "refused")) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("a PROXY connection from outside haproxy_trusted_networks is not counted")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The auth scheme of a refused request goes to the log as str_sanitize cuts it.
func TestLongSchemeIsCut(t *testing.T) {
	a, b := httpBackends()
	var buf syncBuffer
	testLogOut = &buf
	tp := newHTTPProxy(t, testUsers, a, b)
	testLogOut = nil
	scheme := strings.Repeat("s", 300)
	tp.do(t, http.MethodPost, "/doveadm/v1", scheme+" dG9rZW4=", "[]")
	out := buf.String()
	if !strings.Contains(out, "scheme="+strings.Repeat("s", 125)+"...") || strings.Contains(out, strings.Repeat("s", 126)) {
		t.Errorf("log: %s", out)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
