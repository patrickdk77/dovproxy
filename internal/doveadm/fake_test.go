package doveadm

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/metrics"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"

	"github.com/prometheus/client_golang/prometheus"
)

// fakeBackend is a doveadm server on its own loopback address: the TCP protocol as
// client-connection-tcp.c speaks it with minor version 4, and the HTTP API.
type fakeBackend struct {
	t        *testing.T
	addr     string
	password string
	// accept, when set, is the password the fake takes instead of password.
	accept string
	apiKey string
	// tcp answers a command line with the stream bytes of its reply, written in parts
	// with a pause between them. tcpN, when set, answers instead and also gets the
	// number of the command on its connection, counting from 1.
	tcp  func(line string) []string
	tcpN func(line string, n int) []string
	// http answers one command of a POST.
	http func(cmd string) string
	// raw, when set, gets each command line with its connection and takes the
	// connection over when it returns true.
	raw func(line string, c net.Conn) bool

	mu        sync.Mutex
	lines     []string
	passwords []string
	bodies    []string
	auths     []string
	conns     int
	running   int
	peak      int
	delay     time.Duration
	failAfter int
}

func (f *fakeBackend) got() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.lines...)
}

func (f *fakeBackend) connCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns
}

func (f *fakeBackend) sentPasswords() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.passwords...)
}

func (f *fakeBackend) authHeaders() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.auths...)
}

func (f *fakeBackend) peakRunning() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.peak
}

func (f *fakeBackend) posts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.bodies...)
}

func listenOn(t *testing.T, ip string, port int) net.Listener {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// startBackends starts a fake on each loopback address, all on one TCP port and one
// HTTP port, as the backends share dovecot.conf's listeners.
func startBackends(t *testing.T, fakes ...*fakeBackend) (tcpPort, httpPort int) {
	t.Helper()
	for attempt := 0; ; attempt++ {
		ok := true
		var lns []net.Listener
		tcpPort, httpPort = 0, 0
		for _, f := range fakes {
			a, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort(f.addr, strconv.Itoa(tcpPort)))
			if err != nil {
				ok = false
				break
			}
			lns = append(lns, a)
			tcpPort = a.Addr().(*net.TCPAddr).Port
			b, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort(f.addr, strconv.Itoa(httpPort)))
			if err != nil {
				ok = false
				break
			}
			lns = append(lns, b)
			httpPort = b.Addr().(*net.TCPAddr).Port
		}
		if !ok {
			for _, l := range lns {
				_ = l.Close()
			}
			if attempt > 20 {
				t.Fatal("no shared ports for the fake backends")
			}
			continue
		}
		for i, f := range fakes {
			f.t = t
			tl, hl := lns[2*i], lns[2*i+1]
			t.Cleanup(func() { _ = tl.Close(); _ = hl.Close() })
			go f.serveTCP(tl)
			srv := &http.Server{Handler: http.HandlerFunc(f.serveHTTP), ReadHeaderTimeout: time.Minute}
			go func() { _ = srv.Serve(hl) }()
			t.Cleanup(func() { _ = srv.Close() })
		}
		return tcpPort, httpPort
	}
}

func (f *fakeBackend) serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		f.conns++
		f.mu.Unlock()
		go f.tcpConn(c)
	}
}

func (f *fakeBackend) tcpConn(c net.Conn) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil || line != "VERSION\tdoveadm-server\t1\t4\n" {
		return
	}
	if _, err = io.WriteString(c, "VERSION\tdoveadm-client\t1\t4\n-\n"); err != nil {
		return
	}
	line, err = r.ReadString('\n')
	if err != nil {
		return
	}
	data, _ := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(line, "PLAIN\t"), "\n"))
	pass := strings.TrimPrefix(string(data), "\x00doveadm\x00")
	f.mu.Lock()
	f.passwords = append(f.passwords, pass)
	f.mu.Unlock()
	want := f.password
	if f.accept != "" {
		want = f.accept
	}
	if pass != want {
		_, _ = io.WriteString(c, "-\n")
		return
	}
	if _, err = io.WriteString(c, "+\n"); err != nil {
		return
	}
	header := false
	for n := 0; ; {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSuffix(line, "\n")
		if line == "\t\tOPTION\tlog-passthrough" {
			continue
		}
		f.mu.Lock()
		f.lines = append(f.lines, line)
		f.mu.Unlock()
		n++
		if f.raw != nil && f.raw(line, c) {
			return
		}
		// A backend that fails during a command's input: dies@example.com's after its
		// first line, diesnow@example.com's before it reads any.
		switch {
		case strings.Contains(line, "\tdies@example.com\t"):
			_, _ = r.ReadString('\n')
			return
		case strings.Contains(line, "\tdiesnow@example.com\t"):
			return
		}
		var parts []string
		if f.tcpN != nil {
			parts = f.tcpN(line, n)
		} else {
			parts = f.tcp(line)
		}
		if parts == nil {
			return
		}
		if strings.HasPrefix(line, "x\tproxy-ttl=5\tinput@example.com\t") {
			// A command's input is a dot stream ending with a "." line, read through
			// i_stream_create_dot.
			var in []string
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				l = strings.TrimRight(l, "\r\n")
				if l == "." {
					break
				}
				in = append(in, strings.TrimPrefix(l, "."))
			}
			parts = []string{tabEscape(strings.Join(in, "\n")) + "\t\n+\n"}
		}
		for i, p := range parts {
			if i > 0 {
				time.Sleep(30 * time.Millisecond)
			}
			if p == "CLOSE" {
				return
			}
			if !header {
				p = string(streamHeader) + p
				header = true
			}
			if _, err := io.WriteString(c, p); err != nil {
				return
			}
		}
	}
}

func (f *fakeBackend) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.auths = append(f.auths, r.Header.Get("Authorization"))
	n := len(f.bodies)
	f.running++
	f.peak = max(f.peak, f.running)
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.running--
		f.mu.Unlock()
	}()
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("doveadm:"+f.password))
	if r.Header.Get("Authorization") != want {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodGet {
		_, _ = io.WriteString(w, `[{"command":"fake","parameters":[]}]`)
		return
	}
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.bodies = append(f.bodies, string(body))
	f.mu.Unlock()
	time.Sleep(f.delay)
	if f.failAfter > 0 && n >= f.failAfter {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	cmd := strings.TrimSuffix(strings.TrimPrefix(string(body), "["), "]")
	out := f.http(cmd)
	if text, ok := strings.CutPrefix(out, "HTTP400 "); ok {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, text+"\r\n")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = io.WriteString(w, "["+out+"]")
}

// testLogOut, when set, gets the log of the next test proxy.
var testLogOut io.Writer

// tpyo is the one user the tests' userdb does not know.
const tpyo = "tpyo@example.com"

// fakeUserdb is the tests' auth-userdb lookup: it knows every user but tpyo, fails every
// lookup while fail is set and the lookup of failUser always, answers a name in canon
// with the user canon gives, takes delay for each lookup, and records each request.
type fakeUserdb struct {
	mu       sync.Mutex
	reqs     []userdb.Request
	fail     bool
	failUser string
	canon    map[string]string
	fields   map[string][]userdb.Field
	delay    time.Duration
}

func (f *fakeUserdb) Lookup(_ context.Context, r userdb.Request) (*userdb.Reply, error) {
	f.mu.Lock()
	f.reqs = append(f.reqs, r)
	d := f.delay
	f.mu.Unlock()
	time.Sleep(d)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.fail || (f.failUser != "" && strings.EqualFold(r.User, f.failUser)):
		return nil, fmt.Errorf("%w: auth-userdb is down", userdb.ErrTemp)
	case strings.EqualFold(r.User, tpyo):
		return nil, userdb.ErrNotFound
	}
	if c, ok := f.canon[strings.ToLower(r.User)]; ok {
		return &userdb.Reply{User: c, Fields: f.fields[c]}, nil
	}
	return &userdb.Reply{User: r.User, Fields: f.fields[strings.ToLower(r.User)]}, nil
}

func (f *fakeUserdb) set(fn func(*fakeUserdb)) {
	f.mu.Lock()
	fn(f)
	f.mu.Unlock()
}

func (f *fakeUserdb) requests() []userdb.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

func (f *fakeUserdb) setFail(on bool) {
	f.mu.Lock()
	f.fail = on
	f.mu.Unlock()
}

// recordingRouter records every user it routes.
type recordingRouter struct {
	route.Router
	mu    sync.Mutex
	users []string
	wants []route.Want
}

func (r *recordingRouter) Route(user string) (route.Backend, error) {
	r.mu.Lock()
	r.users = append(r.users, user)
	r.mu.Unlock()
	return r.Router.Route(user)
}

// RouteWant records the want too and routes as Route does.
func (r *recordingRouter) RouteWant(_ context.Context, user string, w route.Want) (route.Backend, uint64, error) {
	r.mu.Lock()
	r.users, r.wants = append(r.users, user), append(r.wants, w)
	r.mu.Unlock()
	b, err := r.Router.Route(user)
	return b, 0, err
}

func (r *recordingRouter) wanted() []route.Want {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.wants)
}

func (r *recordingRouter) routed() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.users)
}

// testProxy is a proxy for the fakes, listening on 127.0.0.1. Each fake's password and
// API key are what its own address gets; the client's address gets clientPass and
// clientKey, and the settings outside every filter get globalKey.
type testProxy struct {
	p      *Proxy
	cfg    *Config
	ln     net.Listener
	router *route.Static
	routes *recordingRouter
	udb    *fakeUserdb
}

const (
	clientPass = "client-secret"
	clientKey  = "client-key"
	globalKey  = "global-key"
)

func newTestProxy(t *testing.T, users map[string]string, fakes ...*fakeBackend) *testProxy {
	t.Helper()
	return newServingProxy(t, false, users, fakes...)
}

func newServingProxy(t *testing.T, httpAPI bool, users map[string]string, fakes ...*fakeBackend) *testProxy {
	t.Helper()
	tcpPort, httpPort := startBackends(t, fakes...)
	byAddr := map[string]*fakeBackend{}
	backends := make([]route.Backend, 0, len(fakes))
	for i, f := range fakes {
		byAddr[f.addr] = f
		backends = append(backends, route.Backend{ID: "mail" + strconv.Itoa(i+1), Address: f.addr})
	}
	r := &route.Static{}
	r.Set(users, backends)
	rec := &recordingRouter{Router: r}
	udb := &fakeUserdb{}
	cfg := &Config{
		Secrets: func(local, remote netip.Addr) Secrets {
			if !local.IsValid() {
				return Secrets{APIKey: globalKey}
			}
			if f := byAddr[local.String()]; f != nil {
				return Secrets{Password: f.password, APIKey: f.apiKey}
			}
			if local.String() == "127.0.0.1" {
				return Secrets{Password: clientPass, APIKey: clientKey}
			}
			return Secrets{}
		},
		Router: rec, Backends: func() []route.Backend { return backends }, TCPPort: tcpPort, HTTPPort: httpPort, Connect: 2 * time.Second,
		Known: r.Users, Userdb: udb,
	}
	logOut := io.Discard
	if testLogOut != nil {
		logOut = testLogOut
	}
	tp := &testProxy{p: &Proxy{Log: slog.New(slog.NewTextHandler(logOut, nil)), Metrics: metrics.NewDoveadm(prometheus.NewRegistry())},
		cfg: cfg, router: r, routes: rec, udb: udb}
	tp.p.SetConfig(cfg)
	ln := listenOn(t, "127.0.0.1", 0)
	tp.ln = ln
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(tp.p.Close)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go tp.p.Serve(ctx, c, httpAPI, false)
		}
	}()
	return tp
}

// client is a raw doveadm TCP client.
type client struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func (tp *testProxy) dial(t *testing.T) *client {
	t.Helper()
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", tp.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return &client{t: t, c: c, r: bufio.NewReader(c)}
}

func (c *client) send(s string) {
	c.t.Helper()
	if _, err := io.WriteString(c.c, s); err != nil {
		c.t.Fatal(err)
	}
}

// expect reads exactly want.
func (c *client) expect(want string) {
	c.t.Helper()
	if err := c.c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		c.t.Fatal(err)
	}
	buf := make([]byte, len(want))
	n, err := io.ReadFull(c.r, buf)
	if err != nil || string(buf) != want {
		c.t.Fatalf("read %q (%v), want %q", buf[:n], err, want)
	}
}

// closed reports whether the server closed the connection with nothing more sent.
func (c *client) closed() bool {
	if err := c.c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		c.t.Fatal(err)
	}
	b, err := c.r.ReadByte()
	if err == nil {
		c.t.Errorf("got %q, want the connection closed", b)
	}
	return err == io.EOF
}

func (c *client) login(minor int) {
	c.t.Helper()
	c.send("VERSION\tdoveadm-server\t1\t" + strconv.Itoa(minor) + "\n")
	if minor >= 1 {
		c.expect("VERSION\tdoveadm-client\t1\t4\n")
	}
	c.expect("-\n")
	c.send("PLAIN\t" + base64.StdEncoding.EncodeToString([]byte("\x00doveadm\x00"+clientPass)) + "\n")
	c.expect("+\n")
}
