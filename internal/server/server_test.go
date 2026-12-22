package server

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/config"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/frontend"
)

// The test binary stands in for doveconf when this variable is set.
const fakeEnv = "DOVPROXY_TEST_FAKE_DOVECONF"

func TestMain(m *testing.M) {
	if os.Getenv(fakeEnv) != "" {
		os.Exit(fakeDoveconf(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func fakeDoveconf(args []string) int {
	// Runs expand values with -x; the raw runs leave it out.
	raw := true
	if len(args) > 0 && args[0] == "-x" {
		args = args[1:]
		raw = false
	}
	if len(args) < 2 || args[0] != "-c" {
		return 2
	}
	conf, err := os.ReadFile(args[1])
	if err != nil || strings.Contains(string(conf), "fail") {
		fmt.Fprintln(os.Stderr, "doveconf: Fatal: lab failure")
		return 89
	}
	q := strings.Join(args[2:], " ")
	if p := os.Getenv(fakeEnv + "_LOG"); p != "" {
		f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
		f.WriteString(q + "\n")
		f.Close()
	}
	switch {
	case q == "-P -n":
		if p := os.Getenv(fakeEnv + "_TOUCH"); p != "" {
			if _, err := os.Stat(p + ".touched"); err != nil {
				os.WriteFile(p+".touched", nil, 0o644)
				f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
				f.WriteString("# changed during the reload\n")
				f.Close()
			}
		}
		listen := "127.0.0.1"
		if os.Getenv(fakeEnv+"_PORT") != "" {
			listen = "127.0.0.3"
		}
		fmt.Print("listen = " + listen + "\nprotocols = imap\n")
		if h := os.Getenv(fakeEnv + "_HEALTH"); h != "" {
			fmt.Print("service health-check {\n" + os.Getenv(fakeEnv+"_HEALTHSVC") + "  inet_listener health-check {\n" + h + "  }\n}\n")
		}
		// A <file value prints as its path in the raw dump and as the file's
		// content with -x; an included file only shows in the -x dump.
		// A relative path counts from _FILEDIR, the directory of the file that holds
		// it, or else dovecot.conf's. -x quotes a value as value_need_quote says.
		if p := os.Getenv(fakeEnv + "_FILEREF"); p != "" {
			if raw {
				fmt.Print("login_greeting = <" + p + "\n")
			} else {
				if !filepath.IsAbs(p) {
					dir := os.Getenv(fakeEnv + "_FILEDIR")
					if dir == "" {
						dir = filepath.Dir(args[1])
					}
					p = filepath.Join(dir, p)
				}
				b, _ := os.ReadFile(p)
				v := string(b)
				if strings.Contains(v, "#") || strings.TrimSpace(v) != v {
					v = `"` + strings.NewReplacer(`"`, `\"`, `\`, `\\`, `'`, `\'`).Replace(v) + `"`
				}
				fmt.Print("login_greeting = " + v + "\n")
			}
		}
		if p := os.Getenv(fakeEnv + "_INCLUDE"); p != "" && !raw {
			b, _ := os.ReadFile(p)
			fmt.Print("imap_capability = " + strings.TrimSpace(string(b)) + "\n")
		}
		for _, l := range strings.Split(string(conf), "\n") {
			if n, ok := strings.CutPrefix(l, "local_name "); ok {
				fmt.Print("local_name " + n + " {\n  login_greeting = " + n + "\n}\n")
			}
		}
	case strings.HasPrefix(q, "-d -P"):
		// A ConfigMap swap between two runs of one load.
		if p := os.Getenv(fakeEnv + "_SWAP"); p != "" {
			os.Rename(p, args[1])
		}
		// A <file target or an included file changes once during a load.
		if p := os.Getenv(fakeEnv + "_CHANGE"); p != "" {
			if _, err := os.Stat(p + ".changed"); err != nil {
				os.WriteFile(p+".changed", nil, 0o644)
				os.WriteFile(p+".tmp", []byte("changed during the load\n"), 0o644)
				os.Rename(p+".tmp", p)
			}
		}
		fmt.Print("listen = * ::\nprotocols = imap pop3 lmtp\nlogin_trusted_networks = \nmanagesieve_sieve_capability = \n" +
			"managesieve_notify_capability = \nmanagesieve_extlists_capability = \nimap_id_send {\n  name = Dovecot\n}\n")
	case strings.HasPrefix(q, "-P -f protocol=master listen protocols"):
		if port := os.Getenv(fakeEnv + "_PORT"); port != "" {
			fmt.Print("listen = 127.0.0.3\nprotocols = imap\nservice imap-login {\n  inet_listener imap {\n    port = " + port + "\n  }\n}\n")
			break
		}
		fmt.Print("listen = 127.0.0.1\nprotocols = imap\nservice imap-login {\n  inet_listener imap {\n    port = 0\n  }\n}\n")
	default:
		for _, n := range []string{"ssl = no", "ssl_server_cert_file =", "ssl_server_key_file =", "ssl_server_key_password =", "ssl_server_ca_file =",
			"ssl_server_request_client_cert = no", "ssl_server_require_crl = yes", "ssl_server_cert_username_field = commonName",
			"ssl_min_protocol = TLSv1.2", "ssl_cipher_list =", "ssl_cipher_suites =", "ssl_curve_list =", "ssl_server_prefer_ciphers = client", "ssl_options =", "ssl_crypto_device =",
			"auth_ssl_require_client_cert = no", "auth_ssl_username_from_cert = no", "auth_allow_cleartext = yes", "login_trusted_networks =",
			"haproxy_trusted_networks =", "haproxy_timeout = 3 secs", "login_greeting = Dovecot ready.", "managesieve_sieve_capability =",
			"managesieve_notify_capability =", "managesieve_implementation_string = Dovecot Pigeonhole",
			"ssl_server_alt_cert_file =", "ssl_server_alt_key_file =", "ssl_server_dh_file =", "ssl_peer_certificate_fingerprint_hash =",
			"managesieve_extlists_capability =", "imap_capability =", "imap_literal_minus = no", "imap4rev2_enable = no", "imap_id_retain = no",
			"ssl_client_ca_file =", "ssl_client_ca_dir =", "ssl_client_cert_file =", "ssl_client_key_file =", "ssl_client_key_password =",
			"imap_id_send {\n  name = Dovecot\n}"} {
			fmt.Println(n)
		}
	}
	return 0
}

type logBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuf) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.buf.String(), s)
}

type testEnv struct {
	s      *Server
	log    *logBuf
	conf   string
	routes string
}

// elapse lets every reload backoff run out.
func (e *testEnv) elapse() {
	e.s.mu.Lock()
	for i := range e.s.retries {
		e.s.retries[i].next = time.Time{}
	}
	e.s.mu.Unlock()
}

// setBackends rewrites backend.static as id and address pairs and reloads.
func (e *testEnv) setBackends(t *testing.T, pairs ...string) error {
	data, err := os.ReadFile(e.s.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	head, rest, _ := strings.Cut(string(data), "  static:\n")
	_, tail, _ := strings.Cut(rest, "  master:\n")
	var sb strings.Builder
	for i := 0; i+1 < len(pairs); i += 2 {
		fmt.Fprintf(&sb, "    - id: %s\n      address: %s\n", pairs[i], pairs[i+1])
	}
	os.WriteFile(e.s.ConfigPath, []byte(head+"  static:\n"+sb.String()+"  master:\n"+tail), 0o644)
	return e.s.Reload("test")
}

func newTestServer(t *testing.T) *testEnv {
	t.Setenv(fakeEnv, "1")
	dir := t.TempDir()
	e := &testEnv{log: &logBuf{}, conf: filepath.Join(dir, "dovecot.conf"), routes: filepath.Join(dir, "routes.yaml")}
	os.WriteFile(e.conf, []byte("# lab\n"), 0o644)
	os.WriteFile(e.routes, []byte("alice@example.com: b1\n"), 0o644)
	yaml := filepath.Join(dir, "dovproxy.yaml")
	os.WriteFile(yaml, []byte(fmt.Sprintf("dovecot:\n  config: %s\n  doveconf: %s\nbackend:\n  static:\n    - id: b1\n      address: 192.0.2.11\n  master:\n    user: dovproxy\n    password_file: %s\nrouting:\n  file: %s\n",
		e.conf, os.Args[0], filepath.Join(dir, "master"), e.routes)), 0o644)
	e.s = &Server{ConfigPath: yaml, Log: slog.New(slog.NewTextHandler(e.log, nil))}
	e.s.ctx, e.s.cancel = context.WithCancel(context.Background())
	t.Cleanup(e.s.cancel)
	e.s.bound = map[lnKey]*boundListener{}
	e.s.sessions = map[*frontend.Session]struct{}{}
	e.s.reach = map[string]reachState{}
	cfg, err := config.Load(yaml)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.apply(cfg, fileFP(yaml), true, nil, ""); err != nil {
		t.Fatal(err)
	}
	return e
}

// The reload starts its load over, so the next poll has nothing left to load.
func TestChangeDuringReloadStartsOver(t *testing.T) {
	e := newTestServer(t)
	t.Setenv(fakeEnv+"_TOUCH", e.conf)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeEnv+"_TOUCH", "")
	if e.log.count("dovecot.conf changed during the load") != 1 {
		t.Error("dovecot.conf changed while the reload ran doveconf, and the load did not start over")
	}
	before := e.log.count("configuration loaded")
	e.s.checkWatched()
	if e.log.count("configuration loaded") != before {
		t.Error("the next poll reloaded again with nothing changed")
	}
}

// A ConfigMap swap between two doveconf runs of one load starts the load over with
// the new file, at the next run, and the mixed snapshot never runs.
func TestSwapDuringLoadStartsOver(t *testing.T) {
	e := newTestServer(t)
	os.WriteFile(e.conf, []byte("local_name a.test\n"), 0o644)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if names := e.s.fcfg.Load().Snap.LocalNames; !slices.Equal(names, []string{"a.test"}) {
		t.Fatalf("control: local names %v", names)
	}
	next := e.conf + ".next"
	os.WriteFile(next, []byte("# no local_name\n"), 0o644)
	runs := filepath.Join(t.TempDir(), "runs")
	t.Setenv(fakeEnv+"_SWAP", next)
	t.Setenv(fakeEnv+"_LOG", runs)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if names := e.s.fcfg.Load().Snap.LocalNames; len(names) != 0 {
		t.Errorf("the running snapshot has local names %v from the file swapped out during its load", names)
	}
	data, _ := os.ReadFile(runs)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "-d -P") })
	if i < 0 || i+1 >= len(lines) || lines[i+1] != "-P -n" {
		t.Errorf("the runs after the swap did not start a new load: %q", lines)
	}
	t.Setenv(fakeEnv+"_LOG", "")
	before := e.log.count("configuration loaded")
	e.s.checkWatched()
	if e.log.count("configuration loaded") != before {
		t.Error("the next poll reloaded again with nothing changed")
	}
}

func TestFailedReloadIsRetried(t *testing.T) {
	e := newTestServer(t)
	os.WriteFile(e.conf, []byte("fail\n"), 0o644)
	e.s.checkWatched()
	e.elapse()
	e.s.checkWatched()
	if n := e.log.count("reload failed"); n != 2 {
		t.Errorf("%d failed reloads, want 2: a later poll must retry", n)
	}
	os.WriteFile(e.conf, []byte("# fixed\n"), 0o644)
	before := e.log.count("configuration loaded")
	e.s.checkWatched()
	e.s.checkWatched()
	if n := e.log.count("configuration loaded") - before; n != 1 {
		t.Errorf("%d loads after the fix, want 1", n)
	}
}

func TestRoutesKeptWhenEmptyOrBroken(t *testing.T) {
	e := newTestServer(t)
	for i, content := range []string{"", "alice@example.com: [\n"} {
		os.WriteFile(e.routes, []byte(content), 0o644)
		e.s.checkWatched()
		e.s.checkWatched()
		e.elapse()
		e.s.checkWatched()
		if n := e.log.count("routing file reload failed"); n != 2*(i+1) {
			t.Errorf("%q: %d failed route reloads, want %d", content, n, 2*(i+1))
		}
		if b, err := e.s.router.Route("alice@example.com"); err != nil || b.ID != "b1" {
			t.Errorf("%q replaced the running routes: %v %v", content, b, err)
		}
	}
	os.WriteFile(e.routes, []byte("bob@example.com: b1\n"), 0o644)
	e.s.checkWatched()
	e.s.checkWatched()
	if _, err := e.s.router.Route("bob@example.com"); err != nil {
		t.Errorf("a valid routing file was not loaded: %v", err)
	}
}

func TestReachabilityOnlyForCurrentBackends(t *testing.T) {
	e := newTestServer(t)
	e.s.setReach("b9", true)
	e.s.setReach("b1", true)
	e.s.rmu.Lock()
	_, stale := e.s.reach["b9"]
	_, cur := e.s.reach["b1"]
	e.s.rmu.Unlock()
	if stale || !cur {
		t.Errorf("reach map %v: an update for a backend not in backend.static was kept", e.s.reach)
	}
}

func TestListenTargets(t *testing.T) {
	keys, err := listenTargets(doveconf.Listener{Protocol: "imap", Name: "imap", Port: 143, Listen: []string{"*", "::", "192.0.2.5", "2001:db8::5"}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, k := range keys {
		got = append(got, k.network+" "+k.addr)
	}
	want := []string{"tcp4 0.0.0.0:143", "tcp6 [::]:143", "tcp4 192.0.2.5:143", "tcp6 [2001:db8::5]:143"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// The TLS and PROXY listeners here carry the protocol's own name, which
// backendPorts otherwise prefers.
func TestBackendPortsSkipTLSAndPROXYListeners(t *testing.T) {
	snap := &doveconf.Snapshot{
		Protocols: []string{"imap", "pop3", "sieve"},
		Listeners: []doveconf.Listener{
			{Protocol: "imap", Name: "imap", Port: 993, SSL: true},
			{Protocol: "imap", Name: "imap_plain", Port: 143},
			{Protocol: "pop3", Name: "pop3", Port: 10110, HAProxy: true},
			{Protocol: "pop3", Name: "pop3_plain", Port: 110},
			{Protocol: "sieve", Name: "sieve", Port: 4190},
		},
	}
	ports := backendPorts(snap)
	if ports["imap"] != 143 || ports["pop3"] != 110 || ports["sieve"] != 4190 {
		t.Errorf("plaintext backend ports %v", ports)
	}
}

func TestDefaultRouteMustNameAKnownBackend(t *testing.T) {
	e := newTestServer(t)
	os.WriteFile(e.routes, []byte("alice@example.com: b1\n\"*\": b9\n"), 0o644)
	e.s.checkWatched()
	e.s.checkWatched()
	if n := e.log.count("routing file reload failed"); n != 1 {
		t.Errorf("%d failed route reloads, want 1", n)
	}
	if _, err := e.s.router.Route("carol@example.net"); err == nil {
		t.Error("the unknown default was applied")
	}
	os.WriteFile(e.routes, []byte("alice@example.com: b1\n\"*\": b1\n"), 0o644)
	e.s.checkWatched()
	e.s.checkWatched()
	if b, err := e.s.router.Route("carol@example.net"); err != nil || b.ID != "b1" {
		t.Errorf("unlisted user with a default: %v %v", b, err)
	}
	if err := e.setBackends(t, "b2", "192.0.2.12"); err == nil {
		t.Error("a reload that drops the default's backend loaded")
	}
	if b, err := e.s.router.Route("carol@example.net"); err != nil || b.ID != "b1" {
		t.Errorf("the failed reload changed the routes: %v %v", b, err)
	}
}

// A routing file applies only after it reads the same on two polls, so a
// file caught halfway through a write, here cut inside a backend ID, never applies.
func TestPartialRoutesFileNeverApplied(t *testing.T) {
	e := newTestServer(t)
	if err := e.setBackends(t, "b1", "192.0.2.11", "b12", "192.0.2.12"); err != nil {
		t.Fatal(err)
	}
	full := "alice@example.com: b1\nbob@example.com: b12\n"
	os.WriteFile(e.routes, []byte(full[:len(full)-2]), 0o644)
	e.s.checkWatched()
	os.WriteFile(e.routes, []byte(full), 0o644)
	e.s.checkWatched()
	if b, err := e.s.router.Route("bob@example.com"); err == nil {
		t.Errorf("bob routes to %s before the file was the same on two polls", b.ID)
	}
	e.s.checkWatched()
	if b, err := e.s.router.Route("bob@example.com"); err != nil || b.ID != "b12" {
		t.Errorf("bob after the file settled: %v %v", b, err)
	}
	if n := e.log.count("routing file reloaded"); n != 1 {
		t.Errorf("%d route reloads, want only the complete file", n)
	}
}

// A routing change applies while the full reload keeps failing.
func TestRoutesApplyWhileReloadFails(t *testing.T) {
	e := newTestServer(t)
	os.WriteFile(e.conf, []byte("fail\n"), 0o644)
	os.WriteFile(e.routes, []byte("alice@example.com: b1\nbob@example.com: b1\n"), 0o644)
	e.s.checkWatched()
	e.s.checkWatched()
	if e.log.count("reload failed; keeping the running configuration") == 0 {
		t.Fatal("control: the full reload did not fail")
	}
	if _, err := e.s.router.Route("bob@example.com"); err != nil {
		t.Errorf("the routing change waited for the failing reload: %v", err)
	}
}

// A reload that keeps failing on the same files waits twice as long each
// time, from the poll interval up to a minute; a change or a success resets it.
func TestFailingReloadBacksOff(t *testing.T) {
	e := newTestServer(t)
	fails := func() int { return e.log.count("reload failed; keeping the running configuration") }
	delay := func() time.Duration {
		e.s.mu.Lock()
		defer e.s.mu.Unlock()
		return e.s.retries[retryFull].delay
	}
	os.WriteFile(e.conf, []byte("fail\n"), 0o644)
	e.s.checkWatched()
	e.s.checkWatched()
	if fails() != 1 || delay() != watchInterval {
		t.Fatalf("%d failures and a %v wait after two quick polls, want 1 and %v", fails(), delay(), watchInterval)
	}
	for i, want := range []time.Duration{4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, time.Minute, time.Minute} {
		e.elapse()
		e.s.checkWatched()
		if fails() != i+2 || delay() != want {
			t.Errorf("retry %d: %d failures, wait %v, want %d and %v", i+1, fails(), delay(), i+2, want)
		}
	}
	os.WriteFile(e.conf, []byte("fail again\n"), 0o644)
	e.s.checkWatched()
	if fails() != 8 || delay() != watchInterval {
		t.Errorf("a changed file: %d failures, wait %v, want an immediate retry and %v", fails(), delay(), watchInterval)
	}
	os.WriteFile(e.conf, []byte("# fixed\n"), 0o644)
	e.s.checkWatched()
	if delay() != 0 || e.log.count("configuration loaded") != 2 {
		t.Errorf("after the fix: wait %v, %d loads", delay(), e.log.count("configuration loaded"))
	}
	os.WriteFile(e.routes, []byte("alice@example.com: [\n"), 0o644)
	e.s.checkWatched()
	e.s.checkWatched()
	e.s.checkWatched()
	if n := e.log.count("routing file reload failed"); n != 1 {
		t.Errorf("a broken routing file: %d attempts in three quick polls, want 1", n)
	}
}

func startFakes(t *testing.T) (string, int) {
	authPath := filepath.Join(t.TempDir(), "auth-client")
	al, err := net.Listen("unix", authPath)
	if err != nil {
		t.Fatal(err)
	}
	bl := listenTwinPort(t)
	t.Cleanup(func() { al.Close(); bl.Close() })
	serve := func(ln net.Listener, greeting string, reply func(string) string) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, greeting)
				r := bufio.NewReader(c)
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					io.WriteString(c, reply(l))
				}
			}()
		}
	}
	go serve(al, "VERSION\t1\t3\nMECH\tPLAIN\tplaintext\nSPID\t1\nCUID\t1\nCOOKIE\tx\nDONE\n", func(l string) string {
		if f := strings.Split(l, "\t"); f[0] == "AUTH" {
			return "OK\t" + f[1] + "\tuser=alice@example.com\n"
		}
		return ""
	})
	go serve(bl, "* OK [CAPABILITY IMAP4rev1 SASL-IR ID] ready\r\n", func(l string) string {
		tag, rest, _ := strings.Cut(l, " ")
		if rest == "IDLE\r\n" {
			return "+ idling\r\n"
		}
		return tag + " OK done\r\n"
	})
	return authPath, bl.Addr().(*net.TCPAddr).Port
}

// A backend that moves to another address loses its open sessions.
func TestBackendAddressChangeClosesSessions(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	dir := t.TempDir()
	conf, routes, master, yaml := filepath.Join(dir, "dovecot.conf"), filepath.Join(dir, "routes.yaml"), filepath.Join(dir, "master"), filepath.Join(dir, "dovproxy.yaml")
	os.WriteFile(conf, []byte("# lab\n"), 0o644)
	os.WriteFile(routes, []byte("alice@example.com: b1\n"), 0o644)
	os.WriteFile(master, []byte("secret\n"), 0o600)
	writeYAML := func(addr string) {
		os.WriteFile(yaml, []byte(fmt.Sprintf("dovecot:\n  config: %s\n  doveconf: %s\n  auth:\n    client_socket: %s\nbackend:\n  static:\n    - id: b1\n      address: %s\n  master:\n    user: dovproxy\n    password_file: %s\nrouting:\n  file: %s\nadmin:\n  listen: 127.0.0.1:0\n",
			conf, os.Args[0], authPath, addr, master, routes)), 0o644)
	}
	writeYAML("127.0.0.1")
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
			bl.ln.Close()
		}
		s.mu.Unlock()
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			frontend.Serve(s.ctx, s.deps.Load(), s.fcfg.Load(), frontend.Listener{Proto: "imap", Name: "imap"}, c)
		}
	}()
	cl, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	cl.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(cl)
	r.ReadString('\n')
	io.WriteString(cl, "a LOGIN alice@example.com x\r\n")
	if l, err := r.ReadString('\n'); l != "a OK done\r\n" {
		t.Fatalf("login: %q %v", l, err)
	}
	writeYAML("localhost")
	if err := s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	cl.SetReadDeadline(time.Now().Add(3 * time.Second))
	if l, err := r.ReadString('\n'); !errors.Is(err, io.EOF) {
		t.Errorf("the session on b1's old address stayed open: %q %v", l, err)
	}
}

// A snapshot builds with no dovenull, dovecot or other local account, and a
// login setting that reads %{env:...}, %{process:...} or %{home} fails the build with the
// setting's name and the variable.
func TestBuildFrontendConfigNeedsNoAccountsAndRefusesEnv(t *testing.T) {
	data, err := os.ReadFile("../doveconf/testdata/sample.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ value, want string }{
		{"", ""},
		{"hi %{env:X}", "login_greeting: %{env:X} is not supported by dovproxy"},
		{"%{process:uid}", "login_greeting: %{process:uid} is not supported by dovproxy"},
		{"%{home}", "login_greeting: %{home} is not supported by dovproxy"},
	} {
		fx, err := doveconf.ReadFixture(data)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := (&doveconf.Loader{Runner: fx, Expand: frontend.MasterExpand}).Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, st := range snap.AllSettings() {
			st.SSL = "no"
			if c.value != "" {
				st.LoginGreeting = c.value
			}
		}
		_, err = BuildFrontendConfig(snap)
		if c.want == "" && err != nil || c.want != "" && (err == nil || err.Error() != c.want) {
			t.Errorf("login_greeting = %q: %v, want %q", c.value, err, c.want)
		}
	}
}

// A <file target outside dovecot.conf's directory that changes during
// a load starts the load over with its own message, and one that changes later is
// loaded at the next poll.
func TestFileTargetChangeStartsOver(t *testing.T) {
	e := newTestServer(t)
	ref := filepath.Join(t.TempDir(), "greeting")
	os.WriteFile(ref, []byte("before\n"), 0o644)
	t.Setenv(fakeEnv+"_FILEREF", ref)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeEnv+"_CHANGE", ref)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeEnv+"_CHANGE", "")
	if n := e.log.count("a <file target changed during the load; loading it again"); n != 1 || e.log.count("changed during the load") != 1 {
		t.Errorf("%d restarts for the <file target, %d in all, want 1", n, e.log.count("changed during the load"))
	}
	before := e.log.count("configuration loaded")
	e.s.checkWatched()
	if e.log.count("configuration loaded") != before {
		t.Error("the next poll reloaded again with nothing changed")
	}
	os.WriteFile(ref+".tmp", []byte("after\n"), 0o644)
	os.Rename(ref+".tmp", ref)
	e.s.checkWatched()
	if e.log.count("configuration loaded") != before+1 {
		t.Error("the poll after the <file target changed did not reload")
	}
}

// A file doveconf reads for an !include that changes during a load makes the
// -x dump at the end of the load differ from the one at its start, which starts the
// load over.
func TestIncludeChangeStartsOver(t *testing.T) {
	e := newTestServer(t)
	inc := filepath.Join(t.TempDir(), "inc.conf")
	os.WriteFile(inc, []byte("before\n"), 0o644)
	t.Setenv(fakeEnv+"_INCLUDE", inc)
	t.Setenv(fakeEnv+"_CHANGE", inc)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if n := e.log.count("a file dovecot.conf reads changed during the load"); n != 1 {
		t.Errorf("%d restarts after an included file changed during the load, want 1", n)
	}
}

// listenTwinPort listens on 127.0.0.1 at a port that was free on 127.0.0.3 too. The
// server under test binds its listener on 127.0.0.3 at the backend's port, and a port
// taken from 127.0.0.1 alone can be in use there by a test in another package.
func listenTwinPort(t *testing.T) net.Listener {
	t.Helper()
	for range 100 {
		q, err := net.Listen("tcp", "127.0.0.3:0")
		if err != nil {
			t.Fatal(err)
		}
		port := q.Addr().(*net.TCPAddr).Port
		bl, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		q.Close()
		if err == nil {
			return bl
		}
	}
	t.Fatal("no port free on both 127.0.0.1 and 127.0.0.3")
	return nil
}
