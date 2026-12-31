package frontend

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/backend"
	"dovproxy/internal/cache"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
	"dovproxy/internal/userfields"
)

func debugLog(d *Deps, buf *syncBuf) {
	d.Log = slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func testCancels(rec *recorder) []string {
	var out []string
	for _, l := range rec.all() {
		if strings.HasPrefix(l, "CANCEL\t") {
			out = append(out, l)
		}
	}
	return out
}

// waitCancel waits for the CANCEL of request id on the auth socket.
func waitCancel(t *testing.T, rec *recorder, id string) {
	t.Helper()
	waitUntil(t, func() bool { return slices.Contains(testCancels(rec), "CANCEL\t"+id) })
}

func authID(rec *recorder) string {
	return strings.Split(rec.find("AUTH\t"), "\t")[1]
}

// An OK with proxy makes no REQUEST, since auth keeps no request for it. Bound for a
// backend, the login looks the user up over the userdb socket; the userdb's nologin
// does not stop a proxy login, as the passdb's does not. Auth's pass field, the
// client's password, is never logged, kept or sent on.
func TestPassdbProxyMakesNoRequest(t *testing.T) {
	var logs syncBuf
	h, udb, la := fieldsHarness(t, "imap", fieldsSetup{
		passdb: map[string]string{"alice@example.com": "proxy\thost=127.0.0.1\tpass=client-secret\tmaster=m"},
		userdb: map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com", "nologin=y")},
		deps:   func(d *Deps, _ *Config) { debugLog(d, &logs) }})
	c := h.dial()
	if r := fieldsLogin(c, "imap", "alice@example.com"); !fieldsLoggedIn("imap", r) {
		t.Fatalf("login: %q", r)
	}
	var s *Session
	select {
	case s = <-h.sessions:
	case <-time.After(5 * time.Second):
		t.Fatal("no session")
	}
	if reqs := udb.Requests(); len(reqs) != 1 || !strings.HasPrefix(reqs[0], "USER\t1\talice@example.com\tprotocol=imap\t") {
		t.Fatalf("the userdb got %q for a proxy login to a backend, want one USER lookup", reqs)
	}
	if c := testCancels(la.rec); len(c) != 0 {
		t.Fatalf("auth got %q", c)
	}
	for _, f := range s.passdbFields {
		if f.Key == "pass" {
			t.Fatal("the session kept the pass field")
		}
	}
	for _, a := range s.passdbArgs {
		if strings.HasPrefix(a, "pass=") {
			t.Fatal("the session's passdb variables have the pass field")
		}
	}
	// The backend login's PLAIN response is base64, after AUTHENTICATE PLAIN or alone
	// on a line.
	sent := func(l string) bool {
		f := strings.Fields(l)
		return strings.Contains(l, "client-secret") || len(f) > 0 && strings.Contains(unb64(f[len(f)-1]), "client-secret")
	}
	if !slices.ContainsFunc(h.backend.all(), func(l string) bool { return strings.HasPrefix(l, "P2 AUTHENTICATE PLAIN ") }) {
		t.Fatalf("no PLAIN response in the backend's lines %q", h.backend.all())
	}
	if strings.Contains(logs.String(), "client-secret") || slices.ContainsFunc(h.backend.all(), sent) {
		t.Fatal("the client's password left the auth reply")
	}
}

// An OK with proxy to a host outside the backends goes on the passdb's fields alone, as
// Dovecot's login proxy does: no REQUEST and no USER lookup.
func TestPassdbProxyToDirectHostLooksNothingUp(t *testing.T) {
	rec := &recorder{}
	addr := directServer(t, "imap", "127.0.0.2:0", rec)
	host, port, _ := net.SplitHostPort(addr)
	h, udb, la := fieldsHarness(t, "imap", fieldsSetup{
		passdb: map[string]string{"alice@example.com": "proxy\thost=" + host + "\tport=" + port},
		userdb: map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com", "host=127.0.0.1")}})
	if r := fieldsLogin(h.dial(), "imap", "alice@example.com"); !fieldsLoggedIn("imap", r) {
		t.Fatalf("login: %q", r)
	}
	if u := backendUser(rec); u != "alice@example.com" {
		t.Fatalf("the direct host saw a login as %q", u)
	}
	if reqs := udb.Requests(); len(reqs) != 0 {
		t.Fatalf("the userdb got %q", reqs)
	}
	if c := testCancels(la.rec); len(c) != 0 {
		t.Fatalf("auth got %q", c)
	}
}

// Without a master socket auth is told to forget the request it keeps after an OK, and
// the login looks the user up over the userdb socket.
func TestNoMasterSocketDropsTheRequest(t *testing.T) {
	h, udb, la := fieldsHarness(t, "imap", fieldsSetup{noMaster: true,
		userdb: map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com", "nologin=y", "reason=From the userdb")}})
	if r := fieldsLogin(h.dial(), "imap", "alice@example.com"); r != "a NO [CONTACTADMIN] From the userdb" {
		t.Fatalf("login: %q", r)
	}
	waitCancel(t, la.rec, authID(la.rec))
	if reqs := udb.Requests(); len(reqs) != 1 || !strings.HasPrefix(reqs[0], "USER\t1\talice@example.com\tprotocol=imap\t") {
		t.Fatalf("the userdb got %q, want one USER lookup", reqs)
	}
}

// A REQUEST that gets no reply fails the login as a lookup failure does, and auth is
// told to forget the request.
func TestFailedRequestDropsTheRequest(t *testing.T) {
	h, _, la := fieldsHarness(t, "imap", fieldsSetup{deps: func(d *Deps, _ *Config) {
		d.Master = &userdb.Client{Path: "/nonexistent/auth-master", Timeout: time.Second}
	}})
	c := h.dial()
	if r := fieldsLogin(c, "imap", "alice@example.com"); r != "a NO [UNAVAILABLE] "+postLoginFailMsg {
		t.Fatalf("reply %q", r)
	}
	waitCancel(t, la.rec, authID(la.rec))
	if !closedBy(c) {
		t.Fatal("the session did not end")
	}
}

// A login the session refuses after auth's OK tells auth to forget the request:
// managesieve-login's anonymous refusal and an OK without a user.
func TestRefusedOKDropsTheRequest(t *testing.T) {
	h, udb, la := fieldsHarness(t, "sieve", fieldsSetup{passdb: map[string]string{"alice@example.com": "anonymous"}})
	if r := fieldsLogin(h.dial(), "sieve", "alice@example.com"); r != `NO "Anonymous login denied"` {
		t.Fatalf("reply %q", r)
	}
	waitCancel(t, la.rec, authID(la.rec))
	if reqs := udb.Requests(); len(reqs) != 0 {
		t.Fatalf("the userdb got %q", reqs)
	}

	h, _, la = fieldsHarness(t, "sieve", fieldsSetup{})
	if r := fieldsLogin(h.dial(), "sieve", ""); !strings.HasPrefix(r, `NO (TRYLATER) "Temporary authentication failure.`) {
		t.Fatalf("an OK without a user: %q", r)
	}
	waitCancel(t, la.rec, authID(la.rec))
}

// A FAIL with a reason sends the reason to the client, as the post-login process does.
func TestUserdbFailReasonReachesTheClient(t *testing.T) {
	want := map[string]string{
		"imap":  "a NO [UNAVAILABLE] Account is locked",
		"pop3":  "-ERR [SYS/TEMP] Account is locked",
		"sieve": `NO "Account is locked"`,
	}
	for _, proto := range protos {
		t.Run(proto, func(t *testing.T) {
			h, udb, _ := fieldsHarness(t, proto, fieldsSetup{userdb: map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com")}})
			udb.FailReason("Account is locked")
			c := h.dial()
			if r := fieldsLogin(c, proto, "alice@example.com"); r != want[proto] {
				t.Fatalf("reply %q, want %q", r, want[proto])
			}
			if !closedBy(c) {
				t.Fatal("the session did not end")
			}
		})
	}
}

// A login the auth cache accepts gets the userdb fields of the REQUEST that the login
// which filled the entry made, and makes no REQUEST of its own.
func TestAuthCacheKeepsTheUserdbFields(t *testing.T) {
	e := newCacheEnvOpts(t, time.Minute, poolCfg, nil)
	e.auth.userdb = map[string]string{"alice@example.com": "destuser=bob@example.com"}
	for i := 1; i <= 2; i++ {
		c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
		c.cmd("2 LOGOUT", "2")
		if n := len(e.master.all()); n != 1 {
			t.Fatalf("login %d: %d REQUESTs, want 1", i, n)
		}
		if n := e.be.has(0, "AUTHENTICATE PLAIN "+b64("bob@example.com\x00dovproxy\x00lab-master-secret")); n != i {
			t.Fatalf("login %d: %d backend logins as the destuser", i, n)
		}
	}
	if e.auth.count() != 1 {
		t.Fatalf("%d auth requests, want 1", e.auth.count())
	}
}

// The pass field stays out of the auth cache. Auth adds it to an OK with proxy, which
// is never cached, also without a userdb socket. A passdb's own pass field is dropped
// from the entry of an OK without proxy.
func TestAuthCacheKeepsNoPass(t *testing.T) {
	for _, c := range []struct {
		name, extra string
		cached      bool
	}{{"with proxy", "proxy\tpass=client-secret", false}, {"without proxy", "pass=client-secret", true}} {
		t.Run(c.name, func(t *testing.T) {
			e := newCacheEnvOpts(t, time.Minute, poolCfg, nil)
			e.auth.extra = map[string]string{"alice@example.com": c.extra}
			e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass").cmd("2 LOGOUT", "2")
			rep, ok := e.ac.Get(e.ac.Key("PLAIN", e.last().cacheFields(), []string{b64("\x00alice@example.com\x00lab-alice-pass")}))
			if ok != c.cached {
				t.Fatalf("cached %v, want %v", ok, c.cached)
			}
			if rep.Has("pass") {
				t.Fatalf("cached reply %+v", rep)
			}
		})
	}
}

// A Decide error that is not a field error fails the login as a temp failure.
func TestOtherDecideErrorIsTempFailure(t *testing.T) {
	defer func(f func(context.Context, []userfields.Field, userfields.Env) (userfields.Result, error)) {
		decideFields = f
	}(decideFields)
	decideFields = func(context.Context, []userfields.Field, userfields.Env) (userfields.Result, error) {
		return userfields.Result{DestUser: "alice@example.com"}, errors.New("broken")
	}
	h, _, _ := fieldsHarness(t, "imap", fieldsSetup{userdb: map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com")}})
	if r := fieldsLogin(h.dial(), "imap", "alice@example.com"); r != "a NO [UNAVAILABLE] Account is temporarily unavailable." {
		t.Fatalf("reply %q", r)
	}
	if n := h.backend.count(); n != 0 {
		t.Fatalf("%d backend connections", n)
	}
}

// The logged-in line names the destuser as the fields spell it whenever it differs
// from the user, a difference in case too.
func TestLoggedInLineNamesTheDestuser(t *testing.T) {
	var logs syncBuf
	h, udb, _ := fieldsHarness(t, "imap", fieldsSetup{
		userdb: map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com", "destuser=Alice@Example.com")},
		deps:   func(d *Deps, _ *Config) { debugLog(d, &logs) }})
	if r := fieldsLogin(h.dial(), "imap", "alice@example.com"); !fieldsLoggedIn("imap", r) {
		t.Fatalf("login: %q", r)
	}
	waitUntil(t, func() bool { return strings.Contains(logs.String(), `msg="logged in"`) })
	if !strings.Contains(logs.String(), "destuser=Alice@Example.com") {
		t.Fatalf("log %s", logs.String())
	}
	if n := len(udb.Requests()); n != 1 {
		t.Fatalf("%d userdb requests: a destuser that differs only in case was looked up", n)
	}
}

// ssl and starttls on a login bound for a backend are ignored, each with a debug line
// that says whether backend.tls reaches the backend over TLS or in plaintext.
func TestIgnoredTLSFieldsAreLogged(t *testing.T) {
	for _, tc := range []struct {
		name  string
		bt    *backend.TLS
		reach string
	}{
		{"plaintext", nil, "in plaintext"},
		{"TLS", backend.NewTLS(x509.NewCertPool(), nil, time.Second), "over TLS"},
		{"b1 in plaintext", backend.NewTLS(x509.NewCertPool(), []string{"b1"}, time.Second), "in plaintext"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs syncBuf
			h, _, _ := fieldsHarness(t, "imap", fieldsSetup{
				userdb: map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com", "host=127.0.0.1", "ssl=yes", "starttls=any-cert")},
				deps: func(d *Deps, _ *Config) {
					debugLog(d, &logs)
					dd := *d.Dialer
					dd.TLS = backend.HoldTLS(tc.bt)
					d.Dialer = &dd
				}})
			if r := fieldsLogin(h.dial(), "imap", "alice@example.com"); tc.bt.Config("b1") == nil && !fieldsLoggedIn("imap", r) {
				t.Fatalf("login: %q", r)
			}
			for _, f := range []string{"ssl", "starttls"} {
				line := "level=DEBUG msg=\"field " + f + " ignored: the login goes to a backend, which dovproxy reaches " + tc.reach + "\""
				if n := strings.Count(logs.String(), line); n != 1 {
					t.Errorf("%d debug lines %s: %s", n, line, logs.String())
				}
			}
		})
	}
}

// A refused dial from one user's source_ip leaves the backend's reachability alone; a
// refused dial without one marks it unreachable, whatever the user's proxy_timeout.
func TestUserDialLeavesBackendReachable(t *testing.T) {
	closed, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := closed.Addr().(*net.TCPAddr).Port
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		fields []string
		marked bool
	}{
		{[]string{"source_ip=192.0.2.123"}, false},
		{[]string{"proxy_timeout=1"}, true},
		{[]string{"proxy_timeout=10"}, true},
		{nil, true},
	} {
		t.Run(strings.Join(c.fields, " "), func(t *testing.T) {
			var mu sync.Mutex
			var calls []string
			h, _, _ := fieldsHarness(t, "imap", fieldsSetup{connect: 5 * time.Second,
				userdb: map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com", c.fields...)},
				deps: func(d *Deps, cfg *Config) {
					cfg.BackendPorts["imap"] = port
					d.OnBackend = func(id string, up bool) {
						mu.Lock()
						calls = append(calls, id)
						mu.Unlock()
					}
				}})
			if r := fieldsLogin(h.dial(), "imap", "alice@example.com"); r != "a NO [UNAVAILABLE] Account is temporarily unavailable." {
				t.Fatalf("reply %q", r)
			}
			mu.Lock()
			defer mu.Unlock()
			if got := len(calls) > 0; got != c.marked {
				t.Fatalf("OnBackend calls %q, want marked %v", calls, c.marked)
			}
		})
	}
}

// A login to a direct host that login_proxy_state holds as down fails at once and is
// not tried again, as login_proxy_connect's disable_reconnect has it.
func TestDirectHostHeldDownGetsNoReconnect(t *testing.T) {
	rec := &recorder{}
	addr := directServer(t, "imap", "127.0.0.2:0", rec)
	host, port, _ := net.SplitHostPort(addr)
	hosts := NewDirectHosts()
	now := time.Now()
	hosts.recs[netip.MustParseAddrPort(addr)] = &directRec{lastSuccess: now.Add(-time.Minute), lastFailure: now, waiting: 1}
	var buf syncBuf
	h, _, _ := fieldsHarness(t, "imap", fieldsSetup{
		passdb: map[string]string{"alice@example.com": "proxy\thost=" + host + "\tport=" + port + "\tproxy_host_immediate_failure_after=10s"},
		deps: func(d *Deps, cfg *Config) {
			d.DirectHosts = hosts
			debugLog(d, &buf)
			for _, st := range cfg.Snap.AllSettings() {
				st.LoginProxyTimeout, st.LoginProxyMaxReconnects = 30*time.Second, 3
			}
		}})
	start := time.Now()
	r := fieldsLogin(h.dial(), "imap", "alice@example.com")
	took := time.Since(start)
	if r != "a NO [UNAVAILABLE] "+loginProxyFailureMsg {
		t.Fatalf("login: %q", r)
	}
	if took >= proxyRetry || strings.Contains(buf.String(), "reconnecting") {
		t.Fatalf("the login took %s and was tried again, want one try:\n%s", took, buf.String())
	}
	if l := rec.all(); len(l) != 0 {
		t.Fatalf("the host down got a connection: %q", l)
	}
}

// A direct host that has been down longer than proxy_host_immediate_failure_after
// fails at once while another connect to it is under way, as login_proxy_connect does.
func TestDirectHostsImmediateFailure(t *testing.T) {
	now := time.Unix(1000, 0)
	h := NewDirectHosts()
	h.now = func() time.Time { return now }
	ap := netip.MustParseAddrPort("198.51.100.7:143")
	c1, err := h.begin(ap, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c1.failed()
	now = now.Add(40 * time.Second)
	c2, err := h.begin(ap, 30*time.Second)
	if err != nil {
		t.Fatal("the first connect after a failure, with none under way, failed at once")
	}
	c2.failed()
	now = now.Add(time.Second)
	// The failure at 1040 comes 41s after the last success, 999.
	c3, err := h.begin(ap, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.begin(ap, 30*time.Second); err == nil || !strings.HasPrefix(err.Error(), "Host has been down for 41 secs (last success was 999)") {
		t.Fatalf("a second connect to a host down 40s: %v", err)
	}
	if _, err = h.begin(ap, 0); err != nil {
		t.Fatalf("proxy_host_immediate_failure_after 0: %v", err)
	}
	c3.connected()
	c4, err := h.begin(ap, 30*time.Second)
	if err != nil {
		t.Fatalf("after a connect worked: %v", err)
	}
	c4.connected()
	if _, err := h.begin(netip.MustParseAddrPort("198.51.100.7:993"), 30*time.Second); err != nil {
		t.Fatalf("another port: %v", err)
	}
}

// proxy_maybe from the userdb counts the addresses of auth_proxy_self as this server:
// the login stays on dovproxy's own backend.
func TestProxyMaybeUsesAuthProxySelf(t *testing.T) {
	h, _, _ := fieldsHarness(t, "imap", fieldsSetup{
		userdb: map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com", "proxy_maybe", "host=198.51.100.50")},
		deps: func(_ *Deps, cfg *Config) {
			cfg.ProxySelf = map[string][]netip.Addr{"imap": {netip.MustParseAddr("198.51.100.50")}}
		}})
	if r := fieldsLogin(h.dial(), "imap", "alice@example.com"); !fieldsLoggedIn("imap", r) {
		t.Fatalf("login: %q", r)
	}
	if h.backend.count() != 1 {
		t.Fatalf("%d backend connections", h.backend.count())
	}
}

// ssl without a port connects to the login binary's TLS port, 993 for IMAP.
func TestSSLWithoutPortTakesTheTLSPort(t *testing.T) {
	caFile, cert := tlsCA(t)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.2:993")
	if err != nil {
		t.Skip("cannot listen on 127.0.0.2:993: ", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	resolveHost = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.2")}, nil
	}
	t.Cleanup(func() { resolveHost = nil })
	rec, alpn := &recorder{}, &recorder{}
	if addr := tlsDirectServerOn(t, "127.0.0.2:993", "imap", cert, true, false, rec, alpn); addr == "" {
		t.Skip("cannot listen on 127.0.0.2:993")
	}
	h, _, _ := fieldsHarness(t, "imap", fieldsSetup{userdb: map[string]userdb.Reply{
		"alice@example.com": userReply("alice@example.com", "host=elsewhere.example.com", "ssl=yes")},
		deps: func(d *Deps, cfg *Config) { cfg.DirectTLS = NewDirectTLS(sslRunner{caFile}) }})
	if r := fieldsLogin(h.dial(), "imap", "alice@example.com"); !fieldsLoggedIn("imap", r) {
		t.Fatalf("login: %q", r)
	}
}

// A passdb reply with proxy and nologin proxies, as client_auth_handle_reply takes the
// proxy branch first. nologin without proxy still refuses.
func TestProxyWithNologinProxies(t *testing.T) {
	for _, proto := range protos {
		t.Run(proto, func(t *testing.T) {
			h, _, _ := fieldsHarness(t, proto, fieldsSetup{
				passdb: map[string]string{"alice@example.com": "proxy\tnologin\treason=Moved\thost=127.0.0.1"},
				userdb: map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com")}})
			if r := fieldsLogin(h.dial(), proto, "alice@example.com"); !fieldsLoggedIn(proto, r) {
				t.Fatalf("login: %q", r)
			}
			if u := backendUser(h.backend); u != "alice@example.com" {
				t.Fatalf("backend login as %q", u)
			}
		})
	}
}

// A REQUEST that got a reply is not canceled: auth forgot the request when it read
// the REQUEST. The next login's AUTH comes after any CANCEL on the one auth
// connection, so once auth has it, a CANCEL would have arrived.
func TestAnsweredRequestIsNotCancelled(t *testing.T) {
	for _, how := range []string{"notfound", "fail", "fail with a reason"} {
		t.Run(how, func(t *testing.T) {
			users := map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com")}
			if how == "notfound" {
				users = nil
			}
			h, udb, la := fieldsHarness(t, "imap", fieldsSetup{userdb: users})
			switch how {
			case "fail":
				udb.Fail(true)
			case "fail with a reason":
				udb.FailReason("Account is locked")
			}
			c := h.dial()
			if r := fieldsLogin(c, "imap", "alice@example.com"); !strings.HasPrefix(r, "a NO [UNAVAILABLE] ") {
				t.Fatalf("reply %q", r)
			}
			if !closedBy(c) {
				t.Fatal("the session did not end")
			}
			first := authID(la.rec)
			fieldsLogin(h.dial(), "imap", "alice@example.com")
			waitUntil(t, func() bool {
				return len(slices.DeleteFunc(la.rec.all(), func(l string) bool { return !strings.HasPrefix(l, "AUTH\t") })) == 2
			})
			if slices.Contains(testCancels(la.rec), "CANCEL\t"+first) {
				t.Fatalf("auth got %q after the REQUEST's reply", testCancels(la.rec))
			}
		})
	}
}

// A login routes by the user the userdb reply names, as LMTP and doveadm do: the
// REQUEST's reply, the USER lookup's without a master socket, and the USER lookup's
// for an OK with proxy to a backend.
func TestLoginRoutesByTheUserdbUser(t *testing.T) {
	for _, c := range []struct {
		name   string
		passdb string
		setup  fieldsSetup
	}{
		{"REQUEST", "", fieldsSetup{}},
		{"no master socket", "", fieldsSetup{noMaster: true}},
		{"proxy to a backend", "proxy\thost=127.0.0.1", fieldsSetup{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			wr := &wantRouter{b: route.Backend{ID: "b1", Address: "127.0.0.1"}, epoch: 1}
			fs := c.setup
			fs.router = wr
			fs.passdb = map[string]string{"alice@example.com": c.passdb}
			fs.userdb = map[string]userdb.Reply{"alice@example.com": userReply("Robert@Example.com", "dovproxy_group=g1")}
			h, _, _ := fieldsHarness(t, "imap", fs)
			if r := fieldsLogin(h.dial(), "imap", "alice@example.com"); !fieldsLoggedIn("imap", r) {
				t.Fatalf("login: %q", r)
			}
			if calls := wr.recorded(); len(calls) != 1 || calls[0].key != "robert@example.com" || calls[0].want.Group != "g1" {
				t.Fatalf("RouteWant calls %+v", calls)
			}
			if u := backendUser(h.backend); u != "alice@example.com" {
				t.Fatalf("backend login as %q, want the login's user", u)
			}
		})
	}
}

// contractRouter is a WantRouter that keeps the contract of route.WantRouter, with
// moves that finish at once. An unassigned user goes to Want.Backend or the first
// backend of Want.Group; an assigned user outside what Want asks for is moved there
// and gets ErrMoving. Route and RouteEpoch move no one.
type contractRouter struct {
	mu       sync.Mutex
	backends []route.Backend
	groups   map[string]string
	assigned map[string]string
	moves    []string
}

func (r *contractRouter) pick(w route.Want) (route.Backend, bool) {
	for _, b := range r.backends {
		if w.Backend != "" && b.ID == w.Backend || w.Backend == "" && r.groups[b.ID] == w.Group {
			return b, true
		}
	}
	return route.Backend{}, false
}

func (r *contractRouter) byID(id string) route.Backend {
	for _, b := range r.backends {
		if b.ID == id {
			return b
		}
	}
	return route.Backend{}
}

func (r *contractRouter) RouteWant(_ context.Context, user string, w route.Want) (route.Backend, uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.pick(w)
	cur, assigned := r.assigned[user]
	switch {
	case !assigned && !ok:
		return route.Backend{}, 0, route.ErrPinUnavailable
	case !assigned:
		r.assigned[user] = b.ID
		return b, 1, nil
	case w.Backend != "" && cur != w.Backend, w.Backend == "" && r.groups[cur] != w.Group:
		r.moves = append(r.moves, user+": "+cur+" to "+b.ID)
		r.assigned[user] = b.ID
		return route.Backend{}, 0, route.ErrMoving
	}
	return r.byID(cur), 1, nil
}

func (r *contractRouter) RouteEpoch(user string) (route.Backend, uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.assigned[user]; ok {
		return r.byID(cur), 1, nil
	}
	r.assigned[user] = r.backends[0].ID
	return r.backends[0], 1, nil
}

func (r *contractRouter) Route(user string) (route.Backend, error) {
	b, _, err := r.RouteEpoch(user)
	return b, err
}

func (r *contractRouter) moved() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.moves)
}

// newContractRouter has b1, the harness's backend, in group g1, and b2 in no group.
func newContractRouter() *contractRouter {
	return &contractRouter{backends: []route.Backend{{ID: "b2", Address: "192.0.2.12"}, {ID: "b1", Address: "127.0.0.1"}},
		groups: map[string]string{"b1": "g1"}, assigned: map[string]string{}}
}

// bob and alice, whose destuser is bob, log in by turns. Every login lands on bob's
// backend and none asks for a move.
func loginsByTurns(t *testing.T, h *harness, cr *contractRouter) {
	t.Helper()
	for i, u := range []string{"bob@example.com", "alice@example.com", "bob@example.com", "alice@example.com", "bob@example.com"} {
		if r := fieldsLogin(h.dial(), "imap", u); !fieldsLoggedIn("imap", r) {
			t.Errorf("login %d as %s: %q", i+1, u, r)
		}
	}
	if m := cr.moved(); len(m) != 0 {
		t.Errorf("moves %q", m)
	}
}

// A destuser whose own fields pin it with a host that is a backend's address routes by
// that pin in the logins of other users too, so its mailstore does not flap between
// backends.
func TestDestuserHostPinDoesNotFlap(t *testing.T) {
	cr := newContractRouter()
	h, _, _ := fieldsHarness(t, "imap", fieldsSetup{router: cr, userdb: map[string]userdb.Reply{
		"bob@example.com":   userReply("bob@example.com", "host=127.0.0.1"),
		"alice@example.com": userReply("alice@example.com", "destuser=bob@example.com")}})
	loginsByTurns(t, h, cr)
}

// Without a userdb socket a destuser's own fields cannot be read, so other users'
// logins route it where it is and ask for no move.
func TestDestuserWithoutUserdbDoesNotFlap(t *testing.T) {
	cr := newContractRouter()
	h, _, _ := fieldsHarness(t, "imap", fieldsSetup{router: cr, noUserdb: true, userdb: map[string]userdb.Reply{
		"bob@example.com":   userReply("bob@example.com", "dovproxy_group=g1"),
		"alice@example.com": userReply("alice@example.com", "destuser=bob@example.com")}})
	loginsByTurns(t, h, cr)
}

// masterRelay is a master socket that runs before before it hands each connection to
// the socket at path.
func masterRelay(t *testing.T, path string, before func()) string {
	relay := filepath.Join(t.TempDir(), "auth-master")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", relay)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			before()
			go func() {
				defer func() { _ = c.Close() }()
				u, err := (&net.Dialer{}).DialContext(t.Context(), "unix", path)
				if err != nil {
					return
				}
				defer func() { _ = u.Close() }()
				go func() { _, _ = io.Copy(u, c) }()
				_, _ = io.Copy(c, u)
			}()
		}
	}()
	return relay
}

// A reload that replaces the auth client between a login's OK and its REQUEST leaves
// the old connection open until the REQUEST is answered: auth drops the requests it
// keeps when the connection closes. The connection closes once the REQUEST is done.
func TestNewAuthClientKeepsTheRequest(t *testing.T) {
	var auth *authclient.Client
	var la *loginAuth
	var h *harness
	h, _, la = fieldsHarness(t, "imap", fieldsSetup{
		userdb: map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com")},
		deps: func(d *Deps, _ *Config) {
			auth = d.Auth
			master := d.Master.Path
			d.Master = &userdb.Client{Path: masterRelay(t, master, func() {
				auth.Close()
				deadline := time.Now().Add(time.Second)
				for time.Now().Before(deadline) && !slices.Contains(la.rec.all(), "closed") {
					time.Sleep(10 * time.Millisecond)
				}
			}), Timeout: 5 * time.Second}
		}})
	if r := fieldsLogin(h.dial(), "imap", "alice@example.com"); !fieldsLoggedIn("imap", r) {
		t.Fatalf("login: %q", r)
	}
	waitUntil(t, func() bool { return slices.Contains(la.rec.all(), "closed") })
}

// A failed login that drops the user while another login's REQUEST is out keeps that
// login out of the auth cache: the next login goes to auth.
func TestAuthCacheStoresNothingAfterADrop(t *testing.T) {
	e := newCacheEnvOpts(t, time.Minute, poolCfg, nil)
	e.auth.onUserdb = func() {
		c := e.h.dialFrom("127.0.0.1")
		c.line()
		c.send("1 LOGIN alice@example.com wrong-pass\r\n")
		if l := c.line(); !strings.HasPrefix(l, "1 NO ") {
			t.Errorf("the wrong password: %q", l)
		}
	}
	e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass").cmd("2 LOGOUT", "2")
	if n := e.auth.count(); n != 2 {
		t.Fatalf("%d auth requests, want 2", n)
	}
	e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass").cmd("2 LOGOUT", "2")
	if n := e.auth.count(); n != 3 {
		t.Fatalf("%d auth requests: the login after the drop came from the cache", n)
	}
}

// A login the auth cache accepts routes by the user the userdb reply of the login that
// filled the entry named. The session cache serves only a login routed by its own user.
func TestAuthCacheHitRoutesByTheUserdbUser(t *testing.T) {
	e := newCacheEnvOpts(t, time.Minute, poolCfg, nil)
	e.auth.userdbName = map[string]string{"alice@example.com": "Robert@Example.com"}
	e.router.Set(map[string]string{"alice@example.com": "b1", "robert@example.com": "b1"}, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	for i := 1; i <= 2; i++ {
		e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass").cmd("2 LOGOUT", "2")
		s := e.last()
		s.mu.Lock()
		key := s.user
		s.mu.Unlock()
		if key != "robert@example.com" {
			t.Fatalf("login %d routed by %q", i, key)
		}
	}
	if e.auth.count() != 1 || len(e.master.all()) != 1 {
		t.Fatalf("%d auth requests and %d REQUESTs, want 1 and 1", e.auth.count(), len(e.master.all()))
	}
	time.Sleep(200 * time.Millisecond)
	if e.pool.Len() != 0 {
		t.Fatal("a login routed by another user's name parked its connection")
	}
}

// A proxy OK whose passdb fields fail to decide stores nothing in the auth cache. Here
// the backend's name does not resolve at the first login. The retry, once it does, goes
// to auth and gets the userdb reply, which names the user it routes by.
func TestFailedProxyDecideIsNotCached(t *testing.T) {
	var resolves atomic.Bool
	resolveHost = func(context.Context, string) ([]netip.Addr, error) {
		if !resolves.Load() {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	t.Cleanup(func() { resolveHost = nil })
	wr := &wantRouter{b: route.Backend{ID: "b1", Address: "127.0.0.1"}, epoch: 1}
	h, udb, la := fieldsHarness(t, "imap", fieldsSetup{router: wr,
		passdb: map[string]string{"alice@example.com": "proxy\thost=127.0.0.1"},
		userdb: map[string]userdb.Reply{"alice@example.com": userReply("Robert@Example.com")},
		deps: func(d *Deps, _ *Config) {
			d.Backends = func() []route.Backend { return []route.Backend{{ID: "b1", Address: "b1.example.test"}} }
			d.CacheSources = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
			d.AuthCache = cache.NewAuthCache(time.Minute)
		}})
	if r := fieldsLogin(h.dialFrom("127.0.0.1"), "imap", "alice@example.com"); !strings.HasPrefix(r, "a NO [UNAVAILABLE] Temporary authentication failure.") {
		t.Fatalf("login while the backend's name does not resolve: %q", r)
	}
	resolves.Store(true)
	if r := fieldsLogin(h.dialFrom("127.0.0.1"), "imap", "alice@example.com"); !fieldsLoggedIn("imap", r) {
		t.Fatalf("login once it resolves: %q", r)
	}
	if calls := wr.recorded(); len(calls) != 1 || calls[0].key != "robert@example.com" {
		t.Fatalf("RouteWant calls %+v", calls)
	}
	auths := 0
	for _, l := range la.rec.all() {
		if strings.HasPrefix(l, "AUTH\t") {
			auths++
		}
	}
	if auths != 2 {
		t.Fatalf("auth got %d requests, want 2: the retry came from the cache", auths)
	}
	if reqs := udb.Requests(); len(reqs) != 1 {
		t.Fatalf("the userdb got %q, want one USER lookup", reqs)
	}
}

// An OK with proxy is never stored in the auth cache, since whether its host is a
// backend can change between logins. Once the host becomes a backend, the next login
// looks the user up and routes by the name the userdb reply gives. Once the backend
// goes, the next login goes to the host on its passdb fields alone.
func TestProxyOKIsNotCached(t *testing.T) {
	// login logs alice in twice from a cache source. Her passdb sends proxy to a
	// direct server on 127.0.0.2, which is backend b2 at the logins b2At names.
	login := func(t *testing.T, b2At [2]bool, udb userdb.Reply) (*recorder, *wantRouter) {
		rec := &recorder{}
		host, port, _ := net.SplitHostPort(directServer(t, "imap", "127.0.0.2:0", rec))
		var backends atomic.Pointer[[]route.Backend]
		wr := &wantRouter{b: route.Backend{ID: "b1", Address: "127.0.0.1"}, epoch: 1}
		h, _, la := fieldsHarness(t, "imap", fieldsSetup{router: wr,
			passdb: map[string]string{"alice@example.com": "proxy\thost=" + host + "\tport=" + port},
			userdb: map[string]userdb.Reply{"alice@example.com": udb, "fieldsdest@example.com": userReply("fieldsdest@example.com")},
			deps: func(d *Deps, _ *Config) {
				d.Backends = func() []route.Backend { return *backends.Load() }
				d.CacheSources = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
				d.AuthCache = cache.NewAuthCache(time.Minute)
			}})
		for i, b2 := range b2At {
			bs := []route.Backend{{ID: "b1", Address: "127.0.0.1"}}
			if b2 {
				bs = append(bs, route.Backend{ID: "b2", Address: host})
			}
			backends.Store(&bs)
			if r := fieldsLogin(h.dialFrom("127.0.0.1"), "imap", "alice@example.com"); !fieldsLoggedIn("imap", r) {
				t.Fatalf("login %d: %q", i+1, r)
			}
		}
		auths := 0
		for _, l := range la.rec.all() {
			if strings.HasPrefix(l, "AUTH\t") {
				auths++
			}
		}
		if auths != 2 {
			t.Errorf("auth got %d requests, want 2: the second login came from the cache", auths)
		}
		return rec, wr
	}
	t.Run("the host becomes a backend", func(t *testing.T) {
		_, wr := login(t, [2]bool{false, true}, userReply("Robert@Example.com"))
		if calls := wr.recorded(); len(calls) != 1 || calls[0].key != "robert@example.com" || calls[0].want.Backend != "b2" {
			t.Fatalf("RouteWant calls %+v, want one for robert@example.com pinned to b2", calls)
		}
	})
	t.Run("the backend goes", func(t *testing.T) {
		rec, _ := login(t, [2]bool{true, false}, userReply("alice@example.com", "destuser=fieldsdest@example.com"))
		if n := strings.Count(strings.Join(rec.all(), "\n"), "AUTHENTICATE PLAIN "); n != 1 {
			t.Fatalf("the direct host saw %d logins, want 1", n)
		}
		if u := backendUser(rec); u != "alice@example.com" {
			t.Fatalf("the direct host saw a login as %q, want the passdb's user", u)
		}
	})
}

// An auth cache entry holds the userdb reply that the sockets of its login gave. After
// a reload that adds a socket or removes both, the next login goes to auth and gets
// the userdb reply the new sockets give, and the entry it stores serves the login after.
func TestAuthCacheEntryFollowsTheSockets(t *testing.T) {
	// logins logs alice in three times from a cache source and reloads after the first.
	// Her userdb names robert@example.com and pins him to b1. It returns each login's
	// RouteWant key and pinned backend.
	logins := func(t *testing.T, add bool) []string {
		wr := &wantRouter{b: route.Backend{ID: "b1", Address: "127.0.0.1"}, epoch: 1}
		h, udb, la := fieldsHarness(t, "imap", fieldsSetup{router: wr, noMaster: add, noUserdb: add,
			userdb: map[string]userdb.Reply{"alice@example.com": userReply("Robert@Example.com", "dovproxy_backend=b1")},
			deps: func(d *Deps, _ *Config) {
				d.CacheSources = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
				d.AuthCache = cache.NewAuthCache(time.Minute)
			}})
		for i := range 3 {
			if i == 1 {
				h.reload(func(d *Deps) {
					d.Master, d.Userdb = nil, nil
					if add {
						d.Userdb = &userdb.Client{Path: udb.Path, Timeout: 5 * time.Second}
					}
				})
			}
			if r := fieldsLogin(h.dialFrom("127.0.0.1"), "imap", "alice@example.com"); !fieldsLoggedIn("imap", r) {
				t.Fatalf("login %d: %q", i+1, r)
			}
		}
		auths := 0
		for _, l := range la.rec.all() {
			if strings.HasPrefix(l, "AUTH\t") {
				auths++
			}
		}
		if auths != 2 {
			t.Errorf("auth got %d requests, want 2: the first login and the first after the reload", auths)
		}
		recs := wr.recorded()
		got := make([]string, 0, len(recs))
		for _, c := range recs {
			got = append(got, c.key+" "+c.want.Backend)
		}
		return got
	}
	t.Run("a reload adds the userdb socket", func(t *testing.T) {
		want := []string{"alice@example.com ", "robert@example.com b1", "robert@example.com b1"}
		if got := logins(t, true); !slices.Equal(got, want) {
			t.Fatalf("RouteWant calls %q, want %q", got, want)
		}
	})
	t.Run("a reload removes both sockets", func(t *testing.T) {
		want := []string{"robert@example.com b1", "alice@example.com ", "alice@example.com "}
		if got := logins(t, false); !slices.Equal(got, want) {
			t.Fatalf("RouteWant calls %q, want %q", got, want)
		}
	})
}
