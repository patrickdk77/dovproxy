package frontend

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
	"dovproxy/internal/userdb/userdbtest"
)

type wantCall struct {
	key  string
	want route.Want
}

// wantRouter is a fake router with RouteWant that answers every user with b, epoch
// and err, and records each RouteWant.
type wantRouter struct {
	mu    sync.Mutex
	calls []wantCall
	b     route.Backend
	epoch uint64
	err   error
}

func (r *wantRouter) RouteWant(_ context.Context, user string, w route.Want) (route.Backend, uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, wantCall{user, w})
	return r.b, r.epoch, r.err
}

func (r *wantRouter) Route(string) (route.Backend, error) { return r.b, nil }

func (r *wantRouter) RouteEpoch(string) (route.Backend, uint64, error) { return r.b, r.epoch, nil }

func (r *wantRouter) recorded() []wantCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]wantCall(nil), r.calls...)
}

type fieldsSetup struct {
	passdb  map[string]string
	userdb  map[string]userdb.Reply
	router  route.Router
	connect time.Duration
	// noMaster leaves the master socket out, and noUserdb the userdb socket.
	noMaster, noUserdb bool
	deps               func(*Deps, *Config)
}

// fieldsHarness is a harness whose auth socket of type login returns passdb fields,
// whose master socket answers each login's REQUEST and whose userdb socket each USER
// with the userdb fields, and whose backend b1 is the fake backend on 127.0.0.1.
func fieldsHarness(t *testing.T, proto string, fs fieldsSetup) (*harness, *userdbtest.Server, *loginAuth) {
	udb := userdbtest.NewServer(t, fs.userdb)
	la := newLoginAuth(t, fs.passdb)
	udb.Logins(la.user)
	h := newHarness(t, proto, map[string]string{"alice@example.com": "b1", "fieldsdest@example.com": "b1"}, func(d *Deps, c *Config) {
		d.Auth = &authclient.Client{Path: la.path, Timeout: 5 * time.Second}
		if !fs.noUserdb {
			d.Userdb = &userdb.Client{Path: udb.Path, Timeout: 5 * time.Second}
		}
		if !fs.noMaster {
			d.Master = &userdb.Client{Path: udb.Path, Timeout: 5 * time.Second}
		}
		if fs.deps != nil {
			defer fs.deps(d, c)
		}
		d.Backends = func() []route.Backend { return []route.Backend{{ID: "b1", Address: "127.0.0.1"}} }
		if fs.router != nil {
			d.Router = fs.router
		}
		if fs.connect != 0 {
			dd := *d.Dialer
			dd.Connect = fs.connect
			d.Dialer = &dd
		}
	})
	return h, udb, la
}

func userReply(user string, fields ...string) userdb.Reply {
	r := userdb.Reply{User: user}
	for _, f := range fields {
		k, v, _ := strings.Cut(f, "=")
		r.Fields = append(r.Fields, userdb.Field{Key: k, Value: v})
	}
	return r
}

// fieldsLogin logs user in on a fresh connection and returns the reply to the login.
func fieldsLogin(c *client, proto, user string) string {
	c.t.Helper()
	switch proto {
	case "imap":
		c.line()
		c.send("a LOGIN " + user + " pw\r\n")
		return c.line()
	case "pop3":
		c.line()
		c.send("USER " + user + "\r\n")
		c.line()
		c.send("PASS pw\r\n")
		return c.line()
	}
	c.until("OK")
	c.send(`AUTHENTICATE "PLAIN" "` + b64("\x00"+user+"\x00pw") + "\"\r\n")
	return c.line()
}

func fieldsLoggedIn(proto, reply string) bool {
	switch proto {
	case "imap":
		return strings.HasPrefix(reply, "a OK ")
	case "pop3":
		return strings.HasPrefix(reply, "+OK ")
	}
	return strings.HasPrefix(reply, "OK ")
}

// backendUser is the user the newest master login on rec logged in as.
func backendUser(rec *recorder) string {
	lines := rec.all()
	for i := len(lines) - 1; i >= 0; i-- {
		l := lines[i]
		for _, p := range []string{"P2 AUTHENTICATE PLAIN ", "AUTH PLAIN ", `AUTHENTICATE "PLAIN" "`} {
			if b, ok := strings.CutPrefix(l, p); ok {
				u, _, _ := strings.Cut(unb64(strings.Trim(b, `"`)), "\x00")
				return u
			}
		}
	}
	return ""
}

func closedBy(c *client) bool {
	_, err := c.tryLine(2 * time.Second)
	return errors.Is(err, io.EOF)
}

var protos = []string{"imap", "pop3", "sieve"}

// After auth's OK the userdb fields come from a master REQUEST for the login's own
// request: the client PID of the auth connection, the request's ID and the cookie. A
// destuser that names another user is looked up on its own.
func TestLoginLooksUpTheUserdb(t *testing.T) {
	for _, proto := range protos {
		t.Run(proto, func(t *testing.T) {
			h, udb, la := fieldsHarness(t, proto, fieldsSetup{userdb: map[string]userdb.Reply{
				"alice@example.com":      userReply("alice@example.com", "destuser=fieldsdest@example.com"),
				"fieldsdest@example.com": userReply("fieldsdest@example.com")}})
			c := h.dial()
			if r := fieldsLogin(c, proto, "alice@example.com"); !fieldsLoggedIn(proto, r) {
				t.Fatalf("login: %q", r)
			}
			cpid := strings.TrimPrefix(la.rec.find("CPID\t"), "CPID\t")
			auth := strings.Split(la.rec.find("AUTH\t"), "\t")
			local := c.c.LocalAddr().(*net.TCPAddr)
			lport := strings.Split(h.addr, ":")[1]
			want := []string{"REQUEST\t1\t" + cpid + "\t" + auth[1] + "\t" + loginCookie,
				"USER\t1\tfieldsdest@example.com\tprotocol=" + proto + "\tlip=127.0.0.1\tlport=" + lport + "\trip=127.0.0.1\trport=" + strconv.Itoa(local.Port)}
			if reqs := udb.Requests(); !slices.Equal(reqs, want) {
				t.Fatalf("userdb requests %q, want %q", reqs, want)
			}
			if u := backendUser(h.backend); u != "fieldsdest@example.com" {
				t.Fatalf("backend login as %q, want the destuser", u)
			}
			if slices.ContainsFunc(la.rec.all(), func(l string) bool { return strings.HasPrefix(l, "CANCEL\t") }) {
				t.Fatal("a login the REQUEST took was canceled")
			}
		})
	}
}

func TestUserdbFailureAfterAuth(t *testing.T) {
	want := map[string]string{
		"imap":  "a NO [UNAVAILABLE] Internal error occurred. Refer to server log for more information.",
		"pop3":  "-ERR [SYS/TEMP] Internal error occurred. Refer to server log for more information.",
		"sieve": `NO "Internal error occurred. Refer to server log for more information."`,
	}
	for _, proto := range protos {
		for _, how := range []string{"notfound", "fail"} {
			t.Run(proto+" "+how, func(t *testing.T) {
				users := map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com")}
				if how == "notfound" {
					users = nil
				}
				h, udb, _ := fieldsHarness(t, proto, fieldsSetup{userdb: users})
				udb.Fail(how == "fail")
				c := h.dial()
				if r := fieldsLogin(c, proto, "alice@example.com"); r != want[proto] {
					t.Fatalf("reply %q, want %q", r, want[proto])
				}
				if !closedBy(c) {
					t.Fatal("the session did not end")
				}
				if n := h.backend.count(); n != 0 {
					t.Fatalf("%d backend connections", n)
				}
			})
		}
	}
}

func TestRouteWantFailures(t *testing.T) {
	want := map[string]string{
		"imap":  "a NO [UNAVAILABLE] Account is temporarily unavailable.",
		"pop3":  "-ERR [SYS/TEMP] Account is temporarily unavailable.",
		"sieve": `NO (TRYLATER) "Account is temporarily unavailable."`,
	}
	for _, proto := range protos {
		for _, err := range []error{route.ErrMoving, route.ErrPinUnavailable} {
			t.Run(proto+" "+err.Error(), func(t *testing.T) {
				wr := &wantRouter{err: err}
				h, _, _ := fieldsHarness(t, proto, fieldsSetup{router: wr, userdb: map[string]userdb.Reply{
					"alice@example.com": userReply("alice@example.com", "dovproxy_backend=b9")}})
				c := h.dial()
				if r := fieldsLogin(c, proto, "alice@example.com"); r != want[proto] {
					t.Fatalf("reply %q, want %q", r, want[proto])
				}
				if n := h.backend.count(); n != 0 {
					t.Fatalf("%d backend connections", n)
				}
				if calls := wr.recorded(); len(calls) != 1 || calls[0].want.Backend != "b9" {
					t.Fatalf("RouteWant calls %+v", calls)
				}
			})
		}
	}
}

func TestFieldsReachRouteWant(t *testing.T) {
	wr := &wantRouter{b: route.Backend{ID: "b1", Address: "127.0.0.1"}, epoch: 3}
	h, _, _ := fieldsHarness(t, "imap", fieldsSetup{router: wr,
		passdb: map[string]string{"alice@example.com": "dovproxy_backend=b1\tdovproxy_group=passdb-group"},
		userdb: map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com", "dovproxy_group=g1")}})
	c := h.dial()
	if r := fieldsLogin(c, "imap", "alice@example.com"); !fieldsLoggedIn("imap", r) {
		t.Fatalf("login: %q", r)
	}
	calls := wr.recorded()
	if len(calls) != 1 || calls[0] != (wantCall{"alice@example.com", route.Want{Backend: "b1", Group: "g1"}}) {
		t.Fatalf("RouteWant calls %+v", calls)
	}
}

// A destuser that names another user routes by that user's own fields from a USER
// lookup, read as that user's own login reads them, and by the user its reply names;
// the login user's pin and group are left out. A destuser the userdb does not know ends
// the session as a user the lookup after login does not find, and one whose fields
// refuse a login gets the temp failure.
func TestDestuserRoutesByItsOwnFields(t *testing.T) {
	wr := &wantRouter{b: route.Backend{ID: "b1", Address: "127.0.0.1"}, epoch: 3}
	h, _, _ := fieldsHarness(t, "imap", fieldsSetup{router: wr,
		passdb: map[string]string{"alice@example.com": "dovproxy_backend=b1\tdovproxy_group=passdb-group", "carol@example.com": "destuser=nobody@example.com",
			"dave@example.com": "destuser=erin@example.com"},
		userdb: map[string]userdb.Reply{
			"alice@example.com": userReply("alice@example.com", "dovproxy_group=g1", "destuser=Bob@Example.com"),
			"carol@example.com": userReply("carol@example.com"),
			"dave@example.com":  userReply("dave@example.com"),
			"erin@example.com":  userReply("erin@example.com", "dovproxy_backend=b2", "host=198.51.100.7"),
			"Bob@Example.com":   userReply("robert@example.com", "dovproxy_group=g2", "host=127.0.0.1")}})
	if r := fieldsLogin(h.dial(), "imap", "alice@example.com"); !fieldsLoggedIn("imap", r) {
		t.Fatalf("login: %q", r)
	}
	calls := wr.recorded()
	if len(calls) != 1 || calls[0] != (wantCall{"robert@example.com", route.Want{Backend: "b1", Group: "g2"}}) {
		t.Fatalf("RouteWant calls %+v", calls)
	}
	if u := backendUser(h.backend); u != "Bob@Example.com" {
		t.Fatalf("backend login as %q", u)
	}
	c := h.dial()
	if r := fieldsLogin(c, "imap", "carol@example.com"); r != "a NO [UNAVAILABLE] "+postLoginFailMsg {
		t.Fatalf("a destuser the userdb does not know: %q", r)
	}
	if !closedBy(c) {
		t.Fatal("the session did not end")
	}
	if r := fieldsLogin(h.dial(), "imap", "dave@example.com"); r != "a NO [UNAVAILABLE] Account is temporarily unavailable." {
		t.Fatalf("a destuser whose fields refuse a login: %q", r)
	}
	if len(wr.recorded()) != 1 {
		t.Fatal("routed a login whose destuser has no usable fields")
	}
}

// Without RouteWant the route stands only when it is the backend the fields pin and
// the user has no group: no other backend is picked.
func TestFieldsWithoutRouteWant(t *testing.T) {
	for _, c := range []struct {
		field string
		ok    bool
	}{{"dovproxy_backend=b1", true}, {"dovproxy_backend=b2", false}, {"dovproxy_group=g1", false}, {"host=127.0.0.1", true}} {
		t.Run(c.field, func(t *testing.T) {
			h, _, _ := fieldsHarness(t, "imap", fieldsSetup{userdb: map[string]userdb.Reply{
				"alice@example.com": userReply("alice@example.com", c.field)}})
			cl := h.dial()
			r := fieldsLogin(cl, "imap", "alice@example.com")
			if fieldsLoggedIn("imap", r) != c.ok {
				t.Fatalf("reply %q", r)
			}
			if !c.ok && h.backend.count() != 0 {
				t.Fatal("a backend saw the login")
			}
		})
	}
}

// directServer is an IMAP, POP3 or ManageSieve server on addr that takes any master
// login and records what it read.
func directServer(t *testing.T, proto, addr string, rec *recorder) string {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
	if err != nil {
		t.Skip("no second loopback address: ", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				send := func(s string) {
					if _, err := io.WriteString(c, s+"\r\n"); err != nil {
						_ = c.Close()
					}
				}
				switch proto {
				case "imap":
					send("* OK [CAPABILITY IMAP4rev1 SASL-IR ID] elsewhere ready")
				case "pop3":
					send("+OK [XCLIENT] elsewhere ready")
				default:
					send(`"SASL" "PLAIN"`)
					send(`"XCLIENT"`)
					send(`OK "elsewhere ready"`)
				}
				r := bufio.NewReader(c)
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					l = strings.TrimRight(l, "\r\n")
					rec.add(l)
					switch {
					case strings.HasPrefix(l, "P1 ID "):
						send("P1 OK Trusted ID completed.")
					case strings.HasPrefix(l, "P2 AUTHENTICATE "):
						send("P2 OK [CAPABILITY IMAP4rev1 ELSEWHERE] Logged in")
					case strings.HasPrefix(l, "XCLIENT "):
						if proto == "pop3" {
							send("+OK Updated")
						} else {
							send(`OK "Updated"`)
						}
					case strings.HasPrefix(l, "AUTH PLAIN "):
						send("+OK Logged in.")
					case strings.HasPrefix(l, "AUTHENTICATE "):
						send(`OK "Logged in."`)
					default:
						send("ECHO " + l)
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestDirectHost(t *testing.T) {
	for _, proto := range protos {
		t.Run(proto, func(t *testing.T) {
			rec := &recorder{}
			addr := directServer(t, proto, "127.0.0.2:0", rec)
			host, port, _ := net.SplitHostPort(addr)
			wr := &wantRouter{b: route.Backend{ID: "b1", Address: "127.0.0.1"}, epoch: 1}
			h, _, _ := fieldsHarness(t, proto, fieldsSetup{router: wr, userdb: map[string]userdb.Reply{
				"alice@example.com": userReply("alice@example.com", "host="+host, "port="+port, "destuser=old@example.net", "proxy_not_trusted")}})
			c := h.dial()
			if r := fieldsLogin(c, proto, "alice@example.com"); !fieldsLoggedIn(proto, r) {
				t.Fatalf("login: %q", r)
			}
			if u := backendUser(rec); u != "old@example.net" {
				t.Fatalf("direct login as %q, want the destuser", u)
			}
			for _, l := range rec.all() {
				if strings.HasPrefix(l, "P1 ID ") || strings.HasPrefix(l, "XCLIENT ") {
					t.Fatalf("sent %q with proxy_not_trusted", l)
				}
			}
			if n := h.backend.count(); n != 0 {
				t.Fatalf("%d connections to the backend", n)
			}
			if calls := wr.recorded(); len(calls) != 0 {
				t.Fatalf("a direct host was routed: %+v", calls)
			}
			var s *Session
			select {
			case s = <-h.sessions:
			case <-time.After(5 * time.Second):
				t.Fatal("no session")
			}
			if s.CheckRoute(wr) {
				t.Fatal("a route check closed a session on a direct host")
			}
		})
	}
}

func TestProxyTimeoutReplacesLoginProxyTimeout(t *testing.T) {
	h, _, _ := fieldsHarness(t, "imap", fieldsSetup{userdb: map[string]userdb.Reply{
		"alice@example.com":      userReply("alice@example.com"),
		"fieldsdest@example.com": userReply("fieldsdest@example.com", "proxy_timeout=5")},
		deps: func(_ *Deps, cfg *Config) {
			for _, st := range cfg.Snap.AllSettings() {
				st.LoginProxyTimeout = time.Nanosecond
			}
		}})
	if r := fieldsLogin(h.dial(), "imap", "alice@example.com"); r != "a NO [UNAVAILABLE] Account is temporarily unavailable." {
		t.Fatalf("a 1ns login_proxy_timeout let the login through: %q", r)
	}
	if r := fieldsLogin(h.dial(), "imap", "fieldsdest@example.com"); !fieldsLoggedIn("imap", r) {
		t.Fatalf("proxy_timeout=5 did not replace login_proxy_timeout: %q", r)
	}
}

func TestNologinFromTheUserdb(t *testing.T) {
	want := map[string][2]string{
		"imap":  {"a NO [CONTACTADMIN] Moved to the new server", "a NO [CONTACTADMIN] Login disabled for this user"},
		"pop3":  {"-ERR [AUTH] Moved to the new server", "-ERR [AUTH] Login disabled for this user"},
		"sieve": {`NO "Moved to the new server"`, `NO "Login disabled for this user"`},
	}
	for _, proto := range protos {
		t.Run(proto, func(t *testing.T) {
			h, _, _ := fieldsHarness(t, proto, fieldsSetup{userdb: map[string]userdb.Reply{
				"alice@example.com":      userReply("alice@example.com", "nologin=y", "reason=Moved to the new server"),
				"fieldsdest@example.com": userReply("fieldsdest@example.com", "nologin=y")}})
			if r := fieldsLogin(h.dial(), proto, "alice@example.com"); r != want[proto][0] {
				t.Fatalf("reply %q, want %q", r, want[proto][0])
			}
			if r := fieldsLogin(h.dial(), proto, "fieldsdest@example.com"); r != want[proto][1] {
				t.Fatalf("reply %q, want %q", r, want[proto][1])
			}
			if n := h.backend.count(); n != 0 {
				t.Fatalf("%d backend connections", n)
			}
		})
	}
}

func TestPassdbNologinSkipsTheUserdb(t *testing.T) {
	h, udb, _ := fieldsHarness(t, "imap", fieldsSetup{passdb: map[string]string{"alice@example.com": "nologin\treason=From the passdb"}})
	if r := fieldsLogin(h.dial(), "imap", "alice@example.com"); r != "a NO [CONTACTADMIN] From the passdb" {
		t.Fatalf("reply %q", r)
	}
	if reqs := udb.Requests(); len(reqs) != 0 {
		t.Fatalf("userdb asked after a passdb nologin: %q", reqs)
	}
}

func TestRefusingFieldReplies(t *testing.T) {
	resolveHost = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such host") }
	t.Cleanup(func() { resolveHost = nil })
	for _, c := range []struct {
		field  string
		prefix map[string]string
	}{
		{"port=0", map[string]string{"imap": "a NO [UNAVAILABLE] Temporary authentication failure.\r",
			"pop3": "-ERR [SYS/TEMP] Temporary authentication failure.\r", "sieve": `NO (TRYLATER) "Temporary authentication failure."` + "\r"}},
		{"host=nowhere.invalid", map[string]string{"imap": "a NO [UNAVAILABLE] Temporary authentication failure. [",
			"pop3": "-ERR [SYS/TEMP] Temporary authentication failure. [", "sieve": `NO (TRYLATER) "Temporary authentication failure. [`}},
		{"dovproxy_backend=b1\x00host=198.51.100.7", map[string]string{"imap": "a NO [UNAVAILABLE] Account is temporarily unavailable.\r",
			"pop3": "-ERR [SYS/TEMP] Account is temporarily unavailable.\r", "sieve": `NO (TRYLATER) "Account is temporarily unavailable."` + "\r"}},
		{"destuser=bob\x01@example.com", map[string]string{"imap": "a NO [AUTHENTICATIONFAILED] Authentication failed.\r",
			"pop3": "-ERR [AUTH] Authentication failed.\r", "sieve": `NO "Authentication failed."` + "\r"}},
	} {
		for _, proto := range protos {
			t.Run(proto+" "+c.field, func(t *testing.T) {
				h, _, _ := fieldsHarness(t, proto, fieldsSetup{userdb: map[string]userdb.Reply{
					"alice@example.com": userReply("alice@example.com", strings.Split(c.field, "\x00")...)}})
				if r := fieldsLogin(h.dial(), proto, "alice@example.com"); !strings.HasPrefix(r+"\r", c.prefix[proto]) {
					t.Fatalf("reply %q, want %q", r, c.prefix[proto])
				}
				if n := h.backend.count(); n != 0 {
					t.Fatalf("%d backend connections", n)
				}
			})
		}
	}
}

func TestSessionCacheFieldFromTheUserdb(t *testing.T) {
	e := newCacheEnvOpts(t, time.Minute, poolCfg, nil)
	e.auth.userdb = map[string]string{"alice@example.com": "dovproxy_session_cache=no",
		"nocache@example.com": "dovproxy_session_cache=yes", "bob@example.com": "destuser=alice@example.com"}
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.cmd("2 LOGOUT", "2")
	waitUntil(t, func() bool { return e.be.has(1, "2 LOGOUT") == 1 })
	if e.pool.Len() != 0 {
		t.Fatal("dovproxy_session_cache=no from the userdb parked the connection")
	}
	c = e.login(t, "127.0.0.1", "bob@example.com", "lab-bob-pass")
	c.cmd("2 LOGOUT", "2")
	waitUntil(t, func() bool { return e.be.has(2, "2 LOGOUT") == 1 })
	if e.pool.Len() != 0 {
		t.Fatal("a login with another user's destuser parked the connection")
	}
	c = e.login(t, "127.0.0.1", "nocache@example.com", "pw")
	c.cmd("2 LOGOUT", "2")
	waitUntil(t, func() bool { return e.pool.Len() == 1 })
}

// A login whose proxy TTL ran out is refused before routing asks the cluster for an
// assignment.
func TestProxyLoopRoutesNothing(t *testing.T) {
	wr := &wantRouter{b: route.Backend{ID: "b1", Address: "127.0.0.1"}, epoch: 1}
	udb := userdbtest.NewServer(t, map[string]userdb.Reply{"alice@example.com": userReply("alice@example.com")})
	h := newHarness(t, "imap", labUsers, trustAll, func(d *Deps, _ *Config) {
		d.Userdb = &userdb.Client{Path: udb.Path, Timeout: 5 * time.Second}
		d.Router = wr
	})
	c := h.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"a ID (\"x-proxy-ttl\" \"1\")\r\n", "* ID (\"name\" \"Dovecot\")\na OK Trusted ID completed."},
		{"b LOGIN alice@example.com lab-alice-pass\r\n", "b NO [SERVERBUG] Account is temporarily unavailable."},
	})
	if calls := wr.recorded(); len(calls) != 0 {
		t.Fatalf("routed a looping login: %+v", calls)
	}
}
