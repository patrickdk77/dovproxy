package frontend

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/bans"
	"dovproxy/internal/cache"
	"dovproxy/internal/config"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/metrics"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

type banRig struct {
	e   *bans.Engine
	tab *bans.Local
	m   *metrics.Bans
}

// newBanRig is an engine with the default bans block that mod changes, a Local table
// and the in-memory counts.
func newBanRig(t *testing.T, mod func(*config.Bans)) *banRig {
	t.Helper()
	b := config.Defaults().Bans
	if mod != nil {
		mod(&b)
	}
	r := &banRig{tab: bans.NewLocal()}
	r.e = &bans.Engine{ID: "p1", Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Table: r.tab, Good: r.tab, Counts: bans.NewMemory()}
	r.m = metrics.NewBans(prometheus.NewRegistry(), r.e.Active)
	r.e.Metrics = r.m
	r.e.SetConfig(&b)
	t.Cleanup(r.e.Stop)
	return r
}

func (r *banRig) deps(d *Deps, _ *Config) { d.Bans = r.e }

func (r *banRig) ban(t *testing.T, kind, target string) {
	t.Helper()
	now := time.Now()
	if _, err := r.tab.CommitBan(t.Context(), bans.Ban{Kind: kind, Target: target, Start: now, Until: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
}

func (r *banRig) banned(kind, target string) bool {
	r.e.Wait()
	_, ok := r.tab.Banned(kind, target, time.Now())
	return ok
}

// drainSessions takes the harness's sessions off its channel, so more than its buffer
// of connections can start.
func drainSessions(t *testing.T, h *harness) {
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			select {
			case <-h.sessions:
			case <-done:
				return
			}
		}
	}()
}

// withDelay sets auth_failure_delay to d for every protocol.
func withDelay(d time.Duration) func(*Deps, *Config) {
	return func(_ *Deps, cfg *Config) {
		cfg.AuthFailureDelay = map[string]time.Duration{"imap": d, "pop3": d, "sieve": d, "submission": d}
	}
}

func trustLocalLogins(_ *Deps, cfg *Config) {
	for _, st := range cfg.Snap.AllSettings() {
		st.LoginTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}
	}
}

func authCount(r *recorder) int {
	n := 0
	for _, l := range r.all() {
		if strings.HasPrefix(l, "AUTH\t") {
			n++
		}
	}
	return n
}

// banLogin logs in as user with pass over proto and returns the reply to the login.
type banLogin func(t *testing.T, c *client, user, pass string) string

var banLogins = map[string]banLogin{
	"imap": func(t *testing.T, c *client, user, pass string) string {
		c.line()
		c.send("a LOGIN " + user + " " + pass + "\r\n")
		l := c.until("a ")
		return l[len(l)-1]
	},
	"pop3": func(t *testing.T, c *client, user, pass string) string {
		c.line()
		c.send("USER " + user + "\r\n")
		if l := c.line(); l != "+OK" {
			t.Fatalf("USER: %q", l)
		}
		c.send("PASS " + pass + "\r\n")
		return c.line()
	},
	"sieve": func(t *testing.T, c *client, user, pass string) string {
		c.until("OK ")
		c.send("AUTHENTICATE \"PLAIN\" \"" + b64("\x00"+user+"\x00"+pass) + "\"\r\n")
		return c.line()
	},
	"submission": func(t *testing.T, c *client, user, pass string) string {
		c.line()
		c.send("EHLO client.example\r\n")
		c.reply()
		c.send("AUTH PLAIN " + plainIR(user, pass) + "\r\n")
		return c.reply()[0]
	},
}

// banHarness serves proto with the bans of r.
func banHarness(t *testing.T, proto string, r *banRig, opts ...func(*Deps, *Config)) *harness {
	opts = append([]func(*Deps, *Config){r.deps}, opts...)
	if proto == "submission" {
		return newSubmHarness(t, "backend", submLn, relayEHLO, opts...).harness
	}
	return newHarness(t, proto, labUsers, opts...)
}

var banOK = map[string]string{"imap": "a OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in", "pop3": "+OK Logged in.",
	"sieve": `OK "Logged in."`, "submission": "235 2.7.0 Logged in."}

// Each bans.reply in each protocol. fail answers a banned login with the normal
// authentication failure and ban with a temporary failure that names the ban, neither
// asking auth, and each waits for auth_failure_delay; close closes the connection
// before the greeting. A user ban under close answers as fail does, after auth named
// the user.
func TestBanReplyEachProtocol(t *testing.T) {
	const delay = 150 * time.Millisecond
	want := map[string]map[string]string{
		config.BanReplyFail: {"imap": "a NO [AUTHENTICATIONFAILED] Authentication failed.", "pop3": "-ERR [AUTH] Authentication failed.",
			"sieve": `NO "Authentication failed."`, "submission": "535 5.7.8 Authentication failed."},
		config.BanReplyBan: {"imap": "a NO [UNAVAILABLE] Temporarily banned.", "pop3": "-ERR [SYS/TEMP] Temporarily banned.",
			"sieve": `NO (TRYLATER) "Temporarily banned."`, "submission": "454 4.7.0 Temporarily banned."},
	}
	for _, proto := range []string{"imap", "pop3", "sieve", "submission"} {
		for _, reply := range []string{config.BanReplyFail, config.BanReplyBan, config.BanReplyClose} {
			t.Run(proto+"/"+reply, func(t *testing.T) {
				r := newBanRig(t, func(b *config.Bans) { b.Reply = reply })
				r.ban(t, bans.KindIP, "127.0.0.1/32")
				h := banHarness(t, proto, r, withDelay(delay))
				c := h.dial()
				if reply == config.BanReplyClose {
					if l, err := c.tryLine(2 * time.Second); !errors.Is(err, io.EOF) {
						t.Fatalf("a banned range got %q %v", l, err)
					}
					if got := testutil.ToFloat64(r.m.Refusals.WithLabelValues(proto, bans.KindIP)); got != 1 {
						t.Errorf("refusals: %v", got)
					}
					if n, err := r.tab.RemoveBans(t.Context(), "127.0.0.1/32", time.Now(), bans.KindIP); err != nil || n != 1 {
						t.Fatalf("unban: %d %v", n, err)
					}
					r.ban(t, bans.KindUser, "alice@example.com")
					if got := banLogins[proto](t, h.dial(), "alice@example.com", "lab-alice-pass"); got != want[config.BanReplyFail][proto] {
						t.Errorf("a user ban under close: %q", got)
					}
					if authCount(h.auth) != 1 {
						t.Errorf("auth requests for the user ban: %d", authCount(h.auth))
					}
					return
				}
				start := time.Now()
				if got := banLogins[proto](t, c, "alice@example.com", "lab-alice-pass"); got != want[reply][proto] {
					t.Errorf("got %q, want %q", got, want[reply][proto])
				}
				if took := time.Since(start); took < delay {
					t.Errorf("the refusal came after %s, before auth_failure_delay %s", took, delay)
				}
				if n := authCount(h.auth); n != 0 {
					t.Errorf("auth got %d requests for a banned range", n)
				}
				if got := testutil.ToFloat64(r.m.Refusals.WithLabelValues(proto, bans.KindIP)); got != 1 {
					t.Errorf("refusals: %v", got)
				}
			})
		}
	}
}

// A user ban refuses the user once auth names them, from every address but the user's
// known-good ones; the login that passed marked its address known good.
func TestBanUserLogin(t *testing.T) {
	r := newBanRig(t, nil)
	h := newHarness(t, "imap", labUsers, r.deps)
	login := banLogins["imap"]
	if got := login(t, h.dialFrom("127.0.0.2"), "alice@example.com", "lab-alice-pass"); got != banOK["imap"] {
		t.Fatalf("first login: %q", got)
	}
	r.e.Wait()
	r.ban(t, bans.KindUser, "alice@example.com")
	if got := login(t, h.dialFrom("127.0.0.2"), "alice@example.com", "lab-alice-pass"); got != banOK["imap"] {
		t.Errorf("from the known-good address: %q", got)
	}
	if got := login(t, h.dialFrom("127.0.0.3"), "alice@example.com", "lab-alice-pass"); got != "a NO [AUTHENTICATIONFAILED] Authentication failed." {
		t.Errorf("from another address: %q", got)
	}
	if got := testutil.ToFloat64(r.m.KnownGood.WithLabelValues("imap", bans.KindUser)); got != 1 {
		t.Errorf("let through: %v", got)
	}
	if got := testutil.ToFloat64(r.m.Refusals.WithLabelValues("imap", bans.KindUser)); got != 1 {
		t.Errorf("refused: %v", got)
	}
}

// A range ban with ip.skip_known_good asks auth and lets in a user known good from
// the range, and refuses another user, whose correct password it doesn't reveal.
func TestBanRangeKnownGoodLogin(t *testing.T) {
	r := newBanRig(t, func(b *config.Bans) { b.Reply = config.BanReplyBan })
	h := newHarness(t, "imap", labUsers, r.deps)
	login := banLogins["imap"]
	if got := login(t, h.dial(), "alice@example.com", "lab-alice-pass"); got != banOK["imap"] {
		t.Fatalf("first login: %q", got)
	}
	r.e.Wait()
	r.ban(t, bans.KindIP, "127.0.0.1/32")
	if got := login(t, h.dial(), "alice@example.com", "lab-alice-pass"); got != banOK["imap"] {
		t.Errorf("the known-good user: %q", got)
	}
	if got := login(t, h.dial(), "Bob@Example.COM", "lab-bob-pass"); got != "a NO [UNAVAILABLE] Temporarily banned." {
		t.Errorf("another user with the right password: %q", got)
	}
	if got := login(t, h.dial(), "alice@example.com", "fail:user=alice@example.com"); got != "a NO [AUTHENTICATIONFAILED] Authentication failed." {
		t.Errorf("the known-good user's wrong password: %q", got)
	}
}

// Failed logins count only for a wrong credential: temporary failures, nologin, other
// failure codes and logins a ban refused don't.
func TestBanWhatCounts(t *testing.T) {
	r := newBanRig(t, func(b *config.Bans) { b.User.Failures, b.IP.Failures, b.IP.Users = 3, 3, 1 })
	h := newHarness(t, "imap", labUsers, r.deps)
	drainSessions(t, h)
	login := banLogins["imap"]
	for _, pass := range []string{"fail:user=alice@example.com|code=temp_fail", "fail:user=alice@example.com|code=user_disabled",
		"fail:user=alice@example.com|code=authz_fail", "fail:user=alice@example.com|code=pass_expired"} {
		for range 3 {
			login(t, h.dial(), "alice@example.com", pass)
		}
	}
	for range 3 {
		login(t, h.dial(), "nologin@example.com", "lab-nologin-pass")
	}
	if r.banned(bans.KindUser, "alice@example.com") || r.banned(bans.KindIP, "127.0.0.1/32") || len(r.tab.Bans()) != 0 {
		t.Fatalf("banned for failures that don't count: %+v", r.tab.Bans())
	}
	for range 2 {
		login(t, h.dial(), "alice@example.com", "fail:user=alice@example.com|reason=Wrong_password")
	}
	if r.banned(bans.KindUser, "alice@example.com") {
		t.Fatal("banned at 2 of 3")
	}
	login(t, h.dial(), "alice@example.com", "fail:user=alice@example.com")
	if !r.banned(bans.KindUser, "alice@example.com") || !r.banned(bans.KindIP, "127.0.0.1/32") {
		t.Fatalf("no bans after 3 wrong passwords: %+v", r.tab.Bans())
	}
	if got := testutil.ToFloat64(r.m.Failures.WithLabelValues(bans.KindUser)); got != 3 {
		t.Errorf("user failures counted: %v", got)
	}
	before := authCount(h.auth)
	login(t, h.dial(), "alice@example.com", "fail:user=alice@example.com")
	if authCount(h.auth) != before {
		t.Error("a banned range asked auth")
	}
	if got := testutil.ToFloat64(r.m.Failures.WithLabelValues(bans.KindUser)); got != 3 {
		t.Errorf("a refused login counted: %v", got)
	}
}

// The ban check comes before the auth cache: a cached credential of a banned user is
// refused without asking auth.
func TestBanBeforeTheAuthCache(t *testing.T) {
	r := newBanRig(t, func(b *config.Bans) { b.User.SkipKnownGood = false })
	h := newHarness(t, "imap", labUsers, r.deps, func(d *Deps, _ *Config) {
		d.CacheSources = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
		d.AuthCache = cache.NewAuthCache(time.Minute)
	})
	login := banLogins["imap"]
	if got := login(t, h.dialFrom("127.0.0.1"), "alice@example.com", "lab-alice-pass"); got != banOK["imap"] {
		t.Fatalf("first login: %q", got)
	}
	if got := login(t, h.dialFrom("127.0.0.1"), "alice@example.com", "lab-alice-pass"); got != banOK["imap"] {
		t.Fatalf("cached login: %q", got)
	}
	if n := authCount(h.auth); n != 1 {
		t.Fatalf("the second login asked auth: %d", n)
	}
	r.ban(t, bans.KindUser, "alice@example.com")
	if got := login(t, h.dialFrom("127.0.0.1"), "alice@example.com", "lab-alice-pass"); got != "a NO [AUTHENTICATIONFAILED] Authentication failed." {
		t.Errorf("a cached login of a banned user: %q", got)
	}
	if n := authCount(h.auth); n != 1 {
		t.Errorf("auth requests: %d", n)
	}
	r.ban(t, bans.KindIP, "127.0.0.1/32")
	if got := login(t, h.dialFrom("127.0.0.1"), "Bob@Example.COM", "lab-bob-pass"); got != "a NO [AUTHENTICATIONFAILED] Authentication failed." {
		t.Errorf("a login from a banned range: %q", got)
	}
}

// With bans.forwarded_ip a trusted host's forwarded address counts, IPv6 by its
// prefix: IMAP ID x-originating-ip, XCLIENT ADDR in POP3, ManageSieve and submission
// from a host in login_trusted_networks, and a PROXY header's source from a host in
// haproxy_trusted_networks. An untrusted host's ID or XCLIENT is ignored and its own
// address counts; an untrusted PROXY header ends the connection before the greeting
// and counts nothing. Without forwarded_ip the connecting address counts.
func TestBanForwardedAddress(t *testing.T) {
	const fwd, fail = "203.0.113.9", "fail:user=alice@example.com"
	type forward func(t *testing.T, h *harness, addr string)
	imapID := func(t *testing.T, h *harness, addr string) {
		cl := h.dial()
		cl.line()
		cl.send("i ID (\"x-originating-ip\" \"" + addr + "\")\r\n")
		cl.until("i ")
		cl.send("a LOGIN alice@example.com " + fail + "\r\n")
		cl.until("a ")
	}
	pop3 := func(t *testing.T, h *harness, addr string) {
		cl := h.dial()
		cl.line()
		cl.send("XCLIENT ADDR=" + addr + "\r\n")
		cl.line()
		cl.send("USER alice@example.com\r\nPASS " + fail + "\r\n")
		cl.line()
		cl.line()
	}
	sieve := func(t *testing.T, h *harness, addr string) {
		cl := h.dial()
		cl.until("OK ")
		cl.send("XCLIENT ADDR=" + addr + "\r\n")
		cl.line()
		cl.send("AUTHENTICATE \"PLAIN\" \"" + b64("\x00alice@example.com\x00"+fail) + "\"\r\n")
		cl.line()
	}
	subm := func(t *testing.T, h *harness, addr string) {
		cl := h.dial()
		cl.line()
		cl.send("EHLO client.example\r\n")
		cl.reply()
		cl.send("XCLIENT ADDR=" + addr + "\r\n")
		cl.reply()
		cl.send("AUTH PLAIN " + plainIR("alice@example.com", fail) + "\r\n")
		cl.reply()
	}
	haproxy := func(t *testing.T, h *harness, addr string) {
		cl := h.dial()
		cl.send("PROXY TCP4 " + addr + " 127.0.0.1 41000 143\r\n")
		if _, err := cl.tryLine(2 * time.Second); err != nil {
			return
		}
		cl.send("a LOGIN alice@example.com " + fail + "\r\n")
		cl.until("a ")
	}
	haproxyLn := Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}
	untrustedHAProxy := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.HAProxyTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix("192.0.2.0/24")}}
		}
	}
	for _, c := range []struct {
		name      string
		proto     string
		ln        *Listener
		forwarded bool
		trust     func(*Deps, *Config)
		fwd       string
		send      forward
		target    string
	}{
		{"imap trusted", "imap", nil, true, trustLocalLogins, fwd, imapID, "203.0.113.9/32"},
		{"imap trusted ipv6", "imap", nil, true, trustLocalLogins, "2001:db8:0:1::5", imapID, "2001:db8:0:1::/64"},
		{"imap untrusted", "imap", nil, true, nil, fwd, imapID, "127.0.0.1/32"},
		{"imap forwarded_ip off", "imap", nil, false, trustLocalLogins, fwd, imapID, "127.0.0.1/32"},
		{"pop3 trusted", "pop3", nil, true, trustLocalLogins, fwd, pop3, "203.0.113.9/32"},
		{"pop3 untrusted", "pop3", nil, true, nil, fwd, pop3, "127.0.0.1/32"},
		{"pop3 forwarded_ip off", "pop3", nil, false, trustLocalLogins, fwd, pop3, "127.0.0.1/32"},
		{"sieve trusted", "sieve", nil, true, trustLocalLogins, fwd, sieve, "203.0.113.9/32"},
		{"sieve untrusted", "sieve", nil, true, nil, fwd, sieve, "127.0.0.1/32"},
		{"sieve forwarded_ip off", "sieve", nil, false, trustLocalLogins, fwd, sieve, "127.0.0.1/32"},
		{"submission trusted", "submission", nil, true, nil, fwd, subm, "203.0.113.9/32"},
		{"submission untrusted", "submission", nil, true, untrusted, fwd, subm, "127.0.0.1/32"},
		{"submission forwarded_ip off", "submission", nil, false, nil, fwd, subm, "127.0.0.1/32"},
		{"proxy header trusted", "imap", &haproxyLn, true, trustLoopback, fwd, haproxy, "203.0.113.9/32"},
		{"proxy header trusted forwarded_ip off", "imap", &haproxyLn, false, trustLoopback, fwd, haproxy, "127.0.0.1/32"},
		{"proxy header untrusted", "imap", &haproxyLn, true, untrustedHAProxy, fwd, haproxy, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newBanRig(t, func(b *config.Bans) { b.ForwardedIP, b.User.Failures, b.IP.Failures, b.IP.Users = c.forwarded, 0, 2, 1 })
			opts := []func(*Deps, *Config){r.deps}
			if c.trust != nil {
				opts = append(opts, c.trust)
			}
			var h *harness
			switch {
			case c.ln != nil:
				h = newListenerHarness(t, *c.ln, labUsers, opts...)
			default:
				h = banHarness(t, c.proto, r, opts[1:]...)
			}
			for range 2 {
				c.send(t, h, c.fwd)
			}
			if c.target == "" {
				for range 2 {
					select {
					case <-h.ended:
					case <-time.After(5 * time.Second):
						t.Fatal("a session did not end")
					}
				}
				r.e.Wait()
				if l := r.tab.Bans(); len(l) != 0 {
					t.Fatalf("bans from a refused PROXY header: %+v", l)
				}
				return
			}
			if !r.banned(bans.KindIP, c.target) {
				t.Fatalf("no ban on %s: %+v", c.target, r.tab.Bans())
			}
			if len(r.tab.Bans()) != 1 {
				t.Errorf("bans: %+v", r.tab.Bans())
			}
		})
	}
}

// Each kind of drive-by counts: a client that closes after the greeting, protocol
// errors, an idle timeout and a failed TLS handshake. A connection with a login
// attempt is no drive-by.
func TestBanDriveByKinds(t *testing.T) {
	for _, c := range []struct {
		kind, reason string
		run          func(t *testing.T, r *banRig) *harness
	}{
		{"close", "no_auth", func(t *testing.T, r *banRig) *harness {
			h := newHarness(t, "imap", labUsers, r.deps)
			cl := h.dial()
			cl.line()
			testClose(t, cl.c)
			return h
		}},
		{"protocol errors", "no_auth", func(t *testing.T, r *banRig) *harness {
			h := newHarness(t, "imap", labUsers, r.deps)
			cl := h.dial()
			cl.line()
			cl.send("a FOO\r\nb FOO\r\nc FOO\r\n")
			cl.until("* BYE")
			return h
		}},
		{"timeout", "timeout", func(t *testing.T, r *banRig) *harness {
			h := newHarness(t, "pop3", labUsers, r.deps, func(_ *Deps, cfg *Config) { cfg.PreLoginTimeout = time.Second })
			cl := h.dial()
			cl.line()
			if l := cl.line(); l != "-ERR Disconnected for inactivity." {
				t.Fatalf("idle: %q", l)
			}
			return h
		}},
		{"tls", "tls_handshake", func(t *testing.T, r *banRig) *harness {
			h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, r.deps, withTLS(t))
			cl := h.dial()
			cl.send("this is no ClientHello\r\n\r\n")
			_, _ = io.Copy(io.Discard, cl.c)
			return h
		}},
		{"aborted login", "no_auth", func(t *testing.T, r *banRig) *harness {
			h := newHarness(t, "imap", labUsers, r.deps)
			cl := h.dial()
			cl.line()
			cl.send("a AUTHENTICATE PLAIN\r\n")
			cl.line()
			cl.send("*\r\n")
			if l := cl.line(); l != "a BAD Authentication aborted by client." {
				t.Fatalf("abort: %q", l)
			}
			testClose(t, cl.c)
			return h
		}},
		{"unknown mechanism", "no_auth", func(t *testing.T, r *banRig) *harness {
			h := newHarness(t, "imap", labUsers, r.deps)
			cl := h.dial()
			cl.line()
			cl.send("a AUTHENTICATE FOO\r\n")
			cl.line()
			testClose(t, cl.c)
			return h
		}},
		{"proxy header", "no_auth", func(t *testing.T, r *banRig) *harness {
			h := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, r.deps, trustLoopback)
			cl := h.dial()
			cl.send("PROXY TCP4 203.0.113.9 127.0.0.1 41000 143\r\n")
			cl.line()
			testClose(t, cl.c)
			return h
		}},
	} {
		t.Run(c.kind, func(t *testing.T) {
			r := newBanRig(t, func(b *config.Bans) { b.DriveBy.Connections = 1 })
			c.run(t, r)
			target := "127.0.0.1/32"
			if c.kind == "proxy header" {
				target = "203.0.113.9/32"
			}
			waitUntil(t, func() bool { return r.banned(bans.KindDriveBy, target) })
			proto := "imap"
			if c.kind == "timeout" {
				proto = "pop3"
			}
			if got := testutil.ToFloat64(r.m.DriveBys.WithLabelValues(proto, c.reason)); got != 1 {
				t.Errorf("drive-bys %s %s: %v", proto, c.reason, got)
			}
		})
	}
	for _, c := range []struct {
		name string
		run  func(t *testing.T, r *banRig) *harness
	}{
		{"failed login", func(t *testing.T, r *banRig) *harness {
			h := newHarness(t, "imap", labUsers, r.deps)
			cl := h.dial()
			banLogins["imap"](t, cl, "alice@example.com", "wrong")
			testClose(t, cl.c)
			return h
		}},
		{"temporary failure", func(t *testing.T, r *banRig) *harness {
			h := newHarness(t, "imap", labUsers, r.deps)
			cl := h.dial()
			banLogins["imap"](t, cl, "temp@example.com", "x")
			testClose(t, cl.c)
			return h
		}},
		{"user ban refusal", func(t *testing.T, r *banRig) *harness {
			r.ban(t, bans.KindUser, "alice@example.com")
			h := newHarness(t, "imap", labUsers, r.deps)
			cl := h.dial()
			if got := banLogins["imap"](t, cl, "alice@example.com", "lab-alice-pass"); got != "a NO [AUTHENTICATIONFAILED] Authentication failed." {
				t.Fatalf("refusal: %q", got)
			}
			testClose(t, cl.c)
			return h
		}},
		{"proxy header local", func(t *testing.T, r *banRig) *harness {
			h := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, r.deps, trustLoopback)
			cl := h.dial()
			cl.send("PROXY UNKNOWN\r\n")
			cl.line()
			testClose(t, cl.c)
			return h
		}},
	} {
		t.Run("not "+c.name, func(t *testing.T) {
			r := newBanRig(t, func(b *config.Bans) { b.DriveBy.Connections = 1 })
			h := c.run(t, r)
			select {
			case <-h.ended:
			case <-time.After(5 * time.Second):
				t.Fatal("the session did not end")
			}
			for range 10 {
				time.Sleep(30 * time.Millisecond)
				if r.banned(bans.KindDriveBy, "127.0.0.1/32") {
					t.Fatalf("a connection with a %s counted as a drive-by", c.name)
				}
			}
			if got := testutil.ToFloat64(r.m.DriveBys.WithLabelValues("imap", "no_auth")); got != 0 {
				t.Errorf("drive-bys: %v", got)
			}
		})
	}
}

// bans.reply close turns a banned range away before TLS.
func TestBanCloseBeforeTLS(t *testing.T) {
	r := newBanRig(t, func(b *config.Bans) { b.Reply = config.BanReplyClose })
	r.ban(t, bans.KindDriveBy, "127.0.0.1/32")
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, r.deps, withTLS(t))
	if l, err := h.dial().tryLine(2 * time.Second); !errors.Is(err, io.EOF) {
		t.Fatalf("a banned range on an implicit TLS port: %q %v", l, err)
	}
	if got := testutil.ToFloat64(r.m.Refusals.WithLabelValues("imap", bans.KindDriveBy)); got != 1 {
		t.Errorf("refusals: %v", got)
	}
}

// A ban refusal after auth waits auth_failure_delay from auth's answer when auth
// accepted the login or failed it fast, and goes out at once when auth's FAIL already
// took that long.
func TestBanHoldAfterAuth(t *testing.T) {
	const delay = 300 * time.Millisecond
	r := newBanRig(t, func(b *config.Bans) { b.User.SkipKnownGood = false })
	r.ban(t, bans.KindUser, "alice@example.com")
	h := newHarness(t, "imap", labUsers, r.deps, withDelay(delay))
	for _, pass := range []string{"lab-alice-pass", "fail:user=alice@example.com"} {
		cl := h.dial()
		cl.line()
		start := time.Now()
		cl.send("a LOGIN alice@example.com " + pass + "\r\n")
		if l := cl.line(); l != "a NO [AUTHENTICATIONFAILED] Authentication failed." {
			t.Fatalf("%s: %q", pass, l)
		}
		if took := time.Since(start); took < delay {
			t.Errorf("%s: refused after %s, before auth_failure_delay %s", pass, took, delay)
		}
	}

	e := r.e
	s := &Session{d: &Deps{Bans: e}, cfg: &Config{AuthFailureDelay: map[string]time.Duration{"imap": 2 * time.Second}}, ln: Listener{Proto: "imap"},
		client: netip.MustParseAddrPort("198.51.100.7:4000"), realClient: netip.MustParseAddrPort("198.51.100.7:4000")}
	now := time.Now()
	for _, c := range []struct {
		name     string
		answer   string
		f        *authFail
		took     time.Duration
		wantHold bool
	}{
		{"accepted fast", "OK", nil, 90 * time.Millisecond, true},
		{"accepted slowly", "OK", nil, 3 * time.Second, true},
		{"failed fast", "FAIL", &authFail{res: resAuthFailed, user: "alice@example.com", cred: true}, 90 * time.Millisecond, true},
		{"failed after the delay", "FAIL", &authFail{res: resAuthFailed, user: "alice@example.com", cred: true}, 2060 * time.Millisecond, false},
		{"nologin fast", "OK", &authFail{res: resLoginDisabled, user: "alice@example.com"}, 90 * time.Millisecond, true},
	} {
		s.authAnswer, s.banFrom, s.authAt = c.answer, now.Add(-c.took), now
		_, f, hold := s.banAfter("alice@example.com", c.f)
		if f == nil || f.ban != bans.KindUser {
			t.Errorf("%s: not refused: %+v", c.name, f)
			continue
		}
		if got := !hold.IsZero(); got != c.wantHold || c.wantHold && !hold.Equal(now) {
			t.Errorf("%s: hold %v, want one from auth's answer: %v", c.name, hold, c.wantHold)
		}
	}
}

// A held refusal ends when a drain says goodbye: the client gets the BYE and no
// refusal, long before auth_failure_delay.
func TestBanHoldEndsAtBye(t *testing.T) {
	r := newBanRig(t, nil)
	r.ban(t, bans.KindIP, "127.0.0.1/32")
	h := newHarness(t, "imap", labUsers, r.deps, withDelay(time.Minute))
	cl := h.dial()
	s := <-h.sessions
	cl.line()
	start := time.Now()
	cl.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	time.Sleep(200 * time.Millisecond)
	s.Bye()
	b, _ := io.ReadAll(cl.r)
	if got := string(b); got != "* BYE Server shutting down\r\n" {
		t.Errorf("after the goodbye: %q", got)
	}
	select {
	case <-h.ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the held session did not end")
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("the hold lasted %s past the goodbye", took)
	}
}

// Under a ban that covers the login, every answer of auth but a temporary failure gets
// the ban's reply: an OK, an OK with nologin, and a FAIL with any code. A user known
// good from the address, under user.skip_known_good, gets auth's own answer.
func TestBanCoversEveryAuthAnswer(t *testing.T) {
	r := newBanRig(t, func(b *config.Bans) { b.Reply = config.BanReplyBan })
	h := newHarness(t, "imap", labUsers, r.deps)
	login := banLogins["imap"]
	if got := login(t, h.dialFrom("127.0.0.2"), "alice@example.com", "lab-alice-pass"); got != banOK["imap"] {
		t.Fatalf("first login: %q", got)
	}
	r.e.Wait()
	r.ban(t, bans.KindUser, "alice@example.com")
	answers := []string{"lab-alice-pass", "ok:user=alice@example.com|nologin|reason=Mailbox_moved", "fail:user=alice@example.com",
		"fail:user=alice@example.com|code=pass_expired", "fail:user=alice@example.com|code=authz_fail",
		"fail:user=alice@example.com|code=user_disabled", "fail:user=alice@example.com|code=auth_mech_invalid"}
	for _, pass := range answers {
		if got := login(t, h.dialFrom("127.0.0.3"), "alice@example.com", pass); got != "a NO [UNAVAILABLE] Temporarily banned." {
			t.Errorf("%s: %q", pass, got)
		}
	}
	if got := testutil.ToFloat64(r.m.Refusals.WithLabelValues("imap", bans.KindUser)); got != float64(len(answers)) {
		t.Errorf("refusals: %v", got)
	}
	if got := login(t, h.dialFrom("127.0.0.3"), "alice@example.com", "fail:user=alice@example.com|code=temp_fail"); !strings.HasPrefix(got, "a NO [UNAVAILABLE] Temporary authentication failure. [") {
		t.Errorf("a temporary failure: %q", got)
	}
	if got := login(t, h.dialFrom("127.0.0.2"), "alice@example.com", "fail:user=alice@example.com|code=pass_expired"); got != "a NO [EXPIRED] Authentication failed." {
		t.Errorf("from the known-good address: %q", got)
	}
	if r.banned(bans.KindIP, "127.0.0.3/32") || testutil.ToFloat64(r.m.Failures.WithLabelValues(bans.KindUser)) != 0 {
		t.Error("a refused login counted")
	}
}

// A login a ban refuses before auth gets the challenges auth would send first, and
// a client abort or bad base64 gets the answer it gets without the ban.
func TestBanRefusalChallenges(t *testing.T) {
	refusal := "a NO [AUTHENTICATIONFAILED] Authentication failed."
	r := newBanRig(t, nil)
	r.ban(t, bans.KindIP, "127.0.0.1/32")
	h := newHarness(t, "imap", labUsers, r.deps)
	free := newHarness(t, "imap", labUsers)
	plain := b64("\x00alice@example.com\x00lab-alice-pass")
	for _, c := range []struct {
		name string
		cmd  string
		// steps are the challenges the client gets, each followed by its response.
		steps [][2]string
	}{
		{"plain", "a AUTHENTICATE PLAIN", [][2]string{{"+ ", plain}}},
		{"plain with an initial response", "a AUTHENTICATE PLAIN " + plain, nil},
		{"login", "a AUTHENTICATE LOGIN", [][2]string{{"+ " + loginUserPrompt, b64("alice@example.com")}, {"+ " + loginPassPrompt, b64("lab-alice-pass")}}},
		{"login with an empty initial response", "a AUTHENTICATE LOGIN =", [][2]string{{"+ " + loginUserPrompt, b64("alice@example.com")}, {"+ " + loginPassPrompt, b64("lab-alice-pass")}}},
		{"login with the user", "a AUTHENTICATE LOGIN " + b64("alice@example.com"), [][2]string{{"+ " + loginPassPrompt, b64("lab-alice-pass")}}},
		{"another mechanism", "a AUTHENTICATE SCRAM-SHA-256", [][2]string{{"+ ", b64("n,,n=alice@example.com,r=abc")}}},
	} {
		cl := h.dial()
		cl.line()
		cl.send(c.cmd + "\r\n")
		for _, st := range c.steps {
			if l := cl.line(); l != st[0] {
				t.Fatalf("%s: challenge %q, want %q", c.name, l, st[0])
			}
			cl.send(st[1] + "\r\n")
		}
		if l := cl.line(); l != refusal {
			t.Errorf("%s: %q", c.name, l)
		}
	}
	for _, resp := range []string{"*", "!!!"} {
		var got [2]string
		for i, hh := range []*harness{free, h} {
			cl := hh.dial()
			cl.line()
			cl.send("a AUTHENTICATE PLAIN\r\n")
			cl.line()
			cl.send(resp + "\r\n")
			got[i] = cl.line()
		}
		if got[0] != got[1] {
			t.Errorf("response %q: %q under a ban, %q without", resp, got[1], got[0])
		}
	}
	if n := authCount(h.auth); n != 0 {
		t.Errorf("auth got %d requests for a banned range", n)
	}
	for proto, c := range map[string][4]string{
		"pop3":       {"AUTH PLAIN\r\n", "+ ", plain + "\r\n", "-ERR [AUTH] Authentication failed."},
		"sieve":      {"AUTHENTICATE \"PLAIN\"\r\n", `""`, `"` + plain + "\"\r\n", `NO "Authentication failed."`},
		"submission": {"AUTH PLAIN\r\n", "334 ", plain + "\r\n", "535 5.7.8 Authentication failed."},
	} {
		hp := banHarness(t, proto, r)
		cl := hp.dial()
		switch proto {
		case "sieve":
			cl.until("OK ")
		case "submission":
			cl.line()
			cl.send("EHLO client.example\r\n")
			cl.reply()
		default:
			cl.line()
		}
		cl.send(c[0])
		if l := cl.line(); l != c[1] {
			t.Errorf("%s: challenge %q", proto, l)
		}
		cl.send(c[2])
		if l := cl.line(); l != c[3] {
			t.Errorf("%s: %q", proto, l)
		}
	}
}
