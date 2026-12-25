package frontend

import (
	"bufio"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/cache"
	"dovproxy/internal/metrics"
	"dovproxy/internal/ossl"
	"dovproxy/internal/porttest"
	"dovproxy/internal/route"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func withMetrics(m *metrics.Proxy) func(*Deps, *Config) {
	return func(d *Deps, _ *Config) { d.Metrics = m }
}

func port(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

func TestMetricsLoginAndSessionEnd(t *testing.T) {
	m := metrics.New()
	h := newHarness(t, "imap", labUsers, withMetrics(m))
	c := h.dial()
	c.line()
	p := port(h.addr)
	if v := testutil.ToFloat64(m.ListenerConns.WithLabelValues(p, "imap")); v != 1 {
		t.Errorf("listener connections %v while connected, want 1", v)
	}
	if v := testutil.ToFloat64(m.ConnsByPort.WithLabelValues(p, "imap")); v != 1 {
		t.Errorf("connections by port %v, want 1", v)
	}
	c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); !strings.HasPrefix(l, "a OK ") {
		t.Fatalf("login: %q", l)
	}
	if v := testutil.ToFloat64(m.AuthSuccesses.WithLabelValues("imap", "PLAIN", "miss")); v != 1 {
		t.Errorf("auth successes %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.AuthSuccessSeconds.WithLabelValues("imap", "PLAIN")); v <= 0 || v > 5 {
		t.Errorf("auth success seconds %v, want the round trip of one login", v)
	}
	waitUntil(t, func() bool { return testutil.ToFloat64(m.Logins.WithLabelValues("imap", "secured", "", "")) == 1 })
	if v := testutil.ToFloat64(m.Sessions.WithLabelValues("imap", "")); v != 1 {
		t.Errorf("logged-in sessions %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.BackendConns.WithLabelValues("b1", "imap")); v != 1 {
		t.Errorf("backend connections %v, want 1", v)
	}
	if n := metrics.SampleCount(m.BackendDialSeconds.WithLabelValues("b1")); n != 1 {
		t.Errorf("dial observations %d, want 1", n)
	}
	if n := metrics.SampleCount(m.BackendLoginSeconds.WithLabelValues("b1", "imap")); n != 1 {
		t.Errorf("backend login observations %d, want 1", n)
	}
	testClose(t, c.c)
	waitUntil(t, func() bool { return testutil.ToFloat64(m.SessionsFinished.WithLabelValues("imap")) == 1 })
	if v := testutil.ToFloat64(m.Sessions.WithLabelValues("imap", "")); v != 0 {
		t.Errorf("logged-in sessions %v after the end, want 0", v)
	}
	if n := metrics.SampleCount(m.SessionSeconds.WithLabelValues("imap")); n != 1 {
		t.Errorf("session duration observations %d, want 1", n)
	}
	waitUntil(t, func() bool { return testutil.ToFloat64(m.BackendConns.WithLabelValues("b1", "imap")) == 0 })
	waitUntil(t, func() bool { return testutil.ToFloat64(m.ListenerConns.WithLabelValues(p, "imap")) == 0 })
	if n := testutil.CollectAndCount(m.ClosedBeforeLogin); n != 0 {
		t.Errorf("a session that logged in counted %d closed-before-login series", n)
	}
}

func TestMetricsRefusedLogins(t *testing.T) {
	m := metrics.New()
	h := newHarness(t, "imap", labUsers, withMetrics(m))
	c := h.dial()
	c.line()
	c.send("a LOGIN alice@example.com wrong\r\n")
	c.line()
	if v := testutil.ToFloat64(m.AuthFailures.WithLabelValues("imap", "PLAIN", "miss")); v != 1 {
		t.Errorf("auth failures %v, want 1", v)
	}
	c.send("b LOGIN nologin@example.com lab-nologin-pass\r\n")
	c.line()
	if v := testutil.ToFloat64(m.NologinRefusals.WithLabelValues("imap")); v != 1 {
		t.Errorf("nologin refusals %v, want 1", v)
	}
	c.send("c LOGIN temp@example.com x\r\n")
	c.line()
	if v := testutil.ToFloat64(m.TempFailures.WithLabelValues("imap", "auth")); v != 1 {
		t.Errorf("auth temp failures %v, want 1", v)
	}
	c.send("d AUTHENTICATE PLAIN " + b64("\x00nomd5@example.com\x00lab-nomd5-pass") + "\r\n")
	c.line()
	if v := testutil.ToFloat64(m.TempFailures.WithLabelValues("imap", "backend")); v != 1 {
		t.Errorf("backend temp failures %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.Logins.WithLabelValues("imap", "secured", "", "")); v != 0 {
		t.Errorf("refused logins counted %v logins", v)
	}
	testClose(t, c.c)
	waitUntil(t, func() bool {
		return testutil.ToFloat64(m.ClosedBeforeLogin.WithLabelValues("imap", "auth_failed")) == 1
	})
}

func TestMetricsClosedBeforeLogin(t *testing.T) {
	m := metrics.New()
	h := newHarness(t, "imap", labUsers, withMetrics(m))
	c := h.dial()
	c.line()
	c.send("a LOGOUT\r\n")
	c.until("a OK")
	waitUntil(t, func() bool { return testutil.ToFloat64(m.ClosedBeforeLogin.WithLabelValues("imap", "no_auth")) == 1 })

	short := func(_ *Deps, cfg *Config) { cfg.PreLoginTimeout = 200 * time.Millisecond }
	ht := newHarness(t, "imap", labUsers, withMetrics(m), short)
	ct := ht.dial()
	ct.line()
	waitUntil(t, func() bool { return testutil.ToFloat64(m.ClosedBeforeLogin.WithLabelValues("imap", "timeout")) == 1 })

	hs := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), withMetrics(m))
	cs := hs.dial()
	cs.send("this is no ClientHello\r\n")
	waitUntil(t, func() bool {
		return testutil.ToFloat64(m.ClosedBeforeLogin.WithLabelValues("imap", "tls_handshake")) == 1
	})

	hp := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, withMetrics(m))
	cp := hp.dial()
	if _, err := cp.c.Write(proxyV2With()); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return testutil.ToFloat64(m.ClosedBeforeLogin.WithLabelValues("imap", "other")) == 1 })
	if v := testutil.ToFloat64(m.ProxyHeaders.WithLabelValues("imap", "refused")); v != 1 {
		t.Errorf("refused PROXY headers %v from an untrusted source, want 1", v)
	}
}

func cipherName(id uint16) string {
	if n, _, _, ok := ossl.CipherInfo(id); ok {
		return n
	}
	return tls.CipherSuiteName(id)
}

func TestMetricsTLSLogins(t *testing.T) {
	m := metrics.New()
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), withMetrics(m))
	for _, v := range []struct {
		max  uint16
		name string
	}{{tls.VersionTLS13, "TLSv1.3"}, {tls.VersionTLS12, "TLSv1.2"}} {
		nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
		if err != nil {
			t.Fatal(err)
		}
		tc := tls.Client(nc, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI, MaxVersion: v.max})
		if err := tc.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		c := &client{t: t, c: tc, r: bufio.NewReader(tc)}
		c.line()
		c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
		if l := c.line(); !strings.HasPrefix(l, "a OK ") {
			t.Fatalf("%s login: %q", v.name, l)
		}
		cs := tc.ConnectionState()
		waitUntil(t, func() bool {
			return testutil.ToFloat64(m.Logins.WithLabelValues("imap", "TLS", v.name, cipherName(cs.CipherSuite))) == 1
		})
		if got := testutil.ToFloat64(m.Sessions.WithLabelValues("imap", v.name)); got != 1 {
			t.Errorf("logged-in sessions over %s %v, want 1", v.name, got)
		}
		testClose(t, tc)
	}
	if got := testutil.ToFloat64(m.TLSHandshakes.WithLabelValues("imap", "implicit")); got != 2 {
		t.Errorf("implicit handshakes %v, want 2", got)
	}

	hs := newHarness(t, "imap", labUsers, withTLS(t), withMetrics(m))
	c := hs.dial()
	c.line()
	c.send("s STARTTLS\r\n")
	if l := c.line(); l != "s OK Begin TLS negotiation now." {
		t.Fatalf("STARTTLS: %q", l)
	}
	tc := tls.Client(c.c, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI})
	if err := tc.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return testutil.ToFloat64(m.TLSHandshakes.WithLabelValues("imap", "starttls")) == 1 })
}

func TestMetricsProxyHeaderTLS(t *testing.T) {
	m := metrics.New()
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, trustLoopback, withMetrics(m))
	for _, tc := range []struct {
		hdr             []byte
		version, cipher string
	}{
		{proxyV2With(sslTLV(1, 0, tlv(0x21, []byte("TLSv1.3")), tlv(0x23, []byte("TLS_AES_256_GCM_SHA384")))), "TLSv1.3", "TLS_AES_256_GCM_SHA384"},
		{proxyV2With(sslTLV(1, 0)), "unknown", "unknown"},
	} {
		c := h.dial()
		if _, err := c.c.Write(tc.hdr); err != nil {
			t.Fatal(err)
		}
		c.line()
		c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
		if l := c.line(); !strings.HasPrefix(l, "a OK ") {
			t.Fatalf("login: %q", l)
		}
		waitUntil(t, func() bool {
			return testutil.ToFloat64(m.Logins.WithLabelValues("imap", "TLS", tc.version, tc.cipher)) == 1
		})
		testClose(t, c.c)
	}
	if v := testutil.ToFloat64(m.ProxyHeaders.WithLabelValues("imap", "accepted")); v != 2 {
		t.Errorf("accepted PROXY headers %v, want 2", v)
	}
	c := h.dial()
	c.send("PROXY garbage\r\n")
	waitUntil(t, func() bool { return testutil.ToFloat64(m.ProxyHeaders.WithLabelValues("imap", "refused")) == 1 })
}

func TestMetricsBackendFailures(t *testing.T) {
	closedPort := porttest.Free(t)
	hangup, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hangup.Close() })
	go func() {
		for {
			c, err := hangup.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	missing := filepath.Join(t.TempDir(), "none")
	for _, tc := range []struct {
		reason string
		user   string
		opt    func(*Deps, *Config)
	}{
		{"connect", "alice@example.com", func(_ *Deps, cfg *Config) { cfg.BackendPorts["imap"] = closedPort }},
		{"error", "alice@example.com", func(_ *Deps, cfg *Config) { cfg.BackendPorts["imap"] = hangup.Addr().(*net.TCPAddr).Port }},
		{"password", "alice@example.com", func(d *Deps, _ *Config) { d.MasterPassFile = missing }},
		{"limit", "limit@example.com", nil},
	} {
		m := metrics.New()
		opts := []func(*Deps, *Config){withMetrics(m), noReconnects}
		if tc.opt != nil {
			opts = append(opts, tc.opt)
		}
		h := newHarness(t, "imap", labUsers, opts...)
		c := h.dial()
		c.line()
		pass := "lab-alice-pass"
		if tc.user != "alice@example.com" {
			pass = "x"
		}
		c.send("a LOGIN " + tc.user + " " + pass + "\r\n")
		if l := c.line(); !strings.HasPrefix(l, "a NO ") {
			t.Fatalf("%s: login %q", tc.reason, l)
		}
		if v := testutil.ToFloat64(m.BackendLoginFailures.WithLabelValues("b1", "imap", tc.reason)); v != 1 {
			t.Errorf("backend login failures{%s} %v, want 1", tc.reason, v)
		}
	}
}

func TestMetricsBackendRefused(t *testing.T) {
	m := metrics.New()
	e := newCacheEnvOpts(t, time.Minute, poolCfg, nil, withMetrics(m))
	e.be.refuseLogin.Store(true)
	c := e.h.dialFrom("127.0.0.2")
	c.line()
	c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); !strings.HasPrefix(l, "1 NO ") {
		t.Fatalf("refused backend login: %q", l)
	}
	if v := testutil.ToFloat64(m.BackendLoginFailures.WithLabelValues("b1", "imap", "refused")); v != 1 {
		t.Errorf("backend login failures{refused} %v, want 1", v)
	}
}

func meteredCacheEnv(t *testing.T, opts ...func(*Deps, *Config)) (*cacheEnv, *metrics.Proxy) {
	m := metrics.New()
	e := newCacheEnvOpts(t, time.Minute, poolCfg, nil, append([]func(*Deps, *Config){withMetrics(m)}, opts...)...)
	e.pool.Metrics = m
	e.ac.Metrics = m
	return e, m
}

func TestMetricsSessionCache(t *testing.T) {
	e, m := meteredCacheEnv(t)
	e.parkOne(t)
	if v := testutil.ToFloat64(m.Checkouts.WithLabelValues("b1", "none")); v != 1 {
		t.Errorf("checkouts{none} %v, want 1", v)
	}
	// Park counts the connection after the pool holds it, and parkOne waits for the pool.
	waitUntil(t, func() bool { return testutil.ToFloat64(m.Parks.WithLabelValues("b1", "parked")) >= 1 })
	if v := testutil.ToFloat64(m.Parks.WithLabelValues("b1", "parked")); v != 1 {
		t.Errorf("parks{parked} %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.IMAPCommands.WithLabelValues("LOGOUT", "answered")); v != 1 {
		t.Errorf("LOGOUT answered %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.AuthCacheMisses); v != 1 {
		t.Errorf("auth cache misses %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.AuthSuccesses.WithLabelValues("imap", "PLAIN", "miss")); v != 1 {
		t.Errorf("auth successes{miss} %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.Logins.WithLabelValues("imap", "secured", "", "")); v != 1 {
		t.Errorf("logins %v after a cache-source session, want 1", v)
	}
	secs := testutil.ToFloat64(m.AuthSuccessSeconds.WithLabelValues("imap", "PLAIN"))
	if secs <= 0 || secs > 5 {
		t.Errorf("auth success seconds %v, want the round trip of one login", secs)
	}

	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	if v := testutil.ToFloat64(m.AuthCacheHits); v != 1 {
		t.Errorf("auth cache hits %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.AuthSuccesses.WithLabelValues("imap", "PLAIN", "hit")); v != 1 {
		t.Errorf("auth successes{hit} %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.AuthSuccessSeconds.WithLabelValues("imap", "PLAIN")); v != secs {
		t.Errorf("an auth cache hit moved the auth time from %v to %v", secs, v)
	}
	c.cmd("2 ENABLE qresync", "2")
	if v := testutil.ToFloat64(m.Checkouts.WithLabelValues("b1", "hit")); v != 1 {
		t.Errorf("checkouts{hit} %v, want 1", v)
	}
	if n := metrics.SampleCount(m.ParkedSeconds.WithLabelValues("b1")); n != 1 {
		t.Errorf("parked duration observations %d after a hit, want 1", n)
	}
	if v := testutil.ToFloat64(m.IMAPCommands.WithLabelValues("ENABLE", "answered")); v != 1 {
		t.Errorf("ENABLE answered %v, want 1", v)
	}
	c.cmd("3 LOGOUT", "3")
	waitUntil(t, func() bool { return e.pool.Len() == 1 })

	c = e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.cmd("2 ENABLE CONDSTORE", "2")
	if v := testutil.ToFloat64(m.Checkouts.WithLabelValues("b1", "enable")); v != 1 {
		t.Errorf("checkouts{enable} %v, want 1", v)
	}
	c.cmd("3 LOGOUT", "3")
	waitUntil(t, func() bool { return e.pool.Len() == 2 })

	c = e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.cmd("2 LOGOUT", "2")
	if v := testutil.ToFloat64(m.Checkouts.WithLabelValues("b1", "hit")); v != 2 {
		t.Errorf("checkouts{hit} %v after a held LOGOUT, want 2", v)
	}
	if v := testutil.ToFloat64(m.IMAPCommands.WithLabelValues("LOGOUT", "answered")); v != 4 {
		t.Errorf("LOGOUT answered %v, want 4", v)
	}
}

func TestMetricsCheckoutEpoch(t *testing.T) {
	e, m := meteredCacheEnv(t)
	e.parkOne(t)
	e.be.slowDone.Store(int64(150 * time.Millisecond))
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.send("2 ENABLE QRESYNC\r\n")
	waitUntil(t, func() bool { return e.be.has(1, "DONE") == 1 })
	e.router.Set(cacheUsers, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	c.until("2 ")
	if v := testutil.ToFloat64(m.Checkouts.WithLabelValues("b1", "epoch")); v != 1 {
		t.Errorf("checkouts{epoch} %v, want 1", v)
	}
	if n := metrics.SampleCount(m.ParkedSeconds.WithLabelValues("b1")); n != 0 {
		t.Errorf("parked duration observations %d, want 0", n)
	}
}

func TestMetricsParkRefusals(t *testing.T) {
	cases := []struct {
		result string
		user   string
		run    func(c *client)
	}{
		{"compress_notify", "alice@example.com", func(c *client) { c.cmd("2 COMPRESS DEFLATE", "2"); testClose(c.t, c.c) }},
		{"compress_notify", "alice@example.com", func(c *client) { c.cmd("2 NOTIFY SET (selected MessageNew)", "2"); c.cmd("3 LOGOUT", "3") }},
		{"raw_cr", "alice@example.com", func(c *client) { c.send("2 NO\rOP\r\n"); c.line(); c.cmd("3 LOGOUT", "3") }},
		{"other", "alice@example.com", func(c *client) { c.cmd("2 NOOP", "2"); testClose(c.t, c.c) }},
		{"passdb", "nocache@example.com", func(c *client) { c.cmd("2 LOGOUT", "2") }},
	}
	for _, tc := range cases {
		t.Run(tc.result, func(t *testing.T) {
			e, m := meteredCacheEnv(t)
			pass := e.auth.pass[tc.user]
			c := e.login(t, "127.0.0.1", tc.user, pass)
			tc.run(c)
			waitUntil(t, func() bool { return testutil.ToFloat64(m.Parks.WithLabelValues("b1", tc.result)) == 1 })
			if v := testutil.ToFloat64(m.Parks.WithLabelValues("b1", "parked")); v != 0 {
				t.Errorf("parked %v", v)
			}
		})
	}
}

func TestMetricsAuthCacheDrops(t *testing.T) {
	e, m := meteredCacheEnv(t)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	testClose(t, c.c)
	waitUntil(t, func() bool { return e.ac.Len() == 1 })
	c = e.h.dialFrom("127.0.0.1")
	c.line()
	c.send("1 LOGIN alice@example.com wrong\r\n")
	if l := c.line(); !strings.HasPrefix(l, "1 NO ") {
		t.Fatalf("wrong password: %q", l)
	}
	if v := testutil.ToFloat64(m.AuthCacheDrops.WithLabelValues("login")); v != 1 {
		t.Errorf("auth cache drops{login} %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.AuthFailures.WithLabelValues("imap", "PLAIN", "miss")); v != 1 {
		t.Errorf("auth failures %v, want 1", v)
	}
}

func TestMetricsPOP3SieveRefusals(t *testing.T) {
	for _, c := range []struct{ proto, wrong, unrouted string }{
		{"pop3", "AUTH PLAIN " + b64("\x00alice@example.com\x00wrong"), "AUTH PLAIN " + b64("\x00nomd5@example.com\x00lab-nomd5-pass")},
		{"sieve", `AUTHENTICATE "PLAIN" "` + b64("\x00alice@example.com\x00wrong") + `"`, `AUTHENTICATE "PLAIN" "` + b64("\x00nomd5@example.com\x00lab-nomd5-pass") + `"`},
	} {
		m := metrics.New()
		h := newHarness(t, c.proto, labUsers, withMetrics(m))
		cl := h.dial()
		if c.proto == "sieve" {
			cl.until("OK ")
		} else {
			cl.line()
		}
		cl.send(c.wrong + "\r\n")
		cl.line()
		if v := testutil.ToFloat64(m.AuthFailures.WithLabelValues(c.proto, "PLAIN", "miss")); v != 1 {
			t.Errorf("%s auth failures %v, want 1", c.proto, v)
		}
		cl.send(c.unrouted + "\r\n")
		cl.line()
		if v := testutil.ToFloat64(m.TempFailures.WithLabelValues(c.proto, "backend")); v != 1 {
			t.Errorf("%s backend temp failures %v, want 1", c.proto, v)
		}
		testClose(t, cl.c)
		waitUntil(t, func() bool {
			return testutil.ToFloat64(m.ClosedBeforeLogin.WithLabelValues(c.proto, "auth_failed")) == 1
		})
	}
}

// A LOGIN that plaintext rules refuse is a failed login attempt.
func TestMetricsPlaintextRefusal(t *testing.T) {
	m := metrics.New()
	noCleartext := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.AllowCleartext = false
		}
	}
	h := newHarness(t, "imap", labUsers, withMetrics(m), noCleartext)
	c := h.dialFrom("127.0.0.2")
	c.line()
	c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	c.until("a ")
	testClose(t, c.c)
	waitUntil(t, func() bool {
		return testutil.ToFloat64(m.ClosedBeforeLogin.WithLabelValues("imap", "auth_failed")) == 1
	})
}

// No series carries a user label, after a login, a parked session and a failed
// login have made every login, auth and session cache vector a child.
func TestMetricsNoUserLabels(t *testing.T) {
	e, m := meteredCacheEnv(t)
	e.parkOne(t)
	c := e.h.dialFrom("127.0.0.1")
	c.line()
	c.send("1 LOGIN alice@example.com wrong\r\n")
	if l := c.line(); !strings.HasPrefix(l, "1 NO ") {
		t.Fatalf("wrong password: %q", l)
	}
	mfs, err := m.Reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, mf := range mfs {
		for _, s := range mf.GetMetric() {
			if len(s.GetLabel()) > 0 {
				seen[mf.GetName()] = true
			}
			for _, lp := range s.GetLabel() {
				if strings.Contains(strings.ToLower(lp.GetName()), "user") {
					t.Errorf("%s has the label %s=%q", mf.GetName(), lp.GetName(), lp.GetValue())
				}
			}
		}
	}
	for _, name := range []string{"dovproxy_logins_total", "dovproxy_logged_in_sessions", "dovproxy_auth_successes_total",
		"dovproxy_auth_failures_total", "dovproxy_session_cache_parks_total", "dovproxy_session_cache_checkouts_total"} {
		if !seen[name] {
			t.Errorf("no %s series to check", name)
		}
	}
}

// A held LOGOUT counts a login and its end.
func TestMetricsHeldLogout(t *testing.T) {
	e, m := meteredCacheEnv(t)
	e.parkOne(t)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.cmd("2 LOGOUT", "2")
	waitUntil(t, func() bool { return testutil.ToFloat64(m.SessionsFinished.WithLabelValues("imap")) == 2 })
	if v := testutil.ToFloat64(m.Logins.WithLabelValues("imap", "secured", "", "")); v != 2 {
		t.Errorf("logins %v after a parked session and a held LOGOUT, want 2", v)
	}
	if v := testutil.ToFloat64(m.Sessions.WithLabelValues("imap", "")); v != 0 {
		t.Errorf("logged-in sessions %v after the held LOGOUT, want 0", v)
	}
}

// A first command ENABLE that the cache cannot key is an enable miss.
func TestMetricsCheckoutEnableUnkeyed(t *testing.T) {
	e, m := meteredCacheEnv(t)
	e.parkOne(t)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.cmd("2 ENABLE", "2")
	if v := testutil.ToFloat64(m.Checkouts.WithLabelValues("b1", "enable")); v != 1 {
		t.Errorf("checkouts{enable} %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.Checkouts.WithLabelValues("b1", "none")); v != 1 {
		t.Errorf("checkouts{none} %v, want only parkOne's", v)
	}
}

// A route that moves the user to another backend during a held login's checkout
// is an epoch miss, and the session ends with park result other.
func TestMetricsCheckoutRouteMoved(t *testing.T) {
	e, m := meteredCacheEnv(t)
	e.parkOne(t)
	e.be.slowDone.Store(int64(150 * time.Millisecond))
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.send("2 ENABLE QRESYNC\r\n")
	waitUntil(t, func() bool { return e.be.has(1, "DONE") == 1 })
	e.router.Set(map[string]string{"alice@example.com": "b2"}, []route.Backend{{ID: "b2", Address: "127.0.0.1"}})
	if l := c.line(); l != strings.TrimSuffix(internalErrorBye, "\r\n") {
		t.Fatalf("after the route moved: %q", l)
	}
	if v := testutil.ToFloat64(m.Checkouts.WithLabelValues("b1", "epoch")); v != 1 {
		t.Errorf("checkouts{epoch} %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.Parks.WithLabelValues("b1", "other")); v != 1 {
		t.Errorf("parks{other} %v, want 1", v)
	}
	if n := metrics.SampleCount(m.ParkedSeconds.WithLabelValues("b1")); n != 0 {
		t.Errorf("parked duration observations %d, want 0", n)
	}
}

// A held login whose route fails after its checkout, as when a reload dropped its
// backend, counts none: no parked connection served it, and its epoch did not move.
func TestMetricsCheckoutRouteFails(t *testing.T) {
	e, m := meteredCacheEnv(t)
	e.parkOne(t)
	e.be.slowDone.Store(int64(150 * time.Millisecond))
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.send("2 ENABLE QRESYNC\r\n")
	waitUntil(t, func() bool { return e.be.has(1, "DONE") == 1 })
	e.router.Set(cacheUsers, nil)
	if l := c.line(); l != strings.TrimSuffix(internalErrorBye, "\r\n") {
		t.Fatalf("after the backend went: %q", l)
	}
	none, epoch := testutil.ToFloat64(m.Checkouts.WithLabelValues("b1", "none")), testutil.ToFloat64(m.Checkouts.WithLabelValues("b1", "epoch"))
	if none != 2 || epoch != 0 {
		t.Errorf("checkouts{none} %v and checkouts{epoch} %v, want 2 and 0", none, epoch)
	}
}

// A session whose route changed since its login answers the LOGOUT and closes
// its connection instead of parking it.
func TestMetricsParkRefusedAtLogout(t *testing.T) {
	e, m := meteredCacheEnv(t)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.cmd("2 ENABLE QRESYNC", "2")
	e.router.Set(cacheUsers, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	c.cmd("3 LOGOUT", "3")
	waitUntil(t, func() bool { return testutil.ToFloat64(m.Parks.WithLabelValues("b1", "other")) == 1 })
	if v := testutil.ToFloat64(m.Parks.WithLabelValues("b1", "parked")); v != 0 {
		t.Errorf("parked %v", v)
	}
}

// secondRouteFails routes the first lookup with Router and refuses every later one.
type secondRouteFails struct {
	route.Router
	n atomic.Int32
}

func (r *secondRouteFails) Route(u string) (route.Backend, error) {
	if r.n.Add(1) > 1 {
		return route.Backend{}, errors.New("no route")
	}
	return r.Router.Route(u)
}

// A route that changes during the backend login refuses the login.
func TestMetricsBackendRouteChanged(t *testing.T) {
	m := metrics.New()
	moves := func(d *Deps, _ *Config) { d.Router = &secondRouteFails{Router: d.Router} }
	h := newHarness(t, "imap", labUsers, withMetrics(m), moves)
	c := h.dial()
	c.line()
	c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); !strings.HasPrefix(l, "a NO ") {
		t.Fatalf("login: %q", l)
	}
	if v := testutil.ToFloat64(m.BackendLoginFailures.WithLabelValues("b1", "imap", "route_changed")); v != 1 {
		t.Errorf("backend login failures{route_changed} %v, want 1", v)
	}
}

// A mechanism the proxy refuses before it asks auth is a failed login attempt.
func TestMetricsUnsupportedMechanism(t *testing.T) {
	for _, c := range []struct{ proto, cmd string }{
		{"imap", "a AUTHENTICATE BOGUS"},
		{"pop3", "AUTH BOGUS"},
		{"sieve", `AUTHENTICATE "BOGUS"`},
	} {
		m := metrics.New()
		h := newHarness(t, c.proto, labUsers, withMetrics(m))
		cl := h.dial()
		if c.proto == "sieve" {
			cl.until("OK ")
		} else {
			cl.line()
		}
		cl.send(c.cmd + "\r\n")
		cl.line()
		testClose(t, cl.c)
		waitUntil(t, func() bool { return testutil.CollectAndCount(m.ClosedBeforeLogin) == 1 })
		if v := testutil.ToFloat64(m.ClosedBeforeLogin.WithLabelValues(c.proto, "auth_failed")); v != 1 {
			t.Errorf("%s closed before login{auth_failed} %v, want 1", c.proto, v)
		}
	}
}

// POP3 USER and PASS that the plaintext rules refuse are failed login attempts.
func TestMetricsPOP3PlaintextRefusal(t *testing.T) {
	noCleartext := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.AllowCleartext = false
		}
	}
	for _, cmd := range []string{"USER alice@example.com", "PASS lab-alice-pass"} {
		m := metrics.New()
		h := newHarness(t, "pop3", labUsers, withMetrics(m), noCleartext)
		c := h.dialFrom("127.0.0.2")
		c.line()
		c.send(cmd + "\r\n")
		if l := c.line(); !strings.HasPrefix(l, "-ERR ") {
			t.Fatalf("%s: %q", cmd, l)
		}
		testClose(t, c.c)
		waitUntil(t, func() bool { return testutil.CollectAndCount(m.ClosedBeforeLogin) == 1 })
		if v := testutil.ToFloat64(m.ClosedBeforeLogin.WithLabelValues("pop3", "auth_failed")); v != 1 {
			t.Errorf("%s: closed before login{auth_failed} %v, want 1", cmd, v)
		}
	}
}

// A cache-source session that ends after it got its backend connection and before
// the splice counts the park result other.
func TestMetricsParkOtherBeforeSplice(t *testing.T) {
	bye := func(e *cacheEnv) func() { return func() { e.last().Bye() } }
	t.Run("the login reply does not reach the client", func(t *testing.T) {
		e, m := meteredCacheEnv(t)
		e.be.onLogin.Store(bye(e))
		c := e.h.dialFrom("127.0.0.1")
		c.line()
		c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
		waitUntil(t, func() bool { return testutil.ToFloat64(m.Parks.WithLabelValues("b1", "other")) == 1 })
	})
	t.Run("the ENABLE answer of a hit does not reach the client", func(t *testing.T) {
		e, m := meteredCacheEnv(t)
		e.parkOne(t)
		e.be.slowDone.Store(int64(150 * time.Millisecond))
		c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
		c.send("2 ENABLE QRESYNC\r\n")
		waitUntil(t, func() bool { return e.be.has(1, "DONE") == 1 })
		e.last().Bye()
		waitUntil(t, func() bool { return testutil.ToFloat64(m.Parks.WithLabelValues("b1", "other")) == 1 })
	})
	t.Run("the redial's login reply differs", func(t *testing.T) {
		e, m := meteredCacheEnv(t)
		e.parkOne(t)
		e.be.capExtra.Store(" XNEW")
		c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
		c.send("2 NOOP\r\n")
		if l := c.line(); l != strings.TrimSuffix(internalErrorBye, "\r\n") {
			t.Fatalf("got %q", l)
		}
		waitUntil(t, func() bool { return testutil.ToFloat64(m.Parks.WithLabelValues("b1", "other")) == 1 })
	})
	t.Run("a drain began during the redial", func(t *testing.T) {
		e, m := meteredCacheEnv(t)
		e.parkOne(t)
		c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
		e.be.onLogin.Store(bye(e))
		c.send("2 NOOP\r\n")
		waitUntil(t, func() bool { return testutil.ToFloat64(m.Parks.WithLabelValues("b1", "other")) == 1 })
	})
}

// A held login counts at its login reply, so one that ends before its first
// command counts once and comes off the gauge.
func TestMetricsHeldDisconnect(t *testing.T) {
	e, m := meteredCacheEnv(t)
	e.parkOne(t)
	waitUntil(t, func() bool { return testutil.ToFloat64(m.Sessions.WithLabelValues("imap", "")) == 0 })
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	waitUntil(t, func() bool { return testutil.ToFloat64(m.Logins.WithLabelValues("imap", "secured", "", "")) == 2 })
	if v := testutil.ToFloat64(m.Sessions.WithLabelValues("imap", "")); v != 1 {
		t.Errorf("logged-in sessions %v while the login is held, want 1", v)
	}
	testClose(t, c.c)
	waitUntil(t, func() bool { return testutil.ToFloat64(m.ListenerConns.WithLabelValues(port(e.h.addr), "imap")) == 0 })
	if v := testutil.ToFloat64(m.Logins.WithLabelValues("imap", "secured", "", "")); v != 2 {
		t.Errorf("logins %v after a parked session and a held one, want 2", v)
	}
	if v := testutil.ToFloat64(m.SessionsFinished.WithLabelValues("imap")); v != 2 {
		t.Errorf("sessions finished %v after a parked session and a held one, want 2", v)
	}
	if v := testutil.ToFloat64(m.Sessions.WithLabelValues("imap", "")); v != 0 {
		t.Errorf("logged-in sessions %v after the held login ended, want 0", v)
	}
	if n := testutil.CollectAndCount(m.ClosedBeforeLogin); n != 0 {
		t.Errorf("a held login counted %d closed-before-login series", n)
	}
}

// A held login that goes on to a pick counts once. It writes its login line at
// the login reply and a cache pick line with the pick's result and connection.
func TestMetricsHeldCountsOnce(t *testing.T) {
	var logs syncBuf
	e, m := meteredCacheEnv(t, func(d *Deps, _ *Config) { d.Log = slog.New(slog.NewTextHandler(&logs, nil)) })
	e.parkOne(t)
	mark := len(logs.String())
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.cmd("2 ENABLE QRESYNC", "2")
	c.cmd("3 LOGOUT", "3")
	waitUntil(t, func() bool { return testutil.ToFloat64(m.ListenerConns.WithLabelValues(port(e.h.addr), "imap")) == 0 })
	if v := testutil.ToFloat64(m.Logins.WithLabelValues("imap", "secured", "", "")); v != 2 {
		t.Errorf("logins %v after a parked session and a held one, want 2", v)
	}
	if v := testutil.ToFloat64(m.SessionsFinished.WithLabelValues("imap")); v != 2 {
		t.Errorf("sessions finished %v after a parked session and a held one, want 2", v)
	}
	if v := testutil.ToFloat64(m.Sessions.WithLabelValues("imap", "")); v != 0 {
		t.Errorf("logged-in sessions %v after the end, want 0", v)
	}
	out := logs.String()[mark:]
	login := regexp.MustCompile(`msg="logged in" .*user=alice@example.com .* cache=held .* tls_protocol="" tls_cipher=""\n`).FindAllString(out, -1)
	pick := regexp.MustCompile(`msg="cache pick" .*user=alice@example.com .* cache=hit conn=\S+ `).FindAllString(out, -1)
	if strings.Count(out, `msg="logged in"`) != 1 || len(login) != 1 || strings.Count(out, `msg="cache pick"`) != 1 || len(pick) != 1 {
		t.Errorf("the held login logged %d login lines (%d held, with the TLS fields) and %d cache pick lines (%d hits), want one each:\n%s",
			strings.Count(out, `msg="logged in"`), len(login), strings.Count(out, `msg="cache pick"`), len(pick), out)
	}
	if n := strings.Count(out, "tls_protocol="); n != 1 {
		t.Errorf("%d lines carry the TLS fields, want only the login line:\n%s", n, out)
	}
}

// A cache-source login that dialed at once counts even when a drain comes before
// cachedSplice.
func TestMetricsCachedSpliceEarlyReturn(t *testing.T) {
	m := metrics.New()
	s := quietSession()
	pool := cache.NewPool(cache.PoolConfig{}, s.log, nil)
	s.d = &Deps{Metrics: m, Pool: pool}
	s.bye.Store(true)
	nc, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	pc := pool.Reserve("c1", "alice@example.com", "", "b1", 0)
	pc.Attach("", cache.Source{}, nc, bufio.NewReader(nc))
	s.cachedSplice(pc, &backend.Result{Conn: nc}, route.Backend{ID: "b1"}, "alice@example.com", "alice@example.com", newIMAPTrack(), "miss")
	if v := testutil.ToFloat64(m.Logins.WithLabelValues("imap", "insecure", "", "")); v != 1 {
		t.Errorf("logins %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.SessionsFinished.WithLabelValues("imap")); v != 1 {
		t.Errorf("sessions finished %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.Sessions.WithLabelValues("imap", "")); v != 0 {
		t.Errorf("logged-in sessions %v, want 0", v)
	}
}

// A login whose client got its OK counts even when a drain comes before the
// splice.
func TestMetricsSpliceEarlyReturn(t *testing.T) {
	m := metrics.New()
	s := quietSession()
	s.d = &Deps{Metrics: m}
	s.bye.Store(true)
	nc, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	s.splice(&backend.Result{Conn: nc}, route.Backend{ID: "b1"}, "alice@example.com", newTracker(true))
	if v := testutil.ToFloat64(m.Logins.WithLabelValues("imap", "insecure", "", "")); v != 1 {
		t.Errorf("logins %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.SessionsFinished.WithLabelValues("imap")); v != 1 {
		t.Errorf("sessions finished %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.Sessions.WithLabelValues("imap", "")); v != 0 {
		t.Errorf("logged-in sessions %v, want 0", v)
	}
}
