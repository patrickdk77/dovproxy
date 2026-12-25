package frontend

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"dovproxy/internal/backend"
	"dovproxy/internal/metrics"
	"dovproxy/internal/route"
)

// redirectLine is each protocol's redirect to target.
func redirectLine(proto, target string) string {
	switch proto {
	case "imap":
		return "P2 NO [REFERRAL imap://" + target + "/] Go there"
	case "pop3":
		return "-ERR [REFERRAL/" + target + "] Go there"
	case "sieve":
		return `NO (REFERRAL sieve://` + target + `) "Go there"`
	}
	return "550 5.2.900 " + target + " Referral"
}

var okLine = map[string]string{"imap": "a OK [CAPABILITY IMAP4rev1 SASL-IR ID] Logged in", "pop3": "+OK Logged in.",
	"sieve": `OK "Logged in."`, "submission": "235 2.7.0 Logged in."}

var serverbugLine = map[string]string{"imap": "a NO [SERVERBUG] Account is temporarily unavailable.",
	"pop3": "-ERR Account is temporarily unavailable.", "sieve": `NO (TRYLATER/NORETRY) "Account is temporarily unavailable."`,
	"submission": "454 4.7.0 Account is temporarily unavailable."}

// redirectHarness serves proto with b1's backend at port.
func redirectHarness(t *testing.T, proto string, port int, opts ...func(*Deps, *Config)) *harness {
	if proto != "submission" {
		return scriptHarness(t, proto, port, 3, opts...)
	}
	return newSubmHarness(t, "backend", submLn, relayEHLO, append([]func(*Deps, *Config){func(d *Deps, cfg *Config) {
		cfg.BackendPorts["submission"] = port
		d.Backends = func() []route.Backend { return []route.Backend{{ID: "b1", Address: "127.0.0.1"}} }
	}}, opts...)...).harness
}

// loginReplyLine logs in and returns the client's reply to the login command.
func loginReplyLine(t *testing.T, h *harness, proto string) string {
	t.Helper()
	if proto != "submission" {
		return greetLogin(t, h, proto).line()
	}
	cl := h.dial()
	cl.line()
	cl.send("EHLO client.example\r\nAUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n")
	cl.reply()
	return strings.Join(cl.reply(), "|")
}

// A redirect to a host outside the backends logs the client in there, as the login
// processes do, with the proxy TTL one lower; the session then belongs to no route.
func TestRedirectFollowed(t *testing.T) {
	for _, proto := range []string{"imap", "pop3", "sieve", "submission"} {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			there, tport := newScriptBackendAt(t, "127.0.0.2:0", proto, "OK")
			here, port := newScriptBackend(t, proto, redirectLine(proto, fmt.Sprintf("127.0.0.2:%d", tport)))
			h := redirectHarness(t, proto, port)
			if l := loginReplyLine(t, h, proto); l != okLine[proto] {
				t.Errorf("client got %q, want %q", l, okLine[proto])
			}
			if here.count() != 1 || there.count() != 1 {
				t.Errorf("%d logins at the backend and %d at the redirect target, want 1 and 1", here.count(), there.count())
			}
			s := <-h.sessions
			s.mu.Lock()
			direct, ttl := s.direct, s.proxyTTL
			s.mu.Unlock()
			if !direct || ttl != loginProxyTTL-1 {
				t.Errorf("session direct %v with proxy TTL %d, want a direct session with %d", direct, ttl, loginProxyTTL-1)
			}
			if s.CheckRoute(staticRoute(t, "b2", "198.51.100.7")) {
				t.Error("a route change closed a session on a host outside the backends")
			}
			if proto == "imap" && !strings.Contains(strings.Join(there.got(), "\n"), `"x-proxy-ttl" "5"`) {
				t.Errorf("the redirect target got %q, want proxy TTL 5", there.got())
			}
		})
	}
}

func staticRoute(t *testing.T, id, addr string) route.Router {
	var r route.Static
	r.Set(map[string]string{route.DefaultKey: id}, []route.Backend{{ID: id, Address: addr}})
	return &r
}

// A redirect without a port goes to the port the login used.
func TestRedirectDefaultPort(t *testing.T) {
	here, port := newScriptBackend(t, "imap", "P2 NO [REFERRAL imap://127.0.0.2/] Go there")
	there, _ := newScriptBackendAt(t, fmt.Sprintf("127.0.0.2:%d", port), "imap", "OK")
	h := redirectHarness(t, "imap", port)
	if l := loginReplyLine(t, h, "imap"); l != okLine["imap"] || here.count() != 1 || there.count() != 1 {
		t.Errorf("client got %q after %d and %d logins", l, here.count(), there.count())
	}
}

// After a redirect the reconnects go to the redirect target, and count from the first
// try, as login-proxy.c keeps reconnect_count and created.
func TestRedirectThenReconnect(t *testing.T) {
	there, tport := newScriptBackendAt(t, "127.0.0.2:0", "imap", "P2 NO [UNAVAILABLE] busy there")
	here, port := newScriptBackend(t, "imap", redirectLine("imap", fmt.Sprintf("127.0.0.2:%d", tport)))
	h := redirectHarness(t, "imap", port)
	if l := loginReplyLine(t, h, "imap"); l != "a NO [UNAVAILABLE] busy there" {
		t.Errorf("client got %q", l)
	}
	if here.count() != 1 || there.count() != 4 {
		t.Errorf("%d logins at the backend and %d at the redirect target, want 1 and 4", here.count(), there.count())
	}
}

// A redirect dovproxy does not follow gets each login process's reply for a redirect
// that fails: a target that is a backend, a host name, the host the login is on, a
// host the redirects already left twice, and a TTL that runs out.
func TestRedirectNotFollowed(t *testing.T) {
	for _, proto := range []string{"imap", "pop3", "sieve", "submission"} {
		for _, c := range []struct {
			name, target string
			conns        int
		}{
			{"backend", "127.0.0.1:1", 1},
			{"host name", "host.example", 1},
		} {
			t.Run(proto+" "+c.name, func(t *testing.T) {
				t.Parallel()
				here, port := newScriptBackend(t, proto, redirectLine(proto, c.target))
				h := redirectHarness(t, proto, port)
				if l := loginReplyLine(t, h, proto); l != serverbugLine[proto] {
					t.Errorf("client got %q, want %q", l, serverbugLine[proto])
				}
				if n := here.count(); n != c.conns {
					t.Errorf("%d logins, want %d", n, c.conns)
				}
			})
		}
	}
}

// login_proxy_redirect_finish counts the hosts redirects left: going back to one a
// second time is a loop. Here the backend sends the login to B, and B and C send it to
// each other, all on the backend's port: B, C, B, C, then the loop.
func TestRedirectLoop(t *testing.T) {
	here, port := newScriptBackend(t, "imap", "P2 NO [REFERRAL imap://127.0.0.2/] Go to B")
	b, _ := newScriptBackendAt(t, fmt.Sprintf("127.0.0.2:%d", port), "imap", "P2 NO [REFERRAL imap://127.0.0.3/] Go to C")
	c, _ := newScriptBackendAt(t, fmt.Sprintf("127.0.0.3:%d", port), "imap", "P2 NO [REFERRAL imap://127.0.0.2/] Go to B")
	h := redirectHarness(t, "imap", port)
	if l := loginReplyLine(t, h, "imap"); l != serverbugLine["imap"] {
		t.Errorf("client got %q, want %q", l, serverbugLine["imap"])
	}
	if here.count() != 1 || b.count() != 2 || c.count() != 2 {
		t.Errorf("logins: backend %d, B %d, C %d; want 1, 2, 2", here.count(), b.count(), c.count())
	}
}

// A redirect to the host the login is on is a loop at once, as proxy_is_self finds.
func TestRedirectToItself(t *testing.T) {
	here, port := newScriptBackend(t, "imap", "P2 NO [REFERRAL imap://127.0.0.2/] Go to B")
	b, _ := newScriptBackendAt(t, fmt.Sprintf("127.0.0.2:%d", port), "imap", "P2 NO [REFERRAL imap://127.0.0.2/] Stay")
	h := redirectHarness(t, "imap", port)
	if l := loginReplyLine(t, h, "imap"); l != serverbugLine["imap"] {
		t.Errorf("client got %q, want %q", l, serverbugLine["imap"])
	}
	if here.count() != 1 || b.count() != 1 {
		t.Errorf("logins: backend %d, B %d; want 1, 1", here.count(), b.count())
	}
}

// The TTL drops with each redirect, and a redirect that leaves it at 1 fails as
// login_proxy_connect does.
func TestRedirectTTL(t *testing.T) {
	last, lport := newScriptBackendAt(t, "127.0.0.2:0", "imap", "OK")
	hops := make([]*scriptBackend, 0, 6)
	hops = append(hops, last)
	next := lport
	for range 5 {
		sb, p := newScriptBackendAt(t, "127.0.0.2:0", "imap", redirectLine("imap", fmt.Sprintf("127.0.0.2:%d", next)))
		hops, next = append(hops, sb), p
	}
	here, port := newScriptBackend(t, "imap", redirectLine("imap", fmt.Sprintf("127.0.0.2:%d", next)))
	h := redirectHarness(t, "imap", port)
	if l := loginReplyLine(t, h, "imap"); l != serverbugLine["imap"] {
		t.Errorf("client got %q, want %q", l, serverbugLine["imap"])
	}
	if here.count() != 1 || last.count() != 0 {
		t.Errorf("%d logins at the backend and %d at the sixth hop, want 1 and 0", here.count(), last.count())
	}
	for i, sb := range hops[1:] {
		if sb.count() != 1 {
			t.Errorf("hop %d: %d logins, want 1", 5-i, sb.count())
		}
	}
}

// A backend configured by host name is looked up, and a redirect to its address is
// not followed; a failed lookup follows none either.
func TestRedirectToNamedBackend(t *testing.T) {
	there, tport := newScriptBackend(t, "imap", "OK")
	t.Cleanup(func(look func(context.Context, string, string) ([]netip.Addr, error)) func() {
		return func() { lookupNetIP = look }
	}(lookupNetIP))
	for _, c := range []struct {
		name string
		look func(context.Context, string, string) ([]netip.Addr, error)
		want string
	}{
		{"resolves to the target", func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}, serverbugLine["imap"]},
		{"lookup fails", func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, errors.New("no such host")
		}, serverbugLine["imap"]},
		{"resolves elsewhere", func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.8")}, nil
		}, okLine["imap"]},
	} {
		lookupNetIP = c.look
		_, port := newScriptBackend(t, "imap", redirectLine("imap", fmt.Sprintf("127.0.0.1:%d", tport)))
		h := redirectHarness(t, "imap", port, func(d *Deps, _ *Config) {
			d.Backends = func() []route.Backend { return []route.Backend{{ID: "b2", Address: "mail2.example"}} }
		})
		if l := loginReplyLine(t, h, "imap"); l != c.want {
			t.Errorf("%s: client got %q, want %q", c.name, l, c.want)
		}
	}
	if there.count() != 1 {
		t.Errorf("%d logins at the target, want 1", there.count())
	}
}

// A cache-source login that a redirect sends outside the backends leaves the session
// cache out: no checkout is counted for it.
func TestRedirectFromCacheSource(t *testing.T) {
	there, tport := newScriptBackendAt(t, "127.0.0.2:0", "imap", "OK")
	m := metrics.New()
	e := newCacheEnvOpts(t, 0, poolCfg, nil, func(d *Deps, _ *Config) { d.Metrics = m })
	e.be.redirect.Store(fmt.Sprintf("imap://127.0.0.2:%d/", tport))
	c := e.h.dialFrom("127.0.0.1")
	c.line()
	c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); l != "1 OK [CAPABILITY IMAP4rev1 SASL-IR ID] Logged in" {
		t.Fatalf("login: %q", l)
	}
	testClose(t, c.c)
	if there.count() != 1 {
		t.Errorf("%d logins at the redirect target, want 1", there.count())
	}
	if v := counterValue(t, m, "dovproxy_session_cache_checkouts_total", map[string]string{"backend": ""}); v != 0 {
		t.Errorf("%v checkouts counted for a host outside the backends", v)
	}
}

// The redirect each protocol's proxy takes, from the 2.4.5 source and runs of the
// image: imap_url_parse_prefix with a ']' after it, uri_parse_host_authority with a
// ']' after it, and the sieve URL of managesieve-login. host is the target, a host
// name included, or empty for a line that is no redirect.
func TestRedirectTargets(t *testing.T) {
	imap := func(url string) string { return "P2 NO [REFERRAL " + url + "] x" }
	pop3 := func(target string) string { return "-ERR [REFERRAL/" + target + "] x" }
	sieve := func(url string) string { return `NO (REFERRAL ` + url + `) "x"` }
	for _, c := range []struct {
		proto, line, host, port string
	}{
		{"imap", imap("imap://bob@192.0.2.9/"), "192.0.2.9", ""},
		{"imap", imap("imap://[2001:db8::1]/"), "2001:db8::1", ""},
		{"imap", imap("imap://[2001:db8::1]:144/"), "2001:db8::1", "144"},
		{"imap", "P2 NO [REFERRAL imap://192.0.2.9:10000/]x y", "192.0.2.9", "10000"},
		{"imap", "P2 no [referral IMAP://192.0.2.9:10000/] x", "192.0.2.9", "10000"},
		{"imap", imap("imap://192.0.2.9:10000"), "192.0.2.9", "10000"},
		{"imap", imap("imap://192.0.2.9:10000/INBOX"), "192.0.2.9", "10000"},
		{"imap", imap("imap://192.0.2.9:10000/?x"), "192.0.2.9", "10000"},
		{"imap", imap("imap://host.example/ extra"), "", ""},
		{"imap", imap("imap://host.example:99999/"), "", ""},
		{"imap", imap("imap://192.0.2.9:0/"), "", ""},
		{"imap", imap("imap://192.0.2.9:10000/#x"), "", ""},
		{"imap", imap(`imap://192.0.2.9:10000/a"b`), "", ""},
		{"imap", imap("junk"), "", ""},
		{"imap", imap("sieve://192.0.2.9/"), "", ""},
		{"imap", imap("//192.0.2.9/"), "192.0.2.9", ""},
		{"imap", imap("imap://bob:pw@192.0.2.9/"), "", ""},
		{"imap", imap("imap://bob;x@192.0.2.9/"), "", ""},
		{"imap", imap("imap://bob;AUTH=*@192.0.2.9/"), "192.0.2.9", ""},
		{"imap", imap("imap://bob;AUTH=@192.0.2.9/"), "", ""},
		{"imap", imap("imap://bob:@192.0.2.9/"), "", ""},
		{"imap", imap("imap://bob%zz@192.0.2.9/"), "", ""},
		{"imap", imap("imap://bob@192.0.2.9@x/"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/a[b"), "", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=abc"), "", ""},
		{"imap", imap("imap://a_b.example/"), "a", ""},
		{"imap", imap("imap://a-.example/"), "", ""},
		{"imap", imap("imap://h-1.example/"), "h-1.example", ""},
		{"imap", imap("imap://h%41st.example/"), "hAst.example", ""},
		{"imap", imap("imap://h%2d.example/"), "", ""},
		{"imap", imap("imap://h%5fx.example/"), "", ""},
		{"imap", imap("imap://host.example./"), "host.example", ""},
		{"imap", imap("imap://192.0.2.9_x/"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9.5/"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9./"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9%"), "", ""},
		{"imap", imap("imap://[2001:db8::zz]/"), "", ""},
		{"imap", imap("imap://192.0.2.9:"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9:143/"), "192.0.2.9", "143"},
		{"imap", imap("IMAP://192.0.2.9/"), "192.0.2.9", ""},
		{"imap", imap("imap:/192.0.2.9/"), "", ""},
		{"imap", imap("/INBOX"), "", ""},
		{"imap", "P2 NO [REFERRAL imap://192.0.2.9] x y]", "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/a/../b"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/.."), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=1/.."), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=1/."), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=1/;SECTION=1/.."), "192.0.2.9", ""},
		{"imap", imap("imap://@192.0.2.9/"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9?x"), "", ""},
		{"imap", imap("imap://192.0.2.%310/"), "192.0.2.10", ""},
		{"imap", imap("imap://192.0.2.9/%zz"), "", ""},
		{"imap", imap("imap://192.0.2.9/a%"), "", ""},
		{"imap", imap("imap://192.0.2.9/a%00b"), "", ""},
		{"imap", imap("imap://192.0.2.9/a%2fb/c?x%20y"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/?a"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/INBOX?"), "", ""},
		{"imap", imap("imap://192.0.2.9/a#"), "", ""},
		{"imap", imap("imap://192.0.2.9/a;b"), "", ""},
		{"imap", imap("imap://192.0.2.9/INBOX;UIDVALIDITY=5"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/;UIDVALIDITY=5"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/INBOX;UIDVALIDITY=0"), "", ""},
		{"imap", imap("imap://192.0.2.9/INBOX;UIDVALIDITY="), "", ""},
		{"imap", imap("imap://192.0.2.9/INBOX;UIDVALIDITY=5;x"), "", ""},
		{"imap", imap("imap://192.0.2.9/INBOX;UIDVALIDITY=5/;UID=7"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/;UID=1"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=1/"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=1/x"), "", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=1;x"), "", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=99999999999"), "", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=5?a"), "", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=5;URLAUTH=anonymous"), "", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=1/;EXPIRE=x"), "", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=1/;SECTION=1.2/;PARTIAL=0.10"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=1/;SECTION=a/b/c"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=1/;SECTION="), "", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=1/;PARTIAL=5"), "192.0.2.9", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=1/;PARTIAL=0.0"), "", ""},
		{"imap", imap("imap://192.0.2.9/INBOX/;UID=1/;PARTIAL=.5"), "", ""},
		{"pop3", pop3("[2001:db8::1]:110"), "2001:db8::1", "110"},
		{"pop3", pop3("bob@192.0.2.9:10000"), "192.0.2.9", "10000"},
		{"pop3", pop3("192.0.2.9"), "192.0.2.9", ""},
		{"pop3", pop3("192.0.2.9:10000/"), "", ""},
		{"pop3", pop3("192.0.2.9:99999"), "", ""},
		{"pop3", "-ERR [referral/192.0.2.9] x", "", ""},
		{"pop3", pop3("bob@192.0.2.9"), "192.0.2.9", ""},
		{"pop3", pop3("bob:pw@192.0.2.9"), "192.0.2.9", ""},
		{"pop3", pop3("bob;x@192.0.2.9"), "192.0.2.9", ""},
		{"pop3", pop3("bob%zz@192.0.2.9"), "", ""},
		{"pop3", pop3("bob@a_b.example"), "", ""},
		{"pop3", pop3("bob@a-.example"), "", ""},
		{"pop3", pop3("bob@h%41st.example"), "hAst.example", ""},
		{"pop3", pop3("bob@192.0.2.9_x"), "", ""},
		{"pop3", pop3("bob@192.0.2.9.5"), "", ""},
		{"pop3", pop3("bob@[2001:db8::zz]"), "", ""},
		{"pop3", pop3("bob@192.0.2.9:"), "192.0.2.9", ""},
		{"pop3", pop3("bob@192.0.2.9:0"), "", ""},
		{"pop3", pop3("bob@192.0.2.9:x"), "", ""},
		{"pop3", pop3("bob@192.0.2.9 "), "", ""},
		{"sieve", `NO (REFERRAL sieve://192.0.2.9:10000) "x"`, "192.0.2.9", "10000"},
		{"sieve", `NO (referral SIEVE://192.0.2.9) x`, "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9:10000/x"), "192.0.2.9", "10000"},
		{"sieve", sieve("sieve://192.0.2.9:0"), "", ""},
		{"sieve", sieve(`"sieve://192.0.2.9"`), "", ""},
		{"sieve", sieve("imap://192.0.2.9"), "", ""},
		{"sieve", `NO (REFERRAL sieve://192.0.2.9)`, "", ""},
		{"sieve", sieve("sieve://a_b.example"), "", ""},
		{"sieve", sieve("sieve://a-.example"), "", ""},
		{"sieve", sieve("sieve://h_x.example/"), "", ""},
		{"sieve", sieve("sieve://host.example"), "host.example", ""},
		{"sieve", sieve("sieve://host.example."), "host.example", ""},
		{"sieve", sieve("sieve://h%41st.example"), "hAst.example", ""},
		{"sieve", sieve("sieve://h%2dst.example"), "h-st.example", ""},
		{"sieve", sieve("sieve://192.0.2.9_x"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9.5"), "", ""},
		{"sieve", sieve("sieve://[2001:db8::1]"), "2001:db8::1", ""},
		{"sieve", sieve("sieve://[2001:db8::zz]"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9 "), "", ""},
		{"sieve", sieve("sieve://192.0.2.9:"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9:4190/x"), "192.0.2.9", "4190"},
		{"sieve", sieve("sieve:192.0.2.9"), "", ""},
		{"sieve", sieve("//192.0.2.9"), "", ""},
		{"sieve", sieve("sieve:///x"), "", ""},
		{"sieve", sieve("sieve://bob@192.0.2.9"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://bob:pw@192.0.2.9"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://bob:pw:x@192.0.2.9"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://bob;x@192.0.2.9"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://bob%41@192.0.2.9"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://%41@192.0.2.9"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://@192.0.2.9"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://bob%zz@192.0.2.9"), "", ""},
		{"sieve", sieve("sieve://bob@x@192.0.2.9"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9?x"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9#x"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/?x"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/a/b"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/a/b/c"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/x/../y"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/x/"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9//x"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9//"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/."), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/.."), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/a/."), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/%41"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/a%2fb"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/a/b%2F"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/%zz"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a%00b"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/~a"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/a:b@c"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/a,b+c'd*e$f"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/a!b"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a=b"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a&b"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a;b"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a[b"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/(a)"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/a)b"), "192.0.2.9", ""},
		{"sieve", "NO (REFERRAL sieve://192.0.2.9/) ", "192.0.2.9", ""},
		{"sieve", `NO (REFERRAL sieve://192.0.2.9/) "x`, "192.0.2.9", ""},
		{"sieve", `NO (REFERRAL sieve://192.0.2.9/) "x"y`, "192.0.2.9", ""},
		{"sieve", `NO (REFERRAL sieve://192.0.2.9/) "x" `, "192.0.2.9", ""},
		{"sieve", `NO (REFERRAL sieve://192.0.2.9/) "x" extra`, "192.0.2.9", ""},
		{"sieve", `NO (REFERRAL sieve://192.0.2.9/a) !) "x"`, "192.0.2.9", ""},
		{"sieve", `NO (REFERRAL sieve://192.0.2.9/)x`, "", ""},
		{"sieve", `NO (REFERRAL sieve://192.0.2.9/)"x"`, "", ""},
		{"sieve", `NO (REFERRAL sieve://192.0.2.9/)`, "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a b"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/ "), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/a (b)"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/a !"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a/b c/d"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a ?"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a1"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/1"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a/b1"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/%31"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/a_b"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/a~b-c.d"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/Az"), "192.0.2.9", ""},
		{"sieve", sieve("sieve://192.0.2.9/a^b"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a|b"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a\tb"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a\x80b"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a\x7fb"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a<b"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a{b"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a]b"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a`b"), "", ""},
		{"sieve", sieve(`sieve://192.0.2.9/a"b`), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/a#"), "", ""},
		{"sieve", sieve("sieve://192.0.2.9/\x00a"), "", ""},
		{"sieve", "NO (REFERRAL sieve://192.0.2.9/) \"x\"\x00z", "192.0.2.9", ""},
		{"sieve", `NO (REFERRAL/x sieve://192.0.2.9/) "x"`, "192.0.2.9", ""},
		{"sieve", `NO (REFERRAL) "x"`, "", ""},
		{"sieve", `NO (REFERRAL/x) "x"`, "", ""},
		{"sieve", `NO (REFERRAL ) "x"`, "", ""},
		{"sieve", `NO (REFERRALX sieve://192.0.2.9/) "x"`, "", ""},
		{"sieve", `no (REFERRAL sieve://192.0.2.9/) "x"`, "192.0.2.9", ""},
		{"sieve", `NO  (REFERRAL sieve://192.0.2.9/) "x"`, "", ""},
		{"sieve", `NO (REFERRAL  sieve://192.0.2.9/) "x"`, "", ""},
		{"sieve", sieve("sieve://192.0.2.09/"), "192.0.2.09", ""},
		{"sieve", sieve("sieve://bob:%zz@192.0.2.9/"), "", ""},
	} {
		pe := proxyFailure(c.proto, &backend.Error{Stage: "login", Line: c.line})
		if pe.kind == failAuthRedirect != (c.host != "") || pe.host != c.host || pe.port != c.port {
			t.Errorf("%s %q: kind %d target %q %q, want %q %q", c.proto, c.line, pe.kind, pe.host, pe.port, c.host, c.port)
		}
	}
	if pe := proxyFailure("pop3", &backend.Error{Stage: "login", Line: pop3("bob@")}); pe.kind != failAuthRedirect || pe.host != "" {
		t.Errorf("a POP3 referral without a host: kind %d target %q", pe.kind, pe.host)
	}
	for _, c := range []struct {
		line, host, port string
		kind             proxyFail
	}{
		{"550 5.2.900 192.0.2.9:10000 Referral", "192.0.2.9", "10000", failAuthRedirect},
		{"550 5.2.900 bob@192.0.2.9 Referral", "192.0.2.9", "", failAuthRedirect},
		{"550 5.2.900 <x@example.com> bob@[2001:db8::1]:587 Referral", "2001:db8::1", "587", failAuthRedirect},
		{"550 5.2.900 192.0.2.9", "192.0.2.9", "", failAuthRedirect},
		{"550 5.2.900 bob@192.0.2.9", "192.0.2.9", "", failAuthRedirect},
		{"550 5.2.900 bob@192.0.2.9:", "192.0.2.9", "", failAuthRedirect},
		{"550 5.2.900 <x@example.com> bob@192.0.2.9", "192.0.2.9", "", failAuthRedirect},
		{"550 5.2.900 <> bob@192.0.2.9", "192.0.2.9", "", failAuthRedirect},
		{"550 5.2.900 b%40ob@192.0.2.9", "192.0.2.9", "", failAuthRedirect},
		{"550 5.2.900 bob@host.example", "host.example", "", failAuthRedirect},
		{"550 5.2.900 ", "", "", failAuthRedirect},
		{"550 5.2.900 bob@", "", "", failAuthRedirect},
		{"550 5.2.900 bob@192.0.2.%310", "192.0.2.10", "", failAuthRedirect},
		{"550 5.2.900 192.0.2.9/x Referral", "", "", failAuthTempfail},
		{"550 5.2.900 <x@example.com Referral", "", "", failAuthTempfail},
		{"550 5.2.900 192.0.2.9:0", "", "", failAuthTempfail},
		{"550 5.2.900 [2001:db8::zz]", "", "", failAuthTempfail},
		{"550 5.2.900 bob@192.0.2.9/x", "", "", failAuthTempfail},
		{"550 5.2.900 bob@a_b.example", "", "", failAuthTempfail},
		{"550 5.2.900 bob@192.0.2.9:99999", "", "", failAuthTempfail},
		{"550 5.2.900 bob%zz@192.0.2.9", "", "", failAuthTempfail},
		{"550 5.2.900 bob@192.0.2.9.5", "", "", failAuthTempfail},
		{"550 5.2.900 bob@192.0.2.9:x", "", "", failAuthTempfail},
		{"550 5.2.900 bob@192.0.2.9?x", "", "", failAuthTempfail},
		{"0550 5.2.900 192.0.2.9:10000 Referral", "192.0.2.9", "10000", failAuthRedirect},
		{"0550 5.2.900 192.0.2.9/x Referral", "", "", failAuthTempfail},
	} {
		pe := proxyFailure("submission", &backend.Error{Stage: "login", Line: c.line, LastEnh: "5.2.900", Reply: c.line + "\r\n"})
		if pe.kind != c.kind || pe.host != c.host || pe.port != c.port {
			t.Errorf("%q: kind %d target %q %q, want %d %q %q", c.line, pe.kind, pe.host, pe.port, c.kind, c.host, c.port)
		}
		if want := c.line + "\r\n"; c.kind == failAuthTempfail && pe.reply != want || c.kind == failAuthRedirect && pe.reply != "" {
			t.Errorf("%q: reply %q", c.line, pe.reply)
		}
	}
	// uri_parse_ipv4address shifts in each octet it reads, so three octets at the end of
	// the line give an address outside the range they name.
	line := "550 5.2.900 bob@192.0.2"
	pe := proxyFailure("submission", &backend.Error{Stage: "login", Line: line, LastEnh: "5.2.900", Reply: line + "\r\n"})
	if a, err := netip.ParseAddr(pe.host); pe.kind != failAuthRedirect || err != nil || !a.Is4() || netip.MustParsePrefix("192.0.2.0/24").Contains(a) {
		t.Errorf("%q: kind %d, want a redirect to an IPv4 address outside 192.0.2.0/24", line, pe.kind)
	}
}

// A 550 5.2.900 whose target does not parse is a temporary failure, as
// submission_proxy_handle_redirect makes it: the login is tried again, and after the
// last try the client gets the backend's reply. An empty target parses, and fails as a
// redirect that cannot be followed.
func TestSubmissionRedirectUnparsable(t *testing.T) {
	for _, c := range []struct {
		reply, want string
		conns       int
	}{
		{"550 5.2.900 bob@192.0.2.9/x", "550 5.2.900 bob@192.0.2.9/x", 4},
		{"550-5.2.900 first\r\n550 5.2.900 192.0.2.9:0", "550-5.2.900 first|550 5.2.900 192.0.2.9:0", 4},
		{"550 5.2.900 ", serverbugLine["submission"], 1},
	} {
		t.Run(c.reply, func(t *testing.T) {
			t.Parallel()
			sb, port := newScriptBackend(t, "submission", c.reply)
			h := redirectHarness(t, "submission", port)
			if l := loginReplyLine(t, h, "submission"); l != c.want {
				t.Errorf("client got %q, want %q", l, c.want)
			}
			if n := sb.count(); n != c.conns {
				t.Errorf("%d logins, want %d", n, c.conns)
			}
		})
	}
}

// The lookups of backends configured by host name run at the same time, under the
// timer of the try that got the redirect. Lookups that answer within it decide the
// redirect; one that outlasts it counts as a backend, so the redirect is not followed
// and the client gets its reply when the timer runs out.
func TestRedirectLookupsUnderTryTimer(t *testing.T) {
	t.Cleanup(func(look func(context.Context, string, string) ([]netip.Addr, error)) func() {
		return func() { lookupNetIP = look }
	}(lookupNetIP))
	there, tport := newScriptBackend(t, "imap", "OK")
	named := []route.Backend{{ID: "b2", Address: "mail2.example"}, {ID: "b3", Address: "mail3.example"}, {ID: "b4", Address: "mail4.example"}}
	login := func() (string, time.Duration) {
		_, port := newScriptBackend(t, "imap", redirectLine("imap", fmt.Sprintf("127.0.0.1:%d", tport)))
		h := redirectHarness(t, "imap", port, func(d *Deps, cfg *Config) {
			d.Backends = func() []route.Backend { return named }
			for _, st := range cfg.Snap.AllSettings() {
				st.LoginProxyTimeout = 2 * time.Second
			}
		})
		start := time.Now()
		l := loginReplyLine(t, h, "imap")
		return l, time.Since(start)
	}

	var started sync.WaitGroup
	started.Add(len(named))
	all := make(chan struct{})
	go func() { started.Wait(); close(all) }()
	lookupNetIP = func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		started.Done()
		select {
		case <-all:
			return []netip.Addr{netip.MustParseAddr("198.51.100.8")}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if l, _ := login(); l != okLine["imap"] || there.count() != 1 {
		t.Errorf("lookups that wait for each other: client got %q, %d logins at the target", l, there.count())
	}

	var mu sync.Mutex
	var deadlines []bool
	lookupNetIP = func(ctx context.Context, _, host string) ([]netip.Addr, error) {
		_, ok := ctx.Deadline()
		mu.Lock()
		deadlines = append(deadlines, ok)
		mu.Unlock()
		if host != "mail3.example" {
			return []netip.Addr{netip.MustParseAddr("198.51.100.8")}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Second):
			return nil, errors.New("no answer")
		}
	}
	l, took := login()
	if l != serverbugLine["imap"] || took > 3500*time.Millisecond {
		t.Errorf("a lookup that never answers: client got %q after %v", l, took)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(deadlines) != len(named) || slices.Contains(deadlines, false) {
		t.Errorf("lookups with a deadline: %v", deadlines)
	}
}

// A login that a redirect sends outside the backends counts no park refusal for the
// passdb's session cache field: it could never park.
func TestRedirectCountsNoPark(t *testing.T) {
	there, tport := newScriptBackendAt(t, "127.0.0.2:0", "imap", "OK")
	e, m := meteredCacheEnv(t)
	e.be.redirect.Store(fmt.Sprintf("imap://127.0.0.2:%d/", tport))
	c := e.login(t, "127.0.0.1", "nocache@example.com", e.auth.pass["nocache@example.com"])
	if err := c.c.Close(); err != nil {
		t.Error(err)
	}
	if there.count() != 1 {
		t.Errorf("%d logins at the redirect target, want 1", there.count())
	}
	if v := testutil.ToFloat64(m.Parks.WithLabelValues("", "passdb")); v != 0 {
		t.Errorf("%v park refusals counted for a host outside the backends", v)
	}
}
