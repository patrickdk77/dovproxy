package frontend

import (
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/cache"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/route"
)

// A passdb that changes the name only when the password matches, as a Lua
// passdb's auth_password_verify does, leaves the login name as the FAIL's user. The OK
// names it in original_user, and a failed login under it drops the auth cache entry
// and the parked connection filed under the OK's user.
func TestFailedLoginUnderOriginalUserDrops(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.router.Set(map[string]string{"bob@example.net": "b1"}, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	e.auth.mu.Lock()
	e.auth.pass["bob"] = "pw"
	e.auth.rename = map[string]string{"bob": "bob@example.net"}
	e.auth.mu.Unlock()
	c := e.login(t, "127.0.0.1", "bob", "pw")
	c.cmd("2 LOGOUT", "2")
	waitUntil(t, func() bool { return e.pool.Len() == 1 })
	if e.ac.Len() != 1 {
		t.Fatalf("%d auth cache entries, want 1", e.ac.Len())
	}
	c = e.h.dialFrom("127.0.0.1")
	c.line()
	c.send("1 LOGIN bob wrong\r\n")
	if l := c.line(); !strings.HasPrefix(l, "1 NO ") {
		t.Fatalf("wrong password: %q", l)
	}
	time.Sleep(200 * time.Millisecond)
	if n, k := e.pool.Len(), e.stats.Snapshot().Kills[cache.KillLogin]; n != 0 || k != 1 {
		t.Errorf("after FAIL user=bob: %d parked, %d killed for login; want 0 and 1", n, k)
	}
	if n := e.ac.Len(); n != 0 {
		t.Errorf("after FAIL user=bob: %d auth cache entries, want 0", n)
	}
}

// Dovecot ends a command name at a CR, so "a IDLE\rx" is an IDLE and the next
// line ends it with "a BAD Expected DONE.", and b gets no reply. A first line with a
// CR before its end makes the session raw, so the LOGOUT goes to the backend at once.
func TestBareCRInFirstLineGoesRaw(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.send("a IDLE\rx\r\nb NOOP\r\nc LOGOUT\r\n")
	start := time.Now()
	var got []string
	var err error
	for {
		var l string
		if l, err = c.tryLine(3 * time.Second); err != nil {
			break
		}
		got = append(got, l)
	}
	want := []string{"+ idling", "a BAD Expected DONE.", "* BYE Logging out", "c OK Logout completed."}
	if !slices.Equal(got, want) || !errors.Is(err, io.EOF) {
		t.Fatalf("got %q and %v, want %q and the end of the session", got, err, want)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("the replies took %v", d)
	}
	if e.be.has(1, "c LOGOUT") != 1 || e.pool.Len() != 0 {
		t.Fatalf("the backend got %q; %d parked", e.be.all(), e.pool.Len())
	}
}

// The backend login sends proxy_ttl less one in ID, so a trusted client's
// x-proxy-ttl makes a login that a parked connection's login did not match.
func TestSessionCacheKeysByProxyTTL(t *testing.T) {
	e := newCacheEnvOpts(t, time.Minute, poolCfg, nil, func(_ *Deps, c *Config) {
		for _, st := range c.Snap.AllSettings() {
			st.LoginTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}
		}
	})
	login := func(id string) *client {
		c := e.h.dialFrom("127.0.0.1")
		c.line()
		if id != "" {
			c.cmd("0 ID ("+id+")", "0")
		}
		c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
		if l := c.line(); !strings.HasPrefix(l, "1 OK [CAPABILITY ") {
			t.Fatalf("login: %q", l)
		}
		return c
	}
	c := login("")
	c.cmd("2 ENABLE QRESYNC", "2")
	c.cmd("3 LOGOUT", "3")
	waitUntil(t, func() bool { return e.pool.Len() == 1 })
	c = login(`"x-proxy-ttl" "5"`)
	c.cmd("2 ENABLE QRESYNC", "2")
	if e.be.has(1, "DONE") != 0 || e.be.nconns() != 2 {
		t.Fatalf("a login with x-proxy-ttl 5 ran on the connection parked without it: %q", e.be.all())
	}
	testClose(t, c.c)
	c = login("")
	c.cmd("2 ENABLE QRESYNC", "2")
	if e.be.has(1, "DONE") != 1 {
		t.Fatal("a login without x-proxy-ttl did not take the parked connection")
	}
}

// A FAIL drops the auth cache entries filed under original_user also when the name
// differs from the user's only in a way strings.EqualFold folds and the cache's key
// does not: a FAIL for user=sam@example.com drops the entries filed under the login
// name with a long s.
func TestFailedLoginDropsOriginalUserByCacheKey(t *testing.T) {
	const name = "\u017fam@example.com"
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.router.Set(map[string]string{"bob@example.net": "b1"}, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	e.auth.mu.Lock()
	e.auth.pass[name] = "pw"
	e.auth.rename = map[string]string{name: "bob@example.net"}
	e.auth.format = map[string]string{name: "sam@example.com"}
	e.auth.mu.Unlock()
	c := e.login(t, "127.0.0.1", `"`+name+`"`, "pw")
	c.cmd("2 LOGOUT", "2")
	waitUntil(t, func() bool { return e.pool.Len() == 1 })
	if e.ac.Len() != 1 {
		t.Fatalf("%d auth cache entries, want 1", e.ac.Len())
	}
	c = e.h.dialFrom("127.0.0.1")
	c.line()
	c.send("1 LOGIN \"" + name + "\" wrong\r\n")
	if l := c.line(); !strings.HasPrefix(l, "1 NO ") {
		t.Fatalf("wrong password: %q", l)
	}
	time.Sleep(200 * time.Millisecond)
	if n := e.ac.Len(); n != 0 {
		t.Errorf("after FAIL user=sam@example.com: %d auth cache entries, want 0", n)
	}
}

// Dovecot reads CONDSTORE, QRESYNC, CHANGEDSINCE and MODSEQ in ASCII case only, so a
// command that spells one with a long s or a dotless i leaves the connection parkable.
func TestSessionCacheModseqWordsASCIICase(t *testing.T) {
	for _, cmd := range []string{"2 SELECT INBOX (COND\u017fTORE)", "2 SELECT INBOX (CHANGEDS\u0131NCE)"} {
		t.Run(cmd, func(t *testing.T) {
			e := newCacheEnv(t, time.Minute, poolCfg)
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			c.cmd(cmd, "2")
			c.cmd("3 LOGOUT", "3")
			waitUntil(t, func() bool { return e.pool.Len() == 1 })
		})
	}
}
