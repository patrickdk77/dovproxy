package frontend

import (
	"strings"
	"testing"
	"time"

	"dovproxy/internal/cache"
	"dovproxy/internal/route"
)

// With an auth_username_format that changes more than case, a FAIL names the
// formatted login name, which the OK named neither as user nor as original_user. The
// FAIL carries the login name in original_user, and a failed login under it drops the
// auth cache entry and the parked connection filed under it.
func TestFailedLoginUnderFormattedUserDrops(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.router.Set(map[string]string{"bob@example.com": "b1"}, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	e.auth.mu.Lock()
	e.auth.pass["renamebob@old.test"] = "pw"
	e.auth.rename = map[string]string{"renamebob@old.test": "bob@example.com"}
	e.auth.format = map[string]string{"renamebob@old.test": "renamebob"}
	e.auth.mu.Unlock()
	c := e.login(t, "127.0.0.1", "renamebob@old.test", "pw")
	c.cmd("2 LOGOUT", "2")
	waitUntil(t, func() bool { return e.pool.Len() == 1 })
	if e.ac.Len() != 1 {
		t.Fatalf("%d auth cache entries, want 1", e.ac.Len())
	}
	c = e.h.dialFrom("127.0.0.1")
	c.line()
	c.send("1 LOGIN renamebob@old.test wrong\r\n")
	if l := c.line(); !strings.HasPrefix(l, "1 NO ") {
		t.Fatalf("wrong password: %q", l)
	}
	time.Sleep(200 * time.Millisecond)
	if n, k := e.pool.Len(), e.stats.Snapshot().Kills[cache.KillLogin]; n != 0 || k != 1 {
		t.Errorf("after FAIL user=renamebob original_user=renamebob@old.test: %d parked, %d killed for login; want 0 and 1", n, k)
	}
	if n := e.ac.Len(); n != 0 {
		t.Errorf("after FAIL user=renamebob original_user=renamebob@old.test: %d auth cache entries, want 0", n)
	}
}

// A CR anywhere in the first line of a command other
// than right before its LF makes the session raw, also past the 1024 bytes of the head
// and at the end of a read that the client reader's 1026-byte buffer cut. A line whose
// one CR is right before its LF stays parkable wherever the reads cut it.
func TestBareCRPastHeadGoesRaw(t *testing.T) {
	const cmd = "2 NOOP "
	x := func(n int) string { return cmd + strings.Repeat("x", n-len(cmd)) }
	for _, c := range []struct {
		name string
		line string
		raw  bool
	}{
		{"CR past the head", x(1107) + "\ry", true},
		{"CR as the head's last byte", x(1023) + "\ry", true},
		{"CR as the first read's last byte", x(1025) + "\ry", true},
		{"CRLF after a long line", x(1107), false},
		{"CRLF right after the head", x(1023), false},
		{"CRLF across two reads", x(1025), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newCacheEnv(t, time.Minute, poolCfg)
			cl := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			if got := cl.cmd(c.line, "2"); !strings.HasPrefix(got[len(got)-1], "2 OK ") {
				t.Fatalf("the long NOOP: %q", got)
			}
			cl.cmd("3 LOGOUT", "3")
			if c.raw {
				waitUntil(t, e.be.allEnded)
				if e.pool.Len() != 0 || e.be.has(1, "3 LOGOUT") != 1 {
					t.Fatalf("%d parked; the backend got the LOGOUT %d times, want 0 parked and once", e.pool.Len(), e.be.has(1, "3 LOGOUT"))
				}
				return
			}
			waitUntil(t, func() bool { return e.pool.Len() == 1 })
			if e.be.has(1, "3 LOGOUT") != 0 {
				t.Fatal("the LOGOUT of a parkable session reached the backend")
			}
		})
	}
}

// The read loop re-arms its wake after a deadline only at a response boundary
// with every earlier command answered. A LOGOUT held while the backend's stream sits in
// the middle of an untagged line gets the rest of that line first, and one held behind
// a command still running gets that command's reply first; then the session answers
// the LOGOUT and parks.
func TestHeldLogoutWaitsForLineAndReply(t *testing.T) {
	for _, c := range []struct {
		name  string
		first string
		then  string
		want  []string
	}{
		{"in the middle of a line", "2 SPLIT\r\n", "3 LOGOUT\r\n", []string{"2 OK done", "* 3 EXISTS", "* BYE Logging out"}},
		{"behind a running command", "2 SLOW\r\n3 LOGOUT\r\n", "", []string{"* 1 FETCH (FLAGS ())", "2 OK Slow completed.", "* BYE Logging out"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newCacheEnv(t, time.Minute, poolCfg)
			cl := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			cl.send(c.first)
			var got []string
			for len(got) <= len(c.want) {
				if len(got) == 1 && c.then != "" {
					cl.send(c.then)
				}
				l, err := cl.tryLine(3 * time.Second)
				if err != nil {
					t.Fatalf("got %q, then %v (partial %q)", got, err, l)
				}
				got = append(got, l)
			}
			if strings.Join(got[:len(c.want)], "|") != strings.Join(c.want, "|") || !timedRx("3 OK Logout completed").MatchString(got[len(c.want)]) {
				t.Fatalf("got %q\nwant %q and the LOGOUT reply", got, c.want)
			}
			waitUntil(t, func() bool { return e.pool.Len() == 1 })
			if e.be.has(1, "3 LOGOUT") != 0 {
				t.Fatal("the held LOGOUT reached the backend")
			}
		})
	}
}
