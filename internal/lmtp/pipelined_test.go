package lmtp

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// pipelineUsers are u1 to un on dovecot-0 and o1 and o2 on dovecot-1.
func pipelineUsers(n int) (users, routes map[string]string) {
	users, routes = map[string]string{}, map[string]string{}
	add := func(u, b string) {
		users[u+"@example.com"], routes[u+"@example.com"] = u+"@example.com", b
	}
	for i := 1; i <= n; i++ {
		add(fmt.Sprintf("u%d", i), "dovecot-0")
	}
	add("o1", "dovecot-1")
	add("o2", "dovecot-1")
	return users, routes
}

// pipeline sends the RCPTs for users in one write, as Postfix does, and reads a reply
// for each.
func (h *harness) pipeline(users ...string) []string {
	h.t.Helper()
	var sb strings.Builder
	for _, u := range users {
		sb.WriteString("RCPT TO:<" + u + "@example.com>\r\n")
	}
	h.send(sb.String())
	out := make([]string, len(users))
	for i := range out {
		out[i] = h.reply()
	}
	return out
}

func span(from, to int) []string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, fmt.Sprintf("u%d", i))
	}
	return out
}

// Dovecot's lmtp reads up to 5 pipelined commands while the first waits, and the
// recipients it reads join the connection attempt or the session of the one before them
// on the same backend: they get its outcome, and the next 5 start again.
func TestPipelinedRecipientsShareFailure(t *testing.T) {
	failed := func(detail string) *regexp.Regexp {
		return regexp.MustCompile(`^451 4\.4\.0 Proxy failed \(` + detail + `, session=[^)]+\)\r\n$`)
	}
	connect, lost, bad, timedOut := failed("connect"), failed("connection lost"), failed("bad reply"), failed("timed out")
	ok := regexp.MustCompile(`^250 2\.1\.5 OK\r\n$`)
	type want struct {
		users []string
		reply *regexp.Regexp
	}
	for _, c := range []struct {
		name  string
		opt   func(*fakeBackend)
		set   func(*fakeBackend)
		users []string
		want  []want
		conns int
		took  time.Duration
	}{
		{name: "no greeting", opt: func(b *fakeBackend) { b.greetDelay = 3 * time.Second }, users: span(1, 12),
			want: []want{{span(1, 12), connect}}, conns: 3, took: 900 * time.Millisecond},
		{name: "bad reply", set: func(b *fakeBackend) { b.rcpt = firstRCPT("600 6.0.0 x") }, users: span(1, 13),
			want: []want{{span(1, 5), bad}, {span(6, 10), lost}, {span(11, 13), bad}}, conns: 3},
		{name: "closed", set: func(b *fakeBackend) { b.dropAt = "RCPT" }, users: span(1, 8),
			want: []want{{span(1, 5), lost}, {span(6, 8), lost}}, conns: 2},
		{name: "timeout", set: func(b *fakeBackend) {
			b.rcpt = func(string) string { time.Sleep(time.Second); return "250 2.1.5 OK" }
		}, users: span(1, 3), want: []want{{span(1, 3), timedOut}}, conns: 1, took: 300 * time.Millisecond},
		{name: "after other backends", opt: func(b *fakeBackend) { b.greetDelay = 3 * time.Second },
			users: append([]string{"o1", "o2"}, span(1, 6)...),
			want:  []want{{[]string{"o1", "o2"}, ok}, {span(1, 6), connect}}, conns: 2, took: 600 * time.Millisecond},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.opt != nil {
				// The dial for the dropped connection runs on its own and reads
				// connectTimeout, so only the cases without it shorten it.
				setTimeout(t, &connectTimeout, 300*time.Millisecond)
			}
			setTimeout(t, &commandTimeout, 300*time.Millisecond)
			var opts []func(*fakeBackend)
			if c.opt != nil {
				opts = append(opts, c.opt)
			}
			a := newFakeBackend(t, "dovecot-0", opts...)
			if c.set != nil {
				c.set(a)
			}
			users, routes := pipelineUsers(13)
			h := newHarness(t, routes, users, a, newFakeBackend(t, "dovecot-1"))
			h.begin("MAIL FROM:<>")
			start := time.Now()
			rr := h.pipeline(c.users...)
			took := time.Since(start)
			got := map[string]string{}
			for i, u := range c.users {
				got[u] = rr[i]
			}
			for _, w := range c.want {
				for _, u := range w.users {
					if !w.reply.MatchString(got[u]) {
						t.Errorf("%s %q, want %s", u, got[u], w.reply)
					}
				}
			}
			for end := time.Now().Add(time.Second); len(a.connLines()) < c.conns && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			}
			if n := len(a.connLines()); n != c.conns {
				t.Errorf("%d connections to dovecot-0, want %d", n, c.conns)
			}
			if c.took > 0 && (took < c.took || took > c.took+400*time.Millisecond) {
				t.Errorf("the replies took %v, want %v", took, c.took)
			}
		})
	}
}
