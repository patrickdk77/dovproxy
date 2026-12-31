package lmtp

import (
	"context"
	"net"
	"regexp"
	"testing"
	"time"
)

// A cut of a backend ends its sessions that wait for the replies after the message, and
// its recipients get the reply for a connection the backend closed. Another backend's
// recipients keep their replies.
func TestCutEndsTheBackendsSessions(t *testing.T) {
	for _, c := range []struct {
		verbose bool
		want    *regexp.Regexp
	}{
		{false, regexp.MustCompile(`^451 4\.4\.0 Proxy failed \(connection lost, session=[^)]+\)\r\n$`)},
		{true, regexp.MustCompile(`^451 4\.4\.0 Proxy failed: Lost connection to remote server: Remote closed connection unexpectedly \(session=[^)]+\)\r\n$`)},
	} {
		t.Run(map[bool]string{false: "plain", true: "verbose"}[c.verbose], func(t *testing.T) { testCut(t, c.verbose, c.want) })
	}
}

func testCut(t *testing.T, verbose bool, want *regexp.Regexp) {
	a, b := newFakeBackend(t, "dovecot-0"), newFakeBackend(t, "dovecot-1")
	a.dataWait = 8 * time.Second
	ended := make(chan struct{}, 1)
	a.atEnd = func() { ended <- struct{}{} }
	cuts := &Cuts{}
	h, d := setupHarness(t, threeRoutes, threeUsers, a, b)
	d.Cuts = cuts
	h.fc.st.LMTP.VerboseReplies = verbose
	h.start(d)
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<bob@example.com>")
	go func() {
		select {
		case <-ended:
			if n := cuts.Cut("dovecot-0"); n != 1 {
				t.Errorf("cut %d connections, want 1", n)
			}
		case <-time.After(5 * time.Second):
			t.Error("the message never reached dovecot-0")
		}
	}()
	start := time.Now()
	got := h.data("m\r\n.\r\n", 2)
	if !want.MatchString(got[0]) {
		t.Errorf("alice %q", got[0])
	}
	if got[1] != "250 2.0.0 <bob@example.com> dovecot-1-0 Saved\r\n" {
		t.Errorf("bob %q", got[1])
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Errorf("the replies took %s", el)
	}
	if n := cuts.Cut("dovecot-0"); n != 0 {
		t.Errorf("a second cut found %d connections", n)
	}
	h.expect("QUIT", "221 2.0.0 Bye\r\n")
	<-h.done
	cuts.mu.Lock()
	left := len(cuts.m)
	cuts.mu.Unlock()
	if left != 0 {
		t.Errorf("%d backends still hold connections after the session ended", left)
	}
}

// A cut during the dial fails the connect at once.
func TestCutEndsTheDial(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	cuts := &Cuts{}
	h, d := setupHarness(t, threeRoutes, threeUsers, a)
	dialing := make(chan struct{}, 1)
	d.Cuts = cuts
	d.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		dialing <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	h.start(d)
	go func() {
		select {
		case <-dialing:
			cuts.Cut("dovecot-0")
		case <-time.After(5 * time.Second):
			t.Error("no dial")
		}
	}()
	start := time.Now()
	rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
	if !regexp.MustCompile(`^451 4\.4\.0 Proxy failed \(connect, session=[^)]+\)\r\n$`).MatchString(rr[0]) {
		t.Errorf("alice %q", rr[0])
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Errorf("the dial took %s", el)
	}
}
