package lmtp

import (
	"context"
	"errors"
	"net"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func setTimeout(t *testing.T, v *time.Duration, d time.Duration) {
	old := *v
	*v = d
	t.Cleanup(func() { *v = old })
}

const transTimedOut = "Remote server not answering (transaction timed out while waiting for reply to DATA)"

// The handshake waits the connect timeout, not the command timeout.
func TestHandshakeWaitsConnectTimeout(t *testing.T) {
	setTimeout(t, &commandTimeout, 100*time.Millisecond)
	a := newFakeBackend(t, "dovecot-0")
	a.lhloDelay = 500 * time.Millisecond
	h, d := setupHarness(t, threeRoutes, threeUsers, a)
	h.start(d)
	if rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>"); rr[0] != "250 2.1.5 OK\r\n" {
		t.Errorf("alice %q", rr[0])
	}
}

// The dial ends at the connect timeout.
func TestDialBoundedByConnectTimeout(t *testing.T) {
	setTimeout(t, &connectTimeout, 300*time.Millisecond)
	a := newFakeBackend(t, "dovecot-0")
	h, d := setupHarness(t, threeRoutes, threeUsers, a)
	d.Dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(3 * time.Second):
			return nil, errors.New("no answer")
		}
	}
	h.start(d)
	start := time.Now()
	rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
	if !regexp.MustCompile(`^451 4\.4\.0 Proxy failed \(connect, session=[^)]+\)\r\n$`).MatchString(rr[0]) {
		t.Errorf("alice %q", rr[0])
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("the dial took %s", el)
	}
}

// The replies after the end of the message wait the transaction timeout, not the
// command timeout.
func TestDataRepliesWaitTransactionTimeout(t *testing.T) {
	setTimeout(t, &commandTimeout, 100*time.Millisecond)
	a := newFakeBackend(t, "dovecot-0")
	a.dataWait = 600 * time.Millisecond
	h, d := setupHarness(t, threeRoutes, threeUsers, a)
	h.start(d)
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
	if got := h.data("m\r\n.\r\n", 1); got[0] != "250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n" {
		t.Errorf("alice %q", got)
	}
}

// When the transaction timer runs out, a recipient whose reply came keeps it and the
// others get smtp_client_transaction_timeout's reply with their path.
func TestTransactionTimeoutReply(t *testing.T) {
	setTimeout(t, &transactionTimeout, 300*time.Millisecond)
	a := newFakeBackend(t, "dovecot-0")
	a.partial, a.stall = true, 2*time.Second
	h := newHarness(t, threeRoutes, threeUsers, a)
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<carol@example.com>")
	got := h.data("m\r\n.\r\n", 2)
	want := []string{"250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n", "451 4.4.0 <carol@example.com> " + transTimedOut + "\r\n"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	h.expect("QUIT", "221 2.0.0 Bye\r\n")
	<-h.done
	if n := testutil.ToFloat64(h.metrics.LMTP.BackendSessions.WithLabelValues("dovecot-0", "timeout")); n != 1 {
		t.Errorf("timeout sessions %v", n)
	}
}

// The replies after the end of the message share one deadline: the transaction timer
// does not restart with each reply.
func TestTransactionTimerIsFixed(t *testing.T) {
	setTimeout(t, &transactionTimeout, 300*time.Millisecond)
	a := newFakeBackend(t, "dovecot-0")
	a.replyGap = 200 * time.Millisecond
	h := newHarness(t, threeRoutes, threeUsers, a)
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<carol@example.com>")
	got := h.data("m\r\n.\r\n", 2)
	want := []string{"250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n", "451 4.4.0 <carol@example.com> " + transTimedOut + "\r\n"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// The wait for DATA's 354 runs under the transaction timer.
func TestDataCommandWaitIsTransaction(t *testing.T) {
	setTimeout(t, &transactionTimeout, 300*time.Millisecond)
	setTimeout(t, &commandTimeout, 5*time.Second)
	a := newFakeBackend(t, "dovecot-0")
	a.dataDelay = time.Second
	h := newHarness(t, threeRoutes, threeUsers, a)
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
	if got := h.data("m\r\n.\r\n", 1); got[0] != "451 4.4.0 <alice@example.com> "+transTimedOut+"\r\n" {
		t.Errorf("alice %q", got)
	}
}

// The wait for a BDAT chunk's reply runs under the transaction timer.
func TestChunkWaitIsTransaction(t *testing.T) {
	setTimeout(t, &transactionTimeout, 300*time.Millisecond)
	setTimeout(t, &commandTimeout, 5*time.Second)
	a := newFakeBackend(t, "dovecot-0")
	a.chunkDelay = time.Second
	h := newHarness(t, threeRoutes, threeUsers, a)
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
	h.expect("BDAT 5\r\nhello", "250 2.0.0 Added 5 octets\r\n")
	h.expect("BDAT 3 LAST\r\nabc", "451 4.4.0 <alice@example.com> "+transTimedOut+"\r\n")
}

// Each wait of the handshake gets the connect timeout of its own: lib-smtp restarts the
// timer when the connection is up, when it writes a command and at each reply.
func TestHandshakeTimerRestartsAtEachStep(t *testing.T) {
	setTimeout(t, &connectTimeout, 600*time.Millisecond)
	a := newFakeBackend(t, "dovecot-0", func(b *fakeBackend) { b.greetDelay = 400 * time.Millisecond })
	a.lhloDelay, a.xclientDelay = 400*time.Millisecond, 400*time.Millisecond
	h := newHarness(t, threeRoutes, threeUsers, a)
	if rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>"); rr[0] != "250 2.1.5 OK\r\n" {
		t.Errorf("alice %q", rr[0])
	}
}

// The backend session ends with QUIT and no wait for its reply: the client's next reply
// does not wait for the backend's 221.
func TestQuitDoesNotWait(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	a.quitDelay = 3 * time.Second
	h := newHarness(t, threeRoutes, threeUsers, a)
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
	start := time.Now()
	h.expect("RSET", "250 2.0.0 OK\r\n")
	h.expect("MAIL FROM:<>", "250 2.1.0 OK\r\n")
	h.expect("RCPT TO:<alice@example.com>", "250 2.1.5 OK\r\n")
	if got := h.data("m\r\n.\r\n", 1); got[0] != "250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n" {
		t.Errorf("alice %q", got)
	}
	h.expect("NOOP", "250 2.0.0 OK\r\n")
	if el := time.Since(start); el > time.Second {
		t.Errorf("the replies took %s", el)
	}
	quits := 0
	for end := time.Now().Add(2 * time.Second); quits < 2 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		quits = 0
		for _, l := range a.got() {
			if l == "QUIT" {
				quits++
			}
		}
	}
	if quits != 2 {
		t.Errorf("the backend got %d QUITs", quits)
	}
}
