package lmtp

import (
	"context"
	"net"
	"os"
	"regexp"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// The text of an errno is the C library's, which Dovecot writes with %m.
func TestStrerrorIsLibc(t *testing.T) {
	for err, want := range map[error]string{
		syscall.EHOSTDOWN:  "Host is down",
		syscall.ECONNRESET: "Connection reset by peer",
		&net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ENETDOWN)}: "Network is down",
	} {
		if got := strerror(err); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
}

// failConn makes reads fail with err once fail is set.
type failConn struct {
	net.Conn
	fail *atomic.Bool
	err  error
}

func (c *failConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if c.fail.Load() {
		return 0, c.err
	}
	return n, err
}

// A socket the kernel ends with ETIMEDOUT is a lost connection, as lib-smtp has it for
// any input error. Only its own timers time out.
func TestSocketTimeoutIsLostConnection(t *testing.T) {
	etimedout := &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ETIMEDOUT)}
	verbose := regexp.QuoteMeta("Proxy failed: Connection lost: read(192.0.2.11:24) failed: " + strerror(syscall.ETIMEDOUT))
	for _, c := range []struct {
		stage   string
		verbose bool
		want    *regexp.Regexp
	}{
		{"RCPT", false, connectionLost},
		{"RCPT", true, regexp.MustCompile(`^451 4\.4\.0 ` + verbose + ` \(session=[^)]+\)\r\n$`)},
		{"data", false, connectionLost},
	} {
		var fail atomic.Bool
		a := newFakeBackend(t, "dovecot-0")
		if c.stage == "RCPT" {
			a.rcpt = func(string) string { fail.Store(true); return "250 2.1.5 OK" }
		} else {
			a.atEnd = func() { fail.Store(true) }
		}
		h, d := setupHarness(t, threeRoutes, threeUsers, a)
		h.fc.st.LMTP.VerboseReplies = c.verbose
		dial := d.Dial
		d.Dial = func(ctx context.Context, id, addr string) (net.Conn, error) {
			nc, err := dial(ctx, id, addr)
			if err != nil {
				return nil, err
			}
			return &failConn{Conn: nc, fail: &fail, err: etimedout}, nil
		}
		h.start(d)
		got := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")[0]
		if c.stage == "data" {
			got = h.data("m\r\n.\r\n", 1)[0]
		}
		if !c.want.MatchString(got) {
			t.Errorf("%s verbose %v: %q", c.stage, c.verbose, got)
		}
		h.expect("QUIT", "221 2.0.0 Bye\r\n")
		<-h.done
		if n := testutil.ToFloat64(h.metrics.LMTP.BackendSessions.WithLabelValues("dovecot-0", "connection_lost")); n != 1 {
			t.Errorf("%s: connection_lost sessions %v", c.stage, n)
		}
	}
}
