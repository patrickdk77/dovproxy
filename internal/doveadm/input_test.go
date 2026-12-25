package doveadm

import (
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const smuggled = "\tcarol@example.net\texpunge\tmailbox\tINBOX\tall"

func inputUsers() map[string]string {
	users := maps.Clone(testUsers)
	users["dies@example.com"], users["diesnow@example.com"], users["input@example.com"] = "mail1", "mail1", "mail1"
	return users
}

func noSmuggledLine(t *testing.T, fakes ...*fakeBackend) {
	t.Helper()
	for _, f := range fakes {
		for _, l := range f.got() {
			if strings.Contains(l, "expunge") {
				t.Errorf("a line of the message ran as a command: %q", l)
			}
		}
	}
}

// A backend that fails before save's message ends gets the client a temp failure only
// after the rest of the message, so no line of it runs as a command: when the backend
// closes during the message, and when it is gone before the message, so the writes to
// it fail.
func TestTCPSaveBackendFailsMidMessage(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, inputUsers(), a, b)
	c := tp.dial(t)
	c.login(4)
	c.send("x\tproxy-ttl=5\tdies@example.com\tsave\t-m\tINBOX\nSubject: x\r\n")
	time.Sleep(200 * time.Millisecond)
	c.send("\r\n" + smuggled + "\r\n.\r\n" + mailboxListLine + "\n")
	c.expect(hdr + "\n-TEMPFAIL\nINBOX\t\n+\n")

	// The backend fails while the proxy holds part of a line: the "." after it
	// continues that line and ends nothing.
	c.send("x\tproxy-ttl=5\tdies@example.com\tsave\nSubject: x\r\nab")
	time.Sleep(200 * time.Millisecond)
	c.send(".\r\n" + smuggled + "\r\n.\r\n" + mailboxListLine + "\n")
	c.expect("\n-TEMPFAIL\nINBOX\t\n+\n")

	big := strings.Repeat("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\r\n", 64<<10)
	c.send("x\tproxy-ttl=5\tdiesnow@example.com\tsave\nSubject: y\r\n\r\n" + big + smuggled + "\r\n.\r\n" + mailboxListLine + "\n")
	c.expect("\n-TEMPFAIL\nINBOX\t\n+\n")
	noSmuggledLine(t, a, b)
}

// save's input gets DOVEADM_MAIL_CMD_INPUT_TIMEOUT_MSECS. When it runs out the client
// gets -TEMPFAIL without a log line, as from the doveadm server, and the session reads
// what comes next as commands: before an early answer, after a backend failed during
// the message, and before the refusal of -A.
func TestTCPSaveInputTimesOut(t *testing.T) {
	setVar(t, &inputTimeout, 300*time.Millisecond)
	a, b := twoBackends()
	tp := newTestProxy(t, inputUsers(), a, b)
	c := tp.dial(t)
	c.login(4)
	c.send("\t\tOPTION\tlog-passthrough\n")
	first := true
	for _, line := range []string{
		"x\tproxy-ttl=5\t" + tpyo + "\tsave",
		"x\tproxy-ttl=5\tnobody@example.net\tsave",
		"x\tproxy-ttl=5\tdies@example.com\tsave",
		"x\tproxy-ttl=5\talice@example.com\tsave\t-A",
	} {
		start := time.Now()
		c.send(line + "\nSubject: x\r\n")
		want := "\n-TEMPFAIL\n"
		if first {
			want, first = hdr+want, false
		}
		c.expect(want)
		if d := time.Since(start); d < 250*time.Millisecond || d > 3*time.Second {
			t.Errorf("%q: -TEMPFAIL after %v", line, d)
		}
		c.send(mailboxListLine + "\n")
		c.expect("INBOX\t\n+\n")
	}
}

// sieve put reads a script after its line, as save reads a message: the script goes to
// the backend, and an early answer drops it. save with a file parameter reads no input.
func TestTCPSieveScriptAndSaveFromAFile(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, inputUsers(), a, b)
	c := tp.dial(t)
	c.login(4)
	c.send("x\tproxy-ttl=5\tinput@example.com\tsieve put\tmain\nrequire \"fileinto\";\r\n..x\r\n.\r\n" + mailboxListLine + "\n")
	c.expect(hdr + "require \"fileinto\";\x01n.x\t\n+\nINBOX\t\n+\n")
	c.send("x\tproxy-ttl=5\t" + tpyo + "\tsieve put\tmain\nrequire \"fileinto\";\r\n" + smuggled + "\r\n.\r\n" + mailboxListLine + "\n")
	c.expect("\n-NOUSER\nINBOX\t\n+\n")
	c.send("x\tproxy-ttl=5\t" + tpyo + "\tsave\t/var/tmp/message\n")
	c.expect("\n-NOUSER\n")
	noSmuggledLine(t, a, b)
	if got := a.got(); len(got) == 0 || got[0] != "x\tproxy-ttl=5\tinput@example.com\tsieve put\tmain" {
		t.Errorf("mail1 got %q", got)
	}
}

// The input deadline counts from the command line's arrival, as the doveadm server's
// timer starts once it reads the line, so a slow lookup does not lengthen it. The copy
// of a message to the backend stops at that deadline, before the backend's own timer:
// the proxy closes the backend connection, answers -TEMPFAIL without a log line, and
// reads what comes next as commands. So does a skip.
func TestTCPInputDeadlineCountsFromTheLine(t *testing.T) {
	setVar(t, &inputTimeout, 1500*time.Millisecond)
	a, b := twoBackends()
	tp := newTestProxy(t, inputUsers(), a, b)
	tp.udb.set(func(f *fakeUserdb) { f.delay = time.Second })
	c := tp.dial(t)
	c.login(4)
	c.send("\t\tOPTION\tlog-passthrough\n")
	want := hdr + "\n-TEMPFAIL\n"
	for _, user := range []string{"input@example.com", tpyo} {
		start := time.Now()
		c.send("x\tproxy-ttl=5\t" + user + "\tsave\nSubject: x\r\n")
		c.expect(want)
		if d := time.Since(start); d < 1400*time.Millisecond || d > 2100*time.Millisecond {
			t.Errorf("%s: -TEMPFAIL after %v", user, d)
		}
		c.send(mailboxListLine + "\n")
		c.expect("INBOX\t\n+\n")
		want = "\n-TEMPFAIL\n"
	}
	if got := a.got(); !slices.Equal(got, []string{"x\tproxy-ttl=5\tinput@example.com\tsave", mailboxListLine, mailboxListLine}) {
		t.Errorf("mail1 got %q", got)
	}
}

// The proxy's deadline for a command's input comes 10 s before the doveadm server's,
// so the bytes it sent before it reach the backend in time.
func TestInputDeadlineBeforeTheBackends(t *testing.T) {
	if inputTimeout != 5*time.Minute-10*time.Second {
		t.Errorf("inputTimeout %v", inputTimeout)
	}
}

// queued is how many bytes wait in c's receive queue, TIOCINQ.
func queued(t *testing.T, c net.Conn) int {
	t.Helper()
	rc, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Error(err)
		return 0
	}
	n, qerr := 0, error(nil)
	if err := rc.Control(func(fd uintptr) { n, qerr = unix.IoctlGetInt(int(fd), unix.TIOCINQ) }); err != nil || qerr != nil {
		t.Error("TIOCINQ:", err, qerr)
	}
	return n
}

// At the input deadline the proxy resets the backend connection at once: neither the
// lines it holds nor a write it is blocked in reaches the backend after the deadline.
// The backend here stops reading after the command's line, so the proxy's writes block,
// with lines of the burst in its buffer; after the deadline the backend gets only what
// already waited in its receive queue. The client gets -TEMPFAIL at the deadline.
func TestTCPInputDeadlineResetsTheBackend(t *testing.T) {
	setVar(t, &inputTimeout, 1500*time.Millisecond)
	a, b := twoBackends()
	var sent atomic.Int64
	type result struct{ queued, got int }
	done := make(chan result, 1)
	a.raw = func(line string, c net.Conn) bool {
		if !strings.Contains(line, "\tinput@example.com\t") {
			return false
		}
		time.Sleep(time.Until(time.Unix(0, sent.Load()).Add(inputTimeout + 300*time.Millisecond)))
		q := queued(t, c)
		if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Error(err)
		}
		n, _ := io.Copy(io.Discard, c)
		done <- result{q, int(n)}
		return true
	}
	tp := newTestProxy(t, inputUsers(), a, b)
	c := tp.dial(t)
	c.login(4)
	burst := strings.Repeat(strings.Repeat("Z", 1022)+"\r\n", 32<<10)
	sent.Store(time.Now().UnixNano())
	c.send("x\tproxy-ttl=5\tinput@example.com\tsave\n")
	go func() { _, _ = io.WriteString(c.c, burst) }()
	c.expect(hdr + "\n-TEMPFAIL\n")
	if d := time.Since(time.Unix(0, sent.Load())); d < 1400*time.Millisecond || d > 2100*time.Millisecond {
		t.Errorf("-TEMPFAIL after %v", d)
	}
	select {
	case r := <-done:
		if r.got != r.queued || r.got == 0 || r.got >= len(burst) {
			t.Errorf("the backend had %d bytes queued after the deadline and then read %d", r.queued, r.got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the backend never read")
	}
}

// Input that ends before the deadline can still wait in the proxy's send queue when the
// backend reads slowly. At the deadline, with no reply yet, the proxy drops it with the
// connection: the backend here stops reading after the command's line, so after the
// deadline it gets only what already waited in its receive queue. The client gets
// -TEMPFAIL at the deadline and its next line runs as a command.
func TestTCPInputQueuedAtTheDeadlineIsDropped(t *testing.T) {
	setVar(t, &inputTimeout, 1500*time.Millisecond)
	a, b := twoBackends()
	var sent atomic.Int64
	type result struct{ queued, got int }
	done := make(chan result, 1)
	a.raw = func(line string, c net.Conn) bool {
		if !strings.Contains(line, "\tinput@example.com\t") {
			return false
		}
		time.Sleep(time.Until(time.Unix(0, sent.Load()).Add(inputTimeout + 300*time.Millisecond)))
		q := queued(t, c)
		if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Error(err)
		}
		n, _ := io.Copy(io.Discard, c)
		done <- result{q, int(n)}
		return true
	}
	tp := newTestProxy(t, inputUsers(), a, b)
	c := tp.dial(t)
	c.login(4)
	body := strings.Repeat(strings.Repeat("Z", 1022)+"\r\n", 512)
	sent.Store(time.Now().UnixNano())
	c.send("x\tproxy-ttl=5\tinput@example.com\tsave\n" + body + ".\r\n")
	c.expect(hdr + "\n-TEMPFAIL\n")
	if d := time.Since(time.Unix(0, sent.Load())); d < 1400*time.Millisecond || d > 2100*time.Millisecond {
		t.Errorf("-TEMPFAIL after %v", d)
	}
	select {
	case r := <-done:
		if r.got != r.queued || r.got == 0 || r.got >= len(body) {
			t.Errorf("the backend had %d bytes queued after the deadline and then read %d", r.queued, r.got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the backend never read")
	}
	c.send(mailboxListLine + "\n")
	c.expect("INBOX\t\n+\n")
}

// A command whose input reached the backend before the deadline runs on past it: with
// nothing left in the send queue the proxy waits for the reply.
func TestTCPInputDeliveredRunsPastTheDeadline(t *testing.T) {
	setVar(t, &inputTimeout, 500*time.Millisecond)
	a, b := twoBackends()
	a.raw = func(line string, c net.Conn) bool {
		if !strings.Contains(line, "\tinput@example.com\t") {
			return false
		}
		time.Sleep(2 * inputTimeout)
		if _, err := io.WriteString(c, hdr+"late\t\n+\n"); err != nil {
			t.Error(err)
		}
		return true
	}
	tp := newTestProxy(t, inputUsers(), a, b)
	c := tp.dial(t)
	c.login(4)
	c.send("x\tproxy-ttl=5\tinput@example.com\tsave\nSubject: x\r\n\r\nbody\r\n.\r\n")
	c.expect(hdr + "late\t\n+\n")
}
