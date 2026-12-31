package cluster

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"dovproxy/internal/ossl"
)

// pipeListener hands out one end of a pipe, whose writes block until the other end
// reads.
type pipeListener struct {
	net.Listener
	c net.Conn
}

func (l pipeListener) Accept() (net.Conn, error) { return l.c, nil }

// On an RPC connection a zero write deadline, from SetWriteDeadline or SetDeadline,
// ends a blocked write at the bound as it is when the deadline is set, and leaves
// reads without a deadline. Any other deadline passes through.
func TestAZeroWriteDeadlineOnAnRPCConnectionEndsAtTheBound(t *testing.T) {
	var cur atomic.Int64
	cur.Store(int64(time.Hour))
	a, b := net.Pipe()
	t.Cleanup(func() {
		if err := errors.Join(a.Close(), b.Close()); err != nil {
			t.Errorf("closing the pipe: %v", err)
		}
	})
	l := &writeBoundListener{Listener: pipeListener{c: a}, bound: func() time.Duration { return time.Duration(cur.Load()) }}
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	blocked := func(set func(time.Time) error, deadline time.Time) time.Duration {
		t.Helper()
		start := time.Now()
		if err := set(deadline); err != nil {
			t.Fatal(err)
		}
		stuck := time.AfterFunc(5*time.Second, func() {
			if err := b.Close(); err != nil {
				t.Errorf("closing the pipe: %v", err)
			}
		})
		_, err := c.Write([]byte("x"))
		if !stuck.Stop() {
			t.Fatalf("a write nobody reads was still blocked after 5s: %v", err)
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("a write nobody reads: %v", err)
		}
		return time.Since(start)
	}
	cur.Store(int64(300 * time.Millisecond))
	for _, tc := range []struct {
		what string
		set  func(time.Time) error
	}{
		{"SetWriteDeadline", c.SetWriteDeadline},
		{"SetDeadline", c.SetDeadline},
	} {
		if d := blocked(tc.set, time.Time{}); d < 300*time.Millisecond || d > 2*time.Second {
			t.Errorf("after %s with a zero time a blocked write failed after %s, want the bound of 300ms", tc.what, d.Round(time.Millisecond))
		}
	}
	cur.Store(int64(100 * time.Millisecond))
	for _, tc := range []struct {
		what string
		set  func(time.Time) error
	}{
		{"SetWriteDeadline", c.SetWriteDeadline},
		{"SetDeadline", c.SetDeadline},
	} {
		if d := blocked(tc.set, time.Now().Add(time.Second)); d < time.Second || d > 3*time.Second {
			t.Errorf("after %s 1s ahead a blocked write failed after %s", tc.what, d.Round(time.Millisecond))
		}
	}

	if err := c.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		read <- err
	}()
	select {
	case err := <-read:
		t.Fatalf("a read after SetDeadline with a zero time ended with nothing to read: %v", err)
	case <-time.After(time.Second):
	}
	if err := b.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("y")); err != nil {
		t.Fatal(err)
	}
	if err := <-read; err != nil {
		t.Fatalf("a read after SetDeadline with a zero time: %v", err)
	}
}

// keyUpdateRPC opens a connection to n's RPC listener with small buffers and runs a
// TLS 1.3 handshake on it with OpenSSL and the client certificate f. It returns when
// the client has sent its last handshake message.
func keyUpdateRPC(t *testing.T, n *Node, f pemFiles) (*net.TCPConn, *ossl.Client, time.Time) {
	t.Helper()
	cert, err := os.ReadFile(f.cert)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(f.key)
	if err != nil {
		t.Fatal(err)
	}
	oc, err := ossl.NewClient(ossl.ClientSettings{Cert: string(cert), Key: string(key), MinProtocol: "TLSv1.3", CurveList: "SecP384r1MLKEM1024", Host: "proxy.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(oc.Free)
	d := net.Dialer{Timeout: 5 * time.Second, Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		cerr := rc.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096)
			if serr == nil {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 4096)
			}
		})
		return errors.Join(cerr, serr)
	}}
	c, err := d.DialContext(t.Context(), "tcp", n.cfg.Load().RPC.Listen)
	if err != nil {
		t.Fatal(err)
	}
	raw := c.(*net.TCPConn)
	t.Cleanup(func() {
		if cerr := raw.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
			t.Errorf("closing the client's connection: %v", cerr)
		}
	})
	err = raw.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16<<10)
	for err == nil {
		var done bool
		if done, err = oc.Handshake(); err == nil {
			_, err = raw.Write(oc.Output())
		}
		if err != nil || done {
			break
		}
		var k int
		if k, err = raw.Read(buf); err == nil {
			err = oc.Feed(buf[:k])
		}
	}
	if err != nil {
		t.Fatalf("the handshake: %v", err)
	}
	return raw, oc, time.Now()
}

// Once the proxy is closing, a write deadline on an RPC connection more than 5 s
// ahead, a zero one included, ends a blocked write 5 s after it was set, the limit
// crypto/tls gives its close alert. An earlier deadline passes through.
func TestAClosingRPCConnectionsWritesEndWithinTheCloseAlert(t *testing.T) {
	l := &writeBoundListener{bound: func() time.Duration { return time.Hour }}
	l.closing.Store(true)
	var wg sync.WaitGroup
	for _, tc := range []struct {
		what  string
		set   func(net.Conn, time.Time) error
		ahead time.Duration
		want  time.Duration
	}{
		{"SetWriteDeadline with a zero time", net.Conn.SetWriteDeadline, 0, closeAlertWait},
		{"SetDeadline with a zero time", net.Conn.SetDeadline, 0, closeAlertWait},
		{"SetWriteDeadline 1h ahead", net.Conn.SetWriteDeadline, time.Hour, closeAlertWait},
		{"SetWriteDeadline 1s ahead", net.Conn.SetWriteDeadline, time.Second, time.Second},
	} {
		a, b := net.Pipe()
		t.Cleanup(func() {
			if err := errors.Join(a.Close(), b.Close()); err != nil {
				t.Errorf("closing the pipe: %v", err)
			}
		})
		c := &writeBoundConn{Conn: a, l: l}
		wg.Go(func() {
			start := time.Now()
			var deadline time.Time
			if tc.ahead > 0 {
				deadline = start.Add(tc.ahead)
			}
			if err := tc.set(c, deadline); err != nil {
				t.Errorf("%s: %v", tc.what, err)
				return
			}
			stuck := time.AfterFunc(10*time.Second, func() { _ = b.Close() })
			_, err := c.Write([]byte("x"))
			d := time.Since(start)
			if !stuck.Stop() {
				t.Errorf("after %s a write nobody reads was still blocked after 10s: %v", tc.what, err)
				return
			}
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("after %s a write nobody reads: %v", tc.what, err)
			}
			if d < tc.want || d > tc.want+1500*time.Millisecond {
				t.Errorf("after %s a blocked write failed after %s, want %s", tc.what, d.Round(time.Millisecond), tc.want)
			}
		})
	}
	wg.Wait()
}

// Once the proxy is closing, no write deadline on an RPC connection moves past the
// first one set on it after that, a zero one included. A write that blocks from the
// first one on fails when it ends, however the deadline is set again meanwhile.
func TestAClosingRPCConnectionsWriteDeadlineStaysAtTheFirst(t *testing.T) {
	l := &writeBoundListener{bound: func() time.Duration { return time.Hour }}
	l.closing.Store(true)
	var wg sync.WaitGroup
	for _, tc := range []struct {
		what         string
		first, after time.Duration
		set          func(net.Conn, time.Time) error
		ahead        time.Duration
		want         time.Duration
	}{
		{"1h ahead, then SetWriteDeadline with a zero time", time.Hour, 2 * time.Second, net.Conn.SetWriteDeadline, 0, closeAlertWait},
		{"1h ahead, then SetDeadline with a zero time", time.Hour, 2 * time.Second, net.Conn.SetDeadline, 0, closeAlertWait},
		{"1h ahead, then SetWriteDeadline 1h ahead", time.Hour, 2 * time.Second, net.Conn.SetWriteDeadline, time.Hour, closeAlertWait},
		{"1s ahead, then SetWriteDeadline with a zero time", time.Second, 500 * time.Millisecond, net.Conn.SetWriteDeadline, 0, time.Second},
		{"1h ahead, then SetWriteDeadline 1s ahead, before the first", time.Hour, 2 * time.Second, net.Conn.SetWriteDeadline, time.Second, 3 * time.Second},
	} {
		a, b := net.Pipe()
		t.Cleanup(func() {
			if err := errors.Join(a.Close(), b.Close()); err != nil {
				t.Errorf("closing the pipe: %v", err)
			}
		})
		c := &writeBoundConn{Conn: a, l: l}
		wg.Go(func() {
			start := time.Now()
			if err := c.SetWriteDeadline(start.Add(tc.first)); err != nil {
				t.Errorf("%s: %v", tc.what, err)
				return
			}
			again := time.AfterFunc(tc.after, func() {
				var deadline time.Time
				if tc.ahead > 0 {
					deadline = time.Now().Add(tc.ahead)
				}
				if err := tc.set(c, deadline); err != nil {
					t.Errorf("%s: %v", tc.what, err)
				}
			})
			defer again.Stop()
			stuck := time.AfterFunc(10*time.Second, func() { _ = b.Close() })
			_, err := c.Write([]byte("x"))
			d := time.Since(start)
			if !stuck.Stop() {
				t.Errorf("%s: a write nobody reads was still blocked after 10s: %v", tc.what, err)
				return
			}
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("%s: a write nobody reads: %v", tc.what, err)
			}
			if d < tc.want || d > tc.want+1500*time.Millisecond {
				t.Errorf("%s: a blocked write failed after %s, want %s", tc.what, d.Round(time.Millisecond), tc.want)
			}
		})
	}
	wg.Wait()
}

// deadlineWriter records each write deadline a ResponseController sets through it.
type deadlineWriter struct {
	http.ResponseWriter
	set []time.Time
}

func (w *deadlineWriter) SetWriteDeadline(t time.Time) error {
	w.set = append(w.set, t)
	return nil
}

// rearm gives the request's connection the wrapper's bound from now, and once the
// proxy is closing it sets nothing.
func TestRearmSetsNothingOnceTheProxyIsClosing(t *testing.T) {
	n := &Node{rpcWrap: &writeBoundListener{bound: func() time.Duration { return time.Minute }}}
	w := &deadlineWriter{}
	before := time.Now()
	n.rearm(w)()
	if len(w.set) != 1 || w.set[0].Before(before.Add(time.Minute)) || w.set[0].After(time.Now().Add(time.Minute)) {
		t.Fatalf("rearm set %v, want one deadline a minute from the call", w.set)
	}
	n.rpcWrap.closing.Store(true)
	n.rearm(w)()
	if len(w.set) != 1 {
		t.Errorf("once the proxy is closing rearm set %v", w.set[1:])
	}
}

// The write bound saturates where its sum would pass the largest duration, after a
// reload to a TTL of 1,500,000 h and after a start at one, so a zero write deadline
// on an RPC connection still leaves a write its time.
func TestTheRPCWriteBoundSaturates(t *testing.T) {
	const huge = 1_500_000 * time.Hour
	for _, tc := range []struct {
		what       string
		start, now time.Duration
		want       time.Duration
	}{
		{"a TTL of 10s", 10 * time.Second, 10 * time.Second, 66 * time.Second},
		{"a reload from 10s to 1,500,000h", 10 * time.Second, huge, math.MaxInt64},
		{"a start at 1,500,000h and a reload to 10s", huge, 10 * time.Second, math.MaxInt64},
	} {
		c := newTestCluster(t, 1)
		cl := c.clusterConfig(0, c.peerList(1), 1)
		cl.Lease.TTL = tc.start
		n := c.start(0, cl, nil)
		cl.Lease.TTL = tc.now
		n.Reload(cl, Settings{Backends: testBackends}, nil)
		if got := n.rpcWrap.bound(); got != tc.want {
			t.Errorf("%s: the write bound is %s, want %s", tc.what, got, tc.want)
		}
		a, b := net.Pipe()
		t.Cleanup(func() {
			if err := errors.Join(a.Close(), b.Close()); err != nil {
				t.Errorf("closing the pipe: %v", err)
			}
		})
		wc := &writeBoundConn{Conn: a, l: n.rpcWrap}
		if err := wc.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		read := time.AfterFunc(200*time.Millisecond, func() { _, _ = b.Read(make([]byte, 1)) })
		if _, err := wc.Write([]byte("x")); err != nil {
			t.Errorf("%s: a write read 200ms later after a zero deadline: %v", tc.what, err)
			read.Stop()
			_ = b.Close()
		}
		c.stop(0)
	}
}

// osslConn carries application data over the TLS session oc runs on raw.
type osslConn struct {
	raw net.Conn
	oc  *ossl.Client
	buf [16 << 10]byte
}

// flush sends what the client has written for the socket.
func (c *osslConn) flush() error {
	out := c.oc.Output()
	if len(out) == 0 {
		return nil
	}
	_, err := c.raw.Write(out)
	return err
}

func (c *osslConn) Write(b []byte) (int, error) {
	k, err := c.oc.Write(b)
	if err == nil && k < len(b) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = c.flush()
	}
	return k, err
}

func (c *osslConn) Read(b []byte) (int, error) {
	for {
		k, err := c.oc.Read(b)
		if err == nil {
			err = c.flush()
		}
		if k > 0 || err != nil {
			return k, err
		}
		if k, err = c.raw.Read(c.buf[:]); k == 0 {
			return 0, err
		}
		if err := c.oc.Feed(c.buf[:k]); err != nil {
			return 0, err
		}
	}
}

// A TLS 1.3 client that asks for a KeyUpdate 16 times after each byte of a request
// head and never reads fills its buffers with the proxy's answers. crypto/tls writes
// the next answer from inside the read of the head, where net/http has cleared the
// write deadline. The write still fails at four TTLs of the TTL in force or the idle
// limit, whichever is longer, plus the 5 s a head has and 1 s more, counted from the
// end of the handshake: 70 s here, for a TTL a reload raised from 2 s to 16 s.
// Node.Close, called while the write blocks, returns within the 5 s crypto/tls gives
// its close alert after that, and no write deadline set on the connection once Close
// has begun reaches further than those 5 s, net/http's WriteTimeout after its failed
// read of the head included.
func TestKeyUpdatesTheClientNeverReadsEndAtTheBound(t *testing.T) {
	c, n, agent, rl := replyCluster(t, 2*time.Second)
	cl := *n.cfg.Load()
	cl.Lease.TTL = 16 * time.Second
	n.Reload(cl, Settings{Backends: threeBackends}, nil)
	const bound = 70 * time.Second
	raw, oc, from := keyUpdateRPC(t, n, agent)

	head := "GET /v1/agent/lease HTTP/1.1\r\nHost: proxy.example.com\r\nX-Pad: " + strings.Repeat("x", 64<<10)
	sent := -1
	for i := 0; i < len(head) && sent < 0; i++ {
		for range 16 {
			if err := oc.KeyUpdate(); err != nil {
				t.Fatalf("KeyUpdate after %d bytes of the head: %v", i, err)
			}
		}
		if _, err := oc.Write([]byte{head[i]}); err != nil {
			t.Fatalf("byte %d of the head: %v", i, err)
		}
		err := raw.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if err == nil {
			_, err = raw.Write(oc.Output())
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			sent = i
		} else if err != nil {
			t.Fatalf("byte %d of the head: %v", i, err)
		}
	}
	if sent < 0 {
		t.Fatalf("the proxy read a head of %d bytes with 16 KeyUpdates after each byte and never stopped", len(head))
	}
	t.Logf("the client's writes stopped at byte %d of the head, %s after the handshake", sent, time.Since(from).Round(time.Millisecond))

	closing := time.Now()
	closed := make(chan time.Time, 1)
	go func() {
		c.stop(0)
		closed <- time.Now()
	}()
	var returned time.Time
	select {
	case returned = <-closed:
	case <-time.After(time.Until(from.Add(bound + closeAlertWait + 3*time.Second))):
		t.Errorf("Node.Close was still waiting %s after the handshake", time.Since(from).Round(time.Millisecond))
		if err := raw.Close(); err != nil {
			t.Errorf("closing the client's connection: %v", err)
		}
		returned = <-closed
	}
	ct := rl.times(raw.LocalAddr())
	t.Logf("the proxy's write failed %s after the handshake, it closed the connection %s after that and Node.Close returned %s after that",
		ct.writeFailed.Sub(from).Round(time.Millisecond), ct.closed.Sub(ct.writeFailed).Round(time.Millisecond),
		returned.Sub(ct.writeFailed).Round(time.Millisecond))
	if d := ct.writeFailed.Sub(from); ct.writeFailed.IsZero() || d < bound-500*time.Millisecond || d > bound+time.Second {
		t.Errorf("the proxy's write failed %s after the handshake, want %s", d.Round(time.Millisecond), bound)
	}
	if ct.closed.IsZero() || ct.closed.Sub(ct.writeFailed) > closeAlertWait+time.Second {
		t.Errorf("the proxy's write failed at %s and it closed the connection at %s, want within the %s of its close alert",
			ct.writeFailed.Format(time.StampMilli), ct.closed.Format(time.StampMilli), closeAlertWait)
	}
	if d := returned.Sub(ct.writeFailed); d > closeAlertWait+time.Second {
		t.Errorf("Node.Close returned %s after the proxy's write failed, want within the %s of its close alert", d.Round(time.Millisecond), closeAlertWait)
	}
	for _, d := range ct.deadlines {
		if !d.at.Before(closing) && (d.t.IsZero() || d.t.Sub(d.at) > closeAlertWait) {
			t.Errorf("a write deadline set %s after Node.Close began was %s ahead, want at most the %s of the close alert",
				d.at.Sub(closing).Round(time.Millisecond), d.t.Sub(d.at).Round(time.Millisecond), closeAlertWait)
		}
	}
}

// readOK reads a reply from br and wants 200. It decodes the body into v unless v is
// nil.
func readOK(br *bufio.Reader, v any) error {
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return errors.New(res.Status)
	}
	if v != nil {
		return json.NewDecoder(res.Body).Decode(v)
	}
	_, err = io.Copy(io.Discard, res.Body)
	return err
}

// A head may come in until 5 s after the idle limit, here 64 s from the TTL of 16 s
// the proxy started with, and a reload sets 2 s. A key update the client asks for in
// those 5 s gets its answer, and the request after it its reply. On a second
// connection net/http sets the idle limit 1 s late, as it does when its goroutine
// doesn't run for 1 s between the end of a request and that call. That head's first
// bytes come 64.5 s after the end of the request, and its key update 69.05 s after,
// past the 5 s a head has after the idle limit counted from the end of the request,
// and that key update gets its answer too.
func TestAKeyUpdateLateInTheIdleWindowGetsItsAnswer(t *testing.T) {
	_, n, agent, rl := replyCluster(t, 16*time.Second)
	cl := *n.cfg.Load()
	cl.Lease.TTL = 2 * time.Second
	n.Reload(cl, Settings{Backends: threeBackends}, nil)
	const idle = 64 * time.Second
	renewal := `{"id":"b1","storage":{"state":"ok"}}`
	head := fmt.Sprintf("POST /v1/agent/lease HTTP/1.1\r\nHost: proxy.example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", len(renewal))

	late, lateOC, _ := keyUpdateRPC(t, n, agent)
	if err := late.SetDeadline(time.Now().Add(idle + 30*time.Second)); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "the end of the handshake's writes", func() bool {
		ct := rl.times(late.LocalAddr())
		k := len(ct.deadlines)
		return k > 0 && ct.deadlines[k-1].at.After(ct.wrote)
	})
	rl.pauseAfterWrite(late.LocalAddr(), time.Second)
	lateConn := &osslConn{raw: late, oc: lateOC}
	lateBR := bufio.NewReader(lateConn)
	if _, err := io.WriteString(lateConn, head+renewal); err != nil {
		t.Fatal(err)
	}
	if err := readOK(lateBR, nil); err != nil {
		t.Fatalf("the first renewal: %v", err)
	}
	waitUntil(t, 5*time.Second, "the paused deadline after the first renewal", func() bool { return !rl.times(late.LocalAddr()).paused.IsZero() })
	cleared := rl.times(late.LocalAddr()).paused
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() {
		time.Sleep(time.Until(cleared.Add(idle + 500*time.Millisecond)))
		if _, err := io.WriteString(lateConn, head[:5]); err != nil {
			t.Errorf("the start of the next head after the paused idle limit: %v", err)
			return
		}
		time.Sleep(time.Until(cleared.Add(idle + 5050*time.Millisecond)))
		err := lateOC.KeyUpdate()
		if err == nil {
			_, err = io.WriteString(lateConn, head[5:]+renewal)
		}
		if err != nil {
			t.Errorf("the key update and the rest of the renewal after the paused idle limit: %v", err)
			return
		}
		if err := readOK(lateBR, nil); err != nil {
			t.Errorf("the renewal after a key update %s after the first renewal, with the idle limit set 1s late: %v", idle+5050*time.Millisecond, err)
		}
		if ct := rl.times(late.LocalAddr()); !ct.writeFailed.IsZero() {
			t.Errorf("with the idle limit set 1s late a write of the proxy's failed %s after the first renewal", ct.writeFailed.Sub(cleared).Round(time.Millisecond))
		}
	})

	raw, oc, _ := keyUpdateRPC(t, n, agent)
	if err := raw.SetDeadline(time.Now().Add(idle + 30*time.Second)); err != nil {
		t.Fatal(err)
	}
	conn := &osslConn{raw: raw, oc: oc}
	br := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, head+renewal); err != nil {
		t.Fatal(err)
	}
	if err := readOK(br, nil); err != nil {
		t.Fatalf("the first renewal: %v", err)
	}
	ended := time.Now()

	time.Sleep(time.Until(ended.Add(idle - time.Second)))
	if _, err := io.WriteString(conn, head[:5]); err != nil {
		t.Fatalf("the start of the next head: %v", err)
	}
	time.Sleep(time.Until(ended.Add(idle + 2500*time.Millisecond)))
	err := oc.KeyUpdate()
	if err == nil {
		_, err = io.WriteString(conn, head[5:]+renewal)
	}
	if err != nil {
		t.Fatalf("the key update and the rest of the renewal: %v", err)
	}
	if err := readOK(br, nil); err != nil {
		t.Errorf("the renewal after a key update %s after the first renewal: %v", (idle + 2500*time.Millisecond), err)
	}
	if ct := rl.times(raw.LocalAddr()); !ct.writeFailed.IsZero() {
		t.Errorf("a write of the proxy's failed %s after the first renewal", ct.writeFailed.Sub(ended).Round(time.Millisecond))
	}
}

// A backend flush, a drain with flush and a rebalance whose plans need more than one
// batch of moves give the connection the write bound again before each batch, 66 s
// at a TTL of 10 s. In the first three the first batch takes 6 s, and the client asks
// for a key update 68 s after its request, past the 60 s the request's body set and
// the bound from the first batch, while the second batch waits. In the fourth, a
// flush, the first batch waits, and the key update comes 62 s after the request, past
// the 60 s and inside the bound set before the first batch. Each key update gets its
// answer and each request its reply.
func TestAKeyUpdateDuringALongPlanGetsItsAnswer(t *testing.T) {
	users := make([]string, 2400)
	for i := range users {
		users[i] = fmt.Sprintf("u%04d@example.com", i)
	}
	type run struct {
		what, path, body string
		hold             int32
		keyUpdate        time.Duration
		n                *Node
		pem              pemFiles
		conn             *osslConn
		rl               *replyListener
		held, release    chan struct{}
	}
	runs := []*run{
		{what: "flush", path: "/v1/backend", body: `{"op":"flush","id":"b1"}`, hold: 2, keyUpdate: 68 * time.Second},
		{what: "drain with flush", path: "/v1/backend", body: `{"op":"drain","id":"b1","flush":true}`, hold: 2, keyUpdate: 68 * time.Second},
		{what: "rebalance", path: "/v1/rebalance", body: `{}`, hold: 2, keyUpdate: 68 * time.Second},
		{what: "flush with its first batch waiting", path: "/v1/backend", body: `{"op":"flush","id":"b1"}`, hold: 1, keyUpdate: 62 * time.Second},
	}
	for _, r := range runs {
		r.held, r.release = make(chan struct{}), make(chan struct{})
		var batches atomic.Int32
		c, n, _, rl := replyCluster(t, 10*time.Second, func(o *Options) {
			o.beforeApply = func(cmd command) {
				if cmd.Op != opMoveQueue {
					return
				}
				switch batches.Add(1) {
				case r.hold:
					close(r.held)
					<-r.release
				case 1:
					time.Sleep(6 * time.Second)
				}
			}
		})
		t.Cleanup(func() {
			select {
			case <-r.release:
			default:
				close(r.release)
			}
		})
		waitUntil(t, 5*time.Second, "leader state", func() bool { return n.ls.Load() != nil })
		if _, err := n.Import(t.Context(), "b1", users); err != nil {
			t.Fatal(err)
		}
		r.n, r.pem, r.rl = n, c.pem, rl
	}
	for _, r := range runs {
		raw, oc, _ := keyUpdateRPC(t, r.n, r.pem)
		err := raw.SetDeadline(time.Now().Add(100 * time.Second))
		if err == nil {
			err = raw.SetReadBuffer(256 << 10)
		}
		if err != nil {
			t.Fatal(err)
		}
		r.conn = &osslConn{raw: raw, oc: oc}
	}
	var wg sync.WaitGroup
	for _, r := range runs {
		wg.Go(func() {
			start := time.Now()
			if err := postHead(r.conn, r.path, len(r.body)); err != nil {
				t.Errorf("%s: %v", r.what, err)
				return
			}
			if _, err := io.WriteString(r.conn, r.body); err != nil {
				t.Errorf("%s: %v", r.what, err)
				return
			}
			select {
			case <-r.held:
			case <-time.After(30 * time.Second):
				t.Errorf("%s: batch %d never came", r.what, r.hold)
				return
			}
			time.Sleep(time.Until(start.Add(r.keyUpdate)))
			err := r.conn.oc.KeyUpdate()
			if err == nil {
				err = r.conn.flush()
			}
			if err != nil {
				t.Errorf("%s: the key update: %v", r.what, err)
				return
			}
			time.Sleep(time.Second)
			close(r.release)
			var got movesResp
			err = readOK(bufio.NewReader(r.conn), &got)
			t.Logf("%s: the reply came %s after the request", r.what, time.Since(start).Round(time.Millisecond))
			if err != nil {
				t.Errorf("%s: the reply after a key update %s after the request: %v", r.what, r.keyUpdate, err)
			} else if got.Queued <= importBatch {
				t.Errorf("%s: %d moves queued, want more than one batch", r.what, got.Queued)
			}
			if ct := r.rl.times(r.conn.raw.LocalAddr()); !ct.writeFailed.IsZero() {
				t.Errorf("%s: a write of the proxy's failed %s after the request", r.what, ct.writeFailed.Sub(start).Round(time.Millisecond))
			}
		})
	}
	wg.Wait()
}

// A drain with flush whose plan still runs when Node.Close begins can't hold Close
// more than the 5 s of the close alert past the write that was stuck when Close
// began. The client asks for a key update while the second of five batches waits,
// and the answer's write blocks, as it does once a client that never reads has
// filled the socket buffers. Close begins and the plan runs on: a third batch of
// 6 s, a fourth of 2 s and a fifth that waits until 2 s past the stuck write's
// deadline, so the reply comes while the close alert waits. No batch after Close
// began sets a write deadline, so the stuck write fails at the deadline it had, and
// no write deadline set on the connection after Close began, the reply's included,
// reaches past the first one set after it.
func TestARunningPlanCannotHoldNodeClose(t *testing.T) {
	users := make([]string, 5000)
	for i := range users {
		users[i] = fmt.Sprintf("u%04d@example.com", i)
	}
	var batches atomic.Int32
	held, release, last := make(chan struct{}), make(chan struct{}), make(chan struct{})
	c, n, _, rl := replyCluster(t, 10*time.Second, func(o *Options) {
		o.beforeApply = func(cmd command) {
			if cmd.Op != opMoveQueue {
				return
			}
			switch batches.Add(1) {
			case 2:
				close(held)
				<-release
			case 3:
				time.Sleep(6 * time.Second)
			case 4:
				time.Sleep(2 * time.Second)
			case 5:
				<-last
			}
		}
	})
	t.Cleanup(func() {
		for _, ch := range []chan struct{}{release, last} {
			select {
			case <-ch:
			default:
				close(ch)
			}
		}
	})
	waitUntil(t, 5*time.Second, "leader state", func() bool { return n.ls.Load() != nil })
	if _, err := n.Import(t.Context(), "b1", users); err != nil {
		t.Fatal(err)
	}
	raw, oc, _ := keyUpdateRPC(t, n, c.pem)
	if err := raw.SetDeadline(time.Now().Add(100 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, client := &osslConn{raw: raw, oc: oc}, raw.LocalAddr()
	body := `{"op":"drain","id":"b1","flush":true}`
	start := time.Now()
	err := postHead(conn, "/v1/backend", len(body))
	if err == nil {
		_, err = io.WriteString(conn, body)
	}
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-held:
	case <-time.After(30 * time.Second):
		t.Fatal("the second batch never came")
	}
	unstall := rl.stall(client)
	err = oc.KeyUpdate()
	if err == nil {
		err = conn.flush()
	}
	if err != nil {
		t.Fatalf("the key update: %v", err)
	}
	waitUntil(t, 5*time.Second, "the key update's answer", func() bool { return !rl.times(client).stuck.IsZero() })

	closing := time.Now()
	closed := make(chan time.Time, 1)
	go func() {
		c.stop(0)
		closed <- time.Now()
	}()
	waitUntil(t, 5*time.Second, "Node.Close's mark", n.rpcWrap.closing.Load)
	var stuckUntil time.Time
	for _, d := range rl.times(client).deadlines {
		if d.at.Before(closing) {
			stuckUntil = d.t
		}
	}
	close(release)
	time.Sleep(time.Until(stuckUntil.Add(2 * time.Second)))
	close(last)
	var returned time.Time
	select {
	case returned = <-closed:
	case <-time.After(time.Until(stuckUntil.Add(closeAlertWait + 5*time.Second))):
		t.Errorf("Node.Close was still waiting %s after the stuck write's deadline", time.Since(stuckUntil).Round(time.Millisecond))
		unstall()
		returned = <-closed
	}
	ct := rl.times(client)
	t.Logf("the stuck write's deadline was %s after the request, it failed %s after that and Node.Close returned %s after that",
		stuckUntil.Sub(start).Round(time.Millisecond), ct.writeFailed.Sub(stuckUntil).Round(time.Millisecond),
		returned.Sub(ct.writeFailed).Round(time.Millisecond))
	if ct.writeFailed.Before(stuckUntil) || ct.writeFailed.After(stuckUntil.Add(time.Second)) {
		t.Errorf("the stuck write failed at %s, want at the deadline it had when Node.Close began, %s",
			ct.writeFailed.Format(time.StampMilli), stuckUntil.Format(time.StampMilli))
	}
	if d := returned.Sub(ct.writeFailed); d > closeAlertWait+time.Second {
		t.Errorf("Node.Close returned %s after the stuck write failed, want within the %s of its close alert", d.Round(time.Millisecond), closeAlertWait)
	}
	var first time.Time
	for _, d := range ct.deadlines {
		switch {
		case d.at.Before(closing):
		case first.IsZero():
			first = d.t
		case d.t.After(first):
			t.Errorf("a write deadline set %s after Node.Close began reached %s past the first one set after it began",
				d.at.Sub(closing).Round(time.Millisecond), d.t.Sub(first).Round(time.Millisecond))
		}
	}
}

// deadlineConn records the write deadlines set on it. during, when set, runs once at
// the start of the next SetWriteDeadline, before that deadline takes effect.
type deadlineConn struct {
	net.Conn
	mu     sync.Mutex
	set    []time.Time
	during func()
}

func (c *deadlineConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	during := c.during
	c.during = nil
	c.mu.Unlock()
	if during != nil {
		during()
	}
	c.mu.Lock()
	c.set = append(c.set, t)
	c.mu.Unlock()
	return nil
}

// A deadline whose check of the closing mark ran before the mark was set, and whose
// set lands after another deadline set after the mark, ends at the first deadline set
// after the mark.
func TestADeadlineCheckedBeforeTheMarkEndsAtTheFirstAfterIt(t *testing.T) {
	l := &writeBoundListener{bound: func() time.Duration { return time.Hour }}
	rec := &deadlineConn{}
	c := &writeBoundConn{Conn: rec, l: l}
	rec.during = func() {
		l.closing.Store(true)
		if err := c.SetWriteDeadline(time.Time{}); err != nil {
			t.Error(err)
		}
	}
	start := time.Now()
	if err := c.SetWriteDeadline(start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if last := rec.set[len(rec.set)-1]; last.Sub(start) > closeAlertWait+time.Second {
		t.Fatalf("deadlines %v from the start, want the last at most %s, the first after the mark", rec.set, closeAlertWait)
	}
}
