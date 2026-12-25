package cluster

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

// rawRPC opens a TLS connection to n's RPC listener with the client certificate f.
func rawRPC(t *testing.T, n *Node, f pemFiles) *tls.Conn {
	t.Helper()
	kp, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: clientOf(n, kp)}
	nc, err := d.DialContext(t.Context(), "tcp", n.cfg.Load().RPC.Listen)
	if err != nil {
		t.Fatal(err)
	}
	conn := nc.(*tls.Conn)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// postHead writes the head of a POST to path whose body is length bytes long.
func postHead(w io.Writer, path string, length int) error {
	_, err := fmt.Fprintf(w, "POST %s HTTP/1.1\r\nHost: proxy.example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", path, length)
	return err
}

// A request whose body stops short ends at one lease TTL, whether serve's decode or
// the server's own read after the handler waits for the rest, and on a path an agent
// certificate may not call.
func TestAStalledRequestBodyEndsAtTheLeaseTTL(t *testing.T) {
	c, n, agent, _ := agentCluster(t, true)
	ttl := n.ttl()
	renewal := []byte(`{"id":"b1","storage":{"state":"ok"}}`)
	long := append([]byte(`{"id":"b1","storage":{"state":"ok","error":"`), bytes.Repeat([]byte("x"), 1_000_000)...)[:1_000_000]
	cases := []struct {
		what   string
		cert   pemFiles
		path   string
		length int
		sent   []byte
		status int
	}{
		{"1,000,000 of 1,048,576 bytes of a renewal", agent, "/v1/agent/lease", 1 << 20, long, http.StatusBadRequest},
		{"10 bytes of a renewal", agent, "/v1/agent/lease", 100, renewal[:10], http.StatusBadRequest},
		{"a renewal 100 bytes short of its length", agent, "/v1/agent/lease", len(renewal) + 100, renewal, http.StatusOK},
		{"no body on a path the agent may not call", agent, "/v1/assign", 100, nil, http.StatusForbidden},
		{"10 bytes of a peer's assignment", c.pem, "/v1/assign", 100, []byte(`{"user":"a`), http.StatusBadRequest},
	}
	conns := make([]*tls.Conn, len(cases))
	for i := range cases {
		conns[i] = rawRPC(t, n, cases[i].cert)
	}
	var wg sync.WaitGroup
	for i, tc := range cases {
		wg.Go(func() {
			conn := conns[i]
			start := time.Now()
			err := conn.SetDeadline(start.Add(3 * ttl))
			if err == nil {
				err = postHead(conn, tc.path, tc.length)
			}
			if err != nil {
				t.Errorf("%s: %v", tc.what, err)
				return
			}
			if _, err = conn.Write(tc.sent); err != nil {
				t.Errorf("%s: %v", tc.what, err)
				return
			}
			reply, err := io.ReadAll(conn)
			took := time.Since(start)
			if err != nil {
				t.Errorf("%s: the connection was still open after %s: %v", tc.what, took.Round(time.Millisecond), err)
				return
			}
			if took < ttl*3/4 || took > ttl+time.Second {
				t.Errorf("%s: the connection ended after %s, want the lease TTL %s", tc.what, took.Round(time.Millisecond), ttl)
			}
			res, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(reply)), nil)
			if err != nil {
				t.Errorf("%s: the reply %.200q: %v", tc.what, reply, err)
				return
			}
			_ = res.Body.Close()
			if res.StatusCode != tc.status {
				t.Errorf("%s: %s, want %d", tc.what, res.Status, tc.status)
			}
		})
	}
	wg.Wait()
}

// After a reload raises the lease TTL past the WriteTimeout the proxy started with,
// rpcAuth's 403 to an agent certificate on a path it may not call still goes out
// after net/http's read of the body: when the read deadline of the new TTL ends a
// body that never comes, and when the whole body comes after that WriteTimeout.
func TestRepliesAfterTheBodyFollowAReloadedTTL(t *testing.T) {
	_, n, agent, _ := agentCluster(t, true)
	wt := n.rpcSrv.WriteTimeout
	cl := *n.cfg.Load()
	cl.Lease.TTL = wt + 2*time.Second
	n.Reload(cl, Settings{Backends: threeBackends}, nil)
	ttl := n.ttl()
	cases := []struct {
		what  string
		after time.Duration
		sent  []byte
	}{
		{"no body", ttl, nil},
		{"the whole body after the WriteTimeout", wt + time.Second, bytes.Repeat([]byte("x"), 100)},
	}
	conns := make([]*tls.Conn, len(cases))
	for i := range cases {
		conns[i] = rawRPC(t, n, agent)
	}
	var wg sync.WaitGroup
	for i, tc := range cases {
		wg.Go(func() {
			conn := conns[i]
			start := time.Now()
			err := conn.SetDeadline(start.Add(ttl + 10*time.Second))
			if err == nil {
				err = postHead(conn, "/v1/assign", 100)
			}
			if err == nil && tc.sent != nil {
				time.Sleep(time.Until(start.Add(tc.after)))
				_, err = conn.Write(tc.sent)
			}
			var res *http.Response
			if err == nil {
				res, err = http.ReadResponse(bufio.NewReader(conn), nil)
			}
			took := time.Since(start)
			if err != nil {
				t.Errorf("%s: the reply, %s after the head: %v", tc.what, took.Round(time.Millisecond), err)
				return
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("%s: %s, want 403", tc.what, res.Status)
			}
			if took < tc.after-time.Second || took > tc.after+time.Second {
				t.Errorf("%s: the reply came %s after the head, want %s", tc.what, took.Round(time.Millisecond), tc.after)
			}
		})
	}
	wg.Wait()
}

// The RPC server's bound is four TTLs or 60 s, and four TTLs that would overflow a
// time.Duration stop just short of its largest value.
func TestTheRPCServerBoundDoesNotWrap(t *testing.T) {
	const top = time.Duration(math.MaxInt64 / 4)
	for _, tc := range []struct{ ttl, want time.Duration }{
		{time.Second, time.Minute},
		{15 * time.Second, time.Minute},
		{16 * time.Second, 64 * time.Second},
		{top, 4 * top},
		{top + 1, 4 * top},
		{1_500_000 * time.Hour, 4 * top},
		{math.MaxInt64, 4 * top},
	} {
		if got := rpcServerIdle(tc.ttl); got != tc.want {
			t.Errorf("rpcServerIdle(%s) is %s, want %s", tc.ttl, got, tc.want)
		}
	}
}

// renewOn sends a renewal for b1 on conn and reads its reply.
func renewOn(conn *tls.Conn, br *bufio.Reader, limit time.Duration) error {
	renewal := `{"id":"b1","storage":{"state":"ok"}}`
	err := conn.SetDeadline(time.Now().Add(limit))
	if err == nil {
		err = postHead(conn, "/v1/agent/lease", len(renewal))
	}
	if err == nil {
		_, err = io.WriteString(conn, renewal)
	}
	var res *http.Response
	if err == nil {
		res, err = http.ReadResponse(br, nil)
	}
	if err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	if err == nil && res.StatusCode != http.StatusOK {
		err = errors.New(res.Status)
	}
	return err
}

// An agent that renews every TTL/2 keeps its connection, and the proxy closes a
// connection that sits idle for 60 s, which is more than four TTLs of 2 s.
func TestAnAgentRenewingEveryHalfTTLKeepsItsConnection(t *testing.T) {
	_, n, agent, _ := agentCluster(t, true)
	ttl, want := n.ttl(), time.Minute
	idle, busy := rawRPC(t, n, agent), rawRPC(t, n, agent)
	ibr, bbr := bufio.NewReader(idle), bufio.NewReader(busy)
	if err := renewOn(idle, ibr, ttl); err != nil {
		t.Fatalf("the renewal before the idle wait: %v", err)
	}
	last := time.Now()
	closed := make(chan error, 1)
	go func() {
		err := idle.SetDeadline(last.Add(want + 2*time.Second))
		if err == nil {
			_, err = ibr.ReadByte()
		}
		closed <- err
	}()
	start := time.Now()
	for i, done := 1, false; ; i++ {
		if err := renewOn(busy, bbr, ttl); err != nil {
			t.Fatalf("renewal %d, %s after the first, on the same connection: %v", i, time.Since(start).Round(time.Millisecond), err)
		}
		if done {
			break
		}
		select {
		case err := <-closed:
			if !errors.Is(err, io.EOF) {
				t.Fatalf("the idle connection after %s: %v", time.Since(last).Round(time.Millisecond), err)
			}
			if d := time.Since(last); d < want-ttl/4 || d > want+time.Second {
				t.Fatalf("the proxy closed the idle connection after %s, want %s", d.Round(time.Millisecond), want)
			}
			done = true
		case <-time.After(ttl / 2):
		}
	}
}
