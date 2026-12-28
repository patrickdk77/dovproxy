package cluster

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// connTimes is when the proxy's first write on an RPC connection failed and when the
// proxy closed the connection, and each write deadline set on it. wrote is its last
// write that went through, stuck when its first write after stall began, and paused
// when pauseAfterWrite's pause began. sink, peer and pause hold what stall and
// pauseAfterWrite set up.
type connTimes struct {
	writeFailed, closed  time.Time
	wrote, stuck, paused time.Time
	deadlines            []deadlineSet
	sink, peer           net.Conn
	pause                time.Duration
}

// deadlineSet is a write deadline t, set at at.
type deadlineSet struct{ at, t time.Time }

// replyListener wraps a proxy's RPC listener and records connTimes for each
// connection by the client's address. Each connection gets a small send buffer, so a
// reply of a few hundred KiB fills it and the client's receive buffer whatever the
// host's TCP buffer settings.
type replyListener struct {
	net.Listener
	mu    sync.Mutex
	conns map[string]*connTimes
}

func (l *replyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetWriteBuffer(8192)
	}
	ct := &connTimes{}
	l.mu.Lock()
	l.conns[c.RemoteAddr().String()] = ct
	l.mu.Unlock()
	return &replyConn{Conn: c, l: l, t: ct}, nil
}

// stall stands in for a client whose socket buffers are full: from now on each write
// on the proxy's connection from client goes to a pipe nobody reads, under the
// connection's write deadline. The function it returns closes the pipe, which ends
// any write blocked on it.
func (l *replyListener) stall(client net.Addr) func() {
	l.mu.Lock()
	defer l.mu.Unlock()
	ct := l.conns[client.String()]
	sink, peer := net.Pipe()
	ct.sink, ct.peer = sink, peer
	if k := len(ct.deadlines); k > 0 {
		_ = sink.SetWriteDeadline(ct.deadlines[k-1].t)
	}
	return func() { _ = errors.Join(sink.Close(), peer.Close()) }
}

// pauseAfterWrite makes the first write deadline set on the proxy's connection from
// client after its next write wait d once it is set, as the goroutine that set it
// would if it didn't run for d.
func (l *replyListener) pauseAfterWrite(client net.Addr, d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ct := l.conns[client.String()]
	ct.pause, ct.wrote = d, time.Time{}
}

func (l *replyListener) times(client net.Addr) connTimes {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ct := l.conns[client.String()]; ct != nil {
		out := *ct
		out.deadlines = slices.Clone(ct.deadlines)
		return out
	}
	return connTimes{}
}

type replyConn struct {
	net.Conn
	l *replyListener
	t *connTimes
}

func (c *replyConn) Write(b []byte) (int, error) {
	c.l.mu.Lock()
	w := c.Conn
	if c.t.sink != nil {
		w = c.t.sink
		if c.t.stuck.IsZero() {
			c.t.stuck = time.Now()
		}
	}
	c.l.mu.Unlock()
	n, err := w.Write(b)
	c.l.mu.Lock()
	if err == nil {
		c.t.wrote = time.Now()
	} else if c.t.writeFailed.IsZero() {
		c.t.writeFailed = time.Now()
	}
	c.l.mu.Unlock()
	return n, err
}

func (c *replyConn) SetWriteDeadline(t time.Time) error {
	c.l.mu.Lock()
	err := c.Conn.SetWriteDeadline(t)
	if c.t.sink != nil {
		err = errors.Join(err, c.t.sink.SetWriteDeadline(t))
	}
	at := time.Now()
	c.t.deadlines = append(c.t.deadlines, deadlineSet{at: at, t: t})
	pause := c.t.pause
	if pause > 0 && !c.t.wrote.IsZero() {
		c.t.pause, c.t.paused = 0, at
	} else {
		pause = 0
	}
	c.l.mu.Unlock()
	time.Sleep(pause)
	return err
}

func (c *replyConn) Close() error {
	c.l.mu.Lock()
	var err error
	if c.t.closed.IsZero() {
		c.t.closed = time.Now()
		if c.t.sink != nil {
			err = errors.Join(c.t.sink.Close(), c.t.peer.Close())
		}
	}
	c.l.mu.Unlock()
	return errors.Join(c.Conn.Close(), err)
}

// replyCluster starts one proxy as agentCluster does, with a lease TTL of ttl and its
// RPC listener wrapped in a replyListener. Each of set then changes its options.
func replyCluster(t *testing.T, ttl time.Duration, set ...func(*Options)) (*testCluster, *Node, pemFiles, *replyListener) {
	t.Helper()
	c := newTestCluster(t, 1)
	iss := newIssuer(t, c.dir, "agent")
	agent := iss.issue(t, "agent-b1", "fence agent", "b1")
	cl := c.clusterConfig(0, c.peerList(1), 1)
	cl.TLS.AgentCAFile = iss.ca
	cl.Lease.TTL = ttl
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", cl.RPC.Listen)
	if err != nil {
		t.Fatal(err)
	}
	rl := &replyListener{Listener: ln, conns: map[string]*connTimes{}}
	n := c.start(0, cl, func(o *Options) {
		o.manual = true
		o.Backends = threeBackends
		o.rpcLn = rl
		for _, f := range set {
			f(o)
		}
	})
	c.waitLeases(0)
	return c, n, agent, rl
}

// longUsers returns k users with names of over 300 bytes, numbered from first.
func longUsers(first, k int) []string {
	users := make([]string, k)
	for i := range users {
		users[i] = fmt.Sprintf("%s%06d@example.com", strings.Repeat("u", 300), first+i)
	}
	return users
}

// stalledRPC opens a TLS connection to n's RPC listener with the client certificate
// f and a small receive buffer, for a client that sends a request and never reads.
func stalledRPC(t *testing.T, n *Node, f pemFiles) *tls.Conn {
	t.Helper()
	kp, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(t.Context(), "tcp", n.cfg.Load().RPC.Listen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := raw.Close(); cerr != nil {
			t.Errorf("closing the client's connection: %v", cerr)
		}
	})
	if err = raw.(*net.TCPConn).SetReadBuffer(4096); err != nil {
		t.Fatal(err)
	}
	conn := tls.Client(raw, clientOf(n, kp))
	err = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err == nil {
		err = conn.HandshakeContext(t.Context())
	}
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// A reply the client never reads gets one lease TTL from when it starts to go out,
// and then the proxy closes the connection: a watch's reset, a watch whose changes
// arrive while it waits, an error, and the reply to a body that doesn't decode.
func TestAReplyTheClientNeverReadsEndsAtTheLeaseTTL(t *testing.T) {
	c, n, agent, rl := replyCluster(t, 4*time.Second)
	ttl, ctx := n.ttl(), t.Context()
	if _, err := n.Import(ctx, "b1", longUsers(0, 1000)); err != nil {
		t.Fatal(err)
	}
	type stalled struct {
		what string
		conn *tls.Conn
		from time.Time
	}
	send := func(what string, cert pemFiles, path string, req any) stalled {
		t.Helper()
		body, ok := req.([]byte)
		if !ok {
			var err error
			if body, err = json.Marshal(req); err != nil {
				t.Fatal(err)
			}
		}
		conn := stalledRPC(t, n, cert)
		from := time.Now()
		err := conn.SetDeadline(from.Add(ttl))
		if err == nil {
			err = postHead(conn, path, len(body))
		}
		if err == nil {
			_, err = conn.Write(body)
		}
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return stalled{what, conn, from}
	}
	if _, err := n.agentWatch(ctx, WatchRequest{ID: "b1"}); err != nil {
		t.Fatal(err)
	}
	idx := n.fsm.Applied()
	cases := []stalled{
		send("a watch's reset of 1000 users", agent, "/v1/agent/watch", WatchRequest{ID: "b1"}),
		send("a peer's renewal for a backend ID of 400,000 bytes", c.pem, "/v1/agent/lease", AgentReport{ID: strings.Repeat("x", 400_000)}),
		send("a watch that waits for 1000 new users", agent, "/v1/agent/watch", WatchRequest{ID: "b1", Index: idx}),
		send("a watch whose index of 1,000,000 digits overflows", agent, "/v1/agent/watch",
			append(append([]byte(`{"id":"b1","index":`), bytes.Repeat([]byte("9"), 1_000_000)...), '}')),
	}
	ls := n.ls.Load()
	waitUntil(t, 5*time.Second, "the watch's index at the leader", func() bool {
		ls.mu.Lock()
		defer ls.mu.Unlock()
		return ls.agents["b1"] != nil && ls.agents["b1"].index == idx
	})
	time.Sleep(ttl / 4)
	cases[2].from = time.Now()
	if _, err := n.Import(ctx, "b1", longUsers(1000, 1000)); err != nil {
		t.Fatal(err)
	}
	end := cases[2].from.Add(ttl + 8*time.Second)
	for time.Now().Before(end) {
		open := 0
		for _, s := range cases {
			if rl.times(s.conn.LocalAddr()).closed.IsZero() {
				open++
			}
		}
		if open == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, s := range cases {
		ct := rl.times(s.conn.LocalAddr())
		if ct.writeFailed.IsZero() {
			t.Errorf("%s: the proxy was still writing the reply %s after it started", s.what, time.Since(s.from).Round(time.Millisecond))
			continue
		}
		if d := ct.writeFailed.Sub(s.from); d < ttl*7/8 || d > ttl+time.Second {
			t.Errorf("%s: the proxy's write failed %s after the reply started, want the lease TTL %s", s.what, d.Round(time.Millisecond), ttl)
		}
		if ct.closed.IsZero() || ct.closed.Sub(ct.writeFailed) > 6*time.Second {
			t.Errorf("%s: the proxy's write failed at %s and it closed the connection at %s, want within crypto/tls's 5 s for its close alert",
				s.what, ct.writeFailed.Format(time.StampMilli), ct.closed.Format(time.StampMilli))
		}
	}
}

// A watch's reset, a watch that waits and renewals on one connection all get their
// replies, the last ones more than a lease TTL after the reset went out.
func TestWatchesAndRenewalsOnOneConnectionGetTheirReplies(t *testing.T) {
	_, n, agent, rl := replyCluster(t, 2*time.Second)
	ttl := n.ttl()
	if _, err := n.Import(t.Context(), "b1", longUsers(0, 1000)); err != nil {
		t.Fatal(err)
	}
	conn := rawRPC(t, n, agent)
	br := bufio.NewReader(conn)
	if err := renewOn(conn, br, ttl); err != nil {
		t.Fatalf("the first renewal: %v", err)
	}
	watch := func(idx uint64) (WatchResponse, error) {
		var w WatchResponse
		body, err := json.Marshal(WatchRequest{ID: "b1", Index: idx})
		if err == nil {
			err = conn.SetDeadline(time.Now().Add(2 * ttl))
		}
		if err == nil {
			err = postHead(conn, "/v1/agent/watch", len(body))
		}
		if err == nil {
			_, err = conn.Write(body)
		}
		var res *http.Response
		if err == nil {
			res, err = http.ReadResponse(br, nil)
		}
		if err != nil {
			return w, err
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusOK {
			return w, errors.New(res.Status)
		}
		if err = json.NewDecoder(res.Body).Decode(&w); err != nil {
			return w, err
		}
		_, err = io.Copy(io.Discard, res.Body)
		return w, err
	}
	reset, err := watch(0)
	if err != nil || !reset.Reset || len(reset.Users) != 1000 {
		t.Fatalf("the watch's reset: %d users, reset %v: %v", len(reset.Users), reset.Reset, err)
	}
	sent := time.Now()
	w, err := watch(reset.Index)
	if took := time.Since(sent); err != nil || w.Reset || len(w.Users) != 0 || took < ttl/2-100*time.Millisecond {
		t.Fatalf("the watch that waits: %+v after %s: %v", w, took.Round(time.Millisecond), err)
	}
	for i := 2; time.Since(sent) < 2*ttl; i++ {
		time.Sleep(ttl / 2)
		if err := renewOn(conn, br, ttl); err != nil {
			t.Fatalf("renewal %d, %s after the reset: %v", i, time.Since(sent).Round(time.Millisecond), err)
		}
	}
	if ct := rl.times(conn.LocalAddr()); !ct.writeFailed.IsZero() || !ct.closed.IsZero() {
		t.Fatalf("the proxy's write failed at %v and it closed the connection at %v", ct.writeFailed, ct.closed)
	}
}

// A watch whose body stops short of its declared length gets its whole reply when the
// client starts to read only after the read deadline: the reply's TTL starts once the
// proxy has stopped waiting for the rest of the body.
func TestAReplyGetsItsTTLAfterTheRestOfTheBodyIsRead(t *testing.T) {
	_, n, agent, rl := replyCluster(t, 2*time.Second)
	ttl := n.ttl()
	if _, err := n.Import(t.Context(), "b1", longUsers(0, 1000)); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"id":"b1","index":0}`)
	conn := rawRPC(t, n, agent)
	start := time.Now()
	err := conn.SetDeadline(start.Add(3 * ttl))
	if err == nil {
		err = postHead(conn, "/v1/agent/watch", len(body)+100)
	}
	if err == nil {
		_, err = conn.Write(body)
	}
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(ttl + ttl/4)
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("the reply, read %s after the request: %v", time.Since(start).Round(time.Millisecond), err)
	}
	defer func() { _ = res.Body.Close() }()
	var w WatchResponse
	if err := json.NewDecoder(res.Body).Decode(&w); err != nil || res.StatusCode != http.StatusOK || !w.Reset || len(w.Users) != 1000 {
		t.Fatalf("the reply, read %s after the request: %s, %d users: %v", time.Since(start).Round(time.Millisecond), res.Status, len(w.Users), err)
	}
	if ct := rl.times(conn.LocalAddr()); !ct.writeFailed.IsZero() {
		t.Fatalf("the proxy's write failed %s after the request", ct.writeFailed.Sub(start).Round(time.Millisecond))
	}
}

// A client that pipelines requests and never reads their replies is cut off at the
// RPC server's WriteTimeout, four TTLs of 16 s, when the replies don't come from
// serve: rpcAuth's 403 and the mux's 404 and 405. Meanwhile, on a connection of its
// own, a watch whose body arrives just before the read deadline, which waits for
// changes until just before its wait ends and whose reply the client reads only late,
// gets that reply, and renewals on the same connection go on past the cut-offs.
func TestPipelinedRepliesTheClientNeverReadsEndAtTheWriteTimeout(t *testing.T) {
	_, n, agent, rl := replyCluster(t, 16*time.Second)
	ttl, wt := n.ttl(), 64*time.Second
	type pipe struct {
		what string
		conn *tls.Conn
		from time.Time
	}
	pipes := make([]pipe, 0, 3)
	for _, p := range []struct{ what, path string }{
		{"403 replies from rpcAuth", "/v1/assign"},
		{"404 replies from the mux", "/v1/agent/x"},
		{"405 replies from the mux", "/v1/agent/lease"},
	} {
		conn := stalledRPC(t, n, agent)
		from := time.Now()
		err := conn.SetDeadline(from.Add(wt + 10*time.Second))
		if err == nil {
			_, err = io.WriteString(conn, strings.Repeat("GET "+p.path+" HTTP/1.1\r\nHost: proxy.example.com\r\n\r\n", 1000))
		}
		if err != nil {
			t.Fatalf("%s: %v", p.what, err)
		}
		pipes = append(pipes, pipe{p.what, conn, from})
	}

	conn := rawRPC(t, n, agent)
	br := bufio.NewReader(conn)
	if err := renewOn(conn, br, ttl); err != nil {
		t.Fatalf("the renewal before the watch: %v", err)
	}
	if _, err := n.agentWatch(t.Context(), WatchRequest{ID: "b1"}); err != nil {
		t.Fatal(err)
	}
	idx := n.fsm.Applied()
	body := fmt.Appendf(nil, `{"id":"b1","index":%d}`, idx)
	err := conn.SetDeadline(time.Now().Add(4 * ttl))
	if err == nil {
		err = postHead(conn, "/v1/agent/watch", len(body))
	}
	if err == nil {
		_, err = conn.Write(body[:5])
	}
	if err == nil {
		time.Sleep(ttl - time.Second)
		_, err = conn.Write(body[5:])
	}
	if err != nil {
		t.Fatalf("the watch's request: %v", err)
	}
	ls := n.ls.Load()
	waitUntil(t, 5*time.Second, "the watch's index at the leader", func() bool {
		ls.mu.Lock()
		defer ls.mu.Unlock()
		return ls.agents["b1"] != nil && ls.agents["b1"].index == idx
	})
	time.Sleep(ttl/2 - 2*time.Second)
	if _, err = n.Import(t.Context(), "b1", longUsers(0, 1000)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(ttl * 3 / 4)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("the watch's reply: %v", err)
	}
	var w WatchResponse
	err = json.NewDecoder(res.Body).Decode(&w)
	if err == nil {
		_, err = io.Copy(io.Discard, res.Body)
	}
	_ = res.Body.Close()
	if err != nil || res.StatusCode != http.StatusOK || w.Reset || len(w.Users) != 1000 {
		t.Fatalf("the watch's reply: %s, %d users, reset %v: %v", res.Status, len(w.Users), w.Reset, err)
	}

	last := time.Now()
	for end := pipes[0].from.Add(wt + 8*time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		open := 0
		for _, p := range pipes {
			if rl.times(p.conn.LocalAddr()).closed.IsZero() {
				open++
			}
		}
		if open == 0 {
			break
		}
		if time.Since(last) >= ttl/2 {
			if err := renewOn(conn, br, ttl); err != nil {
				t.Fatalf("a renewal %s after the pipelined requests: %v", time.Since(pipes[0].from).Round(time.Millisecond), err)
			}
			last = time.Now()
		}
	}
	if err := renewOn(conn, br, ttl); err != nil {
		t.Fatalf("the renewal after the pipelined connections ended: %v", err)
	}
	if ct := rl.times(conn.LocalAddr()); !ct.writeFailed.IsZero() || !ct.closed.IsZero() {
		t.Errorf("the watch's connection: the proxy's write failed at %v and it closed the connection at %v", ct.writeFailed, ct.closed)
	}
	for _, p := range pipes {
		ct := rl.times(p.conn.LocalAddr())
		if ct.writeFailed.IsZero() {
			t.Errorf("%s: the proxy was still writing %s after the requests went out", p.what, time.Since(p.from).Round(time.Millisecond))
			continue
		}
		if d := ct.writeFailed.Sub(p.from); d < wt || d > wt+time.Second {
			t.Errorf("%s: the proxy's write failed %s after the requests went out, want the WriteTimeout %s", p.what, d.Round(time.Millisecond), wt)
		}
		if ct.closed.IsZero() || ct.closed.Sub(ct.writeFailed) > 6*time.Second {
			t.Errorf("%s: the proxy's write failed at %s and it closed the connection at %s, want within crypto/tls's 5 s for its close alert",
				p.what, ct.writeFailed.Format(time.StampMilli), ct.closed.Format(time.StampMilli))
		}
	}
}
