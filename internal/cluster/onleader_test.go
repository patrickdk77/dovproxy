package cluster

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/config"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// dropProxy stands in front of the leader's RPC listener. It forwards every request to
// the leader, and for a path in drop it closes the connection instead of passing the
// answer on: drop[path] answers, or every answer when it is negative. For a path in
// held it keeps the answer until the asking proxy closes the connection. While dead is
// set, a proxy's dials to the leader's RPC listener go to that address instead.
type dropProxy struct {
	to    string
	addr  string
	srv   *http.Server
	dead  atomic.Pointer[string]
	dials atomic.Int32
	mu    sync.Mutex
	drop  map[string]int
	held  map[string]bool
	seen  map[string]int
	conns map[string]int
	nth   map[string]int
}

var errDropped = errors.New("answer dropped")

func newDropProxy(t *testing.T, c *testCluster, leader int) *dropProxy {
	t.Helper()
	cl := config.Cluster{TLS: config.ClusterTLS{CAFile: c.pem.ca, CertFile: c.pem.cert, KeyFile: c.pem.key}}
	tl, err := LoadTLS(&cl)
	if err != nil {
		t.Fatal(err)
	}
	st := &tlsState{}
	st.cur.Store(tl)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &dropProxy{to: net.JoinHostPort(peerHost(leader), strconv.Itoa(c.port[1])), addr: ln.Addr().String(), drop: map[string]int{},
		held: map[string]bool{}, seen: map[string]int{}, conns: map[string]int{}, nth: map[string]int{}}
	target := &url.URL{Scheme: "https", Host: p.to}
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			p.mu.Lock()
			p.conns[r.In.RemoteAddr]++
			p.nth[r.In.URL.Path] = p.conns[r.In.RemoteAddr]
			p.mu.Unlock()
			r.SetURL(target)
		},
		Transport:      &http.Transport{TLSClientConfig: st.client()},
		ModifyResponse: p.modify,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			if !errors.Is(err, errDropped) {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = conn.Close()
			}
		},
	}
	p.srv = &http.Server{Handler: rp, ReadHeaderTimeout: 10 * time.Second}
	p.srv.SetKeepAlivesEnabled(false)
	serveTest(t, p.srv, tls.NewListener(ln, st.server()))
	t.Cleanup(func() { _ = p.srv.Close() })
	return p
}

// mapAddr sends a proxy's dials to the leader's RPC listener to p, or to dead.
func (p *dropProxy) mapAddr(a string) string {
	if a != p.to {
		return a
	}
	if d := p.dead.Load(); d != nil {
		p.dials.Add(1)
		return *d
	}
	return p.addr
}

func (p *dropProxy) modify(res *http.Response) error {
	path := res.Request.URL.Path
	p.mu.Lock()
	p.seen[path]++
	left, held := p.drop[path], p.held[path]
	if left > 0 {
		p.drop[path]--
	}
	p.mu.Unlock()
	if held {
		<-res.Request.Context().Done()
		return errDropped
	}
	if left != 0 {
		return errDropped
	}
	return nil
}

func (p *dropProxy) hold(path string) {
	p.mu.Lock()
	p.held[path] = true
	p.mu.Unlock()
}

// reused reports whether the last request for path came on a connection that carried
// an earlier request.
func (p *dropProxy) reused(path string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.nth[path] > 1
}

func (p *dropProxy) set(path string, answers int) {
	p.mu.Lock()
	p.drop[path] = answers
	p.mu.Unlock()
}

func (p *dropProxy) count(path string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seen[path]
}

const lostAnswer = "the leader's answer was lost, and the write may have happened"

// A write whose answer the leader sent but the asking proxy never got is not sent
// again: it reached the leader once, it took effect, and the caller gets an error that
// says it may have happened.
func TestLostAnswersAreNotRetried(t *testing.T) {
	c := newTestCluster(t, 3)
	var px *dropProxy
	c.startUnderP1([]time.Duration{2 * time.Second, 2 * time.Second, 2 * time.Second}, func(i int, o *Options) {
		if i == 1 {
			px = newDropProxy(t, c, 0)
			o.mapAddr = px.mapAddr
		}
	})
	c.waitLeases(0, 1, 2)
	l, f := c.nodes[0], c.nodes[1]
	ctx := t.Context()
	px.set("/v1/set", 1)
	if _, err := f.Assign(ctx, "frank@example.com", "b2"); err == nil || !strings.Contains(err.Error(), lostAnswer) {
		t.Fatalf("assign with a lost answer: %v", err)
	}
	if a, ok := l.fsm.Get("frank@example.com"); px.count("/v1/set") != 1 || !ok || a.Backend != "b2" {
		t.Fatalf("%d sets reached the leader; its table has %+v %v", px.count("/v1/set"), a, ok)
	}
	px.set("/v1/import", 1)
	if _, err := f.Import(ctx, "b1", []string{"gina@example.com", "hal@example.com"}); err == nil || !strings.Contains(err.Error(), lostAnswer) {
		t.Fatalf("import with a lost answer: %v", err)
	}
	if a, ok := l.fsm.Get("hal@example.com"); px.count("/v1/import") != 1 || !ok || a.Backend != "b1" {
		t.Fatalf("%d imports reached the leader; its table has %+v %v", px.count("/v1/import"), a, ok)
	}
	px.set("/v1/peer/remove", 1)
	if err := f.RemovePeer(ctx, "p3"); err == nil || !strings.Contains(err.Error(), lostAnswer) {
		t.Fatalf("peer remove with a lost answer: %v", err)
	}
	if n := px.count("/v1/peer/remove"); n != 1 || !strings.Contains(c.logs[0].String(), `msg="removed a peer by admin request" component=cluster peer=p3`) {
		t.Fatalf("%d removals reached the leader; leader log:\n%s", n, lastLines(c.logs[0].String(), 20))
	}
}

// A first contact that gives up because the leader's answers never arrive counts as
// no_leader, like one that found no leader.
func TestFirstContactWithLostAnswersCountsNoLeader(t *testing.T) {
	c := newTestCluster(t, 2)
	var px *dropProxy
	c.startUnderP1([]time.Duration{2 * time.Second, 2 * time.Second}, func(i int, o *Options) {
		if i == 1 {
			px = newDropProxy(t, c, 0)
			o.mapAddr = px.mapAddr
		}
	})
	c.waitLeases(0, 1)
	f := c.nodes[1]
	px.set("/v1/assign", -1)
	if _, err := f.Route("ivy@example.com"); err == nil {
		t.Fatal("a first contact whose answers were all lost routed")
	}
	if px.count("/v1/assign") < 2 {
		t.Fatalf("%d first contacts reached the leader, want a retry", px.count("/v1/assign"))
	}
	if nl, e := testutil.ToFloat64(f.m.assignRequests.WithLabelValues("no_leader")), testutil.ToFloat64(f.m.assignRequests.WithLabelValues("error")); nl != 1 || e != 0 {
		t.Fatalf("no_leader %v, error %v", nl, e)
	}
}

// A first contact whose first answer was lost after the leader assigned the user
// counts the retry's existing, which the metric's help describes.
func TestFirstContactRetryAfterALostAnswerCountsExisting(t *testing.T) {
	c := newTestCluster(t, 2)
	var px *dropProxy
	c.startUnderP1([]time.Duration{2 * time.Second, 2 * time.Second}, func(i int, o *Options) {
		if i == 1 {
			px = newDropProxy(t, c, 0)
			o.mapAddr = px.mapAddr
		}
	})
	c.waitLeases(0, 1)
	f := c.nodes[1]
	px.set("/v1/assign", 1)
	if _, err := f.Route("jill@example.com"); err != nil {
		t.Fatal(err)
	}
	if px.count("/v1/assign") != 2 {
		t.Fatalf("%d first contacts reached the leader, want 2", px.count("/v1/assign"))
	}
	if a, e := testutil.ToFloat64(f.m.assignRequests.WithLabelValues("assigned")), testutil.ToFloat64(f.m.assignRequests.WithLabelValues("existing")); a != 0 || e != 1 {
		t.Fatalf("assigned %v, existing %v", a, e)
	}
	mfs, err := c.reg[1].Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == "dovproxy_assignment_requests_total" && !strings.Contains(mf.GetHelp(), "existing (the user had an assignment when the leader took the request)") {
			t.Fatalf("help %q", mf.GetHelp())
		}
	}
}

// closingListener accepts connections and closes each at once, so a TLS handshake
// with it fails.
func closingListener(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return ln.Addr().String()
}

// A write that cannot reach the leader, because the dial or the TLS handshake fails, never
// left this proxy. It is tried again while the leader cannot be reached, and once it can,
// the write reaches it once.
func TestWritesThatNeverLeftAreRetried(t *testing.T) {
	c := newTestCluster(t, 3)
	var px *dropProxy
	c.startUnderP1([]time.Duration{2 * time.Second, 2 * time.Second, 2 * time.Second}, func(i int, o *Options) {
		if i == 1 {
			px = newDropProxy(t, c, 0)
			o.mapAddr = px.mapAddr
		}
	})
	c.waitLeases(0, 1, 2)
	l, f := c.nodes[0], c.nodes[1]
	refused := net.JoinHostPort("127.0.0.1", strconv.Itoa(testPorts(t, 1)[0]))
	ctx := t.Context()
	writes := []struct {
		path  string
		write func() error
		done  func() bool
	}{
		{"/v1/set", func() error { _, err := f.Assign(ctx, "kim@example.com", "b2"); return err }, func() bool {
			a, ok := l.fsm.Get("kim@example.com")
			return ok && a.Backend == "b2"
		}},
		{"/v1/import", func() error { _, err := f.Import(ctx, "b1", []string{"lee@example.com"}); return err }, func() bool {
			a, ok := l.fsm.Get("lee@example.com")
			return ok && a.Backend == "b1"
		}},
		{"/v1/peer/remove", func() error { return f.RemovePeer(ctx, "p3") }, func() bool {
			return strings.Contains(c.logs[0].String(), `msg="removed a peer by admin request" component=cluster peer=p3`)
		}},
	}
	for _, mode := range []struct{ name, addr string }{{"no listener", refused}, {"handshake fails", closingListener(t)}} {
		for _, w := range writes[:2] {
			sent := px.count(w.path)
			px.dials.Store(0)
			px.dead.Store(&mode.addr)
			f.client.CloseIdleConnections()
			res := make(chan error, 1)
			go func() { res <- w.write() }()
			waitUntil(t, 10*time.Second, "three dials that fail", func() bool {
				select {
				case err := <-res:
					t.Fatalf("%s, %s: the write returned while the leader could not be reached: %v", mode.name, w.path, err)
				default:
				}
				return px.dials.Load() >= 3
			})
			px.dead.Store(nil)
			if err := <-res; err != nil {
				t.Fatalf("%s, %s: %v", mode.name, w.path, err)
			}
			if !w.done() || px.count(w.path) != sent+1 {
				t.Fatalf("%s, %s: done %v, %d requests reached the leader", mode.name, w.path, w.done(), px.count(w.path)-sent)
			}
		}
	}
	w := writes[2]
	px.dials.Store(0)
	px.dead.Store(&refused)
	f.client.CloseIdleConnections()
	res := make(chan error, 1)
	go func() { res <- w.write() }()
	waitUntil(t, 10*time.Second, "three dials that fail", func() bool {
		select {
		case err := <-res:
			t.Fatalf("%s: the write returned while the leader could not be reached: %v", w.path, err)
		default:
		}
		return px.dials.Load() >= 3
	})
	px.dead.Store(nil)
	if err := <-res; err != nil || !w.done() || px.count(w.path) != 1 {
		t.Fatalf("%s: %v, done %v, %d requests reached the leader", w.path, err, w.done(), px.count(w.path))
	}
}

// silentListener accepts connections and never answers on them, so a TLS handshake
// with it runs until its timeout.
func silentListener(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	return ln.Addr().String()
}

// An admin write that cannot reach a leader is tried again for one lease TTL and then
// fails with the no-leader error, whether the leader it knows cannot be reached, never
// finishes the TLS handshake, says it is not the leader, or no leader is known. The
// last wait ends at the limit and a try still connecting ends there, so the write ends
// at the limit. The TTL puts the last try about 100 ms before the limit, well outside
// connectFloor, so a last wait of the whole 200 ms would end about 100 ms late.
func TestAdminWritesGiveUpAfterOneTTL(t *testing.T) {
	const ttl = 2100 * time.Millisecond
	c := newTestCluster(t, 3)
	var px *dropProxy
	c.startUnderP1([]time.Duration{ttl, ttl, ttl}, func(i int, o *Options) {
		if i == 1 {
			px = newDropProxy(t, c, 0)
			o.mapAddr = px.mapAddr
		}
	})
	c.waitLeases(0, 1, 2)
	l, f := c.nodes[0], c.nodes[1]
	follower := net.JoinHostPort(peerHost(2), strconv.Itoa(c.port[1]))
	timed := func(what, want string, write func(context.Context) error) error {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 3*ttl)
		defer cancel()
		start := time.Now()
		err := write(ctx)
		d := time.Since(start)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), lostAnswer) {
			t.Fatalf("%s: %v, want an error with %q", what, err, want)
		}
		if d < ttl || d > ttl+50*time.Millisecond {
			t.Fatalf("%s returned after %s, want one TTL, %s", what, d, ttl)
		}
		return err
	}
	modes := []struct{ name, addr, want string }{
		{"a leader that cannot be reached", net.JoinHostPort("127.0.0.1", strconv.Itoa(testPorts(t, 1)[0])), "connection refused"},
		{"a leader that never finishes the TLS handshake", silentListener(t), errConnectLimit.Error()},
		{"a leader that says it is not the leader", follower, "no leader is known: leader " + px.to + ": this proxy is not the leader"},
	}
	for _, m := range modes {
		px.dead.Store(&m.addr)
		f.client.CloseIdleConnections()
		errs := []error{
			timed("assign to "+m.name, m.want, func(ctx context.Context) error {
				_, err := f.Assign(ctx, "mia@example.com", "b2")
				return err
			}),
			timed("import to "+m.name, m.want, func(ctx context.Context) error {
				_, err := f.Import(ctx, "b1", []string{"ned@example.com"})
				return err
			}),
			timed("peer remove to "+m.name, m.want, func(ctx context.Context) error { return f.RemovePeer(ctx, "p3") }),
		}
		for _, err := range errs {
			if n := strings.Count(err.Error(), errNotLeader.Error()); m.addr == follower && n != 1 {
				t.Fatalf("the not-leader text appears %d times: %v", n, err)
			}
		}
	}
	if _, ok := l.fsm.Get("mia@example.com"); ok || px.count("/v1/set") != 0 || px.count("/v1/import") != 0 || px.count("/v1/peer/remove") != 0 {
		t.Fatalf("a write reached the leader: mia assigned %v, %d sets, %d imports, %d removals", ok, px.count("/v1/set"), px.count("/v1/import"), px.count("/v1/peer/remove"))
	}
	px.dead.Store(nil)
	c.stop(0)
	c.stop(2)
	waitUntil(t, 10*time.Second, "p2 to know no leader", func() bool {
		_, id := f.raft().LeaderWithID()
		return id == ""
	})
	_ = timed("assign with no leader", "no leader is known", func(ctx context.Context) error {
		_, err := f.Assign(ctx, "oli@example.com", "b2")
		return err
	})
}

// A leader that stops leading before it learns whether a write's entry committed gives
// the lost answer, on its own admin API and to a proxy that sent it the write: the entry
// may already sit on a quorum. Its followers cannot write their logs, so the entry stays
// in flight until enough of them stop for the leader to step down. An assign and a peer
// remove, whose configuration entry raft dispatches as it does a command, both do.
func TestAWriteWhoseLeaderStepsDownIsALostAnswer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		peers   int
		through int
		remove  bool
	}{
		{"an assign on the leader", 3, 0, false},
		{"a peer remove on the leader", 3, 0, true},
		{"an assign through a follower", 5, 1, false},
		{"a peer remove through a follower", 5, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestCluster(t, tc.peers)
			gates := make([]*gatedLogs, tc.peers)
			ttls := make([]time.Duration, tc.peers)
			for i := range ttls {
				ttls[i], gates[i] = 2*time.Second, &gatedLogs{}
			}
			c.startUnderP1(ttls, func(i int, o *Options) {
				if i > 0 {
					gates[i].gate(o)
				}
			})
			all := make([]int, tc.peers)
			for i := range all {
				all[i] = i
			}
			c.waitLeases(all...)
			l, f := c.nodes[0], c.nodes[tc.through]
			for _, g := range gates[1:] {
				g.fail.Store(true)
			}
			last := l.raft().LastIndex()
			res := make(chan error, 1)
			go func() {
				if tc.remove {
					res <- f.RemovePeer(t.Context(), fmt.Sprintf("p%d", tc.peers))
					return
				}
				_, err := f.Assign(t.Context(), "pat@example.com", "b2")
				res <- err
			}()
			waitUntil(t, 10*time.Second, "the entry in p1's log", func() bool { return l.raft().LastIndex() > last })
			for i := max(tc.through+1, 1); i < tc.peers; i++ {
				c.stop(i)
			}
			select {
			case err := <-res:
				if err == nil || !strings.Contains(err.Error(), lostAnswer) {
					t.Fatalf("%s: %v, want the lost answer", tc.name, err)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("%s did not return", tc.name)
			}
		})
	}
}

// An admin write whose wait before its next try ends with less than connectFloor left
// before the one-TTL limit starts no try then. It ends at the limit with the last real
// error. A late wait timer would otherwise start a try whose connect deadline has
// passed or is about to.
func TestALateRetryWaitStartsNoTryNearTheLimit(t *testing.T) {
	const ttl = 2 * time.Second
	c := newTestCluster(t, 3)
	var px, follower *dropProxy
	var late atomic.Pointer[time.Time]
	c.startUnderP1([]time.Duration{ttl, ttl, ttl}, func(i int, o *Options) {
		if i == 1 {
			px = newDropProxy(t, c, 0)
			o.mapAddr = px.mapAddr
			o.after = func(d time.Duration) <-chan time.Time {
				if u := late.Load(); u != nil {
					return time.After(time.Until(*u))
				}
				return time.After(d)
			}
		}
	})
	c.waitLeases(0, 1, 2)
	f := c.nodes[1]
	follower = newDropProxy(t, c, 2)
	px.dead.Store(&follower.addr)
	f.client.CloseIdleConnections()
	start := time.Now()
	until := start.Add(ttl - connectFloor/2)
	late.Store(&until)
	_, err := f.Assign(t.Context(), "quinn@example.com", "b2")
	d := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "no leader is known: leader "+px.to+": this proxy is not the leader") {
		t.Fatalf("assign: %v, want the no-leader error with the not-leader answer", err)
	}
	if n := follower.count("/v1/set"); n != 1 {
		t.Fatalf("%d tries reached the leader's address, want 1: the wait ended %s before the limit", n, connectFloor/2)
	}
	if d < ttl || d > ttl+50*time.Millisecond {
		t.Fatalf("the assign returned after %s, want one TTL, %s", d, ttl)
	}
}

// An admin write that went out to the leader gives up two lease TTLs after it started
// when no answer comes, with the lost answer, whether it went out on a new connection
// or on an idle one it reused. The leader took the write. A write with a limit of its
// own gives up at that limit and names it.
func TestAWriteThatWentOutGivesUpAfterTwoTTLs(t *testing.T) {
	const ttl = 2 * time.Second
	c := newTestCluster(t, 3)
	var px *dropProxy
	c.startUnderP1([]time.Duration{ttl, ttl, ttl}, func(i int, o *Options) {
		if i == 1 {
			px = newDropProxy(t, c, 0)
			o.mapAddr = px.mapAddr
		}
	})
	c.waitLeases(0, 1, 2)
	l, f := c.nodes[0], c.nodes[1]
	px.hold("/v1/set")
	for _, tc := range []struct {
		name, user string
		reuse      bool
	}{{"a new connection", "rae@example.com", false}, {"an idle connection", "sam@example.com", true}} {
		px.srv.SetKeepAlivesEnabled(tc.reuse)
		f.client.CloseIdleConnections()
		if tc.reuse {
			n := px.count("/v1/lease")
			waitUntil(t, 10*time.Second, "two lease renewals", func() bool { return px.count("/v1/lease") >= n+2 })
			time.Sleep(50 * time.Millisecond)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 4*ttl)
		start := time.Now()
		_, err := f.Assign(ctx, tc.user, "b2")
		d := time.Since(start)
		cancel()
		if err == nil || !strings.Contains(err.Error(), lostAnswer) || !strings.Contains(err.Error(), errAnswerLimit.Error()) {
			t.Fatalf("%s: %v, want the lost answer after two TTLs", tc.name, err)
		}
		if d < 2*ttl || d > 2*ttl+100*time.Millisecond {
			t.Fatalf("%s: the assign returned after %s, want two TTLs, %s", tc.name, d, 2*ttl)
		}
		if a, ok := l.fsm.Get(tc.user); !ok || a.Backend != "b2" {
			t.Fatalf("%s: the leader's table has %+v %v, want the write", tc.name, a, ok)
		}
		if r := px.reused("/v1/set"); r != tc.reuse {
			t.Fatalf("%s: the write reused a connection: %v", tc.name, r)
		}
	}
	var resp assignResp
	start := time.Now()
	err := f.onLeader(t.Context(), "/v1/set", assignReq{User: "tia@example.com", Backend: "b2"}, &resp, false, 3*ttl, func() error { return errNotLeader })
	if d := time.Since(start); err == nil || !strings.Contains(err.Error(), lostAnswer) || !strings.Contains(err.Error(), errOwnAnswerLimit.Error()) || d < 3*ttl {
		t.Fatalf("a write with its own limit: %v after %s, want the lost answer at that limit", err, d.Round(time.Millisecond))
	}
}

// A lease renewal that the leader refuses because its leadership check failed says
// once that the leader asked is not the leader.
func TestARenewalRefusedByTheLeadershipCheckSaysNotLeaderOnce(t *testing.T) {
	c := newTestCluster(t, 5)
	c.startUnderP1([]time.Duration{2 * time.Second, 2 * time.Second, 2 * time.Second, 2 * time.Second, 2 * time.Second}, nil)
	c.waitLeases(0, 1, 2, 3, 4)
	f := c.nodes[1]
	found := make(chan error, 1)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, _, err := f.renew(ctx)
			cancel()
			if err != nil && strings.Contains(err.Error(), "leadership check failed") {
				found <- err
				return
			}
		}
	}()
	for i := 2; i < 5; i++ {
		c.stop(i)
	}
	select {
	case err := <-found:
		if n := strings.Count(err.Error(), errNotLeader.Error()); n != 1 || !strings.HasPrefix(err.Error(), "leader ") {
			t.Fatalf("the not-leader text appears %d times: %v", n, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no renewal was refused by the leadership check")
	}
}
