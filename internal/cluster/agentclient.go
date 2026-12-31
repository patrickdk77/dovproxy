package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"dovproxy/internal/config"
)

// AgentClient is a fence agent's link to the proxies' cluster RPC. It connects out
// only, over the cluster's mutual TLS, and finds the leader among the peers the
// cluster block names.
type AgentClient struct {
	cfg      config.Cluster
	resolver Resolver
	log      *slog.Logger
	http     *http.Client
	tls      *tlsState

	mu     sync.Mutex
	leader string
	peers  int
}

// connectLimit is the context key of the time one attempt may take to connect and
// finish the TLS handshake.
type connectLimit struct{}

const connectMax = 5 * time.Second

// NewAgentClient builds the client; t must not be nil.
func NewAgentClient(cl config.Cluster, t *TLS, r Resolver, log *slog.Logger) *AgentClient {
	if r == nil {
		r = net.DefaultResolver
	}
	st := &tlsState{}
	st.cur.Store(t)
	c := &AgentClient{cfg: cl, resolver: r, log: log, tls: st, peers: 1}
	c.http = &http.Client{Transport: newSwapTransport(&http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			limit := connectMax
			if d, ok := ctx.Value(connectLimit{}).(time.Duration); ok && d < limit {
				limit = d
			}
			ctx, cancel := context.WithTimeout(ctx, limit)
			defer cancel()
			return (&tls.Dialer{Config: st.client()}).DialContext(ctx, network, addr)
		},
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     rpcClientIdle(cl.Lease.TTL),
	})}
	return c
}

// SetTLS swaps in reloaded TLS material for the requests made from now on.
func (c *AgentClient) SetTLS(t *TLS) {
	c.tls.cur.Store(t)
	c.http.Transport.(*swapTransport).swap()
}

// rpcAddrs lists every peer's RPC address: the host of its Raft address with the port
// of cluster.rpc.listen.
func (c *AgentClient) rpcAddrs(ctx context.Context) ([]string, error) {
	dctx, cancel := context.WithTimeout(ctx, discoverEvery)
	defer cancel()
	peers, err := discover(dctx, &c.cfg, c.resolver)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range peers {
		host, _, err := net.SplitHostPort(p.Address)
		if err != nil {
			continue
		}
		out = append(out, net.JoinHostPort(host, c.cfg.RPCPort()))
	}
	if len(out) == 0 {
		return nil, errNoLeader
	}
	c.mu.Lock()
	c.peers = len(out)
	c.mu.Unlock()
	return out, nil
}

// limited gives one of left remaining attempts its share of ctx's time to connect, and
// with whole, to finish the request as well.
func limited(ctx context.Context, left int, whole bool) (context.Context, context.CancelFunc) {
	dl, ok := ctx.Deadline()
	if !ok || left < 1 {
		return ctx, func() {}
	}
	share := time.Until(dl) / time.Duration(left)
	ctx = context.WithValue(ctx, connectLimit{}, share)
	if !whole {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, share)
}

// call posts req to the leader. It tries the leader it found last, then every other
// peer in turn, and remembers the one that answered. A leader that fails to answer is
// forgotten. The leader found last gets half the time left to connect, and each other
// peer a share of the rest, so a peer whose address drops packets leaves time for the
// others.
func (c *AgentClient) call(ctx context.Context, path string, req, resp any) error {
	return c.send(ctx, path, req, resp, false)
}

// send is call; with whole, the share bounds each attempt's whole request, so a
// request on a kept-alive connection to a leader that died leaves time for the others.
func (c *AgentClient) send(ctx context.Context, path string, req, resp any, whole bool) error {
	c.mu.Lock()
	last, peers := c.leader, c.peers
	c.mu.Unlock()
	if last != "" {
		actx, cancel := limited(ctx, min(peers, 2), whole)
		err := c.post(actx, last, path, req, resp)
		cancel()
		if err == nil || !retryElsewhere(err) {
			return err
		}
		c.mu.Lock()
		if c.leader == last {
			c.leader = ""
		}
		c.mu.Unlock()
	}
	addrs, err := c.rpcAddrs(ctx)
	if err != nil {
		return err
	}
	addrs = slices.DeleteFunc(addrs, func(a string) bool { return a == last })
	var errs []error
	for i, a := range addrs {
		actx, cancel := limited(ctx, len(addrs)-i, whole)
		err := c.post(actx, a, path, req, resp)
		cancel()
		if err == nil {
			c.mu.Lock()
			c.leader = a
			c.mu.Unlock()
			return nil
		}
		if !retryElsewhere(err) {
			return err
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return fmt.Errorf("%w: %w", errNoLeader, errors.Join(errs...))
}

func retryElsewhere(err error) bool {
	var ne net.Error
	return errors.Is(err, errNotLeader) || errors.As(err, &ne) || errors.Is(err, io.EOF) || errors.Is(err, errUnreachable)
}

var errUnreachable = errors.New("peer unreachable")

// bodyOf is a request body built anew for each attempt.
type bodyOf func() any

func (c *AgentClient) post(ctx context.Context, addr, path string, req, resp any) error {
	if f, ok := req.(bodyOf); ok {
		req = f()
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	hreq.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(hreq)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", errUnreachable, addr, err)
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxRPCBody))
	if err != nil {
		return fmt.Errorf("%w: %s: %w", errUnreachable, addr, err)
	}
	if res.StatusCode != http.StatusOK {
		var e rpcErr
		if json.Unmarshal(data, &e) != nil || e.Error == "" {
			return fmt.Errorf("%w: %s: %s", errUnreachable, addr, res.Status)
		}
		if e.Code == codeNotLeader {
			return fmt.Errorf("%w: %s", errNotLeader, e.Error)
		}
		return fmt.Errorf("%s: %s", addr, e.Error)
	}
	return json.Unmarshal(data, resp)
}

// Renew renews the agent's lease and returns the leader's commit index, which the
// agent's copy must reach before the renewal counts, the leader's lease TTL, and
// whether the leader's table holds the lease as expired. It builds the report with
// rep for each peer it tries, so the report is current when it is sent.
func (c *AgentClient) Renew(ctx context.Context, rep func() AgentReport) (uint64, time.Duration, bool, error) {
	var resp leaseResp
	if err := c.send(ctx, "/v1/agent/lease", bodyOf(func() any { return rep() }), &resp, true); err != nil {
		return 0, 0, false, err
	}
	return resp.CommitIndex, time.Duration(resp.TTLMillis) * time.Millisecond, resp.Expired, nil
}

// Watch waits on the leader for changes to the agent's backend after req.Index.
func (c *AgentClient) Watch(ctx context.Context, req WatchRequest) (WatchResponse, error) {
	var resp WatchResponse
	err := c.call(ctx, "/v1/agent/watch", req, &resp)
	return resp, err
}

// Close drops the idle connections.
func (c *AgentClient) Close() { c.http.CloseIdleConnections() }

// Lease is a fence agent's backend lease, renewed every TTL/5 with the rules a proxy's
// routing lease has. It runs for the smaller of the agent's TTL and the leader's.
type Lease struct {
	k    *keeper
	wake chan struct{}
}

// NewLease builds a lease that renews with renew and counts a renewal once applied
// returns for the index it gave. renew also gives the leader's TTL. failed, when set,
// gets each failed renewal's reason.
func NewLease(ttl func() time.Duration, renew func(context.Context) (uint64, time.Duration, error), applied func(context.Context, uint64) error, failed func(string)) *Lease {
	if failed == nil {
		failed = func(string) {}
	}
	wake := make(chan struct{}, 1)
	k := &keeper{ttl: ttl, renew: renew, applied: applied, failed: failed, now: time.Now, wake: wake,
		late: func(idx uint64) string {
			return fmt.Sprintf("the fence agent's copy did not reach the leader's commit index %d within the lease TTL", idx)
		}}
	k.lease.fail("not renewed yet")
	return &Lease{k: k, wake: wake}
}

// RenewNow starts the next renewal at once, or as soon as the one in flight ends.
func (l *Lease) RenewNow() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// Run renews the lease until ctx ends.
func (l *Lease) Run(ctx context.Context) { l.k.run(ctx) }

// Valid reports whether the lease is valid at now, until when, and why not.
func (l *Lease) Valid(now time.Time) (bool, time.Time, string) { return l.k.lease.valid(now) }
