package cluster

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dovproxy/internal/bans"
	"dovproxy/internal/config"
	"dovproxy/internal/route"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/client-go/kubernetes"
)

const (
	reconcileEvery = 10 * time.Second
	discoverEvery  = 2 * time.Second
	applyTimeout   = 5 * time.Second
	changeTimeout  = 10 * time.Second
	importBatch    = 1000
	handshakeLimit = 10 * time.Second
	// maxCommand is the most bytes a command's JSON encoding may take.
	maxCommand = 1 << 20
)

var (
	// ErrNoLease is a route refused because this proxy holds no valid lease.
	ErrNoLease    = errors.New("no valid cluster lease")
	errNoBackend  = errors.New("no configured backend is reachable")
	errNotLeader  = errors.New("this proxy is not the leader")
	errNotStarted = errors.New("raft is not running yet")
	errNoAnswer   = errors.New("no answer")
)

// Options are what New needs. Config is the cluster block, Backends the static backend
// list, TLS the material LoadTLS read.
type Options struct {
	Config    config.Cluster
	Backends  []config.StaticBackend
	TLS       *TLS
	Reachable func(id string) bool
	Log       *slog.Logger
	Registry  prometheus.Registerer
	Resolver  Resolver
	OnChange  func([]Change)
	OnReset   func()
	// OnFlush and OnKick get the table's flush signals for parked connections.
	OnFlush func(backend, reason string)
	OnKick  func(user string)
	// OnDead gets each backend whose row this proxy's table shows turn dead.
	OnDead func(backend string)
	// DNS, Probe, Moves and Failover are the backend.dns, backend.probe, moves and
	// failover blocks.
	DNS      config.BackendDNSList
	Probe    config.Probe
	Moves    config.Moves
	Failover config.Failover
	// Admin kicks users and counts their processes on the backends.
	Admin BackendAdmin
	// InFlight counts the user's LMTP transactions and logins in progress on this
	// proxy; nil counts none.
	InFlight func(user string) int
	// DoveadmInFlight counts the doveadm commands this proxy is proxying for the user;
	// nil counts none.
	DoveadmInFlight func(user string) int
	// Confirmer overrides the one failover.confirm names.
	Confirmer Confirmer
	// Syncer copies a user's mail for a move between pools.
	Syncer Syncer
	// Valkey is the client of the valkey block, which cluster.raft.store valkey uses.
	Valkey *Valkey

	tune    func(*raft.Config)
	manual  bool
	raftLn  net.Listener
	rpcLn   net.Listener
	mapAddr func(string) string
	logs    func(raft.LogStore) raft.LogStore
	hsLimit time.Duration
	after   func(time.Duration) <-chan time.Time

	kubeClient kubernetes.Interface

	// beforeApply sees each command this proxy is about to commit.
	beforeApply func(command)
}

// Node is one proxy's member of the cluster.
type Node struct {
	o      Options
	log    *slog.Logger
	hlog   hclog.Logger
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	cfg atomic.Pointer[config.Cluster]
	fsm *FSM
	tls *tlsState

	store   raft.StableStore
	logs    raft.LogStore
	snaps   raft.SnapshotStore
	closeSt func() error
	vk      *valkeyStore
	askOne  chan struct{}
	raftLn  net.Listener
	rpcLn   net.Listener
	rpcWrap *writeBoundListener
	rpcSrv  *http.Server
	client  *http.Client
	r       atomic.Pointer[raft.Raft]
	trans   raft.Transport
	waiting atomic.Pointer[string]
	known   atomic.Pointer[[]Peer]

	keeper *keeper
	kick   chan struct{}

	readyTerm atomic.Uint64

	lmu    sync.Mutex
	leases map[string]leaseRecord

	set  atomic.Pointer[Settings]
	ls   atomic.Pointer[leaderState]
	pmu  sync.Mutex
	pset majoritySet
	conf Confirmer
	kmu  sync.Mutex
	kube *kubeConfirmer

	dmu       sync.Mutex
	dupWarned string
	wantBusy  sync.Map
	refused   refusalLog

	dovecotRefused refusalLog

	banStarted atomic.Pointer[func(bans.Ban)]

	m *nodeMetrics
}

type leaseRecord struct {
	renewed time.Time
	index   uint64
	ttl     time.Duration
	// until is the latest end of a lease this leader granted the proxy. A lease never
	// shrinks, so a renewal with a lower TTL leaves it.
	until time.Time
}

// New opens the Raft stores cluster.raft.store names and binds the Raft and RPC
// listeners. Start starts Raft.
func New(o Options) (*Node, error) {
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.Reachable == nil {
		o.Reachable = func(string) bool { return true }
	}
	n := &Node{o: o, log: o.Log.With("component", "cluster"), fsm: NewFSM(), kick: make(chan struct{}, 1), leases: map[string]leaseRecord{},
		askOne: make(chan struct{}, 1)}
	n.hlog = raftLogger(o.Log)
	n.ctx, n.cancel = context.WithCancel(context.Background())
	cl := o.Config
	n.cfg.Store(&cl)
	n.fsm.OnChange, n.fsm.OnReset, n.fsm.OnFlush, n.fsm.OnKick = o.OnChange, o.OnReset, o.OnFlush, o.OnKick
	n.fsm.OnBanStart = n.banStart
	n.set.Store(settingsOf(o.Backends, o.DNS, o.Probe, o.Moves, o.Failover))
	n.conf = o.Confirmer
	n.keeper = &keeper{ttl: n.ttl, renew: n.renew, applied: n.fsm.WaitApplied, now: time.Now}
	n.keeper.lease.fail("raft is not running yet")
	n.m = newNodeMetrics(n)
	n.keeper.failed = n.m.renewFailed
	w := stateStarting
	n.waiting.Store(&w)

	st, err := openStores(cl, o.Valkey, n.hlog, n.log, n.ctx.Done())
	if err != nil {
		return nil, err
	}
	n.store, n.logs, n.snaps, n.closeSt, n.vk = st.stable, st.logs, st.snaps, st.close, st.valkey
	if o.logs != nil {
		n.logs = o.logs(st.logs)
	}
	n.logs = markLogWrites{n.logs}
	if o.TLS != nil {
		n.tls = &tlsState{}
		n.tls.cur.Store(o.TLS)
		n.raftLn, n.rpcLn = o.raftLn, o.rpcLn
		var lc net.ListenConfig
		if n.raftLn == nil {
			if n.raftLn, err = lc.Listen(n.ctx, "tcp", cl.Raft.Listen); err != nil {
				_ = st.close()
				return nil, fmt.Errorf("cluster.raft.listen: %w", err)
			}
		}
		if n.rpcLn == nil {
			if n.rpcLn, err = lc.Listen(n.ctx, "tcp", cl.RPC.Listen); err != nil {
				_ = n.raftLn.Close()
				_ = st.close()
				return nil, fmt.Errorf("cluster.rpc.listen: %w", err)
			}
		}
		d := &net.Dialer{Timeout: 5 * time.Second}
		n.client = &http.Client{Transport: newSwapTransport(&http.Transport{
			TLSClientConfig: n.tls.client(),
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return d.DialContext(ctx, network, n.addr(addr))
			},
			TLSHandshakeTimeout: 5 * time.Second,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     rpcClientIdle(cl.Lease.TTL),
		})}
		n.rpcSrv = &http.Server{Handler: n.readDeadline(n.rpcAuth(n.rpcHandler())), ReadHeaderTimeout: 5 * time.Second,
			WriteTimeout: rpcServerIdle(cl.Lease.TTL), IdleTimeout: rpcServerIdle(cl.Lease.TTL),
			ErrorLog: slog.NewLogLogger(n.log.Handler(), slog.LevelDebug)}
		srv := n.rpcSrv
		n.rpcWrap = &writeBoundListener{Listener: n.rpcLn, bound: func() time.Duration {
			b := max(rpcServerIdle(n.ttl()), srv.IdleTimeout)
			return b + min(srv.ReadHeaderTimeout+time.Second, math.MaxInt64-b)
		}}
		rln := tls.NewListener(n.rpcWrap, n.tls.rpcServer())
		go func() {
			if serr := srv.Serve(rln); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
				n.log.Error("rpc listener failed", "err", serr)
			}
		}()
	}
	if o.Registry != nil {
		if err := o.Registry.Register(n.m); err != nil {
			n.Close()
			return nil, err
		}
	}
	return n, nil
}

// Start starts Raft in the background once this proxy's own peer entry is known.
func (n *Node) Start() {
	n.wg.Add(2)
	go n.run()
	go func() {
		defer n.wg.Done()
		n.acker()
	}()
}

// Settings are the parts of dovproxy.yaml outside the cluster block that the cluster
// uses.
type Settings struct {
	Backends []config.StaticBackend
	DNS      config.BackendDNSList
	Probe    config.Probe
	Moves    config.Moves
	Failover config.Failover
}

// SettingsOf takes the cluster's settings from a loaded configuration.
func SettingsOf(c *config.Config) Settings {
	return *settingsOf(c.Backend.Static, c.Backend.DNS, c.Backend.Probe, c.Moves, c.Failover)
}

func settingsOf(static []config.StaticBackend, dns config.BackendDNSList, p config.Probe, m config.Moves, f config.Failover) *Settings {
	d := config.Defaults()
	if p.Interval <= 0 {
		p.Interval = d.Backend.Probe.Interval
	}
	if p.FailRounds < 1 {
		p.FailRounds = d.Backend.Probe.FailRounds
	}
	if m.MaxParallel < 1 {
		m.MaxParallel = d.Moves.MaxParallel
	}
	if m.Deadline.Stop <= 0 {
		m.Deadline.Stop = d.Moves.Deadline.Stop
	}
	if m.Deadline.Kick <= 0 {
		m.Deadline.Kick = d.Moves.Deadline.Kick
	}
	if m.Deadline.Activate <= 0 {
		m.Deadline.Activate = d.Moves.Deadline.Activate
	}
	if m.Deadline.Copy <= 0 {
		m.Deadline.Copy = d.Moves.Deadline.Copy
	}
	if m.RetryAfter <= 0 {
		m.RetryAfter = d.Moves.RetryAfter
	}
	if f.Confirm == "" {
		f.Confirm = config.ConfirmManual
	}
	return &Settings{Backends: static, DNS: dns, Probe: p, Moves: m, Failover: f}
}

func (n *Node) settings() *Settings { return n.set.Load() }

// SetBackends replaces the static backend list the leader brings the table in line
// with.
func (n *Node) SetBackends(list []config.StaticBackend) {
	st := *n.settings()
	st.Backends = list
	n.set.Store(&st)
	select {
	case n.kick <- struct{}{}:
	default:
	}
}

// Reload applies a reloaded cluster block, backend list and TLS material. Settings that
// need a restart keep their running values, and so does the peer list when the change
// between DNS and a list, or a proxy that runs without TLS, needs a restart to reach
// the new peers. A leader reconciles membership at once. New TLS material moves the
// RPC client to a new transport, so every later RPC presents the new certificate.
func (n *Node) Reload(cl config.Cluster, st Settings, t *TLS) {
	backends := st.Backends
	old := n.cfg.Load()
	if cl.Raft.DNS != old.Raft.DNS || n.tls == nil {
		cl.Raft.Peers = old.Raft.Peers
	}
	cl.ID, cl.Raft.Listen, cl.Raft.Store, cl.Raft.DataDir, cl.Raft.Valkey = old.ID, old.Raft.Listen, old.Raft.Store, old.Raft.DataDir, old.Raft.Valkey
	cl.Raft.DNS, cl.RPC.Listen = old.Raft.DNS, old.RPC.Listen
	n.cfg.Store(&cl)
	n.set.Store(settingsOf(backends, st.DNS, st.Probe, st.Moves, st.Failover))
	if n.tls != nil && t != nil && !n.tls.cur.Swap(t).Same(t) {
		n.client.Transport.(*swapTransport).swap()
	}
	select {
	case n.kick <- struct{}{}:
	default:
	}
}

func (n *Node) ttl() time.Duration { return n.cfg.Load().Lease.TTL }

// grantTTL is the TTL this leader grants leases with: its own, but at most the largest
// TTL a term entry in the table carries.
func (n *Node) grantTTL() time.Duration { return min(n.ttl(), n.fsm.MaxLeaseTTL()) }

func (n *Node) handshakeWait() time.Duration {
	if n.o.hsLimit > 0 {
		return n.o.hsLimit
	}
	return handshakeLimit
}

func (n *Node) addr(a string) string {
	if n.o.mapAddr != nil {
		return n.o.mapAddr(a)
	}
	return a
}

func (n *Node) self() string { return n.cfg.Load().ID }

func (n *Node) raft() *raft.Raft { return n.r.Load() }

func (n *Node) sleep(d time.Duration) bool {
	select {
	case <-n.ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func (n *Node) run() {
	defer n.wg.Done()
	var self Peer
	last := ""
	for {
		cl := n.cfg.Load()
		ctx, cancel := context.WithTimeout(n.ctx, discoverEvery)
		known, err := discover(ctx, cl, n.o.Resolver)
		cancel()
		if err == nil {
			n.known.Store(&known)
			p, ok := findPeer(known, cl.ID)
			if ok {
				self = p
				break
			}
			err = errUnknownSelf
		}
		w := "peer discovery: " + err.Error()
		if w != last {
			n.log.Info("waiting to start raft", "reason", w)
			last = w
		}
		n.waiting.Store(&w)
		n.keeper.lease.fail(w)
		if !n.sleep(discoverEvery) {
			return
		}
	}
	if n.tls != nil {
		st := &stream{Listener: tls.NewListener(n.raftLn, n.tls.server()), advertise: self.Address, tls: n.tls, mapAddr: n.addr,
			handshake: n.handshakeWait()}
		n.trans = raft.NewNetworkTransportWithConfig(&raft.NetworkTransportConfig{Stream: st, MaxPool: 3,
			Timeout: 10 * time.Second, Logger: n.hlog.Named("net")})
	} else {
		_, n.trans = raft.NewInmemTransport(raft.ServerAddress(self.Address))
	}
	rc := raft.DefaultConfig()
	rc.LocalID = raft.ServerID(n.self())
	rc.Logger = n.hlog
	rc.ShutdownOnRemove = false
	notify := make(chan bool, 8)
	rc.NotifyCh = notify
	if n.o.tune != nil {
		n.o.tune(rc)
	}
	hold := newVoteHold(n, n.trans)
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		hold.filter(n.ctx)
	}()
	var has bool
	last = ""
	for {
		var err error
		if err = n.openState(); err == nil {
			if has, err = raft.HasExistingState(n.logs, n.store, n.snaps); err == nil {
				hold.held.Store(!has)
				var r *raft.Raft
				if r, err = raft.NewRaft(rc, n.fsm, n.logs, n.store, n.snaps, hold); err == nil {
					n.r.Store(r)
					break
				}
			}
		}
		w := "raft failed to start: " + err.Error()
		n.waiting.Store(&w)
		n.keeper.lease.fail(w)
		if w != last {
			n.log.Error("raft failed to start; trying again", "err", err, "every", discoverEvery)
			last = w
		}
		if !n.sleep(discoverEvery) {
			return
		}
	}
	n.waiting.Store(nil)
	n.log.Info("raft started", "id", n.self(), "address", self.Address, "existing_state", has)
	n.wg.Add(2)
	go func() {
		defer n.wg.Done()
		n.leaderLoop(notify)
	}()
	go func() {
		defer n.wg.Done()
		n.keeper.run(n.ctx)
	}()
	if n.vk != nil {
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.checkValkey()
		}()
	}
	if !has {
		n.log.Info("holding votes until a leader brings this proxy up to date, or every peer has answered", "since", "no raft state at start")
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			hold.rounds(rc.ElectionTimeout)
		}()
		n.bootstrap()
	}
}

// openState prepares the stores before Raft reads them. The Valkey store takes its keys
// over, and deletes them when Valkey lost part of them. A store with no log and no
// snapshot loses its term and vote, so it counts as empty and its votes are held.
func (n *Node) openState() error {
	if n.vk != nil {
		reset, err := n.vk.open()
		if err != nil {
			return err
		}
		if reset {
			n.log.Warn("deleted this proxy's raft state in valkey: its log missed an entry above the snapshot, or it had no term; starting empty")
		}
	}
	dropped, err := dropTermWithoutLog(n.logs, n.store, n.snaps, keyCurrentTerm, keyLastVoteTerm)
	if dropped {
		n.log.Info("dropped the term and vote of a raft store with no log and no snapshot")
	}
	return err
}

// checkValkey checks the Valkey store every reconcileEvery. A log that misses an entry
// above the snapshot gets a new snapshot, which covers the gap.
func (n *Node) checkValkey() {
	t := time.NewTicker(reconcileEvery)
	defer t.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-t.C:
		}
		gap, fixed, err := n.vk.check()
		for _, k := range fixed {
			n.log.Warn("valkey lost a raft value this proxy wrote; wrote it again", "key", k)
		}
		if err != nil {
			n.log.Warn("valkey store check failed", "err", err)
			continue
		}
		if !gap {
			continue
		}
		n.log.Warn("valkey lost raft log entries above the snapshot; taking a snapshot")
		if err := n.raft().Snapshot().Error(); err != nil {
			n.log.Warn("snapshot over the lost log entries failed", "err", err)
			continue
		}
		n.log.Info("took a snapshot over the lost log entries")
	}
}

// bootstrap runs on a proxy that started with no Raft state. Only a proxy that
// cluster.raft.bootstrap names bootstraps, with the voters the list names, once every
// one of them is known and every other known peer has answered that it has no Raft
// state. Every other proxy waits to be added.
func (n *Node) bootstrap() {
	r := n.raft()
	last := ""
	for {
		if _, id := r.LeaderWithID(); id != "" {
			return
		}
		cl := n.cfg.Load()
		ids := bootstrapIDs(cl)
		if !slices.Contains(ids, cl.ID) {
			n.log.Info("not in cluster.raft.bootstrap; waiting to be added", "bootstrap", ids)
			return
		}
		ctx, cancel := context.WithTimeout(n.ctx, discoverEvery)
		known, err := discover(ctx, cl, n.o.Resolver)
		cancel()
		var wait string
		var detail []any
		if err != nil {
			wait = "peer discovery failed: " + err.Error()
		} else {
			n.known.Store(&known)
			set, missing := bootstrapPeers(known, ids)
			if len(missing) > 0 {
				wait = fmt.Sprintf("waiting for the bootstrap voters %v to be known", missing)
			} else if has, failed := n.peerStates(known); len(has) > 0 {
				wait = "a peer already has raft state; waiting to be added"
				detail = []any{"peer", has[0]}
			} else if silent := slices.Sorted(maps.Keys(failed)); len(silent) > 0 {
				wait = fmt.Sprintf("the peers %v did not say whether they have raft state", silent)
				var errs []string
				for _, id := range silent {
					errs = append(errs, id+": "+failed[id].Error())
				}
				detail = []any{"errors", strings.Join(errs, "; ")}
			} else {
				err := r.BootstrapCluster(raftConfiguration(set)).Error()
				switch {
				case err == nil:
					n.log.Info("bootstrapped the cluster", "voters", peerIDs(set))
					return
				case errors.Is(err, raft.ErrCantBootstrap):
					dropped, derr := dropTermWithoutLog(n.logs, n.store, n.snaps, keyCurrentTerm)
					if derr == nil && !dropped {
						n.log.Info("raft state appeared before bootstrap; waiting to be added")
						return
					}
					if err = derr; err == nil {
						err = errors.New("a raft term with no log appeared before bootstrap; dropped it")
					}
				}
				wait = "bootstrap failed: " + err.Error()
			}
		}
		if wait != last {
			n.log.Info("not bootstrapped yet", append([]any{"reason", wait}, detail...)...)
			last = wait
		}
		if !n.sleep(discoverEvery) {
			return
		}
	}
}

// peerStates asks every other known peer at once whether it has Raft state, with
// discoverEvery for all of them. It returns the IDs of the peers that answered that they
// have, sorted, and the error of each peer that gave no answer.
func (n *Node) peerStates(known []Peer) ([]string, map[string]error) {
	answers, failed := n.askPeers(known)
	var has []string
	for id, a := range answers {
		if a.ExistingState {
			has = append(has, id)
		}
	}
	slices.Sort(has)
	return has, failed
}

// askPeers asks every other known peer at once for its Raft state, with discoverEvery
// for all of them. It returns each answer, and the error of each peer that gave none.
func (n *Node) askPeers(known []Peer) (map[string]stateResp, map[string]error) {
	failed := map[string]error{}
	answers := map[string]stateResp{}
	ctx, cancel := context.WithTimeout(n.ctx, discoverEvery)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, p := range known {
		if p.ID == n.self() {
			continue
		}
		addr, err := "", errors.New("this proxy runs without cluster TLS")
		if n.client != nil {
			addr, err = n.peerRPC(p.Address)
		}
		if err != nil {
			mu.Lock()
			failed[p.ID] = err
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			var resp stateResp
			err := n.do(ctx, "peer", addr, "/v1/raft-state", nil, &resp, time.Time{})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed[p.ID] = err
			} else {
				answers[p.ID] = resp
			}
		}()
	}
	wg.Wait()
	return answers, failed
}

// hasState reports whether this proxy's stores hold Raft log entries or a snapshot.
func (n *Node) hasState() (bool, error) {
	pos, err := n.lastEntry()
	return pos.index > 0, err
}

// lastEntry is the term and index of the last entry this proxy's stores hold, in its
// log or as its latest snapshot.
func (n *Node) lastEntry() (logPos, error) {
	var pos logPos
	idx, err := n.logs.LastIndex()
	if err != nil {
		return pos, err
	}
	if idx > 0 {
		var l raft.Log
		if err = n.logs.GetLog(idx, &l); err != nil {
			return pos, err
		}
		pos = logPos{l.Term, idx}
	}
	snaps, err := n.snaps.List()
	if err != nil {
		return pos, err
	}
	if len(snaps) > 0 && snaps[0].Index > pos.index {
		pos = logPos{snaps[0].Term, snaps[0].Index}
	}
	return pos, nil
}

func peerIDs(ps []Peer) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.ID)
	}
	return out
}

func (n *Node) leaderLoop(notify <-chan bool) {
	start := func() func() {
		ctx, cancel := context.WithCancel(n.ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			n.lead(ctx)
		}()
		return func() {
			cancel()
			<-done
		}
	}
	stop := func() {}
	defer func() { stop() }()
	for {
		select {
		case <-n.ctx.Done():
			return
		case lead := <-notify:
			stop()
			stop = func() {}
			if lead {
				stop = start()
			}
		}
	}
}

func (n *Node) lead(ctx context.Context) {
	n.log.Info("this proxy is the raft leader")
	n.lmu.Lock()
	n.leases = map[string]leaseRecord{}
	n.lmu.Unlock()
	r := n.raft()
	var term uint64
	for {
		term = r.CurrentTerm()
		err := waitFuture(ctx, r.Barrier(applyTimeout))
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return
		}
		n.log.Warn("leader could not commit its barrier", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
	for {
		if _, _, err := n.apply(ctx, command{Op: opTerm, TTLMillis: n.ttl().Milliseconds()}); err == nil {
			n.readyTerm.Store(term)
			break
		} else if ctx.Err() != nil {
			return
		} else {
			n.log.Warn("leader could not commit its first entry", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
	ls := newLeaderState(n, time.Now(), term)
	var lwg sync.WaitGroup
	ls.wg = &lwg
	n.ls.Store(ls)
	defer n.ls.CompareAndSwap(ls, nil)
	defer n.stopPodWatch()
	defer lwg.Wait()
	if !n.o.manual {
		lwg.Add(1)
		go func() {
			defer lwg.Done()
			n.runLeader(ctx, ls)
		}()
	}
	t := time.NewTicker(reconcileEvery)
	defer t.Stop()
	for {
		n.raiseTTL(ctx)
		n.watchPods(ctx, &lwg)
		n.reconcileBackends(ctx)
		n.reconcile(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-n.kick:
		}
	}
}

// raiseTTL commits a term entry with this leader's lease TTL when a reload raised it
// above the largest TTL the table holds. Until that entry commits, grantTTL keeps to the
// table's value.
func (n *Node) raiseTTL(ctx context.Context) {
	ms := n.ttl().Milliseconds()
	if time.Duration(ms)*time.Millisecond <= n.fsm.MaxLeaseTTL() {
		return
	}
	if _, _, err := n.apply(ctx, command{Op: opTerm, TTLMillis: ms}); err != nil {
		if ctx.Err() == nil {
			n.log.Warn("leader could not commit its raised lease TTL", "ttl", n.ttl(), "err", err)
		}
		return
	}
	n.log.Info("committed a raised lease TTL", "ttl", n.ttl())
}

func (n *Node) reconcile(ctx context.Context) {
	r := n.raft()
	if r == nil || r.State() != raft.Leader {
		return
	}
	cf := r.GetConfiguration()
	if err := cf.Error(); err != nil {
		return
	}
	cl := n.cfg.Load()
	dctx, cancel := context.WithTimeout(ctx, discoverEvery)
	known, err := discover(dctx, cl, n.o.Resolver)
	cancel()
	if err != nil {
		n.log.Warn("peer discovery failed; membership unchanged", "err", err)
		return
	}
	n.known.Store(&known)
	for _, c := range plan(cf.Configuration().Servers, known, cl.Raft.Voters, cl.Raft.DNS == "") {
		var f raft.IndexFuture
		switch c.kind {
		case addNonvoter:
			f = r.AddNonvoter(raft.ServerID(c.id), raft.ServerAddress(c.addr), 0, changeTimeout)
		case addVoter:
			f = r.AddVoter(raft.ServerID(c.id), raft.ServerAddress(c.addr), 0, changeTimeout)
		case removeServer:
			f = r.RemoveServer(raft.ServerID(c.id), 0, changeTimeout)
		}
		if err := waitFuture(ctx, f); err != nil {
			n.log.Warn("membership change failed", "change", c.kind.String(), "peer", c.id, "err", err)
			return
		}
		n.log.Info("membership changed", "change", c.kind.String(), "peer", c.id, "address", c.addr)
	}
}

func waitFuture(ctx context.Context, f raft.Future) error {
	ch := make(chan error, 1)
	go func() { ch <- f.Error() }()
	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// apply commits c on the leader and returns the FSM's result with the entry's index.
func (n *Node) apply(ctx context.Context, c command) (*Result, uint64, error) {
	r := n.raft()
	if r == nil {
		return nil, 0, errNotStarted
	}
	if n.o.beforeApply != nil {
		n.o.beforeApply(c)
	}
	b, err := json.Marshal(c)
	if err != nil {
		return nil, 0, err
	}
	if len(b) > maxCommand {
		return nil, 0, badRequest(fmt.Sprintf("the %s command takes %d bytes, more than the %d a command may take", c.Op, len(b), maxCommand))
	}
	f := r.Apply(b, applyTimeout)
	if err := waitFuture(ctx, f); err != nil {
		return nil, 0, writeErr(err)
	}
	res, _ := f.Response().(*Result)
	if res == nil {
		return nil, 0, errors.New("the FSM gave no result")
	}
	if res.Err != "" {
		return nil, 0, badRequest(res.Err)
	}
	return res, f.Index(), nil
}

// leaderErr marks the errors raft gives a proxy that is not, or no longer, the leader.
func leaderErr(err error) error {
	if errors.Is(err, raft.ErrNotLeader) || errors.Is(err, raft.ErrLeadershipLost) || errors.Is(err, raft.ErrLeadershipTransferInProgress) {
		return fmt.Errorf("%w: %w", errNotLeader, err)
	}
	return err
}

// writeErr is leaderErr for a write. Raft answers ErrLeadershipLost for an entry this
// proxy appended before it stopped leading, and a failed log write for one it may have
// stored. Either entry may still commit, so the write's answer is lost.
func writeErr(err error) error {
	if errors.Is(err, raft.ErrLeadershipLost) || errors.Is(err, errLogWrite) {
		return fmt.Errorf("%w: %w", errNoAnswer, err)
	}
	return leaderErr(err)
}

func (n *Node) isLeader() bool {
	r := n.raft()
	return r != nil && r.State() == raft.Leader
}

// leaderReady reports whether this proxy leads and committed its Barrier and then its
// term entry in this term: its commit index covers every entry an earlier leader
// committed, and the table holds its lease TTL before it grants a lease with it.
func (n *Node) leaderReady() bool {
	r := n.raft()
	return r != nil && r.State() == raft.Leader && n.readyTerm.Load() == r.CurrentTerm()
}

var errLeaderNotReady = fmt.Errorf("%w: the new leader has not committed its barrier and term entry yet", errNotLeader)

// leaderLease grants proxy id a lease renewal: once this leader's term entry has
// committed, and after a leadership check. The answer is the commit index the lease
// waits for and the TTL it grants.
func (n *Node) leaderLease(ctx context.Context, id string) (uint64, time.Duration, error) {
	if !n.leaderReady() {
		return 0, 0, errLeaderNotReady
	}
	r := n.raft()
	if err := waitFuture(ctx, r.VerifyLeader()); err != nil {
		if errors.Is(leaderErr(err), errNotLeader) {
			return 0, 0, fmt.Errorf("%w: leadership check failed: %w", errNotLeader, err)
		}
		return 0, 0, fmt.Errorf("leadership check failed: %w", err)
	}
	idx, ttl := r.CommitIndex(), n.grantTTL()
	n.recordLease(id, idx, ttl)
	return idx, ttl, nil
}

// renew is one lease renewal. The leader grants its own; every other proxy asks the
// leader. Either way the answer is the leader's commit index and lease TTL.
func (n *Node) renew(ctx context.Context) (uint64, time.Duration, error) {
	r := n.raft()
	if r == nil {
		return 0, 0, errNotStarted
	}
	if r.State() == raft.Leader {
		return n.leaderLease(ctx, n.self())
	}
	var resp leaseResp
	if err := n.post(ctx, "/v1/lease", leaseReq{ID: n.self()}, &resp, time.Time{}); err != nil {
		return 0, 0, err
	}
	return resp.CommitIndex, time.Duration(resp.TTLMillis) * time.Millisecond, nil
}

func (n *Node) recordLease(id string, idx uint64, ttl time.Duration) {
	now := time.Now()
	n.lmu.Lock()
	until := now.Add(ttl)
	if old := n.leases[id]; old.until.After(until) {
		until = old.until
	}
	n.leases[id] = leaseRecord{renewed: now, index: idx, ttl: ttl, until: until}
	n.lmu.Unlock()
}

// TableLen is the number of users the assignment table pins.
func (n *Node) TableLen() int { return n.fsm.Len() }

// LeaseValid reports whether this proxy holds a valid lease, and why not.
func (n *Node) LeaseValid() (bool, string) {
	ok, _, why := n.keeper.lease.valid(time.Now())
	return ok, why
}

// HandOff moves Raft leadership to another voter if this proxy holds it.
func (n *Node) HandOff() {
	r := n.raft()
	if r == nil || r.State() != raft.Leader {
		return
	}
	ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
	defer cancel()
	if err := waitFuture(ctx, r.LeadershipTransfer()); err != nil {
		n.log.Warn("leadership hand-off failed", "err", err)
		return
	}
	n.log.Info("handed off raft leadership")
}

// Close stops Raft, the listeners and the stores.
func (n *Node) Close() {
	n.cancel()
	if n.rpcSrv != nil {
		n.rpcWrap.closing.Store(true)
		_ = n.rpcSrv.Close()
	}
	n.wg.Wait()
	if r := n.raft(); r != nil {
		_ = r.Shutdown().Error()
	}
	if c, ok := n.trans.(interface{ Close() error }); ok {
		_ = c.Close()
	} else if n.raftLn != nil {
		_ = n.raftLn.Close()
	}
	if n.client != nil {
		n.client.CloseIdleConnections()
	}
	if n.closeSt != nil {
		_ = n.closeSt()
	}
	if n.o.Registry != nil {
		n.o.Registry.Unregister(n.m)
	}
	n.kmu.Lock()
	if n.kube != nil {
		n.kube.close()
	}
	n.kmu.Unlock()
}

// Route and RouteEpoch route a login or delivery: from the local table, or by first
// contact with the leader for a user the table does not list. Without a valid lease
// they refuse every user.
func (n *Node) Route(user string) (route.Backend, error) {
	b, _, err := n.RouteEpoch(user)
	return b, err
}

func (n *Node) RouteEpoch(user string) (route.Backend, uint64, error) {
	return n.route(n.ctx, user, nil)
}

// RouteNow routes as Route does, from the local table alone: it never waits for a move
// and never asks the leader. A user in a move gets route.ErrMoving.
func (n *Node) RouteNow(user string) (route.Backend, error) {
	if ok, why := n.LeaseValid(); !ok {
		return route.Backend{}, fmt.Errorf("%w: %s", ErrNoLease, why)
	}
	key := route.NormalizeUser(user)
	a, ok := n.fsm.Get(key)
	if !ok {
		return route.Backend{}, route.ErrNoRoute
	}
	if m, moving := n.fsm.Move(key); a.State != StateActive || moving && m.Step == StepActivate {
		return route.Backend{}, route.ErrMoving
	}
	b, _, err := n.resolve(a)
	return b, err
}

// Router routes with and without the epoch.
type Router interface {
	route.Router
	route.EpochRouter
}

// Local routes from the local table alone: no lease check and no first contact. Open
// sessions and the session cache check their route with it.
func (n *Node) Local() Router { return localRouter{n} }

type localRouter struct{ n *Node }

func (l localRouter) Route(user string) (route.Backend, error) {
	b, _, err := l.RouteEpoch(user)
	return b, err
}

func (l localRouter) RouteEpoch(user string) (route.Backend, uint64, error) {
	a, ok := l.n.fsm.Get(user)
	if !ok {
		return route.Backend{}, 0, route.ErrNoRoute
	}
	if a.State != StateActive {
		return route.Backend{}, 0, route.ErrMoving
	}
	r, ok := l.n.fsm.Backend(a.Backend)
	if !ok {
		return route.Backend{}, 0, fmt.Errorf("%w %q", route.ErrUnknownBackend, a.Backend)
	}
	return backendOf(r), a.Epoch, nil
}

// firstContact asks the leader to assign user and waits until the local table has the
// assignment.
func (n *Node) firstContact(ctx context.Context, user string, w route.Want) (Assignment, error) {
	ctx, cancel := context.WithTimeout(ctx, n.ttl())
	defer cancel()
	var resp assignResp
	req := assignReq{User: user, Backend: w.Backend, Group: w.Group}
	err := n.onLeader(ctx, "/v1/assign", req, &resp, true, 0, func() error {
		var err error
		resp, err = n.leaderAssign(ctx, user, w)
		return err
	})
	if err != nil {
		n.m.assignRequest(requestResult(err))
		return Assignment{}, fmt.Errorf("first contact: %w", err)
	}
	if err := n.fsm.WaitApplied(ctx, resp.Index); err != nil {
		n.m.assignRequest("error")
		return Assignment{}, fmt.Errorf("first contact: waiting for index %d: %w", resp.Index, err)
	}
	a, ok := n.fsm.Get(user)
	if !ok {
		n.m.assignRequest("error")
		return Assignment{}, errors.New("first contact: the assignment is not in the table")
	}
	n.m.assignRequest(resp.Result)
	return a, nil
}

const assignExisting = "existing"

func requestResult(err error) string {
	switch {
	case errors.Is(err, errNoBackend):
		return "no_backend"
	case errors.Is(err, errNoLeader), errors.Is(err, errNotLeader), errors.Is(err, errNotStarted), errors.Is(err, errNoAnswer):
		return "no_leader"
	}
	return "error"
}

func (n *Node) leaderAssign(ctx context.Context, user string, w route.Want) (assignResp, error) {
	if user == "" {
		return assignResp{}, badRequest("no user")
	}
	if !n.leaderReady() {
		return assignResp{}, errLeaderNotReady
	}
	if a, ok := n.fsm.Get(user); ok {
		return assignResp{Assignment: a, Index: n.fsm.Applied(), Result: assignExisting}, nil
	}
	id := w.Backend
	if id != "" {
		if r, ok := n.fsm.Backend(id); !ok || !pinUsable(r) || r.Pool == "" || !r.Present {
			return assignResp{}, fmt.Errorf("%w: pinned backend %q", errNoBackend, id)
		}
	} else {
		var cands []Candidate
		for _, c := range candidates(n.fsm.BackendRows(), w.Group, "") {
			if n.o.Reachable(c.ID) {
				cands = append(cands, c)
			}
		}
		var ok bool
		if id, ok = Pick(user, cands); !ok {
			return assignResp{}, errNoBackend
		}
	}
	res, idx, err := n.apply(ctx, command{Op: opAssign, User: user, Backend: id})
	if err != nil {
		return assignResp{}, err
	}
	n.waitAgent(ctx, id, idx)
	out := assignResp{Assignment: res.Assignment, Index: idx, Result: assignExisting}
	if res.Changed {
		out.Result = "assigned"
		n.log.Info("assigned a user on first contact", "user", user, "backend", id)
	}
	return out, nil
}

func (n *Node) knownBackend(id string) error {
	if _, ok := n.fsm.Backend(id); !ok {
		return badRequest(noRow(id))
	}
	return nil
}

func noRow(id string) string { return fmt.Sprintf("backend %q is not in the backend table", id) }

func (n *Node) leaderSet(ctx context.Context, user, backend string) (assignResp, error) {
	if user == "" {
		return assignResp{}, badRequest("no user")
	}
	if err := n.knownBackend(backend); err != nil {
		return assignResp{}, err
	}
	if a, ok := n.fsm.Get(user); ok && a.Backend != backend {
		return assignResp{}, badRequest(fmt.Sprintf("user %s is assigned to backend %s; use user move", user, a.Backend))
	}
	res, idx, err := n.apply(ctx, command{Op: opSet, User: user, Backend: backend})
	if err != nil {
		return assignResp{}, err
	}
	if res.Changed {
		n.log.Info("assigned a user by admin request", "user", user, "backend", backend, "epoch", res.Assignment.Epoch)
	}
	return assignResp{Assignment: res.Assignment, Index: idx}, nil
}

func (n *Node) leaderImport(ctx context.Context, backend string, users []string) (importResp, error) {
	if err := n.knownBackend(backend); err != nil {
		return importResp{}, err
	}
	res, idx, err := n.apply(ctx, command{Op: opImport, Backend: backend, Users: users})
	if err != nil {
		return importResp{}, err
	}
	return importResp{Assigned: res.Assigned, Already: res.Already, Elsewhere: res.Elsewhere, Index: idx}, nil
}

func (n *Node) leaderRemove(ctx context.Context, id string) (indexResp, error) {
	r := n.raft()
	cf := r.GetConfiguration()
	if err := cf.Error(); err != nil {
		return indexResp{}, err
	}
	if !slices.ContainsFunc(cf.Configuration().Servers, func(s raft.Server) bool { return string(s.ID) == id }) {
		return indexResp{}, notFound(fmt.Sprintf("peer %q is not a member", id))
	}
	f := r.RemoveServer(raft.ServerID(id), 0, changeTimeout)
	if err := waitFuture(ctx, f); err != nil {
		return indexResp{}, writeErr(err)
	}
	n.log.Info("removed a peer by admin request", "peer", id)
	return indexResp{Index: f.Index()}, nil
}

// noAnswerLimit is the answer limit of a request whose leader re-arms its reply's write
// deadline while it works, so the follower waits as long as that connection lives.
const noAnswerLimit = time.Duration(-1)

// connectFloor is the least time before the limit that a try starts with: enough for a
// refused dial, or for an idle connection's GotConn.
const connectFloor = 50 * time.Millisecond

// onLeader runs local on the leader, or posts req to the leader's RPC listener. It
// tries again while no leader is known, the one asked is no longer the leader, or the
// request never had a connection to the leader. With retryLost it also tries again
// while the leader it knows gives no answer, until ctx ends. Without retryLost, it
// returns that as an error that says the write may have happened, and it tries again
// for one lease TTL only. Without retryLost, it also starts no try with less than
// connectFloor left, waiting for the limit instead and returning errNoLeader; a try
// still connecting to the leader at the limit ends there; and a request that had its
// connection and has no answer by the answer limit ends there too, as a lost answer.
// answer is that limit, from the start: 0 is two lease TTLs, and noAnswerLimit waits as
// long as the leader's connection lives.
func (n *Node) onLeader(ctx context.Context, path string, req, resp any, retryLost bool, answer time.Duration, local func() error) error {
	start, ttl := time.Now(), n.ttl()
	limit := start.Add(ttl)
	for {
		var err error
		switch {
		case n.isLeader():
			err = local()
		case n.raft() == nil:
			err = errNotStarted
		case retryLost:
			err = n.post(ctx, path, req, resp, time.Time{})
		default:
			pctx, cancel := ctx, context.CancelFunc(func() {})
			switch {
			case answer == 0:
				pctx, cancel = context.WithDeadlineCause(ctx, start.Add(2*ttl), errAnswerLimit)
			case answer > 0:
				pctx, cancel = context.WithDeadlineCause(ctx, start.Add(answer), errOwnAnswerLimit)
			}
			err = n.post(pctx, path, req, resp, limit)
			cancel()
		}
		unsent := errors.As(err, new(notSent))
		lost := !unsent && errors.Is(err, errNoAnswer)
		if lost && !retryLost {
			return fmt.Errorf("the leader's answer was lost, and the write may have happened: %w", err)
		}
		if err == nil || (!errors.Is(err, errNoLeader) && !errors.Is(err, errNotLeader) && !errors.Is(err, errNotStarted) && !unsent && !lost) {
			return err
		}
		wait := 200 * time.Millisecond
		if !retryLost && time.Until(limit) < wait+connectFloor {
			return atLimit(ctx, limit, err)
		}
		select {
		case <-ctx.Done():
			return err
		case <-n.after(wait):
		}
		if !retryLost && time.Until(limit) < connectFloor {
			return atLimit(ctx, limit, err)
		}
	}
}

// atLimit waits for limit and returns err as errNoLeader.
func atLimit(ctx context.Context, limit time.Time, err error) error {
	select {
	case <-ctx.Done():
		return err
	case <-time.After(time.Until(limit)):
	}
	if errors.Is(err, errNoLeader) {
		return err
	}
	return fmt.Errorf("%w: %w", errNoLeader, err)
}

func (n *Node) after(d time.Duration) <-chan time.Time {
	if n.o.after != nil {
		return n.o.after(d)
	}
	return time.After(d)
}

// peerRPC is the RPC address of the peer with Raft address addr: its host with this
// proxy's cluster.rpc.listen port.
func (n *Node) peerRPC(addr string) (string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("bad peer address %q", addr)
	}
	return net.JoinHostPort(host, n.cfg.Load().RPCPort()), nil
}

// leaderRPC is the leader's RPC address.
func (n *Node) leaderRPC() (string, error) {
	r := n.raft()
	if r == nil {
		return "", errNotStarted
	}
	addr, id := r.LeaderWithID()
	if id == "" {
		return "", errNoLeader
	}
	if cf := r.GetConfiguration(); cf.Error() == nil {
		for _, s := range cf.Configuration().Servers {
			if s.ID == id {
				addr = s.Address
			}
		}
	}
	rpc, err := n.peerRPC(string(addr))
	if err != nil {
		return "", fmt.Errorf("leader %s: %w", id, err)
	}
	return rpc, nil
}
