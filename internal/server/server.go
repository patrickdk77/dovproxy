package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/backend"
	"dovproxy/internal/bans"
	"dovproxy/internal/cache"
	"dovproxy/internal/cluster"
	"dovproxy/internal/config"
	"dovproxy/internal/doveadm"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/frontend"
	"dovproxy/internal/jobs"
	"dovproxy/internal/metrics"
	"dovproxy/internal/route"
	"dovproxy/internal/tlsconf"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	watchInterval  = 2 * time.Second
	authProbeCache = time.Second
	authProbeLimit = 2 * time.Second
	maxRetryWait   = 60 * time.Second
)

var byeWait = 5 * time.Second

type Server struct {
	ConfigPath string
	Log        *slog.Logger
	// BackendAdmin runs doveadm kick and who on the backends for user moves and kicks,
	// and Syncer copies a user's mail between backends for moves between storage
	// pools. Each is the doveadm client when nil.
	BackendAdmin cluster.BackendAdmin
	Syncer       cluster.Syncer

	ctx    context.Context
	cancel context.CancelFunc

	reloadMu sync.Mutex
	mu       sync.Mutex
	cfg      *config.Config
	deps     atomic.Pointer[frontend.Deps]
	fcfg     atomic.Pointer[frontend.Config]
	// btls holds backend.tls of the running config, which every dial to a backend
	// reads.
	btls     backend.TLSHolder
	auth     *authclient.Client
	router   route.Static
	bound    map[lnKey]*boundListener
	want     map[lnKey]frontend.Listener
	stopped  bool
	watchFP  map[string]string
	fileRefs []string
	retries  [2]retry
	users    map[string]string
	seen     string

	smu      sync.Mutex
	sessions map[*frontend.Session]struct{}

	draining  atomic.Bool
	heartbeat atomic.Int64

	rmu      sync.Mutex
	reach    map[string]reachState
	reachIDs map[string]bool

	// cycleMu serializes reload cycles; hup queues at most one SIGHUP behind a running one.
	cycleMu    sync.Mutex
	hupPending bool
	hup        chan struct{}
	// fulls counts the full reloads cycles ran. lastFull holds the watched files'
	// fingerprints the newest one started from, lastErr its result and lastDump the
	// start of its last doveconf -P -n run. dumpAt is that start while a load runs.
	fulls    atomic.Uint64
	lastFull string
	lastErr  error
	lastDump time.Time
	dumpAt   atomic.Pointer[time.Time]

	amu       sync.Mutex
	authAt    time.Time
	authErr   error
	adminSrv  *http.Server
	readyOnce atomic.Bool

	lmtp lmtpState

	// The caches outlive reloads; a reload applies new settings to them.
	directHosts *frontend.DirectHosts
	stats       *cache.Stats
	authCache   *cache.AuthCache
	pool        *cache.Pool
	metrics     *metrics.Proxy
	doveadm     *doveadm.Proxy

	cluster   *cluster.Node
	drainOnce sync.Once
	jobs      *jobs.Scheduler
	stopJobs  func()

	// valkey is the client of the valkey block, which the Raft store and the bans
	// share. bans outlives reloads; bansValkey is its Valkey.
	valkey     *cluster.Valkey
	bans       *bans.Engine
	bansValkey *cluster.BansValkey

	// logins and doveadmInFlight count the logins and the doveadm commands in progress
	// for each user, which a move's stop step waits for.
	logins          route.InFlight
	doveadmInFlight route.InFlight
}

type retry struct {
	state string
	delay time.Duration
	next  time.Time
}

const (
	retryFull = iota
	retryRoutes
)

func (r *retry) due(state string, now time.Time) bool {
	return state != r.state || !now.Before(r.next)
}

func (r *retry) fail(state string, now time.Time) {
	if state != r.state || r.delay == 0 {
		r.delay = watchInterval
	} else {
		r.delay = min(2*r.delay, maxRetryWait)
	}
	r.state, r.next = state, now.Add(r.delay)
}

type reachState struct {
	ok bool
	at time.Time
}

type lnKey struct {
	proto   string
	name    string
	network string
	addr    string
}

type boundListener struct {
	key  lnKey
	ln   net.Listener
	spec atomic.Pointer[frontend.Listener]
}

func (s *Server) Start(ctx context.Context) error {
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.bound = map[lnKey]*boundListener{}
	s.sessions = map[*frontend.Session]struct{}{}
	s.reach = map[string]reachState{}
	s.hup = make(chan struct{}, 1)
	yamlFP := fileFP(s.ConfigPath)
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		return err
	}
	if err := s.apply(cfg, yamlFP, true, nil, ""); err != nil {
		return err
	}
	s.readyOnce.Store(true)
	s.heartbeat.Store(time.Now().UnixNano())
	if err := s.startAdmin(cfg.Admin.Listen); err != nil {
		return err
	}
	go s.watchLoop()
	go s.hupLoop()
	go s.probeLoop()
	go s.heartbeatLoop()
	return nil
}

// The dovproxy.yaml and routing file fingerprints come before the reads, so a change to
// them during the reload shows up next poll. A dovecot.conf, <file target, !include
// target or TLS file that changes during the load starts the load over.
// apply loads cfg. routes, when not nil, is routing file content that passed the
// two-poll rule; it applies together with cfg, or neither does.
func (s *Server) apply(cfg *config.Config, yamlFP string, initial bool, routes []byte, routesFP string) (err error) {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	if s.pool == nil {
		s.metrics = metrics.New()
		s.directHosts = frontend.NewDirectHosts()
		s.stats = &cache.Stats{}
		s.authCache = cache.NewAuthCache(0)
		s.authCache.Metrics = s.metrics
		s.pool = cache.NewPool(cache.PoolConfig{}, s.Log, s.stats)
		s.pool.Metrics = s.metrics
		s.pool.Current = func(user string) (string, uint64, bool) {
			b, e, rerr := s.localRouter().RouteEpoch(user)
			return b.ID, e, rerr == nil
		}
		s.doveadm = &doveadm.Proxy{Log: s.Log, Metrics: metrics.NewDoveadm(s.metrics.Reg), Conns: s.metrics}
		s.metrics.Reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "dovproxy_auth_cache_entries",
			Help: "Entries in the auth cache, expired ones included until a sweep."}, func() float64 { return float64(s.authCache.Len()) }),
			readyCollector{s})
	}
	start := time.Now()
	runs := 0
	defer func() { s.metrics.ConfigLoad(err == nil, runs, time.Since(start)) }()
	fp := map[string]string{"yaml": yamlFP, "cluster": clusterFP(cfg)}
	users := s.users
	if initial {
		fp["routes"] = fileFP(cfg.Routing.File)
	}
	if initial && !cfg.ClusterSet {
		if users, err = route.LoadFile(cfg.Routing.File); err != nil {
			return fmt.Errorf("routing file: %w", err)
		}
	}
	snap, fcfg, loaded, err := LoadDovecot(s.ctx, cfg, s.Log, s.timeDumps)
	if err != nil {
		return err
	}
	runs = snap.Runs
	fp["dovecot"] = loaded.FP
	for _, w := range snap.Warnings {
		s.Log.Warn("doveconf", "warning", w)
	}
	for _, b := range fcfg.TLS {
		// Dovecot builds no context for ssl = no at startup.
		if b.Err != nil && b.Settings.SSL != "no" {
			s.Log.Error("TLS context failed to load; every handshake with these settings fails, as in Dovecot", "err", b.Err)
		}
	}
	var backends []route.Backend
	for _, b := range cfg.Backend.Static {
		backends = append(backends, route.Backend{ID: b.ID, Address: b.Address})
	}
	// Routing file content that is broken on its own leaves the running routes in this
	// reload; the routing file path keeps retrying it.
	if routes != nil {
		next, rerr := route.Parse(routes)
		if rerr == nil && len(next) == 0 {
			rerr = errors.New("the file is empty")
		}
		if rerr == nil {
			rerr = route.CheckDefault(next, backends)
		}
		if rerr != nil {
			s.Log.Error("routing file reload failed; this reload keeps the running routes", "err", rerr)
			routes = nil
		} else {
			users = next
		}
	}
	if err = route.CheckDefault(users, backends); err != nil {
		return fmt.Errorf("routing file: %w", err)
	}
	dcfg, err := doveadmConfig(cfg, snap, doveadmRouter{s}, s.knownUsers, s.backendList(backends))
	if err != nil {
		return err
	}
	btls := backendTLS(cfg)
	if dcfg != nil {
		dcfg.InFlight = &s.doveadmInFlight
		dcfg.TLS = &s.btls
	}
	jobList, err := jobs.FromConfig(&cfg.Jobs, doveadm.NewCommands(cfg.Doveadm.ExtraMailCommands))
	if err != nil {
		return err
	}
	if initial && s.valkey == nil && cfg.ValkeyOn() != nil {
		if s.valkey, err = cluster.OpenValkey(cfg.Valkey, s.Log.With("component", "valkey")); err != nil {
			return err
		}
	}
	clusterTLS, err := s.checkCluster(cfg, initial)
	if err != nil {
		return err
	}
	if s.bans == nil {
		if err = s.startBans(cfg); err != nil {
			return err
		}
	}

	s.mu.Lock()
	old := s.cfg
	fresh := s.auth == nil || old.Dovecot.Auth.ClientSocket != cfg.Dovecot.Auth.ClientSocket
	s.mu.Unlock()
	var newAuth *authclient.Client
	if fresh {
		newAuth = &authclient.Client{Path: cfg.Dovecot.Auth.ClientSocket, Timeout: cfg.Dovecot.Auth.Timeout}
		if old != nil {
			// A login process keeps its auth connection across a reload, so the new
			// client connects before it serves anyone; a failed dial swaps anyway.
			dctx, cancel := context.WithTimeout(s.ctx, cfg.Dovecot.Auth.Timeout)
			_ = newAuth.WaitConnected(dctx)
			cancel()
		}
	}
	s.mu.Lock()
	if old != nil && old.Admin.Listen != cfg.Admin.Listen {
		s.Log.Warn("admin.listen changed; it takes effect on restart", "old", old.Admin.Listen, "new", cfg.Admin.Listen)
	}
	if old != nil && (old.ValkeySet != cfg.ValkeySet || fmt.Sprintf("%+v", old.Valkey) != fmt.Sprintf("%+v", cfg.Valkey)) {
		s.Log.Warn("valkey changed; it takes effect on restart", "key", "valkey")
	}
	// Only a new socket needs a new client; exchanges in progress finish on the old one.
	var oldAuth *authclient.Client
	if fresh {
		oldAuth = s.auth
		s.auth = newAuth
	} else if old.Dovecot.Auth.Timeout != cfg.Dovecot.Auth.Timeout {
		s.auth.SetTimeout(cfg.Dovecot.Auth.Timeout)
	}
	s.cfg = cfg
	auth := s.auth
	s.mu.Unlock()
	if oldAuth != nil {
		oldAuth.Close()
	}

	if s.cluster != nil {
		s.reloadCluster(old, cfg, clusterTLS)
	} else {
		for _, id := range s.router.Set(users, backends) {
			s.Log.Warn("routing file names a backend that is not in backend.static; its users get a temp failure", "backend", id)
		}
		s.pool.FlushBefore(s.router.Gen(), cache.KillEpoch)
		s.users = users
		s.enforceRoutes()
	}
	s.authCache.SetTTL(cfg.Cache.Auth.TTL)
	s.pool.SetConfig(cache.PoolConfig{TTL: cfg.Cache.Session.TTL, MaxIdlePerUser: cfg.Cache.Session.MaxIdlePerUser,
		MaxIdle: cfg.Cache.Session.MaxIdle, CheckoutTimeout: cfg.Cache.Session.CheckoutTimeout,
		ProbeInterval: cfg.Cache.Session.Probe.Interval, ProbeTimeout: cfg.Cache.Session.Probe.Timeout})
	s.btls.Store(btls)
	if old != nil && backendTLSChanged(old.Backend.TLS, cfg.Backend.TLS) {
		s.dropIdle("")
	}
	s.deps.Store(&frontend.Deps{
		Auth:        auth,
		CurrentAuth: s.currentAuth,
		Router:      s.sessionRouter(),
		Dialer: &backend.Dialer{Connect: cfg.Backend.Timeout.Connect, Keepalive: backend.Keepalive{
			Idle: cfg.Backend.Keepalive.Idle, Interval: cfg.Backend.Keepalive.Interval,
			Count: cfg.Backend.Keepalive.Count, UserTimeout: cfg.Backend.Keepalive.UserTimeout,
		}, TLS: &s.btls},
		MasterUser:     cfg.Backend.Master.User,
		MasterPassFile: cfg.Backend.Master.PasswordFile,
		LoginTimeout:   cfg.Backend.Timeout.Login,
		Log:            s.Log,
		OnBackend:      s.setReach,
		Track:          s.track,
		CacheSources:   cfg.Cache.SourceNets,
		AuthCache:      s.authCache,
		Pool:           s.pool,
		Stats:          s.stats,
		Metrics:        s.metrics,
		Userdb:         loginUserdb(cfg),
		Master:         loginMaster(cfg),
		Backends:       s.backendList(backends),
		DirectHosts:    s.directHosts,
		LMTP:           s.serveLMTP,
		Logins:         &s.logins,
		Bans:           s.bans,
	})
	s.applyBans(cfg)
	s.applyLMTP(cfg, lmtpServed(snap))
	s.fcfg.Store(fcfg)
	s.doveadm.SetConfig(dcfg)
	if s.jobs != nil {
		s.jobs.SetConfig(s.jobsConfig(cfg, jobList, dcfg))
	}
	s.rmu.Lock()
	if s.cluster == nil || s.reachIDs == nil {
		s.reachIDs = map[string]bool{}
	}
	for _, b := range backends {
		s.reachIDs[b.ID] = true
	}
	for id := range s.reach {
		if !s.reachIDs[id] {
			delete(s.reach, id)
			s.metrics.ForgetBackend(id)
		}
	}
	s.rmu.Unlock()
	s.setListeners(snap, doveadmListeners(cfg, snap)...)
	s.mu.Lock()
	if !initial {
		fp["routes"] = s.watchFP["routes"]
		if routes != nil {
			fp["routes"] = routesFP
			s.seen = ""
		}
	}
	s.watchFP = fp
	s.fileRefs = loaded.Refs
	s.retries[retryFull] = retry{}
	if initial || routes != nil {
		s.retries[retryRoutes] = retry{}
	}
	s.mu.Unlock()
	if pr := probeOf(fcfg); pr.ping {
		s.Log.Info("backend probe sends PING to service health-check", "port", pr.port)
	} else if pr.port == 0 {
		s.Log.Info("backend probe has no plain login port, so every backend counts as unreachable", "reason", pr.why)
	} else {
		s.Log.Info("backend probe reads the banner on every login port", "ports", portList(pr.ports), "reason", pr.why)
	}
	s.Log.Info("configuration loaded", "initial", initial, "doveconf_runs", snap.Runs,
		"listeners", len(snap.Listeners), "local_names", len(snap.LocalNames), "routes", s.routeCount(),
		"backends", len(backends), "took", time.Since(start).Round(time.Millisecond).String())
	return nil
}

// BuildFrontendConfig checks a loaded snapshot as the master and the login processes do
// at startup and builds what the sessions use.
func BuildFrontendConfig(snap *doveconf.Snapshot) (*frontend.Config, error) {
	fc := &frontend.Config{Snap: snap, TLS: map[*doveconf.Settings]*tlsconf.Built{}, SSLErr: map[*doveconf.Settings]error{},
		SSLSet: map[*doveconf.Settings]*doveconf.Settings{}}
	cache := tlsconf.NewCache()
	for _, p := range snap.FrontProtocols() {
		base := snap.Settings(p, netip.Addr{}, netip.Addr{}, "")
		contexts := snap.SettingsOf(p)
		canStart := handshakeCanStart(snap, p)
		if p == lmtpProto {
			contexts = snap.LMTPTLSContexts()
			var err error
			if canStart, fc.LMTPSSLDisabled, err = lmtpSSL(snap, base, cache); err != nil {
				return nil, err
			}
		}
		for _, st := range contexts {
			// lmtp reads the TLS settings of a context only for a handshake.
			if p != lmtpProto || canStart {
				tst, expErr, err := frontend.TLSAtLoad(st)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", p, err)
				}
				if expErr != nil {
					// login-common's main reads the protocol's settings before it
					// serves anyone and stops when they do not expand. lmtp goes on.
					if st == base && p != lmtpProto {
						return nil, fmt.Errorf("%s: %w", p, expErr)
					}
					fc.SSLErr[st] = expErr
					fc.TLS[st] = &tlsconf.Built{Settings: st, Err: expErr}
				} else {
					fc.SSLSet[st] = tst
					b, err := cache.Build(tst)
					if err != nil {
						return nil, fmt.Errorf("tls: %w", err)
					}
					b.Settings = st
					fc.TLS[st] = b
				}
			}
			// The settings Dovecot's lmtp reads take its own tables.
			if st.LMTP != nil {
				if err := frontend.LMTPVarCheck(st); err != nil {
					return nil, err
				}
			} else {
				own := [][2]string{{"login_greeting", st.LoginGreeting}}
				for _, e := range st.LoginTrustedNetworksRaw {
					own = append(own, [2]string{"login_trusted_networks", e})
				}
				for _, c := range own {
					if err := frontend.VarExpandCheck(c[0], c[1]); err != nil {
						return nil, err
					}
				}
			}
			checks := [][2]string{{"managesieve_implementation_string", st.ImplementationString}}
			for _, kv := range st.IMAPIDSend {
				checks = append(checks, [2]string{"imap_id_send", kv[0]}, [2]string{"imap_id_send", kv[1]})
			}
			for _, l := range []struct{ name, v string }{{"imap_capability", st.IMAPCapability},
				{"managesieve_sieve_capability", st.SieveCapability}, {"managesieve_notify_capability", st.NotifyCapability},
				{"managesieve_extlists_capability", st.ExtlistsCapability}} {
				for _, e := range strings.Fields(l.v) {
					checks = append(checks, [2]string{l.name, e})
				}
			}
			checks = append(checks, st.LoginUnused...)
			for _, c := range checks {
				if err := frontend.VarExpandCheck(c[0], c[1]); err != nil {
					return nil, err
				}
			}
		}
		// client_sni_callback switches to the context of the SNI name of the same
		// addresses whatever its ssl, so a handshake that starts on settings of the
		// group with ssl on, named or not, reaches it. lmtp starts the handshake on its
		// context whatever its ssl.
		if !canStart {
			continue
		}
		if p == lmtpProto {
			for _, st := range contexts {
				var uns *tlsconf.Unsupported
				if errors.As(fc.TLS[st].Err, &uns) {
					return nil, fmt.Errorf("tls: %w", uns)
				}
			}
			continue
		}
		for _, g := range snap.NamedSettings(p) {
			var uns *tlsconf.Unsupported
			if g.Named.SSL == "no" && errors.As(fc.TLS[g.Named].Err, &uns) &&
				slices.ContainsFunc(g.Group, func(st *doveconf.Settings) bool { return st.SSL != "no" }) {
				return nil, fmt.Errorf("tls: %w", uns)
			}
		}
	}
	fc.HAProxyNets = map[string][]doveconf.Network{}
	fc.HAProxyTimeout = map[string]time.Duration{}
	for _, p := range snap.FrontProtocols() {
		if st := snap.Settings(p, netip.Addr{}, netip.Addr{}, ""); st != nil {
			nets := st.HAProxyTrustedNetworks
			if strings.Contains(st.HAProxyTrustedNetworksRaw, "%") {
				v, err := frontend.HAProxyExpand(st.HAProxyTrustedNetworksRaw, p)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", p, err)
				}
				var w string
				if nets, w = doveconf.HAProxyNetworks(v); w != "" && !slices.Contains(snap.Warnings, w) {
					snap.Warnings = append(snap.Warnings, w)
				}
			}
			fc.HAProxyNets[p] = nets
			if strings.Contains(st.HAProxyTimeoutRaw, "%") {
				v, err := frontend.StartupExpand("haproxy_timeout", st.HAProxyTimeoutRaw, p)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", p, err)
				}
				d, err := doveconf.ParseDuration(v)
				if err != nil {
					return nil, fmt.Errorf("%s: master_service settings: Failed to parse configuration: Invalid setting haproxy_timeout=%s (before expansion: %s): %w", p, v, st.HAProxyTimeoutRaw, err)
				}
				fc.HAProxyTimeout[p] = d
			}
		}
	}
	fc.BackendPorts = backendPorts(snap)
	return fc, nil
}

// handshakeCanStart reports a TLS handshake for proto: on an ssl listener, which the
// master binds only when the global ssl is not no, or with STARTTLS, which needs
// login_ssl_initialized, set when the login process's own settings have ssl on.
func handshakeCanStart(snap *doveconf.Snapshot, proto string) bool {
	if snap.GlobalSSL != "no" && slices.ContainsFunc(snap.Listeners, func(ln doveconf.Listener) bool { return ln.Protocol == proto && ln.SSL }) {
		return true
	}
	st := snap.Settings(proto, netip.Addr{}, netip.Addr{}, "")
	return st != nil && st.SSL != "no"
}

// lmtpSSL follows master_service_ssl_ctx_init, which each lmtp process runs before it
// takes a connection: it reads the base ssl settings, and builds their context unless
// ssl is no. Where either fails, lmtp logs it and offers no STARTTLS, and an ssl
// listener still starts each handshake on the settings of its connection. lmtpSSL
// reports whether an lmtp handshake can start and that log line.
func lmtpSSL(snap *doveconf.Snapshot, base *doveconf.Settings, cache *tlsconf.Cache) (bool, string, error) {
	listener := slices.ContainsFunc(snap.Listeners, func(ln doveconf.Listener) bool { return ln.Protocol == lmtpProto && ln.SSL && snap.Binds(ln) })
	at := frontend.TLSAtLoad
	if !listener {
		at = frontend.TLSAtStart
	}
	tst, expErr, err := at(base)
	switch {
	case err != nil:
		if listener || base.SSL != "no" {
			return false, "", fmt.Errorf("lmtp: %w", err)
		}
		return false, "", nil
	case expErr != nil:
		return listener, expErr.Error() + " - disabling SSL", nil
	case base.SSL == "no":
		return listener, "", nil
	}
	b, err := cache.Build(tst)
	if err != nil {
		return false, "", fmt.Errorf("tls: %w", err)
	}
	if b.Err != nil {
		return listener, "SSL context initialization failed, disabling SSL: " + b.Err.Error(), nil
	}
	return true, "", nil
}

func backendPorts(snap *doveconf.Snapshot) map[string]int {
	ports := map[string]int{}
	for _, p := range snap.FrontProtocols() {
		for _, ln := range snap.Listeners {
			if ln.Protocol != p || ln.SSL || ln.HAProxy {
				continue
			}
			if ports[p] == 0 || ln.Name == p {
				ports[p] = ln.Port
			}
		}
	}
	return ports
}

func listenTargets(ln doveconf.Listener) ([]lnKey, error) {
	var out []lnKey
	port := strconv.Itoa(ln.Port)
	for _, a := range ln.Listen {
		switch a {
		case "*":
			out = append(out, lnKey{ln.Protocol, ln.Name, "tcp4", net.JoinHostPort("0.0.0.0", port)})
		case "::", "[::]":
			out = append(out, lnKey{ln.Protocol, ln.Name, "tcp6", net.JoinHostPort("::", port)})
		default:
			ips, err := doveconf.ResolveListen(a)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				nw := "tcp4"
				if ip.Is6() {
					nw = "tcp6"
				}
				out = append(out, lnKey{ln.Protocol, ln.Name, nw, net.JoinHostPort(ip.String(), port)})
			}
		}
	}
	return out, nil
}

// backendTLSChanged reports whether backend.tls differs between two loads: its
// presence, its CA file or the certificates in it, or the backends in plaintext.
func backendTLSChanged(a, b *config.BackendTLS) bool {
	if a == nil || b == nil {
		return a != b
	}
	return a.CAFile != b.CAFile || !a.Roots.Equal(b.Roots) || !slices.Equal(slices.Sorted(slices.Values(a.Plaintext)), slices.Sorted(slices.Values(b.Plaintext)))
}

// dropIdle ends the LMTP sessions that backend.reuse keeps to backend id, or to every
// backend for "".
func (s *Server) dropIdle(id string) {
	n := 0
	if id == "" {
		n = s.lmtp.reuse.DropAll()
	} else {
		n = s.lmtp.reuse.Drop(id)
	}
	if n > 0 {
		s.Log.Debug("closed idle LMTP sessions", "backend", id, "count", n)
	}
}

// backendTLS is cfg's backend.tls for the dials to the backends, nil without one.
func backendTLS(cfg *config.Config) *backend.TLS {
	t := cfg.Backend.TLS
	if t == nil {
		return nil
	}
	return backend.NewTLS(t.Roots, t.Plaintext, cfg.Backend.Timeout.Connect)
}

func (s *Server) setListeners(snap *doveconf.Snapshot, extra ...doveconf.Listener) {
	want := map[lnKey]frontend.Listener{}
	unresolved := map[[2]string]frontend.Listener{}
	for _, ln := range append(slices.Clone(snap.Listeners), extra...) {
		// service_create_inet_listeners skips ssl listeners when the global ssl is no.
		if ln.SSL && snap.GlobalSSL == "no" {
			s.Log.Warn("SSL is disabled because global ssl=no, ignoring ssl=yes for this listener", "listener", ln.Name)
			continue
		}
		spec := frontend.Listener{Proto: ln.Protocol, Name: ln.Name, NameSetting: ln.NameSetting, SSL: ln.SSL, HAProxy: ln.HAProxy}
		keys, err := listenTargets(ln)
		if err != nil {
			s.Log.Error("cannot resolve listen address", "listener", ln.Name, "err", err)
			unresolved[[2]string{ln.Protocol, ln.Name}] = spec
			continue
		}
		for _, k := range keys {
			want[k] = spec
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return
	}
	for k := range s.bound {
		if spec, ok := unresolved[[2]string{k.proto, k.name}]; ok {
			want[k] = spec
		}
	}
	s.want = want
	for k, bl := range s.bound {
		spec, ok := want[k]
		if !ok {
			_ = bl.ln.Close()
			delete(s.bound, k)
			s.Log.Info("listener closed", "listener", k.name, "addr", k.addr)
			continue
		}
		bl.spec.Store(&spec)
	}
	s.bindMissingLocked()
}

func (s *Server) bindMissingLocked() {
	if s.stopped {
		return
	}
	for k, spec := range s.want {
		if _, ok := s.bound[k]; ok {
			continue
		}
		ln, err := (&net.ListenConfig{}).Listen(s.ctx, k.network, k.addr)
		if err != nil {
			// A deliberate difference: Dovecot fails to start on "::" without IPv6.
			if host, _, _ := net.SplitHostPort(k.addr); host == "::" && errors.Is(err, syscall.EAFNOSUPPORT) {
				s.Log.Debug("IPv6 is not available; skipping", "listener", k.name, "addr", k.addr)
				delete(s.want, k)
				continue
			}
			s.Log.Error("cannot bind listener", "listener", k.name, "addr", k.addr, "err", err)
			s.metrics.ListenerBind(false)
			continue
		}
		s.metrics.ListenerBind(true)
		bl := &boundListener{key: k, ln: ln}
		sp := spec
		bl.spec.Store(&sp)
		s.bound[k] = bl
		s.Log.Info("listening", "proto", k.proto, "listener", k.name, "addr", k.addr, "ssl", spec.SSL, "haproxy", spec.HAProxy)
		go s.acceptLoop(bl)
	}
}

func (s *Server) acceptLoop(bl *boundListener) {
	var delay time.Duration
	for {
		c, err := bl.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else if delay < time.Second {
				delay *= 2
			}
			s.Log.Warn("accept failed", "addr", bl.key.addr, "err", err)
			time.Sleep(delay)
			continue
		}
		delay = 0
		spec := *bl.spec.Load()
		if isDoveadm(spec.Proto) {
			go s.doveadm.Serve(s.ctx, c, spec.Proto == doveadmHTTP, spec.HAProxy)
			continue
		}
		go frontend.Serve(s.ctx, s.deps.Load(), s.fcfg.Load(), spec, c)
	}
}

func (s *Server) currentAuth() *authclient.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auth
}

func (s *Server) track(sess *frontend.Session) func() {
	s.smu.Lock()
	s.sessions[sess] = struct{}{}
	s.smu.Unlock()
	return func() {
		s.smu.Lock()
		delete(s.sessions, sess)
		s.smu.Unlock()
	}
}

func (s *Server) SessionCount() int {
	s.smu.Lock()
	defer s.smu.Unlock()
	return len(s.sessions)
}

func (s *Server) loggedInCount() int {
	s.smu.Lock()
	sessions := make([]*frontend.Session, 0, len(s.sessions))
	for sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.smu.Unlock()
	n := 0
	for _, sess := range sessions {
		if sess.LoggedIn() {
			n++
		}
	}
	return n
}

func (s *Server) setReach(id string, ok bool) {
	s.rmu.Lock()
	if !s.reachIDs[id] {
		s.rmu.Unlock()
		return
	}
	prev, seen := s.reach[id]
	s.reach[id] = reachState{ok: ok, at: time.Now()}
	s.metrics.Reachable(id, ok)
	s.rmu.Unlock()
	if !seen || prev.ok != ok {
		s.Log.Info("backend reachability", "backend", id, "reachable", ok)
	}
	if !ok {
		if s.pool != nil {
			s.pool.FlushBackend(id, cache.KillBackend)
		}
		s.dropIdle(id)
	}
}

var errSwapped = errors.New("dovecot.conf changed during the load")

// Loaded is what the watcher compares: the fingerprints of dovecot.conf, the files its
// <file values name and the TLS files, and those <file targets.
type Loaded struct {
	FP   string
	Refs []string
}

// LoadDovecot loads dovecot.conf through doveconf and builds what the sessions use. It
// starts over while dovecot.conf, a <file target, a file doveconf reads for an
// !include or a TLS file changes under it, so the result comes from one set of files.
// wrap, when set, wraps the runner of each attempt.
func LoadDovecot(ctx context.Context, cfg *config.Config, log *slog.Logger, wrap func(doveconf.OptsRunner) doveconf.OptsRunner) (*doveconf.Snapshot, *frontend.Config, Loaded, error) {
	for {
		var inner doveconf.OptsRunner = doveconf.ExecRunner{Path: cfg.Dovecot.Doveconf, Config: cfg.Dovecot.Config}
		if wrap != nil {
			inner = wrap(inner)
		}
		sc := &swapCheck{inner: inner, cfg: cfg, fp: dovecotFP(cfg)}
		loader := &doveconf.Loader{Runner: sc, Expand: frontend.MasterExpand, ConfigFile: cfg.Dovecot.Config, SubmissionMode: cfg.SubmissionMode(),
			Doveadm: cfg.DoveadmSettings(), DoveadmClientOnly: !cfg.Doveadm.Proxy}
		snap, err := loader.Load(ctx)
		if err != nil && ctx.Err() != nil {
			return nil, nil, Loaded{}, err
		}
		if sc.restart(log) {
			continue
		}
		if err != nil {
			return nil, nil, Loaded{}, err
		}
		// doveconf reads every !include target too, which only a second dump shows.
		end, err := sc.RunOpts(ctx, doveconf.RunOpts{}, "-P", "-n")
		if sc.restart(log) {
			continue
		}
		if err == nil && sc.dump != nil && !bytes.Equal(end, sc.dump) {
			log.Info("a file dovecot.conf reads changed during the load; loading it again")
			continue
		}
		if err != nil {
			return nil, nil, Loaded{}, err
		}
		snap.Runs++
		if len(sc.unwatched) > 0 {
			log.Info("a relative <file target is not watched; changes to it are read at SIGHUP", "files", sc.unwatched)
		}
		addOwnListeners(cfg, snap)
		cfp := certFP(snap)
		fcfg, err := BuildFrontendConfig(snap)
		if certFP(snap) != cfp {
			log.Info("a TLS file changed during the load; loading again")
			continue
		}
		if err != nil {
			return nil, nil, Loaded{}, err
		}
		// The userdb fields of a login, from the master REQUEST or a USER lookup, are
		// the only ones auth has not checked against auth_proxy_self.
		if cfg.Dovecot.Auth.MasterSocket != "" || cfg.Dovecot.Auth.UserdbSocket != "" {
			self, n, err := proxySelf(ctx, sc, snap, log)
			snap.Runs += n
			if sc.restart(log) {
				continue
			}
			if err != nil {
				return nil, nil, Loaded{}, err
			}
			fcfg.ProxySelf = self
		}
		if cfg.BansOn() != nil {
			delays, n, err := authFailureDelay(ctx, sc, snap)
			snap.Runs += n
			if sc.restart(log) {
				continue
			}
			if err != nil {
				return nil, nil, Loaded{}, err
			}
			fcfg.AuthFailureDelay = delays
		}
		fcfg.DirectTLS = frontend.NewDirectTLS(doveconf.ExecRunner{Path: cfg.Dovecot.Doveconf, Config: cfg.Dovecot.Config})
		fcfg.Submission = frontend.NewSubmissionConfig(snap, cfg.Submission)
		return snap, fcfg, Loaded{FP: sc.fp + "|" + sc.refsFP + "|" + cfp, Refs: sc.refs}, nil
	}
}

// swapCheck runs doveconf only while dovecot.conf, and the <file targets once the raw
// dump has named them, have the fingerprints the load took first. It keeps the first
// -x dump.
type swapCheck struct {
	inner     doveconf.OptsRunner
	cfg       *config.Config
	fp        string
	mu        sync.Mutex
	named     bool
	refs      []string
	refFPs    []string
	refsFP    string
	unwatched []string
	dump      []byte
}

func (r *swapCheck) Run(ctx context.Context, args ...string) ([]byte, error) {
	return r.RunOpts(ctx, doveconf.RunOpts{}, args...)
}

func (r *swapCheck) RunOpts(ctx context.Context, o doveconf.RunOpts, args ...string) ([]byte, error) {
	if r.changed() {
		return nil, errSwapped
	}
	out, err := r.inner.RunOpts(ctx, o, args...)
	if err == nil && slices.Equal(args, []string{"-P", "-n"}) {
		r.mu.Lock()
		switch {
		case o.Raw && !r.named:
			r.named = true
			r.refs, r.unwatched = doveconf.FileRefs(out, r.dump, filepath.Dir(r.cfg.Dovecot.Config))
			r.refsFP = refsFP(r.refs)
			for _, f := range r.refs {
				r.refFPs = append(r.refFPs, fileFP(f))
			}
		case !o.Raw && r.dump == nil:
			r.dump = out
		}
		r.mu.Unlock()
	}
	return out, err
}

func (r *swapCheck) changed() bool { return r.which() != "" }

// which is the file that changed since the load started: dovecot.conf, a <file target,
// or "" for none.
func (r *swapCheck) which() string {
	r.mu.Lock()
	refs, fps := r.refs, r.refFPs
	r.mu.Unlock()
	if dovecotFP(r.cfg) != r.fp {
		return r.cfg.Dovecot.Config
	}
	for i, f := range refs {
		if fileFP(f) != fps[i] {
			return f
		}
	}
	return ""
}

// restart logs which file changed during the load, if one did.
func (r *swapCheck) restart(log *slog.Logger) bool {
	switch f := r.which(); f {
	case "":
		return false
	case r.cfg.Dovecot.Config:
		log.Info("dovecot.conf changed during the load; loading it again")
	default:
		log.Info("a <file target changed during the load; loading it again", "file", f)
	}
	return true
}

// refsFP covers each <file target.
func refsFP(refs []string) string {
	h := sha256.New()
	for _, f := range refs {
		_, _ = fmt.Fprintln(h, fileFP(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// clusterFP covers the cluster's TLS files.
func clusterFP(cfg *config.Config) string {
	h := sha256.New()
	if cfg.ClusterSet {
		for _, f := range cfg.Cluster.TLSFiles() {
			_, _ = fmt.Fprintln(h, fileFP(f))
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func dovecotFP(cfg *config.Config) string {
	h := sha256.New()
	_, _ = fmt.Fprintln(h, fileFP(cfg.Dovecot.Config))
	_, _ = fmt.Fprintln(h, fileFP(filepath.Dir(cfg.Dovecot.Config)))
	return hex.EncodeToString(h.Sum(nil))
}

func certFP(snap *doveconf.Snapshot) string {
	var files []string
	// Every path tlsconf reads; ssl_server_ca_file holds the CRLs too.
	for _, st := range snap.AllSettings() {
		files = append(files, st.CertFile, st.KeyFile, st.AltCertFile, st.AltKeyFile, st.DHFile, st.CAFile)
	}
	slices.Sort(files)
	files = slices.Compact(files)
	h := sha256.New()
	for _, f := range files {
		if f != "" && !strings.HasPrefix(f, "inline:") {
			_, _ = fmt.Fprintln(h, fileFP(f))
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Server) enforceRoutes() {
	s.smu.Lock()
	sessions := make([]*frontend.Session, 0, len(s.sessions))
	for sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.smu.Unlock()
	for _, sess := range sessions {
		sess.CheckRoute(s.localRouter())
	}
}

func fileFP(p string) string {
	if p == "" {
		return ""
	}
	rp, err := filepath.EvalSymlinks(p)
	if err != nil {
		return p + "|missing"
	}
	fi, err := os.Stat(rp) // #nosec G703 -- a path from dovproxy.yaml, which dovproxy watches as written
	if err != nil {
		return rp + "|missing"
	}
	var ino uint64
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		ino = st.Ino
	}
	return fmt.Sprintf("%s|%d|%d|%d", rp, fi.ModTime().UnixNano(), fi.Size(), ino)
}

// A failed reload keeps the running state.
// RequestReload queues a full reload for SIGHUP; while one runs, at most one more waits.
func (s *Server) RequestReload() {
	select {
	case s.hup <- struct{}{}:
	default:
	}
}

func (s *Server) hupLoop() {
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.hup:
			_ = s.cycle(true, "SIGHUP")
		}
	}
}

// Reload runs a full reload, as a SIGHUP does. While a routing file change waits for its
// second poll it returns nil at once and the watcher's next poll does the reload.
func (s *Server) Reload(reason string) error { return s.cycle(true, reason) }

func (s *Server) fullReload(reason string, routes []byte, routesFP string) error {
	s.Log.Info("reloading", "reason", reason)
	yamlFP := fileFP(s.ConfigPath)
	cfg, err := config.Load(s.ConfigPath)
	if err == nil {
		err = s.apply(cfg, yamlFP, false, routes, routesFP)
	} else {
		s.metrics.ConfigLoad(false, 0, 0)
	}
	if err != nil {
		s.Log.Error("reload failed; keeping the running configuration", "err", err)
	}
	return err
}

// An empty or broken routing file may be half written, so the old routes stay.
func (s *Server) reloadRoutes(data []byte) error {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	users, err := route.Parse(data)
	if err == nil && len(users) == 0 {
		err = errors.New("the file is empty")
	}
	if err != nil {
		s.Log.Error("routing file reload failed; keeping the running routes", "err", err)
		return err
	}
	var backends []route.Backend
	for _, b := range cfg.Backend.Static {
		backends = append(backends, route.Backend{ID: b.ID, Address: b.Address})
	}
	if err := route.CheckDefault(users, backends); err != nil {
		s.Log.Error("routing file reload failed; keeping the running routes", "err", err)
		return err
	}
	for _, id := range s.router.Set(users, backends) {
		s.Log.Warn("routing file names a backend that is not in backend.static; its users get a temp failure", "backend", id)
	}
	s.pool.FlushBefore(s.router.Gen(), cache.KillEpoch)
	s.users = users
	s.enforceRoutes()
	s.Log.Info("routing file reloaded", "routes", s.router.Len())
	return nil
}

func (s *Server) watchLoop() {
	t := time.NewTicker(watchInterval)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
		if !s.checkWatched() {
			return
		}
	}
}

// A failed reload stores no fingerprint, so a later poll retries it.
func (s *Server) checkWatched() bool {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return false
	}
	s.bindMissingLocked()
	s.mu.Unlock()
	_ = s.cycle(false, "a watched file changed")
	return true
}

// cycle checks one candidate pair: the newest dovproxy.yaml and dovecot.conf, and the
// newest routing file content that read the same on two polls in a row. A full reload
// that is due waits while the routing file has a change that has not passed its second
// poll, then applies both together.
func (s *Server) cycle(forced bool, reason string) error {
	s.cycleMu.Lock()
	defer s.cycleMu.Unlock()
	return s.cycleLocked(forced, reason)
}

func (s *Server) cycleLocked(forced bool, reason string) error {
	if forced {
		s.hupPending = true
	}
	s.mu.Lock()
	cfg, old, refs := s.cfg, s.watchFP, s.fileRefs
	s.mu.Unlock()
	var stable []byte
	var state string
	pending := false
	full, routesFP, caFP := s.watched(cfg, refs)
	if routesFP == old["routes"] {
		s.seen = ""
	} else {
		data, err := os.ReadFile(cfg.Routing.File)
		sum := sha256.Sum256(data)
		state = hex.EncodeToString(sum[:])
		if err != nil {
			state = "unreadable: " + err.Error()
		}
		switch {
		case state != s.seen:
			s.seen = state
			pending = true
		case err != nil:
			if s.retryDue(retryRoutes, state) {
				s.Log.Error("routing file reload failed; keeping the running routes", "err", err)
				s.retryFailed(retryRoutes, state)
			}
		default:
			stable = data
		}
	}
	changed := full != old["yaml"]+"\n"+old["dovecot"]+"|"+old["cluster"]
	if s.hupPending || changed && s.retryDue(retryFull, full) {
		if pending {
			return nil
		}
		s.hupPending = false
		s.dumpAt.Store(nil)
		err := s.fullReload(reason, stable, routesFP)
		s.lastFull, s.lastErr, s.lastDump = full+"\n"+routesFP+"\n"+caFP, err, time.Time{}
		if at := s.dumpAt.Load(); at != nil {
			s.lastDump = *at
		}
		s.fulls.Add(1)
		if err == nil {
			return nil
		}
		if changed {
			s.retryFailed(retryFull, full)
		}
		// The routing file keeps its own path while full reloads fail.
		if stable != nil {
			_ = s.routesAlone(stable, state, routesFP)
		}
		return err
	}
	if stable == nil {
		return nil
	}
	return s.routesAlone(stable, state, routesFP)
}

// routesAlone applies routing file content against the running backends.
func (s *Server) routesAlone(data []byte, state, fp string) error {
	if !s.retryDue(retryRoutes, state) {
		return nil
	}
	if err := s.reloadRoutes(data); err != nil {
		s.retryFailed(retryRoutes, state)
		return err
	}
	s.mu.Lock()
	s.watchFP["routes"] = fp
	s.retries[retryRoutes] = retry{}
	s.retries[retryFull] = retry{}
	s.mu.Unlock()
	s.seen = ""
	return nil
}

func (s *Server) retryDue(i int, state string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.retries[i].due(state, time.Now())
}

func (s *Server) retryFailed(i int, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retries[i].fail(state, time.Now())
}

func (s *Server) probeLoop() {
	for {
		s.mu.Lock()
		cfg := s.cfg
		s.mu.Unlock()
		s.probeBackends(cfg)
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(cfg.Backend.Probe.Interval):
		}
	}
}

// backendProbe is how probeBackends checks a backend: with PING to Dovecot's health-check
// service, or, for the reason why gives, by reading the banner on every login port.
type backendProbe struct {
	port  int
	ping  bool
	ports map[string]int
	why   string
}

func probeOf(fc *frontend.Config) backendProbe {
	why := "service health-check has no inet_listener"
	for _, ln := range fc.Snap.HealthCheck {
		switch {
		case ln.HAProxy:
			why = "inet_listener " + ln.Name + " of service health-check has haproxy = yes"
		case ln.SSL:
			why = "inet_listener " + ln.Name + " of service health-check has ssl = yes"
		case ln.ListenSet:
			why = "service health-check sets listen for inet_listener " + ln.Name
		default:
			return backendProbe{port: ln.Port, ping: true}
		}
	}
	pr := backendProbe{why: why, ports: map[string]int{}}
	for _, p := range doveconf.ProtocolOrder {
		if fc.BackendPorts[p] != 0 {
			pr.ports[p] = fc.BackendPorts[p]
			if pr.port == 0 {
				pr.port = fc.BackendPorts[p]
			}
		}
	}
	return pr
}

// healthPing counts the backend reachable when the health-check script answers PING
// with the line PONG before the timeout.
func healthPing(addr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	c, err := (&net.Dialer{Deadline: deadline}).Dial("tcp", addr)
	if err != nil {
		return false
	}
	defer func() { _ = c.Close() }()
	if c.SetDeadline(deadline) != nil {
		return false
	}
	if _, err = io.WriteString(c, "PING\n"); err != nil {
		return false
	}
	line, err := bufio.NewReaderSize(c, 16).ReadSlice('\n')
	return err == nil && (string(line) == "PONG\n" || string(line) == "PONG\r\n")
}

func (s *Server) probeBackends(cfg *config.Config) {
	pr := probeOf(s.fcfg.Load())
	timeout := min(cfg.Backend.Timeout.Connect, cfg.Backend.Probe.Interval)
	targets := s.probeTargets(cfg)
	var wg sync.WaitGroup
	var mu sync.Mutex
	results := map[string]bool{}
	for id, address := range targets {
		s.rmu.Lock()
		st := s.reach[id]
		s.rmu.Unlock()
		if st.ok && time.Since(st.at) < cfg.Backend.Probe.Interval {
			mu.Lock()
			results[id] = true
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func(id, address string) {
			defer wg.Done()
			ok := false
			if pr.port != 0 {
				start := time.Now()
				if pr.ping {
					ok = healthPing(net.JoinHostPort(address, strconv.Itoa(pr.port)), timeout)
				} else {
					ok = bannerProbe(&s.btls, id, address, pr.ports, timeout)
				}
				s.metrics.BackendProbe(id, ok, time.Since(start))
			}
			mu.Lock()
			results[id] = ok
			mu.Unlock()
			s.setReach(id, ok)
		}(id, address)
	}
	wg.Wait()
	if s.cluster != nil {
		ctx, cancel := context.WithTimeout(s.ctx, cfg.Backend.Probe.Interval)
		s.cluster.ReportProbes(ctx, results)
		cancel()
	}
}

func (s *Server) heartbeatLoop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
		s.mu.Lock()
		now := time.Now()
		s.mu.Unlock()
		s.smu.Lock()
		s.heartbeat.Store(now.UnixNano())
		s.smu.Unlock()
	}
}

func (s *Server) Ready(ctx context.Context) []string {
	if !s.readyOnce.Load() {
		return []string{"starting"}
	}
	var why []string
	for _, c := range s.readyChecks(ctx) {
		why = append(why, c.why...)
	}
	slices.Sort(why)
	return why
}

// readyCheck is one readiness check by name, with why it fails, if it does.
type readyCheck struct {
	name string
	why  []string
}

func (s *Server) readyChecks(ctx context.Context) []readyCheck {
	checks := []readyCheck{{name: "draining"}, {name: "auth"}, {name: "listeners"}, {name: "backends"}}
	if s.draining.Load() {
		checks[0].why = []string{"draining"}
	}
	if err := s.probeAuth(ctx); err != nil {
		checks[1].why = []string{"auth: " + err.Error()}
	}
	s.mu.Lock()
	for k := range s.want {
		if _, ok := s.bound[k]; !ok {
			checks[2].why = append(checks[2].why, fmt.Sprintf("listener %s %s is not bound", k.name, k.addr))
		}
	}
	if len(s.want) == 0 && !s.stopped {
		checks[2].why = append(checks[2].why, "no client listeners configured")
	}
	s.mu.Unlock()
	checks[3].why = s.backendsReady()
	return slices.Concat(checks, s.leaseCheck())
}

var readyDesc = prometheus.NewDesc("dovproxy_ready", "1 when the readiness check passes, 0 when it fails, by check.", []string{"check"}, nil)

// readyCollector runs the readiness checks at each scrape.
type readyCollector struct{ s *Server }

func (c readyCollector) Describe(ch chan<- *prometheus.Desc) { ch <- readyDesc }

func (c readyCollector) Collect(ch chan<- prometheus.Metric) {
	for _, r := range c.s.readyChecks(context.Background()) {
		v := 1.0
		if len(r.why) > 0 {
			v = 0
		}
		ch <- prometheus.MustNewConstMetric(readyDesc, prometheus.GaugeValue, v, r.name)
	}
}

func (s *Server) probeAuth(ctx context.Context) error {
	s.amu.Lock()
	defer s.amu.Unlock()
	if time.Since(s.authAt) < authProbeCache {
		return s.authErr
	}
	s.mu.Lock()
	auth := s.auth
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), authProbeLimit)
	defer cancel()
	probe := &authclient.Client{Path: auth.Path, Timeout: authProbeLimit}
	_, err := probe.Probe(ctx)
	s.authAt, s.authErr = time.Now(), err
	return err
}

func (s *Server) startAdmin(addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		age := time.Since(time.Unix(0, s.heartbeat.Load()))
		if age > 10*time.Second {
			http.Error(w, fmt.Sprintf("event loop stalled for %s\n", age.Round(time.Second)), http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		why := s.Ready(r.Context())
		if len(why) > 0 {
			http.Error(w, "not ready\n"+strings.Join(why, "\n")+"\n", http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprintln(w, "ready")
	})
	mux.Handle("/metrics", promhttp.HandlerFor(s.metrics.Reg, promhttp.HandlerOpts{}))
	mux.Handle("/api/", s.adminAPI())
	ln, err := (&net.ListenConfig{}).Listen(s.ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("admin.listen: %w", err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	s.adminSrv = srv
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.Log.Error("admin listener failed", "err", err)
		}
	}()
	s.Log.Info("admin listening", "addr", ln.Addr().String())
	return nil
}

// Drain runs once; a second call waits for the first to finish.
func (s *Server) Drain() { s.drainOnce.Do(s.drain) }

func (s *Server) drain() {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if s.cluster != nil {
		s.cluster.HandOff()
	}
	s.draining.Store(true)
	if s.pool != nil {
		s.pool.Close()
	}
	s.lmtp.reuse.Close()
	s.Log.Info("draining: readiness fails now", "delay", cfg.Drain.Delay.String(), "grace", cfg.Drain.Grace.String())
	time.Sleep(cfg.Drain.Delay)
	s.mu.Lock()
	s.stopped = true
	for k, bl := range s.bound {
		_ = bl.ln.Close()
		delete(s.bound, k)
	}
	s.mu.Unlock()
	s.Log.Info("draining: stopped accepting", "sessions", s.SessionCount())
	deadline := time.Now().Add(cfg.Drain.Grace)
	for {
		s.metrics.DrainOpenSessions(s.loggedInCount())
		if !time.Now().Before(deadline) || s.SessionCount() == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	s.smu.Lock()
	left := make([]*frontend.Session, 0, len(s.sessions))
	for sess := range s.sessions {
		left = append(left, sess)
	}
	s.smu.Unlock()
	s.Log.Info("draining: grace period over", "sessions", len(left))
	for _, sess := range left {
		go sess.Bye()
	}
	end := time.Now().Add(byeWait)
	for s.SessionCount() > 0 {
		if now := time.Now(); !now.Before(end) && !s.heldAfter(now) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.metrics.DrainOpenSessions(s.loggedInCount())
	s.Log.Info("drained", "sessions_left", s.SessionCount())
}

// heldAfter reports an LMTP session that owes the client its replies past now.
func (s *Server) heldAfter(now time.Time) bool {
	s.smu.Lock()
	defer s.smu.Unlock()
	for sess := range s.sessions {
		if sess.HeldUntil().After(now) {
			return true
		}
	}
	return false
}

func (s *Server) Close() {
	if s.adminSrv != nil {
		_ = s.adminSrv.Close()
	}
	if s.doveadm != nil {
		s.doveadm.Close()
	}
	if s.pool != nil {
		s.pool.Close()
	}
	s.lmtp.reuse.Close()
	s.mu.Lock()
	auth := s.auth
	s.mu.Unlock()
	if auth != nil {
		auth.Close()
	}
	if s.stopJobs != nil {
		s.stopJobs()
	}
	s.stopBans()
	if s.cluster != nil {
		s.cluster.Close()
	}
	if s.valkey != nil {
		s.valkey.Close()
	}
	s.cancel()
}

// CacheStats are the cache counts for the metrics.
func (s *Server) CacheStats() cache.Snapshot { return s.stats.Snapshot() }

// LogStats logs the cache counts with the goroutine and thread counts, on SIGUSR1.
func (s *Server) LogStats() {
	st := s.stats.Snapshot()
	threads := -1
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "Threads:"); ok {
				threads, _ = strconv.Atoi(strings.TrimSpace(v))
			}
		}
	}
	kills := make([]string, 0, len(st.Kills))
	for k, v := range st.Kills {
		kills = append(kills, fmt.Sprintf("%s=%d", k, v))
	}
	slices.Sort(kills)
	s.Log.Info("stats", "goroutines", runtime.NumGoroutine(), "threads", threads, "sessions", s.SessionCount(),
		"parked", st.Parked, "parks", st.Parks, "session_hits", st.SessionHits, "session_misses", st.SessionMisses,
		"auth_calls", st.AuthCalls, "auth_hits", st.AuthHits, "auth_misses", st.AuthMisses,
		"auth_entries", s.authCache.Len(), "kills", strings.Join(kills, ","))
}
