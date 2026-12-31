// Package metrics holds the proxy's Prometheus metrics, which /metrics on the admin port
// serves. Labels use Dovecot's names and values. No metric has a user label. A nil
// *Proxy counts nothing.
package metrics

import (
	"net"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	dto "github.com/prometheus/client_model/go"
)

// Version is the dovproxy release, set at build time with -ldflags -X.
var Version string

const ns = "dovproxy"

// Proxy is one proxy's registry and metrics.
type Proxy struct {
	Reg *prometheus.Registry

	AuthSuccesses      *prometheus.CounterVec
	AuthFailures       *prometheus.CounterVec
	AuthSuccessSeconds *prometheus.CounterVec
	Logins             *prometheus.CounterVec
	ListenerConns      *prometheus.GaugeVec
	ConnsByPort        *prometheus.CounterVec
	Sessions           *prometheus.GaugeVec
	SessionsFinished   *prometheus.CounterVec
	SessionSeconds     *prometheus.HistogramVec
	IMAPCommands       *prometheus.CounterVec
	ClosedBeforeLogin  *prometheus.CounterVec
	TLSHandshakes      *prometheus.CounterVec
	ProxyHeaders       *prometheus.CounterVec
	NologinRefusals    *prometheus.CounterVec
	TempFailures       *prometheus.CounterVec

	Parked        *prometheus.GaugeVec
	Parks         *prometheus.CounterVec
	Checkouts     *prometheus.CounterVec
	Kills         *prometheus.CounterVec
	ProbeSeconds  *prometheus.HistogramVec
	ParkedSeconds *prometheus.HistogramVec

	AuthCacheHits     prometheus.Counter
	AuthCacheMisses   prometheus.Counter
	AuthCacheExpiries prometheus.Counter
	AuthCacheDrops    *prometheus.CounterVec

	BackendConns         *prometheus.GaugeVec
	BackendDialSeconds   *prometheus.HistogramVec
	BackendLoginSeconds  *prometheus.HistogramVec
	BackendLoginFailures *prometheus.CounterVec
	BackendReachable     *prometheus.GaugeVec
	BackendProbeSeconds  *prometheus.HistogramVec
	BackendProbes        *prometheus.CounterVec

	ConfigLoads       *prometheus.CounterVec
	DoveconfRuns      prometheus.Counter
	ConfigLoadSeconds prometheus.Histogram
	ListenerBinds     *prometheus.CounterVec
	DrainOpen         prometheus.Gauge

	SubmissionLogins   *prometheus.CounterVec
	SubmissionMessages *prometheus.CounterVec

	LMTP lmtpMetrics
}

func counter(name, help string, labels ...string) *prometheus.CounterVec {
	return prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: name, Help: help}, labels)
}

func gauge(name, help string, labels ...string) *prometheus.GaugeVec {
	return prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: ns, Name: name, Help: help}, labels)
}

func histogram(name, help string, buckets []float64, labels ...string) *prometheus.HistogramVec {
	return prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: ns, Name: name, Help: help, Buckets: buckets}, labels)
}

var (
	fastBuckets    = prometheus.ExponentialBuckets(0.0005, 2, 16)
	sessionBuckets = prometheus.ExponentialBuckets(1, 4, 9)
	parkedBuckets  = prometheus.ExponentialBuckets(1, 2, 10)
	loadBuckets    = prometheus.ExponentialBuckets(0.05, 2, 10)
)

// New makes the proxy's metrics, with the build info and process collectors.
func New() *Proxy {
	m := &Proxy{
		Reg: prometheus.NewRegistry(),
		AuthSuccesses: counter("auth_successes_total", "Logins Dovecot auth accepted, or the auth cache accepted, by protocol, mechanism and auth cache result.",
			"protocol", "mechanism", "cache"),
		AuthFailures: counter("auth_failures_total", "Logins Dovecot auth refused, by protocol, mechanism and auth cache result.",
			"protocol", "mechanism", "cache"),
		AuthSuccessSeconds: counter("auth_successes_duration_seconds_total", "Time from the auth request to auth's OK, summed over the logins the auth cache missed.",
			"protocol", "mechanism"),
		Logins: counter("logins_total", "Client logins that got the proxy's OK reply, by protocol, Dovecot's transport, TLS version and TLS cipher.",
			"protocol", "transport", "tls_protocol", "tls_cipher"),
		ListenerConns: gauge("listener_connections", "Open client connections by local port and protocol.", "local_port", "protocol"),
		ConnsByPort:   counter("connections_by_port_total", "Client connections accepted, by local port and protocol.", "local_port", "protocol"),
		Sessions:      gauge("logged_in_sessions", "Client sessions logged in now, by protocol and TLS version.", "protocol", "tls_protocol"),
		SessionsFinished: counter("sessions_finished_total", "Client sessions that logged in and ended, by protocol.",
			"protocol"),
		SessionSeconds: histogram("session_duration_seconds", "Time from login to the end of a client session, by protocol.", sessionBuckets, "protocol"),
		IMAPCommands: counter("imap_commands_total", "IMAP commands dovproxy answered itself (kind answered) or sent to a backend on its own (kind sent), by command.",
			"cmd_name", "kind"),
		ClosedBeforeLogin: counter("connections_closed_before_login_total", "Client connections that ended before a login, by protocol and reason.",
			"protocol", "reason"),
		TLSHandshakes:   counter("tls_handshakes_total", "Client TLS handshakes that finished, by protocol and mode: implicit or starttls.", "protocol", "mode"),
		ProxyHeaders:    counter("proxy_headers_total", "PROXY headers on haproxy listeners, by protocol and result: accepted or refused.", "protocol", "result"),
		NologinRefusals: counter("nologin_refusals_total", "Logins auth accepted with nologin, which the client got refused, by protocol.", "protocol"),
		TempFailures: counter("temp_failures_total", "Temporary failures sent to clients, by protocol and reason: auth, backend, or relay for a submission relay that failed.",
			"protocol", "reason"),

		Parked: gauge("session_cache_parked", "Backend connections parked in the session cache now, by backend.", "backend"),
		Parks: counter("session_cache_parks_total", "Ends of cache-source IMAP sessions, by backend and result: parked, or why the connection did not park: "+
			"compress_notify, raw_cr, timeout (UNSELECT or IDLE got no answer within probe.timeout), reset_failed (UNSELECT or IDLE failed another way), passdb or other.",
			"backend", "result"),
		Checkouts: counter("session_cache_checkouts_total", "Session cache lookups at login, by backend and result: hit, or why it missed: none (no parked connection served the login), enable (the ENABLE set differed), "+
			"epoch (the epoch changed) or address (the backend kept its ID and moved to a new address).",
			"backend", "result"),
		Kills: counter("session_cache_kills_total", "Parked backend connections closed, by backend and reason.", "backend", "reason"),
		ProbeSeconds: histogram("session_cache_probe_duration_seconds", "Round trip of the session cache's DONE probes, by backend and probe: periodic or checkout.",
			fastBuckets, "backend", "probe"),
		ParkedSeconds: histogram("session_cache_parked_duration_seconds", "How long a backend connection sat parked before a login reused it, by backend.",
			parkedBuckets, "backend"),

		AuthCacheHits:     prometheus.NewCounter(prometheus.CounterOpts{Namespace: ns, Name: "auth_cache_hits_total", Help: "Auth cache lookups that found the credential."}),
		AuthCacheMisses:   prometheus.NewCounter(prometheus.CounterOpts{Namespace: ns, Name: "auth_cache_misses_total", Help: "Auth cache lookups that did not find the credential."}),
		AuthCacheExpiries: prometheus.NewCounter(prometheus.CounterOpts{Namespace: ns, Name: "auth_cache_expiries_total", Help: "Auth cache entries removed because auth.ttl passed."}),
		AuthCacheDrops:    counter("auth_cache_drops_total", "Auth cache entries dropped, by reason.", "reason"),

		BackendConns: gauge("backend_connections", "Open backend connections, parked ones included, by backend and protocol.", "backend", "protocol"),
		BackendDialSeconds: histogram("backend_dial_duration_seconds", "Time to connect to a backend, by backend.",
			fastBuckets, "backend"),
		BackendLoginSeconds: histogram("backend_login_duration_seconds", "Time of the master login on a backend, by backend and protocol.",
			fastBuckets, "backend", "protocol"),
		BackendLoginFailures: counter("backend_login_failures_total", "Backend connections for a client login that failed, by backend, protocol and reason.",
			"backend", "protocol", "reason"),
		BackendReachable: gauge("backend_reachable", "1 when the last check reached the backend, 0 when it did not, by backend.", "backend"),
		BackendProbeSeconds: histogram("backend_probe_duration_seconds", "Round trip of the backend reachability probe, by backend.",
			fastBuckets, "backend"),
		BackendProbes: counter("backend_probes_total", "Backend reachability probes, by backend and result: ok or failed.", "backend", "result"),

		ConfigLoads: counter("config_loads_total", "Loads of dovproxy.yaml and dovecot.conf, by result: ok or failed.", "result"),
		DoveconfRuns: prometheus.NewCounter(prometheus.CounterOpts{Namespace: ns, Name: "doveconf_runs_total",
			Help: "doveconf runs of the config loads that succeeded."}),
		ConfigLoadSeconds: prometheus.NewHistogram(prometheus.HistogramOpts{Namespace: ns, Name: "config_load_duration_seconds",
			Help: "Time of a config load that succeeded.", Buckets: loadBuckets}),
		ListenerBinds: counter("listener_binds_total", "Client listener binds, at start and after, by result: ok or failed.", "result"),
		DrainOpen: prometheus.NewGauge(prometheus.GaugeOpts{Namespace: ns, Name: "drain_open_sessions",
			Help: "Logged-in client sessions still open in a drain, during the grace period and after the BYE wait; 0 when the proxy is not draining."}),
		SubmissionLogins: counter("submission_logins_total", "Submission logins auth accepted, by submission.mode and result: ok, or backend_failed or relay_failed when "+
			"the backend login or the relay connection failed.", "mode", "result"),
		SubmissionMessages: counter("submission_messages_total", "Messages dovproxy relayed in dovecot and own mode, by result: accepted or rejected by the relay, "+
			"too_large for max_mail_size, or relay_failed when the relay connection failed.", "result"),
	}
	build := prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: ns, Name: "build_info", Help: "Always 1, with the dovproxy version and Go version."},
		[]string{"version", "goversion"})
	build.WithLabelValues(version(), runtime.Version()).Set(1)
	m.Reg.MustRegister(build, collectors.NewProcessCollector(collectors.ProcessCollectorOpts{Namespace: ns}),
		m.AuthSuccesses, m.AuthFailures, m.AuthSuccessSeconds, m.Logins, m.ListenerConns, m.ConnsByPort, m.Sessions,
		m.SessionsFinished, m.SessionSeconds, m.IMAPCommands, m.ClosedBeforeLogin, m.TLSHandshakes, m.ProxyHeaders,
		m.NologinRefusals, m.TempFailures, m.Parked, m.Parks, m.Checkouts, m.Kills, m.ProbeSeconds, m.ParkedSeconds,
		m.AuthCacheHits, m.AuthCacheMisses, m.AuthCacheExpiries, m.AuthCacheDrops, m.BackendConns, m.BackendDialSeconds,
		m.BackendLoginSeconds, m.BackendLoginFailures, m.BackendReachable, m.BackendProbeSeconds, m.BackendProbes,
		m.ConfigLoads, m.DoveconfRuns, m.ConfigLoadSeconds, m.ListenerBinds, m.DrainOpen, m.SubmissionLogins, m.SubmissionMessages)
	m.registerLMTP()
	return m
}

func version() string {
	if Version != "" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		return bi.Main.Version
	}
	return "unknown"
}

// Auth counts one answer from Dovecot auth or the auth cache. took is the auth round
// trip, which only an OK the cache missed adds to the duration.
func (m *Proxy) Auth(proto, mech string, hit, ok bool, took time.Duration) {
	if m == nil {
		return
	}
	cache := "miss"
	if hit {
		cache = "hit"
	}
	if !ok {
		m.AuthFailures.WithLabelValues(proto, mech, cache).Inc()
		return
	}
	m.AuthSuccesses.WithLabelValues(proto, mech, cache).Inc()
	if !hit {
		m.AuthSuccessSeconds.WithLabelValues(proto, mech).Add(took.Seconds())
	}
}

// Login counts a login that got its OK reply and returns what counts its end.
func (m *Proxy) Login(proto, transport, tlsProto, tlsCipher string) func() {
	if m == nil {
		return func() {}
	}
	m.Logins.WithLabelValues(proto, transport, tlsProto, tlsCipher).Inc()
	g := m.Sessions.WithLabelValues(proto, tlsProto)
	g.Inc()
	start := time.Now()
	var once sync.Once
	return func() {
		once.Do(func() {
			g.Dec()
			m.SessionsFinished.WithLabelValues(proto).Inc()
			m.SessionSeconds.WithLabelValues(proto).Observe(time.Since(start).Seconds())
		})
	}
}

// Accepted counts a client connection and returns what counts its close.
func (m *Proxy) Accepted(port, proto string) func() {
	if m == nil {
		return func() {}
	}
	m.ConnsByPort.WithLabelValues(port, proto).Inc()
	g := m.ListenerConns.WithLabelValues(port, proto)
	g.Inc()
	return g.Dec
}

func (m *Proxy) IMAPCommand(name, kind string) {
	if m != nil {
		m.IMAPCommands.WithLabelValues(name, kind).Inc()
	}
}

func (m *Proxy) ClosedBefore(proto, reason string) {
	if m != nil {
		m.ClosedBeforeLogin.WithLabelValues(proto, reason).Inc()
	}
}

func (m *Proxy) TLSHandshake(proto, mode string) {
	if m != nil {
		m.TLSHandshakes.WithLabelValues(proto, mode).Inc()
	}
}

func (m *Proxy) ProxyHeader(proto string, ok bool) {
	if m == nil {
		return
	}
	r := "refused"
	if ok {
		r = "accepted"
	}
	m.ProxyHeaders.WithLabelValues(proto, r).Inc()
}

func (m *Proxy) Nologin(proto string) {
	if m != nil {
		m.NologinRefusals.WithLabelValues(proto).Inc()
	}
}

func (m *Proxy) TempFailure(proto, reason string) {
	if m != nil {
		m.TempFailures.WithLabelValues(proto, reason).Inc()
	}
}

// ParkedDelta moves the parked connections of backend by d.
func (m *Proxy) ParkedDelta(backend string, d float64) {
	if m != nil {
		m.Parked.WithLabelValues(backend).Add(d)
	}
}

func (m *Proxy) Park(backend, result string) {
	if m != nil {
		m.Parks.WithLabelValues(backend, result).Inc()
	}
}

func (m *Proxy) Checkout(backend, result string) {
	if m != nil {
		m.Checkouts.WithLabelValues(backend, result).Inc()
	}
}

func (m *Proxy) Kill(backend, reason string) {
	if m != nil {
		m.Kills.WithLabelValues(backend, reason).Inc()
	}
}

func (m *Proxy) Probe(backend, probe string, d time.Duration) {
	if m != nil {
		m.ProbeSeconds.WithLabelValues(backend, probe).Observe(d.Seconds())
	}
}

func (m *Proxy) Reused(backend string, parked time.Duration) {
	if m != nil {
		m.ParkedSeconds.WithLabelValues(backend).Observe(parked.Seconds())
	}
}

func (m *Proxy) AuthCacheLookup(hit bool) {
	if m == nil {
		return
	}
	if hit {
		m.AuthCacheHits.Inc()
	} else {
		m.AuthCacheMisses.Inc()
	}
}

func (m *Proxy) AuthCacheExpired(n int) {
	if m != nil && n > 0 {
		m.AuthCacheExpiries.Add(float64(n))
	}
}

func (m *Proxy) AuthCacheDropped(reason string, n int) {
	if m != nil && n > 0 {
		m.AuthCacheDrops.WithLabelValues(reason).Add(float64(n))
	}
}

// BackendConn counts c as an open connection to backend until its first Close.
func (m *Proxy) BackendConn(c net.Conn, backend, proto string) net.Conn {
	if m == nil {
		return c
	}
	g := m.BackendConns.WithLabelValues(backend, proto)
	g.Inc()
	return &countedConn{Conn: c, done: g.Dec}
}

type countedConn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *countedConn) Close() error {
	c.once.Do(c.done)
	return c.Conn.Close()
}

func (c *countedConn) NetConn() net.Conn { return c.Conn }

func (m *Proxy) BackendDial(backend string, d time.Duration) {
	if m != nil {
		m.BackendDialSeconds.WithLabelValues(backend).Observe(d.Seconds())
	}
}

func (m *Proxy) BackendLogin(backend, proto string, d time.Duration) {
	if m != nil {
		m.BackendLoginSeconds.WithLabelValues(backend, proto).Observe(d.Seconds())
	}
}

func (m *Proxy) BackendLoginFailure(backend, proto, reason string) {
	if m != nil {
		m.BackendLoginFailures.WithLabelValues(backend, proto, reason).Inc()
	}
}

func (m *Proxy) Reachable(backend string, ok bool) {
	if m == nil {
		return
	}
	v := 0.0
	if ok {
		v = 1
	}
	m.BackendReachable.WithLabelValues(backend).Set(v)
}

// ForgetBackend drops the reachability series of a backend no longer configured.
func (m *Proxy) ForgetBackend(backend string) {
	if m != nil {
		m.BackendReachable.DeleteLabelValues(backend)
	}
}

func (m *Proxy) BackendProbe(backend string, ok bool, d time.Duration) {
	if m == nil {
		return
	}
	r := "failed"
	if ok {
		r = "ok"
	}
	m.BackendProbes.WithLabelValues(backend, r).Inc()
	m.BackendProbeSeconds.WithLabelValues(backend).Observe(d.Seconds())
}

// ConfigLoad counts a config load; runs and took count for one that succeeded.
func (m *Proxy) ConfigLoad(ok bool, runs int, took time.Duration) {
	if m == nil {
		return
	}
	if !ok {
		m.ConfigLoads.WithLabelValues("failed").Inc()
		return
	}
	m.ConfigLoads.WithLabelValues("ok").Inc()
	m.DoveconfRuns.Add(float64(runs))
	m.ConfigLoadSeconds.Observe(took.Seconds())
}

func (m *Proxy) ListenerBind(ok bool) {
	if m == nil {
		return
	}
	r := "failed"
	if ok {
		r = "ok"
	}
	m.ListenerBinds.WithLabelValues(r).Inc()
}

func (m *Proxy) DrainOpenSessions(n int) {
	if m != nil {
		m.DrainOpen.Set(float64(n))
	}
}

// SampleCount is the number of observations of a histogram series, for tests.
func SampleCount(o prometheus.Observer) uint64 {
	var d dto.Metric
	if err := o.(prometheus.Metric).Write(&d); err != nil {
		return 0
	}
	return d.GetHistogram().GetSampleCount()
}
