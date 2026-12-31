package frontend

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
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
	"dovproxy/internal/config"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/metrics"
	"dovproxy/internal/ossl"
	"dovproxy/internal/proxyproto"
	"dovproxy/internal/route"
	"dovproxy/internal/tlsconf"
	"dovproxy/internal/userdb"
	"dovproxy/internal/userfields"
	"dovproxy/internal/zlib"
)

const (
	preLoginTimeout = 3 * time.Minute
	maxBadCommands  = 3
	byeFollow       = 3 * time.Second
	noticeWait      = time.Second
)

// CLIENT_OUTPUT_TIMEOUT_MSECS in imap-client.c: a client may read nothing for this long.
var clientOutputTimeout = 5 * time.Minute

type Deps struct {
	Auth           *authclient.Client
	CurrentAuth    func() *authclient.Client
	Router         route.Router
	Dialer         *backend.Dialer
	MasterUser     string
	MasterPassFile string
	LoginTimeout   time.Duration
	Log            *slog.Logger
	OnBackend      func(id string, ok bool)
	Track          func(s *Session) func()
	// CacheSources are cache.sources. AuthCache and Pool are the auth and session caches,
	// shared by every session; either may be nil.
	CacheSources []netip.Prefix
	AuthCache    *cache.AuthCache
	Pool         *cache.Pool
	Stats        *cache.Stats
	Metrics      *metrics.Proxy
	// Userdb looks a user up after auth accepted the login; nil skips the lookup.
	Userdb *userdb.Client
	// Master answers the master REQUEST for a login's own auth request, nil without
	// a master socket.
	Master *userdb.Client
	// Backends are the backends a host field can name and a redirect may not lead to.
	Backends func() []route.Backend
	// DirectHosts records connects to direct hosts for proxy_host_immediate_failure_after.
	DirectHosts *DirectHosts
	// LMTP runs an LMTP connection once its PROXY header is done.
	LMTP func(ctx context.Context, c *LMTPConn)
	// Logins counts each user's logins from their route to the end of the backend login
	// and the route check after it.
	Logins *route.InFlight
	// Bans bans users and address ranges; nil bans nothing.
	Bans *bans.Engine
}

type Config struct {
	Snap *doveconf.Snapshot
	// Submission is nil with submission off.
	Submission *SubmissionConfig
	// HAProxyNets are haproxy_trusted_networks for each protocol, expanded at load.
	HAProxyNets map[string][]doveconf.Network
	// HAProxyTimeout is haproxy_timeout for each protocol, where a variable made the
	// load expand it.
	HAProxyTimeout  map[string]time.Duration
	TLS             map[*doveconf.Settings]*tlsconf.Built
	BackendPorts    map[string]int
	PreLoginTimeout time.Duration
	// SSLErr is why expanding the ssl settings fails at each lookup, for settings with
	// variables that have one value for the life of the config.
	SSLErr map[*doveconf.Settings]error
	// SSLSet are the settings with their ssl settings expanded at load (TLSAtLoad).
	SSLSet map[*doveconf.Settings]*doveconf.Settings
	// ProxySelf are the addresses of auth_proxy_self for each protocol.
	ProxySelf map[string][]netip.Addr
	// AuthFailureDelay is auth_failure_delay for each protocol, which a ban refusal
	// keeps; the load reads it with a bans block only.
	AuthFailureDelay map[string]time.Duration
	// DirectTLS has the settings of TLS to a direct host.
	DirectTLS *DirectTLS
	// LMTPSSLDisabled is what each lmtp process logs at its start where its base ssl
	// settings fail to expand or their context fails to load.
	LMTPSSLDisabled string
}

// tlsVarField is a setting of Dovecot's ssl or ssl_server parser, which each settings
// lookup in a login process expands, in the order ssl_server_settings_get applies them.
// A file setting is read again at each lookup.
type tlsVarField struct {
	name, parser string
	file         bool
	get          func(*doveconf.Settings) *string
}

var tlsVarFieldList = []tlsVarField{
	{setSSLClientCAFile, parserSSL, true, func(s *doveconf.Settings) *string { return &s.ClientCAFile }},
	{"ssl_client_ca_dir", parserSSL, false, func(s *doveconf.Settings) *string { return &s.ClientCADir }},
	{setSSLClientCertFile, parserSSL, true, func(s *doveconf.Settings) *string { return &s.ClientCertFile }},
	{setSSLClientKeyFile, parserSSL, true, func(s *doveconf.Settings) *string { return &s.ClientKeyFile }},
	{"ssl_client_key_password", parserSSL, false, func(s *doveconf.Settings) *string { return &s.ClientKeyPassword }},
	{"ssl_cipher_list", parserSSL, false, func(s *doveconf.Settings) *string { return &s.CipherList }},
	{"ssl_cipher_suites", parserSSL, false, func(s *doveconf.Settings) *string { return &s.CipherSuites }},
	{"ssl_curve_list", parserSSL, false, func(s *doveconf.Settings) *string { return &s.CurveList }},
	{"ssl_min_protocol", parserSSL, false, func(s *doveconf.Settings) *string { return &s.MinProtocol }},
	{"ssl_crypto_device", parserSSL, false, func(s *doveconf.Settings) *string { return &s.CryptoDevice }},
	{setSSLClientRequireValidCert, parserSSL, false, func(s *doveconf.Settings) *string { return &s.ClientRequireValidCert }},
	{"ssl_options", parserSSL, false, func(s *doveconf.Settings) *string { return &s.SSLOptions }},
	{"ssl_peer_certificate_fingerprint_hash", parserSSL, false, func(s *doveconf.Settings) *string { return &s.FingerprintHash }},
	{"ssl_server_ca_file", parserSSLServer, true, func(s *doveconf.Settings) *string { return &s.CAFile }},
	{"ssl_server_cert_file", parserSSLServer, true, func(s *doveconf.Settings) *string { return &s.CertFile }},
	{"ssl_server_key_file", parserSSLServer, true, func(s *doveconf.Settings) *string { return &s.KeyFile }},
	{"ssl_server_alt_cert_file", parserSSLServer, true, func(s *doveconf.Settings) *string { return &s.AltCertFile }},
	{"ssl_server_alt_key_file", parserSSLServer, true, func(s *doveconf.Settings) *string { return &s.AltKeyFile }},
	{"ssl_server_key_password", parserSSLServer, false, func(s *doveconf.Settings) *string { return &s.KeyPassword }},
	{"ssl_server_dh_file", parserSSLServer, true, func(s *doveconf.Settings) *string { return &s.DHFile }},
	{"ssl_server_cert_username_field", parserSSLServer, false, func(s *doveconf.Settings) *string { return &s.CertUsernameField }},
	{"ssl_server_prefer_ciphers", parserSSLServer, false, func(s *doveconf.Settings) *string { return &s.PreferCiphers }},
	{setSSLServerRequireCRL, parserSSLServer, false, func(s *doveconf.Settings) *string { return &s.RequireCRLRaw }},
	{"ssl_server_request_client_cert", parserSSLServer, false, func(s *doveconf.Settings) *string { return &s.RequestClientCert }},
}

// tlsVarParse parses an enum or bool ssl setting after its expansion, as the settings
// parser does.
var tlsVarParse = map[string]func(string) error{
	setSSLClientRequireValidCert:     func(v string) error { _, err := doveconf.ParseBool(v); return err },
	"ssl_server_prefer_ciphers":      tlsEnum("client", "server"),
	setSSLServerRequireCRL:           func(v string) error { _, err := doveconf.ParseBool(v); return err },
	"ssl_server_request_client_cert": tlsEnum("no", "yes", "any-cert"),
}

func tlsEnum(allowed ...string) func(string) error {
	return func(v string) error {
		if !slices.Contains(allowed, v) {
			return errors.New("Invalid value: " + v)
		}
		return nil
	}
}

func hasVars(v string) bool { return strings.Contains(v, "%") && !strings.HasPrefix(v, "inline:") }

// TLSAtLoad is st with its ssl settings as dovproxy uses them. Dovecot expands them at
// every settings lookup and reads each file setting with a variable again, inside the
// login process's chroot and as its user. dovproxy reads them once, at load (a user
// decision): a file setting with a variable, or any variable whose value can differ
// between connections, fails the load. The rest are expanded here. expErr is the error
// each lookup would then give.
func TLSAtLoad(st *doveconf.Settings) (out *doveconf.Settings, expErr, err error) {
	return tlsAt(st, true)
}

// TLSAtStart is TLSAtLoad for settings a process expands once when it starts, with no
// connection: a variable whose value can differ between connections has no value then,
// so it fails the expansion, and expErr says so.
func TLSAtStart(st *doveconf.Settings) (out *doveconf.Settings, expErr, err error) {
	return tlsAt(st, false)
}

func tlsAt(st *doveconf.Settings, perConn bool) (out *doveconf.Settings, expErr, err error) {
	out = st
	for _, f := range tlsVarFieldList {
		v := *f.get(st)
		if !hasVars(v) {
			continue
		}
		if err := VarExpandCheck(f.name, v); err != nil {
			return nil, nil, err
		}
		names, dynamic := vxNames(v)
		if dynamic {
			return nil, nil, fmt.Errorf("%s = %s: lookup() with a variable name may read a variable whose value differs between connections, which dovproxy does not support in ssl settings", f.name, v)
		}
		for _, n := range names {
			// A name that is no variable fails the expansion at every lookup.
			if !vxKnownName(n) {
				continue
			}
			if !vxLoadTime(n) && perConn {
				return nil, nil, fmt.Errorf("%s = %s: %%{%s} can differ between connections, which dovproxy does not support in ssl settings", f.name, v, n)
			}
		}
		if f.file {
			return nil, nil, fmt.Errorf("%s = %s: the login process reads this file again for each connection, inside its chroot and as its user, which dovproxy does not do; dovproxy supports no variable in an ssl file setting", f.name, v)
		}
		if out == st {
			c := *st
			out = &c
		}
		x, xerr := varExpand(v, map[string]string{})
		if xerr == nil && tlsVarParse[f.name] != nil {
			if perr := tlsVarParse[f.name](x); perr != nil {
				before := ""
				if x != v {
					before = fmt.Sprintf(" (before expansion: %s)", v)
				}
				xerr = &wrapError{text: fmt.Sprintf("Invalid setting %s=%s%s", f.name, x, before), err: perr}
			}
		} else if xerr != nil {
			xerr = &wrapError{text: fmt.Sprintf("Failed to expand %s setting variables", f.name), err: xerr}
		}
		if xerr != nil {
			if expErr == nil {
				expErr = fmt.Errorf("%s settings: Failed to parse configuration: %w", f.parser, xerr)
			}
			continue
		}
		*f.get(out) = x
		if f.name == setSSLServerRequireCRL {
			out.RequireCRL, _ = doveconf.ParseBool(x)
		}
	}
	return out, expErr, nil
}

// sslSet are the session's settings with their ssl settings as TLSAtLoad expanded them.
func (s *Session) sslSet() *doveconf.Settings {
	if x, ok := s.cfg.SSLSet[s.st]; ok {
		return x
	}
	return s.st
}

// tlsCheck is the ssl part of client_settings_get, which client_alloc and each
// client_settings_reload run: a setting that fails to expand fails them.
func (s *Session) tlsCheck(st *doveconf.Settings) error { return s.cfg.SSLErr[st] }

type Listener struct {
	Proto       string
	Name        string
	NameSetting string
	SSL         bool
	HAProxy     bool
}

type phase int32

const (
	phasePreLogin phase = iota
	phaseSpliced
	// phaseHeld is a cache-source session that logged in and waits for its first
	// command before it picks a backend connection.
	phaseHeld
)

type Session struct {
	d   *Deps
	cfg *Config
	ln  Listener
	log *slog.Logger
	id  string

	raw  net.Conn
	out  *progressConn
	conn net.Conn
	r    *bufio.Reader
	tls  *tls.ConnectionState

	realClient, realLocal netip.AddrPort
	client, local         netip.AddrPort
	proxied               bool
	haproxied             bool
	proxyTLS              bool
	localName             string
	st                    *doveconf.Settings
	validCert             bool
	certUser              *string
	haproxyCert           bool
	haproxyCN             *string
	certFP, certPubFP     string
	certFPErr             string
	ja3                   string
	// greeting, impl and idSend are login_greeting, managesieve_implementation_string
	// and imap_id_send as the login process expands them when it reads its settings.
	greeting, impl string
	idSend         [][2]string
	// lists are imap_capability (for each literal_minus), managesieve_sieve_capability,
	// managesieve_notify_capability and managesieve_extlists_capability, expanded.
	lists              [5]string
	clientID           *string
	multiplex          bool
	apopChallenge      string
	apopSPID, apopCUID string
	// trusted and connSecured are connection_trusted and connection_secured, set once
	// from the connection and its PROXY header.
	trusted     bool
	connSecured bool
	endTLSSet   bool
	endTLS      bool
	forward     []string
	idLogged    bool
	// literalMinus is imap_literal_minus as imap_client_create read it, after the PROXY
	// header and before TLS. usedStartTLS is connection_used_starttls, and
	// ignoresCapResp client_ignores_capability_resp_code.
	literalMinus   bool
	usedStartTLS   bool
	ignoresCapResp bool
	// proxyTTL is proxy_ttl, LOGIN_PROXY_TTL unless a trusted client set it.
	proxyTTL uint64
	// sieveSkip and sieveRespAlloc are managesieve-login's skip_line and auth_response.
	sieveSkip      bool
	sieveRespAlloc bool
	// smtp is a submission connection's state before login.
	smtp *smtpState

	deadline time.Time

	mechsAsked bool
	mechList   []authclient.Mech
	mechErr    error

	// authMech, the user fields and passdbArgs are auth_mech_name, virtual_user,
	// virtual_user_orig, virtual_auth_user and auth_passdb_args for settings variables.
	authMech                     string
	virtualUser, virtualUserOrig *string
	virtualAuthUser              *string
	passdbArgs                   []string
	// eventUser is the client event's user field, which args_parse_user sets.
	eventUser *string
	// eventLocalName is the client event's local_name field once something set it.
	eventLocalName *string
	// noSessionCache is dovproxy_session_cache = no from the user's fields.
	noSessionCache bool
	// passdbFields are the fields of auth's OK reply.
	passdbFields []authclient.Param
	// destUser is the name the backend login uses, as the fields gave it.
	destUser string
	// authFromCache is a login the auth cache accepted, and cachedUserdb the userdb
	// reply its entry holds.
	authFromCache bool
	cachedUserdb  cache.Userdb
	// authReq is the request auth keeps after its OK for the master REQUEST.
	authReq *authclient.Request
	// cachePut stores the login in the auth cache once its userdb reply is known.
	cachePut func(userdb cache.Userdb)
	// source is the client that connected, the PROXY header's source on a listener
	// that takes one, which cache.sources matches.
	source netip.Addr
	// proxySSLVersion and proxySSLCipher are the PROXY v2 header's SSL version and
	// cipher, where TLS ended at the load balancer.
	proxySSLVersion, proxySSLCipher string

	// What the metrics count about a session: a login attempt, a refused one, a
	// pre-login timeout, a failed TLS handshake, and a login that got its OK reply.
	authTried, authFailed bool
	timedOut, tlsFailed   bool
	loggedInOnce          bool
	// authAnswer is auth's or the auth cache's answer to the last login, OK or FAIL, and
	// authTook the auth round trip up to it from authStart.
	authAnswer string
	authStart  time.Time
	authTook   time.Duration
	// banWait is what the check before auth left to the check after it: the kind of a
	// range ban that refuses the login unless auth names a user known good from the
	// address. banClosed is a connection bans.reply close turned away. banFrom is when
	// the login command or its last SASL response arrived, and authAt when auth or the
	// auth cache answered it.
	banWait         bans.Wait
	banClosed       bool
	banFrom, authAt time.Time
	// loginAnswered is a login that auth or the auth cache answered, that got a
	// temporary failure, or that a ban refused; haproxyLocal is a PROXY header with the
	// LOCAL command.
	loginAnswered, haproxyLocal bool
	// byeCh closes when Bye ends the session.
	byeCh chan struct{}

	// allocated is a client past client_alloc and client_init_ssl.
	allocated atomic.Bool
	// handshaking is set under wmu while a TLS handshake runs: Dovecot's SSL ostream
	// sends no application data before the handshake ends.
	handshaking bool

	wmu     sync.Mutex
	mu      sync.Mutex
	phase   phase
	bye     atomic.Bool
	byeAt   atomic.Int64
	backend net.Conn
	user    string
	route   route.Backend
	kicked  bool
	// direct is a session on a host outside the backends, which routes never move.
	direct bool
	// lmtpBye ends an LMTP session at a drain; haproxyName is the PROXY header's
	// authority.
	lmtpBye     func()
	haproxyName string
	// lmtpHeld is the time in Unix nanoseconds until which a drain waits for the
	// session, 0 for none.
	lmtpHeld atomic.Int64
	// lmtpLocal and lmtpRemote are the addresses of the event Dovecot's lmtp reads its
	// TLS settings through: no local address until XCLIENT, and the client's.
	lmtpLocal, lmtpRemote netip.Addr
}

func newSessionID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func addrPort(a net.Addr) netip.AddrPort {
	if ta, ok := a.(*net.TCPAddr); ok {
		ap := ta.AddrPort()
		return netip.AddrPortFrom(doveconf.ScopeZone(ap.Addr().Unmap()), ap.Port())
	}
	return netip.AddrPort{}
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func Serve(ctx context.Context, d *Deps, cfg *Config, ln Listener, raw net.Conn) {
	out := &progressConn{Conn: raw}
	s := &Session{d: d, cfg: cfg, ln: ln, raw: out, out: out, conn: out, id: newSessionID(), byeCh: make(chan struct{})}
	timeout := cfg.PreLoginTimeout
	if timeout <= 0 {
		timeout = preLoginTimeout
	}
	s.deadline = time.Now().Add(timeout)
	s.proxyTTL = loginProxyTTL
	defer func() { _ = raw.Close() }()
	// client_disconnect shuts a login client's socket down before closing it.
	defer func() {
		if s.allocated.Load() && s.phase == phasePreLogin {
			shutdownConn(raw)
		}
	}()
	s.realClient, s.realLocal = addrPort(raw.RemoteAddr()), addrPort(raw.LocalAddr())
	s.client, s.local = s.realClient, s.realLocal
	defer d.Metrics.Accepted(strconv.Itoa(int(s.realLocal.Port())), ln.Proto)()
	greeted := false
	defer func() {
		if !s.loggedInOnce && ln.Proto != protoLMTP {
			d.Metrics.ClosedBefore(ln.Proto, s.closedReason(greeted))
			s.driveBy(greeted)
		}
	}()
	s.log = d.Log.With("session", s.id, "proto", ln.Proto, "listener", ln.Name, "rip", doveconf.IPString(s.realClient.Addr()))
	// An lmtp process serves one connection.
	if ln.Proto == protoLMTP && cfg.LMTPSSLDisabled != "" {
		s.log.Error(cfg.LMTPSSLDisabled)
	}
	if untrack := d.Track(s); untrack != nil {
		defer untrack()
	}
	s.r = bufio.NewReaderSize(out, loginInbufSize)
	s.lmtpRemote = s.client.Addr()
	s.st = s.settingsFor("")
	if s.st == nil {
		s.log.Error("no settings for this protocol and address")
		return
	}
	if ln.HAProxy {
		// master_service_haproxy reads these from the service settings, which only the
		// protocol filters.
		svc := cfg.Snap.Settings(ln.Proto, netip.Addr{}, netip.Addr{}, "")
		trusted := []doveconf.Network(nil)
		if svc != nil {
			trusted = svc.HAProxyTrustedNetworks
		}
		if nets, ok := cfg.HAProxyNets[ln.Proto]; ok {
			trusted = nets
		}
		if svc == nil || !doveconf.ContainsIP(trusted, s.realClient.Addr()) {
			s.log.Warn("rejected PROXY connection from a source outside haproxy_trusted_networks")
			d.Metrics.ProxyHeader(ln.Proto, false)
			return
		}
		hpTimeout := svc.HAProxyTimeout
		if t, ok := cfg.HAProxyTimeout[ln.Proto]; ok {
			hpTimeout = t
		}
		// timeout_add(haproxy_timeout*1000): the product wraps as an unsigned int.
		ms := (hpTimeout / time.Second * 1000) & 0xffffffff
		if err := raw.SetReadDeadline(time.Now().Add(ms * time.Millisecond)); err != nil {
			s.log.Warn("bad PROXY header", "err", err)
			d.Metrics.ProxyHeader(ln.Proto, false)
			return
		}
		hr := bufio.NewReaderSize(out, proxyproto.ReadSize)
		h, err := proxyproto.Read(hr)
		if err != nil {
			s.log.Warn("bad PROXY header", "err", err)
			d.Metrics.ProxyHeader(ln.Proto, false)
			// Dovecot closes with unread bytes in the socket, the header itself when it
			// was refused on a peek, and the client gets a reset.
			if errors.As(err, new(proxyproto.PeekError)) || hr.Buffered() > 0 {
				resetConn(raw)
			}
			return
		}
		if n := hr.Buffered(); n > 0 {
			rest, _ := hr.Peek(n)
			s.r = bufio.NewReaderSize(io.MultiReader(bytes.NewReader(append([]byte(nil), rest...)), out), loginInbufSize)
		}
		_ = raw.SetReadDeadline(time.Time{})
		d.Metrics.ProxyHeader(ln.Proto, true)
		// The login client, and with it the pre-login timer, starts after the header.
		s.deadline = time.Now().Add(timeout)
		if !h.Local {
			// master_service_haproxy_read keeps an IPv4-mapped address as IPv6.
			s.client, s.local, s.proxied = h.Src, h.Dst, true
			s.log = s.log.With("client", s.client.String())
		}
		s.haproxied = true
		s.haproxyLocal = h.Local
		s.proxyTLS = h.SSL
		s.proxySSLVersion, s.proxySSLCipher = h.SSLVersion, h.SSLCipher
		s.haproxyCert = h.SSLCertValid
		if h.SSLCNSet {
			cn := h.SSLCN
			s.haproxyCN = &cn
		}
		if n := cleanName(h.Authority); n != "" {
			s.localName = n
			s.eventLocalName = &n
			s.haproxyName = n
		}
		s.lmtpRemote = s.client.Addr()
		// lmtp keeps the authority out of its events.
		name := s.localName
		if ln.Proto == protoLMTP {
			name = ""
		}
		s.st = s.settingsFor(name)
		if s.st == nil {
			s.log.Error("no settings for this protocol and address")
			return
		}
		// client_alloc compares the ALPN TLV with the login binary's protocols.
		if ln.Proto != protoLMTP && h.ALPNSet && h.ALPN != appProtocols[ln.Proto] {
			s.log.Error(fmt.Sprintf("HAproxy application protocol mismatch (requested '%s')", h.ALPN))
			return
		}
	}
	s.source = s.client.Addr()
	if ln.Proto == protoLMTP {
		s.serveLMTP(ctx)
		return
	}
	if s.banClose() {
		return
	}
	if err := checkSettings(s.st); err != nil {
		s.log.Error("login settings: Invalid settings: " + err.Error())
		return
	}
	nets, err := s.trustedNetworks(s.st)
	if err != nil {
		s.log.Error("login settings: " + err.Error())
		return
	}
	s.trusted = doveconf.ContainsIP(nets, s.client.Addr())
	required := s.st.SSL == sslModeRequired
	switch {
	case s.haproxied:
		s.connSecured = s.proxyTLS || s.client.Addr() == s.local.Addr() || !required
	case s.realClient.Addr() == s.realLocal.Addr():
		s.connSecured = true
	case s.trusted && !required:
		s.connSecured = true
	}
	s.literalMinus = s.st.IMAPLiteralMinus
	if err := s.expandSettings(s.st, s.localName, expandAlloc); err != nil {
		s.log.Error("login settings: " + err.Error())
		return
	}
	if err := s.tlsCheck(s.st); err != nil {
		s.log.Error(err.Error())
		return
	}
	if ln.SSL {
		if s.st.SSL == "no" {
			s.log.Info("SSL is disabled (ssl=no)")
			return
		}
		// Dovecot creates the TLS context before the handshake and drops the connection when it fails.
		b := s.tlsBuilt()
		if b == nil || b.Err != nil {
			s.log.Error("Failed to initialize SSL connection: " + tlsErr(b))
			return
		}
		s.allocated.Store(true)
		if err := s.startTLS(ctx, b); err != nil {
			s.log.Info("TLS handshake failed", "err", err)
			return
		}
	}
	s.allocated.Store(true)
	// client_notify_auth_ready: no greeting until the auth connection is up.
	if !s.waitAuth(ctx, false) {
		return
	}
	greeted = true
	switch ln.Proto {
	case protoIMAP:
		s.imap(ctx)
	case protoPOP3:
		s.pop3(ctx)
	case protoSieve:
		s.sieve(ctx)
	case protoSubmission:
		s.submission(ctx)
	}
}

// authWaitingMsg is AUTH_SERVER_WAITING_MSG, which only imap-login sends.
const authWaitingMsg = "* OK Waiting for authentication process to respond..\r\n"

// authWaitingWarning is AUTH_WAITING_WARNING_TIMEOUT_MSECS.
var authWaitingWarning = 10 * time.Second

// authGate holds the next command while the auth connection is down, as the login
// processes' input handlers do. It returns false when the session is over.
func (s *Session) authGate(ctx context.Context) bool {
	if _, err := s.r.Peek(1); err != nil {
		// The command read reports it.
		return true
	}
	return s.waitAuth(ctx, true)
}

// waitAuth waits for the shared auth connection. Before the greeting a timer sends
// imap-login's notice after 10 seconds (client_set_auth_waiting); on input, imap-login
// sends it at once and drops the timer (imap_client_input). A login process that never
// reached auth closes its clients with "Auth process broken".
func (s *Session) waitAuth(ctx context.Context, onInput bool) bool {
	a := s.auth()
	if a == nil || a.Connected() {
		return true
	}
	ctx, cancel := context.WithDeadline(ctx, s.deadline)
	defer cancel()
	res := make(chan error, 1)
	go func() {
		for {
			err := a.WaitConnected(ctx)
			// A reload that replaced the client closed this one; the current one serves the session.
			if n := s.auth(); errors.Is(err, authclient.ErrClosed) && n != nil && n != a {
				a = n
				continue
			}
			res <- err
			return
		}
	}()
	imap := s.ln.Proto == protoIMAP
	var timer <-chan time.Time
	if onInput {
		if imap && s.write(authWaitingMsg) != nil {
			return false
		}
	} else if imap {
		t := time.NewTimer(authWaitingWarning)
		defer t.Stop()
		timer = t.C
	}
	// client_read keeps reading while input is blocked; each read is another notice.
	input := make(chan error, 1)
	var watcher sync.WaitGroup
	watching := false
	watch := func() {
		watching = true
		n := s.r.Buffered()
		watcher.Go(func() {
			_, err := s.r.Peek(n + 1)
			input <- err
		})
	}
	stopWatch := func() {
		if !watching {
			return
		}
		_ = s.raw.SetReadDeadline(time.Unix(1, 0))
		watcher.Wait()
		_ = s.raw.SetReadDeadline(s.deadline)
		watching = false
	}
	defer stopWatch()
	watch()
	for {
		select {
		case err := <-res:
			stopWatch()
			if err == nil {
				return true
			}
			if errors.Is(err, authclient.ErrBroken) {
				s.log.Error("Auth process broken")
				_ = s.write(s.loginBye("Auth process broken"))
				return false
			}
			s.inactive(os.ErrDeadlineExceeded, false)
			return false
		case <-timer:
			timer = nil
			if imap && s.write(authWaitingMsg) != nil {
				return false
			}
		case err := <-input:
			watching = false
			if err != nil {
				if errors.Is(err, bufio.ErrBufferFull) {
					s.inputError(errBufferFull)
				}
				return false
			}
			timer = nil
			if imap && s.write(authWaitingMsg) != nil {
				return false
			}
			watch()
		}
	}
}

// loginBye is clients_destroy_all_reason's notice from each login process.
func (s *Session) loginBye(text string) string {
	switch s.ln.Proto {
	case protoIMAP:
		return "* BYE " + text + "\r\n"
	case protoPOP3:
		return "-ERR " + text + "\r\n"
	case protoSubmission:
		return s.smtpBye("4.3.2", text)
	}
	return sieveReply("BYE", "TRYLATER", text)
}

func derefOr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

type expandMode int

const (
	// expandAlloc is client_alloc's settings lookup, before the connection's TLS state
	// and local_name are set.
	expandAlloc expandMode = iota
	expandReload
	// expandHandshake is the reload in the SNI callback.
	expandHandshake
)

// vars are get_var_expand_params' variables for the connection as it stands.
func (s *Session) vars(localName string, mode expandMode) map[string]string {
	secured, security, ja3, ja3h := "", "", "", ""
	// The client event's fields, which %{event:} reads: client_alloc sets local_name
	// from the PROXY header before the settings lookup.
	event := map[string]string{"event:local_ip": doveconf.IPString(s.local.Addr()), "event:local_port": strconv.Itoa(int(s.local.Port())),
		"event:remote_ip": doveconf.IPString(s.client.Addr()), "event:remote_port": strconv.Itoa(int(s.client.Port())),
		varEventProtocol: s.ln.Proto, "event:service": doveconf.LoginServices[s.ln.Proto]}
	if s.eventLocalName != nil {
		event["event:local_name"] = *s.eventLocalName
	}
	if s.eventUser != nil {
		event["event:user"] = *s.eventUser
	}
	switch {
	case mode == expandAlloc:
		localName = ""
	case s.proxyTLS:
		secured, security = securedTLS, "(proxied)"
	case mode == expandHandshake:
		secured, ja3, ja3h = "TLS handshaking", s.ja3, ja3Hash(s.ja3)
	case s.tls != nil:
		secured, security, ja3, ja3h = securedTLS, tlsconf.SecurityString(*s.tls), s.ja3, ja3Hash(s.ja3)
	case s.connSecured:
		secured = securedConn
	}
	fp, pubFP := "", ""
	fpErr := ""
	if s.tls != nil && mode == expandReload {
		// client_get_ssl_client_cert_fp fails the expansion when a certificate came
		// and its fingerprint could not be taken.
		fp, pubFP, fpErr = s.certFP, s.certPubFP, s.certFPErr
	}
	user, mech := "", ""
	if s.virtualUser != nil {
		user = strSanitize(*s.virtualUser, 80)
	}
	if s.authMech != "" {
		mech = strSanitize(s.authMech, 64)
	}
	origUser, authUser := user, user
	if s.virtualUserOrig != nil {
		origUser = strSanitize(*s.virtualUserOrig, 80)
	}
	if s.virtualAuthUser != nil {
		authUser = strSanitize(*s.virtualAuthUser, 80)
	}
	vars := map[string]string{vxPassdb: "1",
		varUser: user, varProtocol: s.ln.Proto, varLocalIP: doveconf.IPString(s.local.Addr()), varRemoteIP: doveconf.IPString(s.client.Addr()),
		"mechanism": mech, varLocalPort: strconv.Itoa(int(s.local.Port())), varRemotePort: strconv.Itoa(int(s.client.Port())),
		varSecured: secured, "ssl_security": security, "mail_pid": "", varSession: s.id,
		"real_local_ip": doveconf.IPString(s.realLocal.Addr()), "real_remote_ip": doveconf.IPString(s.realClient.Addr()),
		"real_local_port": strconv.Itoa(int(s.realLocal.Port())), "real_remote_port": strconv.Itoa(int(s.realClient.Port())),
		varOriginalUser: origUser, varAuthUser: authUser, "listener": s.ln.NameSetting, varLocalName: strSanitize(localName, 256),
		"ssl_ja3": ja3, "ssl_ja3_hash": ja3h, "ssl_client_cert_fp": fp, "ssl_client_cert_pubkey_fp": pubFP,
	}
	for _, a := range s.passdbArgs {
		k, v, _ := strings.Cut(a, "=")
		if _, ok := vars["passdb:"+k]; !ok && strings.Contains(a, "=") {
			vars["passdb:"+k] = v
		}
	}
	for k, v := range event {
		vars[k] = v
	}
	if fpErr != "" {
		vars["!ssl_client_cert_fp"], vars["!ssl_client_cert_pubkey_fp"] = fpErr, fpErr
	}
	return vars
}

// setEventLocalName is event_add_str(client->event, "local_name", name): an empty name
// empties a field that exists and adds none.
func (s *Session) setEventLocalName(name string) {
	if name != "" || s.eventLocalName != nil {
		s.eventLocalName = &name
	}
}

// expandSettings expands the settings the login process expands when it reads them,
// with get_var_expand_params' variables. At client_alloc only login_greeting is read;
// client_init reads imap-login's and managesieve-login's after client_alloc has set the
// connection's state.
func (s *Session) expandSettings(st *doveconf.Settings, localName string, mode expandMode) error {
	vars := s.vars(localName, mode)
	if mode != expandAlloc {
		// client_alloc set the trusted networks once; a reload expands them again.
		for _, e := range st.LoginTrustedNetworksRaw {
			if _, err := varExpand(e, vars); err != nil {
				return &wrapError{text: "Failed to parse configuration: Failed to expand login_trusted_networks list key variables", err: err}
			}
		}
	}
	greeting, err := varExpand(st.LoginGreeting, vars)
	if err != nil {
		return fmt.Errorf("login_greeting: %w", err)
	}
	for _, u := range st.LoginUnused {
		if _, err = varExpand(u[1], vars); err != nil {
			kind := "setting"
			if u[0] == "login_source_ips" || u[0] == "login_plugins" {
				kind = "list key"
			}
			return &wrapError{text: fmt.Sprintf("Failed to parse configuration: Failed to expand %s %s variables", u[0], kind), err: err}
		}
	}
	if mode == expandAlloc {
		vars = s.vars(localName, expandReload)
	}
	impl, err := varExpand(st.ImplementationString, vars)
	if err != nil {
		return fmt.Errorf("managesieve_implementation_string: %w", err)
	}
	var id [][2]string
	for _, kv := range st.IMAPIDSend {
		k, xerr := varExpand(kv[0], vars)
		if xerr == nil {
			var v string
			if v, xerr = varExpand(kv[1], vars); xerr == nil {
				id = append(id, [2]string{k, v})
				continue
			}
		}
		return fmt.Errorf("imap_id_send: %w", xerr)
	}
	// settings_var_expand expands the keys of every boollist and strlist too.
	var lists [5]string
	for i, l := range []struct{ name, v string }{
		{"imap_capability", st.IMAPCapability}, {"imap_capability", st.IMAPCapabilityOther},
		{"managesieve_sieve_capability", st.SieveCapability}, {"managesieve_notify_capability", st.NotifyCapability},
		{"managesieve_extlists_capability", st.ExtlistsCapability},
	} {
		if lists[i], err = expandList(l.v, vars); err != nil {
			return fmt.Errorf("%s: %w", l.name, err)
		}
	}
	s.greeting, s.impl, s.idSend, s.lists = greeting, impl, id, lists
	return nil
}

// expandList expands each entry of a list setting dovproxy keeps joined by spaces.
func expandList(v string, vars map[string]string) (string, error) {
	if !strings.Contains(v, "%") {
		return v, nil
	}
	parts := strings.Split(v, " ")
	for i, p := range parts {
		e, err := varExpand(p, vars)
		if err != nil {
			return "", err
		}
		parts[i] = e
	}
	return strings.Join(parts, " "), nil
}

// trustedNetworks are login_trusted_networks as client_is_trusted sees them, with
// their entries expanded.
func (s *Session) trustedNetworks(st *doveconf.Settings) ([]doveconf.Network, error) {
	if !slices.ContainsFunc(st.LoginTrustedNetworksRaw, func(e string) bool { return strings.Contains(e, "%") }) {
		return st.LoginTrustedNetworks, nil
	}
	vars := s.vars(s.localName, expandAlloc)
	var entries []string
	for _, e := range st.LoginTrustedNetworksRaw {
		v, err := varExpand(e, vars)
		if err != nil {
			return nil, fmt.Errorf("login_trusted_networks: %w", err)
		}
		entries = append(entries, v)
	}
	nets, bad, ok := doveconf.TrustedNetworks(entries)
	if !ok {
		s.log.Warn(fmt.Sprintf("login_trusted_networks: Invalid network '%s'", bad))
	}
	return nets, nil
}

// shutdownConn is the shutdown(fd, SHUT_RDWR) before close in client_disconnect: the
// client gets a FIN even when it sent more than the login process read.
func shutdownConn(c net.Conn) {
	if sc, ok := c.(syscall.Conn); ok {
		if rc, err := sc.SyscallConn(); err == nil {
			_ = rc.Control(func(fd uintptr) { _ = syscall.Shutdown(int(fd), syscall.SHUT_RDWR) })
		}
	}
}

// resetConn makes the close send a reset, as a close with unread input does.
func resetConn(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
}

// login_settings_check in Dovecot 2.4.5 refuses this pair, and its login process drops the connection.
func checkSettings(st *doveconf.Settings) error {
	if st.SSL == sslModeRequired && st.AllowCleartext {
		return errors.New("auth_allow_cleartext=yes has no effect with ssl=required")
	}
	return nil
}

// cleanName takes a name connection_is_valid_dns_name accepts, as the client spelled it.
func cleanName(n string) string {
	if !proxyproto.ValidDNSName(n) {
		return ""
	}
	return n
}

func tlsErr(b *tlsconf.Built) string {
	if b == nil || b.Err == nil {
		return "TLS is not configured for these settings"
	}
	return b.Err.Error()
}

// settingsFor is the context of the server name name for the connection's addresses,
// as client_sni_callback looks it up. lmtp reads its TLS settings with the addresses of
// its event (LMTPTLSSettings).
func (s *Session) settingsFor(name string) *doveconf.Settings {
	if s.ln.Proto == protoLMTP {
		return s.cfg.Snap.LMTPTLSSettings(s.lmtpLocal, s.lmtpRemote, name)
	}
	return s.cfg.Snap.Settings(s.ln.Proto, s.local.Addr(), s.client.Addr(), name)
}

// tlsBuilt is the context before SNI, which client_init_ssl looks up.
func (s *Session) tlsBuilt() *tlsconf.Built { return s.cfg.TLS[s.st] }

// endClientTLS is end_client_tls_secured: TLS to the end client, unless a trusted ID or
// XCLIENT said otherwise.
func (s *Session) endClientTLS() bool {
	if s.endTLSSet {
		return s.endTLS
	}
	return s.tls != nil || s.proxyTLS
}

// tlsAvailable is client_is_tls_enabled, which also needs login_ssl_initialized.
func (s *Session) tlsAvailable() bool {
	return s.tls == nil && !s.proxyTLS && s.st.SSL != "no" && s.cfg.TLS[s.st] != nil && s.sslInitialized()
}

// sslInitialized is login_ssl_initialized: the login process's own settings have ssl on.
func (s *Session) sslInitialized() bool {
	st := s.cfg.Snap.Settings(s.ln.Proto, netip.Addr{}, netip.Addr{}, "")
	return st != nil && st.SSL != "no"
}

// alertConn gives crypto/tls the bytes OpenSSL already read, then the rest of the
// connection. It notes the ClientHello's legacy_version as crypto/tls reads it, which
// ClientHelloInfo does not show, and gives an alert crypto/tls's ClientHello parser
// sends the record version OpenSSL writes for an extension parser's alert. Such an
// alert only goes out for a ClientHello OpenSSL accepted, a known difference.
type alertConn struct {
	*bufConn
	held    []byte
	started bool
	hdr     []byte
	left    int
	hs      bool
	hello   []byte
	// group is the key_share group OpenSSL chose, 0 when it chose none, and suite13
	// the TLS 1.3 suite, when tls13 says it chose TLS 1.3.
	group   uint16
	suite13 uint16
	tls13   bool
	// leaf is the certificate OpenSSL chose for the ClientHello it accepted.
	leaf []byte
	// second, after OpenSSL's HelloRetryRequest, runs OpenSSL's check of the second
	// ClientHello once crypto/tls has read the first: it holds the client's bytes in
	// held until OpenSSL accepts them.
	second func() error
}

// handshakeDone ends crypto/tls's handshake, which returned err, for the probe. A check
// of the second ClientHello still waiting means crypto/tls finished without the
// ClientHello OpenSSL waits for: the handshake failed.
func (c *alertConn) handshakeDone(err error) error {
	if c.second != nil {
		c.second = nil
		if err == nil {
			err = errors.New("the handshake ended before OpenSSL checked the second ClientHello")
		}
	}
	return err
}

func (c *alertConn) Read(b []byte) (int, error) {
	var n int
	var err error
	if len(c.held) == 0 && c.second != nil {
		f := c.second
		c.second = nil
		if ferr := f(); ferr != nil {
			return 0, ferr
		}
	}
	if len(c.held) > 0 {
		n = copy(b, c.held)
		c.held = c.held[n:]
	} else {
		n, err = c.bufConn.Read(b)
	}
	for p := b[:n]; len(p) > 0 && len(c.hello) < 6; {
		if c.left == 0 {
			c.hdr = append(c.hdr, p[0])
			p = p[1:]
			if len(c.hdr) == 5 {
				c.hs, c.left = c.hdr[0] == 0x16, int(c.hdr[3])<<8|int(c.hdr[4])
				c.hdr = c.hdr[:0]
			}
			continue
		}
		k := min(c.left, len(p))
		if c.hs {
			c.hello = append(c.hello, p[:min(k, 6-len(c.hello))]...)
		}
		c.left -= k
		p = p[k:]
	}
	return n, err
}

// legacyVersion is the ClientHello's legacy_version, or 0 before crypto/tls has read it.
func (c *alertConn) legacyVersion() uint16 {
	if len(c.hello) < 6 || c.hello[0] != 1 {
		return 0
	}
	return uint16(c.hello[4])<<8 | uint16(c.hello[5])
}

func (c *alertConn) Write(b []byte) (int, error) {
	if len(b) == 7 && b[0] == 0x15 && b[3] == 0 && b[4] == 2 && !c.started {
		v := uint16(tls.VersionTLS12)
		if l := c.legacyVersion(); l != 0 {
			v = min(l, tls.VersionTLS12)
		}
		b = append([]byte(nil), b...)
		b[1], b[2] = byte(v>>8), byte(v&0xff)
	}
	return c.bufConn.Write(b)
}

// sniContext is ssl_servername_process and client_sni_callback for the name
// extract_server_name took, ok false where it took none. It returns the SNI context and
// its handshake config, or the alert the client hello callback fails with.
func (s *Session) sniContext(pre *tlsconf.Built, host string, ok bool) (*tlsconf.Built, *tls.Config, byte, error) {
	// ssl_servername_process refuses a name that is not a DNS name with
	// unrecognized_name, and client_sni_callback takes the settings for the name, or
	// for no name when the client sends none.
	if ok && !proxyproto.ValidDNSName(host) {
		return nil, nil, 112, errors.New("TLS SNI servername sent by client is not a valid DNS name")
	}
	st := s.settingsFor(cleanName(host))
	if st == nil {
		return nil, nil, 80, errors.New("no settings for this protocol and address")
	}
	if err := checkSettings(st); err != nil {
		err = errors.New("login settings: Invalid settings: " + err.Error())
		s.log.Error(err.Error())
		return nil, nil, 80, err
	}
	// client_sni_callback adds the name to the event before the reload.
	s.setEventLocalName(cleanName(host))
	// client_sni_callback reloads the settings, which expands them again.
	if err := s.expandSettings(st, cleanName(host), expandHandshake); err != nil {
		err = errors.New("login settings: " + err.Error())
		s.log.Error(err.Error())
		return nil, nil, 80, err
	}
	b := s.cfg.TLS[st]
	if b == nil || b.Err != nil {
		err := errors.New(tlsErr(b))
		s.log.Error("TLS context for the SNI name failed to load", "name", host, "err", err)
		return nil, nil, 80, err
	}
	tmpl, err := pre.HandshakeConfig(b)
	if err != nil {
		s.log.Error("TLS context for the SNI name cannot run in Go's handshake", "name", host, "err", err)
		return nil, nil, 80, err
	}
	return b, tmpl, 0, nil
}

// helloCheck is what OpenSSL's check of a ClientHello found so far.
type helloCheck struct {
	calls   int
	b       *tlsconf.Built
	tmpl    *tls.Config
	refused error
}

// checkHello gives the client's first bytes to OpenSSL on an SSL made as the image's
// login process makes it, and holds them in c until OpenSSL has decided. OpenSSL stops
// once it has built its ServerHello. It returns the SNI context, or sends what OpenSSL
// sent and fails. After a HelloRetryRequest it leaves c to give OpenSSL the second
// ClientHello the same way.
func (s *Session) checkHello(pre *tlsconf.Built, c *alertConn) (*tlsconf.Built, *tls.Config, func(), error) {
	p, err := pre.Probe(appProtocols[s.ln.Proto])
	if err != nil {
		return nil, nil, nil, err
	}
	hc := &helloCheck{}
	r, err := s.decide(pre, p, c, hc)
	if err != nil {
		p.Free()
		return nil, nil, nil, err
	}
	if hc.b == nil {
		p.Free()
		return nil, nil, nil, errors.New("OpenSSL accepted a ClientHello without the client hello callback")
	}
	c.group = p.Group()
	c.suite13, c.tls13 = p.Suite13()
	if r == ossl.ProbeRetry {
		c.second = func() error {
			_, err := s.decide(pre, p, c, hc)
			return err
		}
	}
	return hc.b, hc.tmpl, p.Free, nil
}

// decide runs OpenSSL on the bytes in c and as many more as it asks for, until it
// accepts, refuses or sends a HelloRetryRequest. It answers the client hello callback
// as ssl_servername_process does, and on a refusal sends what OpenSSL sent.
func (s *Session) decide(pre *tlsconf.Built, p *ossl.Probe, c *alertConn, hc *helloCheck) (ossl.ProbeResult, error) {
	buf := make([]byte, loginInbufSize)
	var in []byte
	for {
		r, err := p.Feed(in)
		if err != nil {
			return r, err
		}
		in = nil
		switch r {
		case ossl.ProbeMore:
			n, err := c.bufConn.Read(buf)
			if n == 0 && err != nil {
				return r, err
			}
			c.held = append(c.held, buf[:n]...)
			in = buf[:n]
		case ossl.ProbeName:
			host, ok := p.Host()
			s.ja3 = p.JA3()
			hc.calls++
			switch {
			case hc.calls == 1:
				var alert byte
				hc.b, hc.tmpl, alert, hc.refused = s.sniContext(pre, host, ok)
				if alert != 0 {
					p.Answer(nil, alert)
				} else {
					hc.b.Use(p)
				}
			case ok && !proxyproto.ValidDNSName(host):
				// The second ClientHello: client_sni_callback returns at once.
				hc.refused = errors.New("TLS SNI servername sent by client is not a valid DNS name")
				p.Answer(nil, 112)
			default:
				p.Answer(nil, 0)
			}
		case ossl.ProbeAccept:
			c.leaf = p.Leaf()
			return r, nil
		case ossl.ProbeRetry:
			return r, nil
		default:
			if out := p.Output(); len(out) > 0 {
				_, _ = s.raw.Write(out)
			}
			reason := p.Reason()
			if hc.refused != nil {
				reason += "+" + hc.refused.Error()
			}
			return r, errors.New(reason)
		}
	}
}

// startTLS runs the handshake on pre, the context before SNI the caller checked.
func (s *Session) startTLS(ctx context.Context, pre *tlsconf.Built) (err error) {
	defer func() {
		if err != nil {
			s.tlsFailed = true
		}
	}()
	base := &alertConn{bufConn: &bufConn{Conn: s.raw, r: s.r}}
	s.wmu.Lock()
	s.handshaking = true
	s.wmu.Unlock()
	defer func() {
		s.wmu.Lock()
		s.handshaking = false
		s.wmu.Unlock()
	}()
	// Only the pre-login timer bounds the handshake, as in Dovecot's login processes.
	if err = s.raw.SetDeadline(s.deadline); err != nil {
		return err
	}
	b, tmpl, free, err := s.checkHello(pre, base)
	if err != nil {
		return err
	}
	defer free()
	var verified *ossl.Verified
	tc := tls.Server(base, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			base.started = true
			cfg := tmpl.Clone()
			// Without supported_versions OpenSSL reads the legacy_version as the
			// client's highest version, at most TLS 1.2.
			versions := h.SupportedVersions
			if !slices.Contains(h.Extensions, 43) {
				versions = slices.DeleteFunc(slices.Clone(versions), func(v uint16) bool { return v > tls.VersionTLS12 })
			}
			pre.Resumption(cfg, versions)
			if base.tls13 {
				if err := tlsconf.TLS13Suite(cfg, base.suite13); err != nil {
					return nil, err
				}
			}
			// crypto/tls sends a HelloRetryRequest exactly when OpenSSL did, for the
			// same group.
			if base.group != 0 {
				cfg.CurvePreferences = []tls.CurveID{tls.CurveID(base.group)}
			}
			if cfg.ClientAuth != tls.NoClientCert {
				cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
					if len(raw) == 0 {
						return nil
					}
					v, err := pre.Verify(b, raw)
					if err != nil {
						return err
					}
					if v.Error != "" {
						s.log.Info(v.Error)
					}
					verified = &v
					return nil
				}
				cfg.VerifyConnection = func(cs tls.ConnectionState) error {
					raw := make([][]byte, 0, len(cs.PeerCertificates))
					for _, c := range cs.PeerCertificates {
						raw = append(raw, c.Raw)
					}
					if tlsconf.CertListTooLong(cs.Version, raw) {
						return ossl.ErrHandshake
					}
					return nil
				}
			}
			cfg.NextProtos = alpnSelect(h.SupportedProtos, appProtocols[s.ln.Proto])
			if len(cfg.Certificates) == 0 {
				cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return b.Certificate(base.leaf) }
			}
			return cfg, nil
		},
	})
	if err := base.handshakeDone(tc.HandshakeContext(ctx)); err != nil {
		return err
	}
	_ = tc.SetDeadline(time.Time{})
	cs := tc.ConnectionState()
	s.tls = &cs
	s.connSecured = true
	// client_sni_callback replaces local_name with the SNI name, or clears it.
	s.localName = cleanName(cs.ServerName)
	s.st = s.settingsFor(s.localName)
	if verified != nil {
		s.validCert, s.certUser = verified.Valid(), verified.Username
		if verified.FPResult < 0 {
			s.certFPErr = verified.FPError
		} else {
			s.certFP, s.certPubFP = verified.CertFP, verified.PubkeyFP
		}
	}
	s.wmu.Lock()
	s.conn = tc
	if s.multiplex {
		// client_start_tls starts multiplexing again over the TLS stream.
		s.conn = &muxConn{Conn: tc}
	}
	s.handshaking = false
	s.wmu.Unlock()
	s.r = bufio.NewReaderSize(tc, loginInbufSize)
	mode := handshakeStartTLS
	if s.ln.SSL {
		mode = handshakeImplicit
	}
	s.d.Metrics.TLSHandshake(s.ln.Proto, mode)
	return nil
}

// starttlsFailed is client_start_tls when the TLS context does not load. Otherwise it
// gives the context for startTLS.
func (s *Session) starttlsFailed() (*tlsconf.Built, bool) {
	b := s.tlsBuilt()
	if b != nil && b.Err == nil {
		return b, false
	}
	s.log.Error("Failed to initialize SSL connection: " + tlsErr(b))
	switch s.ln.Proto {
	case protoIMAP:
		_ = s.write("* BYE [UNAVAILABLE] TLS initialization failed.\r\n")
	case protoPOP3:
		_ = s.write("-ERR [SYS/TEMP] TLS initialization failed.\r\n")
	case protoSubmission:
		_ = s.write(s.smtpBye("4.0.0", "TLS initialization failed."))
	default:
		_ = s.write(sieveReply("BYE", "", "TLS initialization failed."))
	}
	return nil, true
}

// secured is connection_secured in Dovecot 2.4.5 client-common.c.
func (s *Session) secured() bool { return s.tls != nil || s.connSecured }

func (s *Session) cleartextOK() bool { return s.st.AllowCleartext || s.secured() }

func (s *Session) sslRequiredBlocks() bool { return s.st.SSL == sslModeRequired && !s.secured() }

func (s *Session) loginDisabled(ctx context.Context) bool {
	if s.secured() {
		_, ok := findMech(s.offered(s.allMechs(ctx)), "PLAIN")
		return !ok
	}
	return !s.st.AllowCleartext || s.st.SSL == sslModeRequired
}

func (s *Session) auth() *authclient.Client {
	if s.d.CurrentAuth != nil {
		return s.d.CurrentAuth()
	}
	return s.d.Auth
}

// authMechs asks auth once per connection; only a login asks again after a failure.
func (s *Session) authMechs(ctx context.Context, retry bool) ([]authclient.Mech, error) {
	if s.mechsAsked && (s.mechErr == nil || !retry) {
		return s.mechList, s.mechErr
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	s.mechList, s.mechErr = s.auth().Mechs(ctx)
	s.mechsAsked = true
	if s.mechErr != nil {
		s.log.Warn("auth service unavailable", "err", s.mechErr)
	}
	return s.mechList, s.mechErr
}

func (s *Session) allMechs(ctx context.Context) []authclient.Mech {
	all, _ := s.authMechs(ctx, false)
	return all
}

func (s *Session) mechs(ctx context.Context) []authclient.Mech {
	if s.sslRequiredBlocks() {
		return nil
	}
	return s.offered(s.allMechs(ctx))
}

func (s *Session) offered(all []authclient.Mech) []authclient.Mech {
	var out []authclient.Mech
	for _, m := range all {
		if m.Has("private") || m.Has("anonymous") && s.noAnonymous() {
			continue
		}
		if (m.Has("channel-binding") || strings.HasSuffix(asciiUpper(m.Name), "-PLUS")) && s.tls == nil {
			continue
		}
		if m.Has("plaintext") && !s.cleartextOK() {
			continue
		}
		out = append(out, m)
	}
	return out
}

// pickMech follows sasl_proxy_find_available_mech: private mechanisms unless the login
// asks for one, channel binding without TLS and, on ManageSieve, anonymous mechanisms
// are unsupported; plaintext ones are found.
func (s *Session) pickMech(ctx context.Context, name string, private bool) (authclient.Mech, *authFail) {
	all, err := s.authMechs(ctx, true)
	if err != nil {
		return authclient.Mech{}, tempFail()
	}
	m, ok := findMech(all, name)
	if !ok || m.Has("private") && !private || m.Has("anonymous") && s.noAnonymous() ||
		(m.Has("channel-binding") || strings.HasSuffix(asciiUpper(m.Name), "-PLUS")) && s.tls == nil {
		return authclient.Mech{}, &authFail{res: resMechInvalid, text: "Unsupported authentication mechanism."}
	}
	return m, nil
}

func findMech(ms []authclient.Mech, name string) (authclient.Mech, bool) {
	for _, m := range ms {
		if asciiUpper(m.Name) == asciiUpper(name) {
			return m, true
		}
	}
	return authclient.Mech{}, false
}

func (s *Session) write(str string) error { return s.writeBy(str, s.deadline) }

func (s *Session) writeBy(str string, deadline time.Time) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.bye.Load() {
		return net.ErrClosed
	}
	if err := s.conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	_, err := io.WriteString(s.conn, str)
	return err
}

func (s *Session) readDeadline() { _ = s.conn.SetReadDeadline(s.deadline) }

// inactive sends client_idle_disconnect_timeout's notice when the deadline passed.
func (s *Session) inactive(err error, duringAuth bool) {
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		return
	}
	s.timedOut = true
	text := "Disconnected for inactivity."
	if duringAuth {
		text = "Disconnected for inactivity during authentication."
	}
	// The notice comes after the pre-login deadline, so it gets a short one of its own.
	until := time.Now().Add(noticeWait)
	switch s.ln.Proto {
	case protoIMAP:
		_ = s.writeBy("* BYE "+text+"\r\n", until)
	case protoPOP3:
		_ = s.writeBy("-ERR "+text+"\r\n", until)
	case protoSubmission:
		_ = s.writeBy(s.smtpBye("4.4.2", text), until)
	default:
		_ = s.writeBy("BYE \""+text+"\"\r\n", until)
	}
}

func (s *Session) authParams() []authclient.Param {
	p := []authclient.Param{
		authclient.KV("protocol", s.ln.Proto),
		authclient.KV("lip", doveconf.IPString(s.local.Addr())),
		authclient.KV("rip", doveconf.IPString(s.client.Addr())),
		authclient.KV("lport", strconv.Itoa(int(s.local.Port()))),
		authclient.KV("rport", strconv.Itoa(int(s.client.Port()))),
	}
	if s.realLocal.Addr() != s.local.Addr() {
		p = append(p, authclient.KV("real_lip", doveconf.IPString(s.realLocal.Addr())))
	}
	if s.realClient.Addr() != s.client.Addr() {
		p = append(p, authclient.KV("real_rip", doveconf.IPString(s.realClient.Addr())))
	}
	if s.realLocal.Port() != s.local.Port() {
		p = append(p, authclient.KV("real_lport", strconv.Itoa(int(s.realLocal.Port()))))
	}
	if s.realClient.Port() != s.client.Port() {
		p = append(p, authclient.KV("real_rport", strconv.Itoa(int(s.realClient.Port()))))
	}
	switch {
	case s.tls != nil || s.proxyTLS:
		p = append(p, authclient.KV("secured", "tls"))
	case s.secured():
		p = append(p, authclient.Flag("secured"))
	}
	if s.localName != "" {
		p = append(p, authclient.KV("local_name", s.localName))
	}
	p = append(p, authclient.KV("session", s.id))
	// client_get_auth_flags and get_cert_username.
	if s.validCert || s.haproxyCert {
		p = append(p, authclient.Flag("valid-client-cert"))
	}
	if u := s.certUsername(); u != nil {
		p = append(p, authclient.KV("cert_username", *u))
	}
	if s.ja3 != "" {
		p = append(p, authclient.KV("ssl_ja3_hash", ja3Hash(s.ja3)))
	}
	if s.clientID != nil && *s.clientID != "" {
		p = append(p, authclient.KV("client_id", *s.clientID))
	}
	// sasl_proxy_auth_request_info_fill asks for fingerprints only with a hash set.
	if s.certFP != "" && s.sslSet().FingerprintHash != "" {
		p = append(p, authclient.KV("ssl_client_cert_fp", s.certFP), authclient.KV("ssl_client_cert_pubkey_fp", s.certPubFP))
	}
	if len(s.forward) > 0 {
		fw := make([]string, 0, len(s.forward))
		for _, f := range s.forward {
			fw = append(fw, authclient.Escape(f))
		}
		p = append(p, authclient.KV("forward_fields", strings.Join(fw, "\t")))
	}
	return p
}

// certUsername follows get_cert_username: haproxy's common name first, then the name
// in a valid TLS client certificate, which may be empty.
func (s *Session) certUsername() *string {
	if s.haproxyCN != nil {
		return s.haproxyCN
	}
	if s.tls == nil || !s.validCert {
		return nil
	}
	return s.certUser
}

type saslIO interface {
	challenge(data string) error
	// response is the client's next SASL response, or the failure its line gives.
	response() (resp string, fail *authFail, err error)
}

var errClientGone = errors.New("client connection failed")

// plaintextRefusal follows client_check_plaintext_auth for LOGIN, USER and PASS.
func (s *Session) plaintextRefusal(passSent bool) *authFail {
	if s.st.AllowCleartext || s.secured() {
		return nil
	}
	f := &authFail{res: resMechSSLRequired, text: cleartextDisabled, alert: passSent && s.ln.Proto == protoIMAP}
	if s.st.SSL == sslModeRequired {
		f.res = resSSLRequired
	}
	return f
}

// authBegin follows client_auth_begin_common and sasl_proxy_auth_begin up to the request.
// It returns the mechanism's name as auth spells it.
func (s *Session) authBegin(ctx context.Context, name string, private bool) (string, *authFail) {
	if !s.secured() && s.st.SSL == sslModeRequired {
		return "", &authFail{res: resSSLRequired, text: sslRequired}
	}
	s.authMech = asciiUpper(name)
	m, f := s.pickMech(ctx, name, private)
	if f != nil {
		return "", f
	}
	if m.Has("plaintext") && !s.secured() && !s.st.AllowCleartext {
		return "", &authFail{res: resMechSSLRequired, text: cleartextDisabled, alert: s.ln.Proto == protoIMAP}
	}
	if u := s.certUsername(); s.haproxyCN == nil && s.tls != nil && s.validCert && (u == nil || *u == "") && s.st.AuthUsernameFromCert && s.st.AuthRequireClientCert {
		s.log.Error("Cannot get username from certificate: Missing username in certificate")
		return "", &authFail{res: resAuthzFailed, text: "Unable to validate certificate"}
	}
	if s.certFPErr != "" && s.sslSet().FingerprintHash != "" {
		s.log.Error("Cannot get client certificate fingerprints: " + s.certFPErr)
		return "", &authFail{res: resAuthzFailed, text: "Unable to validate certificate"}
	}
	return m.Name, nil
}

// authenticate runs a login's SASL exchange with the ban checks around it. A ban
// refusal before auth gets the challenges auth would send first, and every ban
// refusal waits for auth_failure_delay as auth's FAIL does.
func (s *Session) authenticate(ctx context.Context, mech string, ir *string, io saslIO) (string, *authFail, error) {
	s.banFrom = time.Now()
	if f := s.banBefore(); f != nil {
		if rf, err := s.banSteps(mech, ir, io); err != nil || rf != nil {
			return "", rf, err
		}
		s.loginAnswered = true
		return "", f, s.banHold(ctx, s.banFrom)
	}
	user, f, err := s.authExchange(ctx, mech, ir, banIO{io, s})
	if err != nil {
		return user, f, err
	}
	user, f, hold := s.banAfter(user, f)
	if !hold.IsZero() {
		err = s.banHold(ctx, hold)
	}
	return user, f, err
}

func (s *Session) authExchange(ctx context.Context, mech string, ir *string, io saslIO) (string, *authFail, error) {
	s.authFromCache, s.cachedUserdb, s.authReq, s.cachePut = false, cache.Userdb{}, nil, nil
	s.authAnswer = ""
	defer func() {
		if s.authAnswer != "" {
			s.d.Metrics.Auth(s.ln.Proto, mech, s.authFromCache, s.authAnswer == "OK", s.authTook)
		}
	}()
	if ac := s.authCache(); ac != nil && cache.AuthMechs[mech] {
		return s.authCached(ctx, ac, mech, ir, io)
	}
	s.d.Stats.AuthCall()
	s.authStart = time.Now()
	req, rep, err := s.auth().Start(ctx, mech, s.authParams(), ir)
	if err != nil {
		s.log.Warn("auth request failed", "err", err)
		return "", tempFail(), nil
	}
	// auth_client_request_continue sends the binding once, with the response after it is made.
	var cb []authclient.Param
	for {
		rep = withoutPass(rep)
		switch rep.Kind {
		case "OK":
			s.answered("OK")
			user, f := s.authOK(rep, req)
			return user, f, nil
		case "FAIL":
			s.answered("FAIL")
			return "", s.authFAIL(rep), nil
		case "CONT":
		default:
			return "", tempFail(), nil
		}
		// auth_client_request_handle_input makes the binding when the CONT asks for
		// it, before the challenge reaches the client.
		if t, ok := rep.Get("channel_binding"); ok {
			data, err := s.channelBinding(t)
			if err != nil {
				req.Cancel()
				return "", &authFail{res: resAuthFailedReason, text: "Channel binding failed: " + err.Error()}, nil
			}
			cb = []authclient.Param{authclient.KV("channel_binding", base64.StdEncoding.EncodeToString(data))}
		}
		if err := io.challenge(rep.Data); err != nil {
			req.Cancel()
			return "", nil, errClientGone
		}
		resp, f, err := io.response()
		if err != nil {
			req.Cancel()
			return "", nil, errClientGone
		}
		if f != nil {
			req.Cancel()
			return "", f, nil
		}
		// client_auth_respond takes the response as a C string.
		resp, _, _ = strings.Cut(resp, "\x00")
		if resp == "*" {
			req.Cancel()
			return "", &authFail{res: resAborted, text: abortedMsg}, nil
		}
		if !isBase64(resp) {
			req.Cancel()
			return "", &authFail{res: resAuthFailedReason, text: badBase64Msg}, nil
		}
		rep, err = req.Continue(ctx, resp, cb...)
		cb = nil
		if err != nil {
			s.log.Warn("auth request failed", "err", err)
			return "", tempFail(), nil
		}
	}
}

// answered records auth's answer to a login and the round trip up to it.
func (s *Session) answered(kind string) {
	s.authAnswer, s.authTook = kind, time.Since(s.authStart)
	s.authAt, s.loginAnswered = time.Now(), true
}

// failed records a refused login and counts the refusals the client sees as temporary.
func (s *Session) failed(f *authFail) {
	s.authTried, s.authFailed = true, true
	if f.res == resTempFail {
		s.loginAnswered = true
		s.d.Metrics.TempFailure(s.ln.Proto, "auth")
	}
}

// closedReason is why a connection that never logged in ended. greeted is a client that
// got the greeting.
func (s *Session) closedReason(greeted bool) string {
	switch {
	case s.banClosed:
		return "banned"
	case s.tlsFailed:
		return "tls_handshake"
	case s.authFailed:
		return "auth_failed"
	case s.timedOut:
		return "timeout"
	case greeted && !s.authTried:
		return "no_auth"
	}
	return "other"
}

// transport is Dovecot's transport field for the client connection.
func (s *Session) transport() string {
	switch {
	case s.tls != nil || s.proxyTLS:
		return transportTLS
	case s.secured():
		return transportSecured
	}
	return "insecure"
}

// tlsLabels are the TLS version and cipher of the client connection as OpenSSL names
// them, from the PROXY header where TLS ended at the load balancer, or empty without TLS.
func (s *Session) tlsLabels() (string, string) {
	switch {
	case s.tls != nil:
		name, _, _, ok := ossl.CipherInfo(s.tls.CipherSuite)
		if !ok {
			name = tls.CipherSuiteName(s.tls.CipherSuite)
		}
		return tlsVersionName(s.tls.Version), name
	case s.proxyTLS:
		return cmp.Or(strings.ToValidUTF8(s.proxySSLVersion, "?"), "unknown"), cmp.Or(strings.ToValidUTF8(s.proxySSLCipher, "?"), "unknown")
	}
	return "", ""
}

// loggedIn writes the login log line and counts the login. The function it returns
// counts the end of the session. A session counts once: a later call, a held session's
// pick in cachedSplice, writes the cache pick line instead and returns a no-op.
func (s *Session) loggedIn(user string, b route.Backend, extra ...any) func() {
	args := append([]any{"user", user, "backend", b.ID, "client", s.client.String()}, extra...)
	if s.direct {
		args = append(args, "host", b.Address)
	}
	if s.destUser != "" && s.destUser != user {
		args = append(args, "destuser", s.destUser)
	}
	if s.loggedInOnce {
		s.log.Info("cache pick", args...)
		return func() {}
	}
	s.loggedInOnce = true
	tp, tc := s.tlsLabels()
	s.log.Info("logged in", append(args, "tls_protocol", tp, "tls_cipher", tc)...)
	return s.d.Metrics.Login(s.ln.Proto, s.transport(), tp, tc)
}

// withoutPass drops the pass field, the client's password that auth adds to a proxy
// login's reply. dovproxy logs in with its own master user, so it never logs, stores or
// forwards the field.
func withoutPass(rep authclient.Reply) authclient.Reply {
	if !rep.Has("pass") {
		return rep
	}
	rep.Fields = slices.DeleteFunc(slices.Clone(rep.Fields), func(p authclient.Param) bool { return p.Key == "pass" })
	return rep
}

// authOK takes auth's OK reply, from auth with its request or from the auth cache. Auth
// keeps the request for a master REQUEST unless the reply has nologin or proxy
// (auth_request_handler_reply_success_finish); a login refused here drops it.
func (s *Session) authOK(rep authclient.Reply, req *authclient.Request) (string, *authFail) {
	if req != nil && !rep.Has("nologin") && !rep.Has("proxy") {
		s.authReq = req
	}
	s.parseUserArgs(rep)
	s.passdbArgs = nil
	s.passdbFields = rep.Fields
	for _, f := range rep.Fields {
		a := f.Key
		if !f.Flag {
			a += "=" + f.Value
		}
		s.passdbArgs = append(s.passdbArgs, a)
	}
	user, _ := rep.Get("user")
	// client_auth_handle_reply proxies a reply with proxy before it looks at nologin.
	if rep.Has("nologin") && !rep.Has("proxy") {
		f := mapFail(rep)
		f.user = user
		s.dropCached(user)
		s.d.Metrics.Nologin(s.ln.Proto)
		return "", f
	}
	// sasl_proxy_check_login: managesieve-login and submission-login take no
	// anonymous login, whatever the mechanism.
	if rep.Has("anonymous") && s.noAnonymous() {
		s.log.Info("Authenticate " + s.authMech + " failed: Anonymous login denied")
		s.dropAuthReq()
		return "", &authFail{res: resAnonymousDenied, text: "Anonymous login denied", user: user}
	}
	if user == "" {
		s.dropAuthReq()
		return "", tempFail()
	}
	s.noSessionCache = false
	return user, nil
}

// dropAuthReq tells auth to forget the request it keeps for a login that gets no
// master REQUEST, as sasl_proxy_auth_cancel does.
func (s *Session) dropAuthReq() {
	if s.authReq != nil {
		s.authReq.Drop()
		s.authReq = nil
	}
}

// authFAIL takes auth's FAIL reply. A failed login for a user drops the user's auth
// cache entries and parked connections.
func (s *Session) authFAIL(rep authclient.Reply) *authFail {
	s.parseUserArgs(rep)
	f := mapFail(rep)
	f.user, _ = rep.Get("user")
	f.cred = credentialFail(rep)
	s.dropCached(f.user)
	orig, _ := rep.Get("original_user")
	s.dropCached(orig)
	return f
}

// channelBinding follows openssl_iostream_get_channel_binding: tls-exporter only on
// TLS 1.3, since OpenSSL leaves renegotiation on below it, and tls-unique only below it.
func (s *Session) channelBinding(typ string) ([]byte, error) {
	// ssl_iostream_get_channel_binding with no TLS stream.
	if s.tls == nil {
		return nil, textError("Channel binding not available for insecure channel")
	}
	switch typ {
	case "tls-unique":
		if s.tls.Version >= tls.VersionTLS13 {
			return nil, textError(fmt.Sprintf("Channel binding type 'tls-unique' not defined: TLS version is %s", tlsVersionName(s.tls.Version)))
		}
		if len(s.tls.TLSUnique) == 0 {
			return nil, textError("Failed to compose channel binding 'tls-unique'")
		}
		return s.tls.TLSUnique, nil
	case "tls-exporter":
		if s.tls.Version < tls.VersionTLS13 {
			return nil, textError(fmt.Sprintf("Channel binding type 'tls-exporter' not available: TLS renegotiation is enabled for %s", tlsVersionName(s.tls.Version)))
		}
		return s.tls.ExportKeyingMaterial("EXPORTER-Channel-Binding", nil, 32)
	}
	return nil, textError(fmt.Sprintf("Unsupported channel binding type '%s'", typ))
}

// parseUserArgs is args_parse_user over a FAIL or OK reply.
func (s *Session) parseUserArgs(rep authclient.Reply) {
	for _, f := range rep.Fields {
		v := f.Value
		switch f.Key {
		case varUser:
			s.virtualUser, s.virtualUserOrig, s.virtualAuthUser, s.eventUser = &v, nil, nil, &v
		case varOriginalUser:
			s.virtualUserOrig = &v
		case varAuthUser:
			s.virtualAuthUser = &v
		}
	}
}

func asciiUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 32
		}
	}
	return string(b)
}

// limitError is the backend's reply when its login process found the user over
// mail_max_userip_connections: CLIENT_AUTH_RESULT_LIMIT_REACHED. The client gets the
// same line, as from Dovecot's own login process, and the connection ends.
type limitError struct{ line string }

func (e *limitError) Error() string { return e.line }

// limitLine returns the backend's LIMIT_REACHED reply as the client gets it, without
// the backend command's tag.
func limitLine(proto, line string) (string, bool) {
	switch proto {
	case protoIMAP:
		if rest, ok := strings.CutPrefix(line, "P2 "); ok && strings.HasPrefix(rest, "NO [LIMIT] ") {
			return rest, true
		}
	case protoPOP3:
		if strings.HasPrefix(line, "-ERR [IN-USE] ") {
			return line, true
		}
	case protoSieve:
		if strings.HasPrefix(line, "NO (LIMIT/CONNECTIONS) ") {
			return line, true
		}
	}
	return "", false
}

type tempError struct{ msg string }

func (e *tempError) Error() string { return e.msg }

// loginProxyTTL is LOGIN_PROXY_TTL.
const loginProxyTTL = 7

// errProxyLoop is login_proxy_connect's "TTL reached zero", a REMOTE_CONFIG failure.
var errProxyLoop = errors.New("TTL reached zero - proxies appear to be looping?")

// connectBackend dials t's backend or direct host and logs in there as the destuser,
// trying again as the login proxy does. user is the canonical user, for the logs.
func (s *Session) connectBackend(ctx context.Context, user string, t *target) (*backend.Result, route.Backend, error) {
	if t.done != nil {
		defer t.done()
	}
	if s.proxyTTL <= 1 {
		s.log.Error("login refused: " + errProxyLoop.Error())
		return nil, route.Backend{}, errProxyLoop
	}
	b := t.b
	var lt loginTarget
	if t.direct() {
		lt = loginTarget{b: route.Backend{Address: t.f.Direct.Addr().String()}, addr: t.f.Direct.String(), ap: t.f.Direct, port: t.f.Direct.Port(), direct: true}
	} else {
		port := s.cfg.BackendPorts[s.ln.Proto]
		if port <= 0 || port > math.MaxUint16 {
			s.log.Error("login refused: no plaintext backend listener for this protocol", "user", user)
			return nil, b, &tempError{"no backend port"}
		}
		lt = loginTarget{b: b, addr: net.JoinHostPort(b.Address, strconv.Itoa(port)), port: uint16(port)}
		if ip, ok := doveconf.NetAddr2IP(b.Address); ok {
			lt.ap = netip.AddrPortFrom(ip.Unmap(), lt.port)
		}
	}
	// client_auth_parse_args: proxy_timeout, else login_proxy_timeout.
	timeout := cmp.Or(t.f.Timeout, s.st.LoginProxyTimeout)
	res, lt, err := s.reconnect(ctx, timeout, s.st.LoginProxyMaxReconnects, lt, func(lt loginTarget) (*backend.Result, error) {
		return s.backendLogin(ctx, user, t, lt, timeout)
	})
	if err != nil {
		// The old backend's fence may refuse a login begun before this proxy saw the move.
		if !lt.direct {
			if cur, rerr := route.Now(s.d.Router, t.key); rerr != nil || cur != b {
				s.log.Warn("login refused: the route changed during the login", "user", user, "backend", b.ID, "err", err)
				return nil, b, &tempError{"route changed"}
			}
		}
		if te := (*tempError)(nil); !errors.As(err, &te) {
			s.log.Warn("login refused", "user", user, "backend", lt.b.ID, "addr", lt.addr, "err", err)
		}
		return nil, lt.b, err
	}
	if !res.Trusted && !t.f.NotTrusted {
		s.log.Warn("backend does not trust this proxy; it logs the proxy address instead of the client", "backend", lt.b.ID, "addr", lt.addr)
	}
	s.mu.Lock()
	if !lt.direct {
		cur, err := route.Now(s.d.Router, t.key)
		if s.kicked || err != nil || cur != b {
			s.mu.Unlock()
			_ = res.Conn.Close()
			s.d.Metrics.BackendLoginFailure(b.ID, s.ln.Proto, "route_changed")
			s.log.Warn("login refused: the route changed during the login", "user", user, "backend", b.ID)
			return nil, b, &tempError{"route changed"}
		}
	} else if s.kicked {
		s.mu.Unlock()
		_ = res.Conn.Close()
		s.log.Warn("login refused: the session was closed during the login", "user", user, "addr", lt.addr)
		return nil, lt.b, &tempError{"session closed"}
	}
	s.user, s.route, s.backend, s.direct = t.key, lt.b, res.Conn, lt.direct
	s.mu.Unlock()
	return res, lt.b, nil
}

// backendLogin is one connect and login to lt under one timer of timeout, as
// login_proxy_connect's connect timeout covers the whole login; 0 sets none. A failure
// of the backend is a proxyError, or a limitError for the user's connection limit. A
// direct host that login_proxy_state holds as down fails at once and gets no reconnect.
func (s *Session) backendLogin(ctx context.Context, user string, t *target, lt loginTarget, timeout time.Duration) (*backend.Result, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	b := lt.b
	var dc *directConnect
	if lt.direct && s.d.DirectHosts != nil {
		var err error
		if dc, err = s.d.DirectHosts.begin(lt.ap, t.f.HostFailureAfter()); err != nil {
			s.log.Info("backend unreachable", "user", user, "addr", lt.addr, "err", err)
			return nil, &proxyError{kind: failConnect, noReconnect: true, err: err}
		}
	}
	start := time.Now()
	d := *s.d.Dialer
	d.Connect = 0
	d.Source = t.f.Source
	id := b.ID
	if lt.direct {
		id = ""
	}
	c, err := d.Dial(ctx, id, lt.addr)
	if err != nil {
		if dc != nil {
			dc.failed()
		}
		// A host outside the backends, a connect from one user's source_ip, or one that
		// one user's short proxy_timeout cut, says nothing about a backend's health. A
		// dial that runs into the context's deadline returns either error.
		short := t.f.Timeout != 0 && (s.st.LoginProxyTimeout == 0 || t.f.Timeout < s.st.LoginProxyTimeout)
		cut := short && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded))
		if !lt.direct && !cut && !t.f.Source.IsValid() {
			if s.d.OnBackend != nil {
				s.d.OnBackend(b.ID, false)
			}
			s.d.Metrics.BackendLoginFailure(b.ID, s.ln.Proto, "connect")
		}
		s.log.Info("backend unreachable", "user", user, "backend", b.ID, "addr", lt.addr, "err", err)
		return nil, &proxyError{kind: failConnect, err: err}
	}
	if dc != nil {
		dc.connected()
	}
	var startTLS func(net.Conn, io.Reader) (net.Conn, error)
	if t.direct() {
		switch t.f.TLS {
		case userfields.TLSSSL:
			stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
			tc, terr := s.directTLS(ctx, c, c, t)
			stop()
			if terr != nil {
				_ = c.Close()
				if te := (*tempError)(nil); errors.As(terr, &te) {
					s.log.Warn("login refused: TLS to the host failed", "user", user, "addr", lt.addr, "err", terr)
				} else {
					s.log.Info("TLS to the host failed", "user", user, "addr", lt.addr, "err", terr)
				}
				return nil, terr
			}
			c = tc
		case userfields.TLSStartTLS:
			startTLS = func(c net.Conn, r io.Reader) (net.Conn, error) { return s.directTLS(ctx, c, r, t) }
		}
	}
	if !lt.direct {
		s.d.Metrics.BackendDial(b.ID, time.Since(start))
		c = s.d.Metrics.BackendConn(c, b.ID, s.ln.Proto)
		if s.d.OnBackend != nil {
			s.d.OnBackend(b.ID, true)
		}
	}
	pass, err := config.ReadSecret(s.d.MasterPassFile)
	if err != nil {
		_ = c.Close()
		if !lt.direct {
			s.d.Metrics.BackendLoginFailure(b.ID, s.ln.Proto, "password")
		}
		s.log.Error("login refused: master password unreadable", "err", err)
		return nil, &tempError{"no master password"}
	}
	l := &backend.Login{
		Proto:      s.ln.Proto,
		User:       t.f.DestUser,
		MasterUser: s.d.MasterUser,
		MasterPass: pass,
		SieveArgs:  sieveGreetingArgs,
		Info: backend.ClientInfo{
			Client:         s.client,
			Local:          s.local,
			Session:        s.id,
			LocalName:      s.localName,
			TLS:            s.endClientTLS(),
			ClientID:       derefOr(s.clientID),
			ProxyTTL:       s.proxyTTL - 1,
			IgnoresCapResp: s.ignoresCapResp,
		},
		NotTrusted: t.f.NotTrusted,
		StartTLS:   startTLS,
	}
	if s.ln.Proto == protoSubmission {
		l.SMTP = s.smtpLogin()
	}
	start = time.Now()
	res, err := l.Do(ctx, c)
	if err != nil {
		_ = c.Close()
		s.log.Info("backend login failed", "user", user, "backend", b.ID, "addr", lt.addr, "err", err)
		if ce := (*configError)(nil); errors.As(err, &ce) {
			return nil, ce
		}
		if te := (*tempError)(nil); errors.As(err, &te) {
			s.log.Warn("login refused: "+te.Error(), "user", user, "addr", lt.addr)
			return nil, te
		}
		if be := (*backend.Error)(nil); errors.As(err, &be) {
			s.forwardUntagged(be.Untagged)
			if be.Stage == "login" {
				if s.d.Pool != nil {
					s.d.Pool.DropUser(user, cache.KillLogin)
				}
				if line, ok := limitLine(s.ln.Proto, be.Line); ok {
					if !lt.direct {
						s.d.Metrics.BackendLoginFailure(b.ID, s.ln.Proto, "limit")
					}
					return nil, &limitError{line}
				}
				pe := proxyFailure(s.ln.Proto, err)
				if pe.kind == failAuthRedirect {
					pe.deadline, _ = ctx.Deadline()
				}
				reason := "refused"
				if pe.limit {
					reason = "limit"
				}
				if !lt.direct {
					s.d.Metrics.BackendLoginFailure(b.ID, s.ln.Proto, reason)
				}
				return nil, pe
			}
		}
		if !lt.direct {
			s.d.Metrics.BackendLoginFailure(b.ID, s.ln.Proto, "error")
		}
		return nil, proxyFailure(s.ln.Proto, err)
	}
	s.forwardUntagged(res.Untagged)
	if !lt.direct {
		s.d.Metrics.BackendLogin(b.ID, s.ln.Proto, time.Since(start))
	}
	return res, nil
}

// forwardUntagged writes the untagged lines a backend sent during an IMAP login to the
// client, as imap_proxy_parse_line does while the client waits for its login reply.
func (s *Session) forwardUntagged(lines []string) {
	if len(lines) > 0 && s.phase == phasePreLogin {
		_ = s.write(strings.Join(lines, "\r\n") + "\r\n")
	}
}

// CheckRoute closes the session if r moves its user; a user with no route stays.
func (s *Session) CheckRoute(r route.Router) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.user == "" || s.kicked || s.direct {
		return false
	}
	b, err := r.Route(s.user)
	if err != nil || b == s.route {
		return false
	}
	s.kicked = true
	if s.backend != nil {
		_ = s.backend.Close()
	}
	_ = s.raw.Close()
	s.log.Info("closed the session: the user's route changed", "user", s.user, "backend", s.route.ID, "new_backend", b.ID)
	return true
}

func (s *Session) splice(res *backend.Result, b route.Backend, user string, tr *tracker) {
	defer s.loggedIn(user, b)()
	s.mu.Lock()
	if s.bye.Load() || s.kicked {
		s.mu.Unlock()
		_ = res.Conn.Close()
		return
	}
	s.phase = phaseSpliced
	s.backend = res.Conn
	s.mu.Unlock()
	s.out.setProgress(clientOutputTimeout)
	_ = s.conn.SetDeadline(time.Time{})
	toBackend := &progressConn{Conn: res.Conn, d: backendProgress(res.Conn, s.d.Dialer.Keepalive.UserTimeout)}
	_ = toBackend.Conn.SetWriteDeadline(time.Time{})
	done := make(chan struct{})
	tr.imap = s.ln.Proto == protoIMAP
	defer tr.close()
	go func() {
		var src io.Reader = s.r
		if tr.pop3 || tr.smtp != nil {
			src = io.TeeReader(s.r, clientFeed{tr})
		}
		_, _ = io.Copy(toBackend, src)
		_ = res.Conn.Close()
		close(done)
	}()
	toClient := s.conn
	buf := make([]byte, 32*1024)
	sendBye := false
	for {
		n, err := res.Reader.Read(buf)
		if n > 0 {
			tr.feed(buf[:n])
			if _, werr := toClient.Write(buf[:n]); werr != nil {
				break
			}
		}
		if s.bye.Load() {
			if tr.safe() {
				sendBye = true
				break
			}
			end := time.Unix(0, s.byeAt.Load()).Add(byeFollow)
			if !time.Now().Before(end) {
				break
			}
			_ = res.Conn.SetReadDeadline(end)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				continue
			}
		}
		if err != nil {
			break
		}
	}
	if sendBye {
		_ = s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = s.conn.Write(tr.bye(s.byeLine(true)))
	}
	_ = res.Conn.Close()
	_ = s.raw.Close()
	<-done
	s.log.Info("disconnected", "user", user, "backend", b.ID)
}

// The texts of Dovecot 2.4.5's mail processes after login and its login processes before.
func byeLine(proto string, spliced bool) string {
	switch {
	case proto == protoIMAP && spliced:
		return "* BYE Server shutting down.\r\n"
	case proto == protoIMAP:
		return "* BYE Server shutting down\r\n"
	case proto == protoPOP3 && spliced:
		return "-ERR [SYS/TEMP] Server shutting down.\r\n"
	case proto == protoPOP3:
		return "-ERR Server shutting down\r\n"
	case spliced:
		return "BYE \"Server shutting down.\"\r\n"
	default:
		return "BYE (TRYLATER) \"Server shutting down\"\r\n"
	}
}

// LoggedIn reports a session past its login: held for its first command or spliced.
func (s *Session) LoggedIn() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.phase != phasePreLogin
}

// A spliced session gets its BYE at the next response boundary within byeFollow.
func (s *Session) Bye() {
	s.mu.Lock()
	if f := s.lmtpBye; f != nil {
		s.mu.Unlock()
		f()
		return
	}
	defer s.mu.Unlock()
	if s.bye.Load() {
		return
	}
	s.byeAt.Store(time.Now().UnixNano())
	s.bye.Store(true)
	if s.byeCh != nil {
		close(s.byeCh)
	}
	if s.phase == phaseSpliced {
		if s.backend != nil {
			_ = s.backend.SetReadDeadline(time.Unix(1, 0))
		}
		return
	}
	s.wmu.Lock()
	// A connection still waiting for its PROXY header is no client yet, and
	// master_service_haproxy_abort closes it without a word.
	if !s.handshaking && s.allocated.Load() {
		_ = s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(s.conn, s.byeLine(s.phase == phaseHeld))
	}
	s.wmu.Unlock()
	if s.allocated.Load() {
		shutdownConn(s.out.Conn)
	}
	_ = s.raw.Close()
}

// tracker keeps a drain BYE out of a response; POP3 needs the commands for that. For
// IMAP, once the backend answers a command with `OK Begin compression`, its stream is
// raw deflate (RFC 4978), which the tracker inflates with zlib only to find the line
// ends.
type tracker struct {
	mu        sync.Mutex
	literals  bool
	pop3      bool
	smtp      *smtpTrack
	imap      bool
	lineStart bool
	remain    int64
	tail      []byte
	head      []byte
	lineLen   int
	multi     bool
	pending   []bool
	cline     []byte
	// cmatch follows a response line of the plain stream: 0 at its start, 1 in its
	// tag, from 2 on the bytes of beginCompression and its end matched after the tag,
	// and -1 for any other line.
	cmatch  int
	inf     *zlib.Inflater
	infErr  bool
	aligned bool
}

// beginCompression is cmd_compress's tagged reply, "OK Begin compression.", up to the
// dot, where client_send_tagline puts the command's timing.
const beginCompression = "OK Begin compression"

func newTracker(literals bool) *tracker { return &tracker{literals: literals, lineStart: true} }

func newPOP3Tracker() *tracker { return &tracker{pop3: true, lineStart: true} }

// safe is a response boundary; in a compressed stream also a point where a stored block
// can follow, which a sync flush leaves.
func (t *tracker) safe() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.smtp != nil {
		return t.smtp.safe()
	}
	return t.lineStart && t.remain == 0 && !t.multi && !t.infErr && (t.inf == nil || t.aligned)
}

// deflating is a stream that turned compressed.
func (t *tracker) deflating() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.inf != nil || t.infErr
}

func (t *tracker) feed(b []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.infErr {
		return
	}
	if t.smtp != nil {
		t.smtp.server(b)
		return
	}
	if t.inf == nil {
		n := t.lines(b, true)
		if t.inf == nil {
			return
		}
		b = b[n:]
	}
	at, err := t.inf.Write(b, func(p []byte) { t.lines(p, false) })
	t.aligned = at && err == nil
}

// lines follows the line ends of b. With compressed set, it stops after the backend's
// tagged `OK Begin compression` and returns how much of b it read.
func (t *tracker) lines(b []byte, compressed bool) int {
	n := 0
	for len(b) > 0 {
		if t.remain > 0 {
			k := min(int64(len(b)), t.remain)
			t.remain -= k
			b = b[k:]
			n += int(k)
			t.lineStart = false
			continue
		}
		c := b[0]
		b = b[1:]
		n++
		if c == '\n' {
			t.lineStart = true
			if t.literals {
				if l, ok := trailingLiteral(t.tail); ok {
					t.remain = l
					t.lineStart = false
				}
			}
			if t.pop3 {
				t.pop3Line()
			}
			t.tail = t.tail[:0]
			if t.imap {
				on := compressed && t.lineStart && t.cmatch == 3+len(beginCompression)
				t.cmatch = 0
				if !t.lineStart {
					t.cmatch = -1
				}
				if on {
					inf, err := zlib.NewInflater()
					if err != nil {
						t.infErr = true
						return n
					}
					t.inf, t.aligned = inf, true
					return n
				}
			}
			continue
		}
		t.lineStart = false
		if t.literals {
			if len(t.tail) >= 24 {
				copy(t.tail, t.tail[1:])
				t.tail = t.tail[:23]
			}
			t.tail = append(t.tail, c)
		}
		if t.imap {
			t.compressMatch(c)
		}
		if t.pop3 {
			if len(t.head) < 5 {
				t.head = append(t.head, c)
			}
			t.lineLen++
		}
	}
	return n
}

// compressMatch takes the next byte of a response line: a tag of any length, a space and
// beginCompression, then the dot or the space before the timing.
func (t *tracker) compressMatch(c byte) {
	switch {
	case t.cmatch < 0:
	case t.cmatch == 0:
		t.cmatch = 1
		if c == '*' || c == '+' {
			t.cmatch = -1
		}
	case t.cmatch == 1:
		if c == ' ' {
			t.cmatch = 2
		}
	case t.cmatch < 2+len(beginCompression):
		t.cmatch++
		if c != beginCompression[t.cmatch-3] {
			t.cmatch = -1
		}
	case t.cmatch == 2+len(beginCompression):
		t.cmatch++
		if c != '.' && c != ' ' {
			t.cmatch = -1
		}
	}
}

// bye is the drain BYE as the client reads it: in a compressed stream, one stored
// deflate block, or nothing when zlib cannot write it.
func (t *tracker) bye(line string) []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.inf == nil {
		return []byte(line)
	}
	b, _ := zlib.StoredBlock([]byte(line))
	return b
}

func (t *tracker) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.inf != nil {
		t.inf.Close()
	}
}

func (t *tracker) pop3Line() {
	line := strings.TrimSuffix(string(t.head), "\r")
	if t.multi {
		if line == "." && t.lineLen <= 2 {
			t.multi = false
		}
	} else if len(t.pending) > 0 {
		multi := t.pending[0]
		t.pending = t.pending[1:]
		t.multi = multi && strings.HasPrefix(line, "+OK")
	}
	t.head = t.head[:0]
	t.lineLen = 0
}

func (t *tracker) client(b []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.smtp != nil {
		t.smtp.client(b)
		return
	}
	for _, c := range b {
		if c != '\n' {
			// client_command_execute skips every space before the argument.
			if len(t.cline) < 16 && (c != ' ' || len(t.cline) == 0 || t.cline[len(t.cline)-1] != ' ') {
				t.cline = append(t.cline, c)
			}
			continue
		}
		// The pop3 process reads the line as a C string, which ends at a NUL.
		line, _, _ := strings.Cut(strings.TrimSuffix(string(t.cline), "\r"), "\x00")
		verb, arg, _ := strings.Cut(line, " ")
		multi := false
		switch asciiUpper(verb) {
		case "CAPA", "RETR", "TOP":
			multi = true
		case "LIST", "UIDL":
			multi = strings.TrimSpace(arg) == ""
		}
		t.pending = append(t.pending, multi)
		t.cline = t.cline[:0]
	}
}

type clientFeed struct{ t *tracker }

func (f clientFeed) Write(b []byte) (int, error) {
	f.t.client(b)
	return len(b), nil
}

// Even an empty literal leaves the response open.
func trailingLiteral(tail []byte) (int64, bool) {
	s := strings.TrimSuffix(string(tail), "\r")
	if !strings.HasSuffix(s, "}") {
		return 0, false
	}
	i := strings.LastIndexByte(s, '{')
	if i < 0 {
		return 0, false
	}
	num := strings.TrimSuffix(s[i+1:len(s)-1], "+")
	n, err := strconv.ParseInt(num, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}
