package doveadm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/fanout"
	"dovproxy/internal/metrics"
	"dovproxy/internal/proxyproto"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
	"dovproxy/internal/userfields"
)

// Timeouts: a backend handshake gets DOVEADM_HANDSHAKE_TIMEOUT_SECS, each write the
// DOVEADM_PRINT_FLUSH_TIMEOUT_SECS the doveadm server gives its own writes, and a command
// commandTimeout between two reads from its backend.
//
// The doveadm server has no timeout before login or for an idle client. A client gets
// PreLoginTimeout for its VERSION and PLAIN lines.
var (
	handshakeTimeout = 5 * time.Second
	writeTimeout     = 60 * time.Second
	commandTimeout   = 30 * time.Minute
)

const PreLoginTimeout = 30 * time.Second

// FanoutPerBackend is how many users of one fan-out run at once on one backend.
const FanoutPerBackend = 4

// Secrets are doveadm_password and doveadm_api_key for one connection, expanded, and
// its doveadm_allowed_commands; an empty list allows every command.
type Secrets struct {
	Password string
	APIKey   string
	Allowed  []string
}

// allowed is doveadm_client_is_allowed_command (src/doveadm/client-connection.c:12-31).
func (s Secrets) allowed(name string) bool {
	return len(s.Allowed) == 0 || slices.Contains(s.Allowed, name)
}

// Config is what the proxy uses; a reload replaces it whole.
type Config struct {
	// Secrets gives the secrets the doveadm server evaluates for a connection between
	// local and remote; zero addresses give the ones outside every filter.
	Secrets func(local, remote netip.Addr) Secrets
	Router  route.Router
	// Backends gives every backend for who and kick, in config order or, from a
	// cluster's table, by ID.
	Backends func() []route.Backend
	// TCPPort and HTTPPort are the backends' doveadm listeners; 0 is none.
	TCPPort  int
	HTTPPort int
	Connect  time.Duration
	// TLS holds backend.tls, which each connection to a backend reads when it dials;
	// nil is plaintext.
	TLS *backend.TLSHolder
	// Users lists users for the fan-out, and Known gives the users the routing table
	// knows.
	Users fanout.Lister
	Known func() []string
	// HAProxyNets and HAProxyTimeout are service doveadm's haproxy settings.
	HAProxyNets    []doveconf.Network
	HAProxyTimeout time.Duration
	// Userdb looks a user up before a per-user command, as the doveadm server does.
	Userdb UserLookup
	// Commands are the mail commands, which alone route by user; nil is the built-in
	// set.
	Commands *Commands
	// PreLogin is the limit before a client logs in; zero means PreLoginTimeout.
	PreLogin time.Duration
	// InFlight counts the commands in progress for each user, from the route to the
	// backend's answer.
	InFlight *route.InFlight
}

// UserLookup is the auth-userdb lookup.
type UserLookup interface {
	Lookup(ctx context.Context, r userdb.Request) (*userdb.Reply, error)
}

func (c *Config) backends() []route.Backend {
	if c.Backends == nil {
		return nil
	}
	return c.Backends()
}

func (c *Config) preLogin() time.Duration {
	if c.PreLogin > 0 {
		return c.PreLogin
	}
	return PreLoginTimeout
}

type noUserError struct{}

func (noUserError) Error() string { return "User doesn't exist" }

// ErrNoUser is a user the userdb does not know.
var ErrNoUser error = noUserError{}

type lookupError struct{ err error }

func (e *lookupError) Error() string { return "User lookup failed: " + e.err.Error() }

func (e *lookupError) Unwrap() error { return e.err }

// Canon is the user a userdb reply names, by which a command routes, and the backend or
// group the reply's fields ask for.
type Canon struct {
	User string
	Want route.Want
}

// lookupUser looks user up as doveadm_mail_next_user does before a per-user command,
// with the client connection's addresses and the forward fields of the command line.
// The error is ErrNoUser for a user the userdb does not know, and the doveadm server's
// "User lookup failed" for any other failure.
func (c *Config) lookupUser(ctx context.Context, user string, local, remote netip.AddrPort, forward []string) (Canon, error) {
	return lookup(ctx, c.Userdb, userdb.Request{User: user, Service: serviceDoveadm,
		LocalIP: local.Addr(), LocalPort: local.Port(), RemoteIP: remote.Addr(), RemotePort: remote.Port(),
		ForwardFields: forward})
}

// LookupUser is lookupUser without a client: the lookup a scheduled job makes for each
// of its users.
func LookupUser(ctx context.Context, u UserLookup, user string) (Canon, error) {
	return lookup(ctx, u, userdb.Request{User: user, Service: serviceDoveadm})
}

func lookup(ctx context.Context, u UserLookup, r userdb.Request) (Canon, error) {
	if u == nil {
		return Canon{}, &lookupError{errors.New("dovecot.auth.userdb_socket is empty")}
	}
	rep, err := u.Lookup(ctx, r)
	switch {
	case errors.Is(err, userdb.ErrNotFound):
		return Canon{}, ErrNoUser
	case err != nil:
		return Canon{}, &lookupError{err}
	}
	return Canon{User: rep.User, Want: userfields.WantOf(userfields.FromUserdb(rep.Fields))}, nil
}

// RouteCanon routes c.User by r's RouteWant with c.Want when r has one, or else by its
// Route.
func RouteCanon(ctx context.Context, r route.Router, c Canon) (route.Backend, error) {
	if wr, ok := r.(route.WantRouter); ok {
		b, _, err := wr.RouteWant(ctx, c.User, c.Want)
		return b, err
	}
	return r.Route(c.User)
}

// cmdLog is a log line the doveadm server sends for an error of a command for user:
// doveadm_mail_next_user's failure prefix, the command's event prefix, which replaces
// the command context's "doveadm: ", and msg.
func cmdLog(rip, user, cmd, msg string) []byte {
	who := user
	if rip != "" {
		who = rip + "," + user
	}
	return []byte("\x04doveadm(" + who + "): cmd " + cmd + ": " + msg + "\n")
}

// skipLog is the log line doveadm_mail_all_users logs for a user of its list that the
// userdb does not know, as the doveadm CLI prints it.
func skipLog(user, cmd string) []byte {
	return []byte("\x02doveadm(" + user + "): cmd " + cmd + ": User no longer exists, skipping\n")
}

// usageLog is the log line the doveadm CLI prints for a parameter the doveadm server
// refuses while it parses a command line: the command context's "doveadm: ", which the
// command's own prefix has not replaced yet.
func usageLog(msg string) []byte {
	return []byte("\x04doveadm: " + msg + "\n")
}

// Proxy serves doveadm clients.
type Proxy struct {
	Log     *slog.Logger
	Metrics *metrics.Doveadm
	// Conns counts the client connections and PROXY headers, as for every listener.
	Conns *metrics.Proxy

	cfg    atomic.Pointer[Config]
	hmu    sync.Mutex
	closed bool
	http   *http.Server
	ln     *connListener

	cmu    sync.Mutex
	client *Client
}

func (p *Proxy) SetConfig(c *Config) { p.cfg.Store(c) }

// Config is the config in use, nil when the proxy is off.
func (p *Proxy) Config() *Config { return p.cfg.Load() }

func (p *Proxy) config() *Config { return p.cfg.Load() }

// Serve serves one accepted connection: the doveadm TCP protocol, or the HTTP API when
// httpAPI is set. With haproxy it first reads a PROXY header. As in the doveadm server,
// the settings follow the socket's addresses, not the header's.
func (p *Proxy) Serve(ctx context.Context, c net.Conn, httpAPI, haproxy bool) {
	cfg := p.config()
	if cfg == nil {
		_ = c.Close()
		return
	}
	local, remote := sockAddr(c.LocalAddr()), sockAddr(c.RemoteAddr())
	port := "0"
	if ta, ok := c.LocalAddr().(*net.TCPAddr); ok {
		port = strconv.Itoa(ta.Port)
	}
	closed := p.Conns.Accepted(port, serviceDoveadm)
	var r io.Reader = c
	if haproxy {
		if !doveconf.ContainsIP(cfg.HAProxyNets, remote) {
			p.Log.Warn("doveadm: rejected PROXY connection from a source outside haproxy_trusted_networks", "rip", remote.String())
			p.Conns.ProxyHeader(serviceDoveadm, false)
			_ = c.Close()
			closed()
			return
		}
		ms := uint32(int64(cfg.HAProxyTimeout/time.Second*1000) & math.MaxUint32)
		err := c.SetReadDeadline(time.Now().Add(time.Duration(ms) * time.Millisecond))
		hr := bufio.NewReaderSize(c, proxyproto.ReadSize)
		if err == nil {
			_, err = proxyproto.Read(hr)
		}
		if err != nil {
			p.Log.Warn("doveadm: bad PROXY header", "rip", remote.String(), "err", err)
			p.Conns.ProxyHeader(serviceDoveadm, false)
			_ = c.Close()
			closed()
			return
		}
		p.Conns.ProxyHeader(serviceDoveadm, true)
		_ = c.SetReadDeadline(time.Time{})
		if n := hr.Buffered(); n > 0 {
			rest, _ := hr.Peek(n)
			r = io.MultiReader(bytes.NewReader(bytes.Clone(rest)), c)
		}
	}
	if httpAPI {
		p.serveHTTP(&peekedConn{Conn: c, r: r, local: local, remote: remote, onClose: closed})
		return
	}
	defer closed()
	defer func() { _ = c.Close() }()
	s := &tcpSession{p: p, cfg: cfg, c: c, r: bufio.NewReaderSize(r, 64<<10), local: local, remote: remote}
	s.run(ctx)
}

// Close stops the HTTP server. An HTTP API connection served after Close is closed at
// once.
func (p *Proxy) Close() {
	p.hmu.Lock()
	p.closed = true
	srv := p.http
	p.hmu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

type peekedConn struct {
	net.Conn
	r             io.Reader
	local, remote netip.Addr
	onClose       func()
	once          sync.Once
}

func (c *peekedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func (c *peekedConn) Close() error {
	err := c.Conn.Close()
	if c.onClose != nil {
		c.once.Do(c.onClose)
	}
	return err
}

func sockAddr(a net.Addr) netip.Addr { return sockAddrPort(a).Addr() }

func sockAddrPort(a net.Addr) netip.AddrPort {
	if ta, ok := a.(*net.TCPAddr); ok {
		ap := ta.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// ipString is net_ip2addr.
func ipString(a netip.Addr) string {
	return doveconf.IPString(a)
}

// secretEqual compares as str_equals_hash_timing_safe does: hashes first, so neither the
// content nor the length shows in the time taken.
func secretEqual(a, b string) bool {
	ha, hb := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// parseVersion is version_string_verify_full for major version 1.
func parseVersion(line, service string) (int, bool) {
	rest, ok := strings.CutPrefix(line, "VERSION\t")
	if !ok {
		return 0, false
	}
	rest, ok = strings.CutPrefix(rest, service+"\t")
	if !ok {
		return 0, false
	}
	major, minor, ok := strings.Cut(rest, "\t")
	if !ok {
		return 0, false
	}
	ma, err1 := strconv.ParseUint(major, 10, 32)
	mi, err2 := strconv.ParseUint(minor, 10, 32)
	if err1 != nil || err2 != nil || ma != 1 {
		return 0, false
	}
	return int(min(mi, 1<<30)), true
}

// ccdasEqual is i_strccdascmp(a, b) == 0: names that differ only in camelCase against
// space or dash separation are equal.
func ccdasEqual(a, b string) bool {
	sep := func(c byte) bool { return c == ' ' || c == '-' }
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		ca, cb := a[i], b[j]
		switch {
		case sep(ca) && ca != cb && !sep(cb):
			if i+1 < len(a) && upper(a[i+1]) == cb {
				i++
			} else {
				return false
			}
		case sep(cb) && ca != cb && !sep(ca):
			if j+1 < len(b) && ca == upper(b[j+1]) {
				j++
			} else {
				return false
			}
		case (!sep(ca) || !sep(cb)) && ca != cb:
			return false
		}
		i++
		j++
	}
	return i == len(a) && j == len(b)
}

func upper(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - 'a' + 'A'
	}
	return c
}

// exitCodes are doveadm_exit_code_to_str's table.
var exitCodes = map[int]string{-1: exitUnknown, 75: "TEMPFAIL", 64: "USAGE", 67: "NOUSER", 77: "NOPERM", 76: "PROTOCOL",
	65: "DATAERR", 2: "CHANGED", 1002: "REFERRAL", 68: "NOTFOUND", 1003: "EXPIRED"}

const exTempFail = 75

var errNoListener = errors.New("the backends have no doveadm listener for this")

// resultLabel turns a status line's code into a metrics result: ok, a doveadm exit code
// name in lower case, or failed.
func resultLabel(status string) string {
	if status == "+" {
		return "ok"
	}
	code, _, _ := strings.Cut(strings.TrimPrefix(status, "-"), " ")
	for _, v := range exitCodes {
		if v == code && v != exitUnknown {
			return strings.ToLower(v)
		}
	}
	return labelFailed
}

func exitLabel(code int) string {
	if v, ok := exitCodes[code]; ok && v != exitUnknown {
		return strings.ToLower(v)
	}
	return labelFailed
}
