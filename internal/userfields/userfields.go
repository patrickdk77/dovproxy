// Package userfields reads the passdb and userdb fields that steer where a user's
// session goes: dovproxy's own fields and Dovecot's login proxy fields.
package userfields

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
)

// dovproxy's own fields.
const (
	hostField     = "host"
	hostIPField   = "hostip"
	destUserField = "destuser"
)

const (
	BackendField      = "dovproxy_backend"
	GroupField        = "dovproxy_group"
	SessionCacheField = "dovproxy_session_cache"
)

// Field is one passdb or userdb field. Flag is a field sent without "=".
type Field struct {
	Key, Value string
	Flag       bool
}

// FromAuth takes the fields of an auth OK reply.
func FromAuth(ps []authclient.Param) []Field {
	out := make([]Field, 0, len(ps))
	for _, p := range ps {
		out = append(out, Field{Key: p.Key, Value: p.Value, Flag: p.Flag})
	}
	return out
}

// FromUserdb takes the fields of a userdb reply.
func FromUserdb(fs []userdb.Field) []Field {
	out := make([]Field, 0, len(fs))
	for _, f := range fs {
		out = append(out, Field{Key: f.Key, Value: f.Value})
	}
	return out
}

// Merge gives a user's fields: the passdb's, with the userdb's over them. A key the
// userdb returns replaces the passdb's value, the way auth's userdb lookup replaces
// the userdb fields an earlier passdb lookup set. Within one reply a later field
// replaces an earlier one with the same key.
//
// host, hostip and port come from the reply that sets host, the userdb's when both do,
// since Dovecot's login proxy reads all three from the one reply it has.
func Merge(passdb, userdb []Field) []Field {
	var out []Field
	at := map[string]int{}
	add := func(f Field) {
		if i, ok := at[f.Key]; ok {
			out[i] = f
			return
		}
		at[f.Key] = len(out)
		out = append(out, f)
	}
	hasHost := func(fs []Field) bool {
		return slices.ContainsFunc(fs, func(f Field) bool { return f.Key == hostField })
	}
	userHost, passHost := hasHost(userdb), hasHost(passdb)
	for _, f := range passdb {
		if userHost && isHostField(f.Key) {
			continue
		}
		add(f)
	}
	for _, f := range userdb {
		if passHost && !userHost && isHostField(f.Key) {
			continue
		}
		add(f)
	}
	return out
}

func isHostField(k string) bool { return k == hostField || k == hostIPField || k == "port" }

// WantOf is the pin and group fields ask for, a later field over an earlier one.
func WantOf(fields []Field) route.Want {
	var w route.Want
	for _, f := range fields {
		switch f.Key {
		case BackendField:
			w.Backend = f.Value
		case GroupField:
			w.Group = f.Value
		}
	}
	return w
}

// Env is what Decide needs to know about the session.
type Env struct {
	// User is the canonical user; it is the destuser unless a field names another.
	User string
	// Backends are the backends; a host that matches one's address pins the user to it.
	Backends []route.Backend
	// Port is the protocol's default port for a host that has no port field.
	Port uint16
	// Local is the address and port the client connected to, as a trusted client may
	// have forwarded them, which the login proxy's loop check compares a host with.
	Local netip.AddrPort
	// RealLocal is the address the connection reached, which proxy_maybe compares a
	// host with.
	RealLocal netip.Addr
	// ProxySelf are the addresses of auth_proxy_self, which proxy_maybe counts as this
	// server too.
	ProxySelf []netip.Addr
	// SSLPort is the protocol's default port for a host reached with ssl and no port
	// field. It is 0 where the login binary sets none, and the connect then goes to
	// port 0 as Dovecot's does.
	SSLPort uint16
	// Resolve looks up a host name; nil uses the default resolver.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

// Result is what routing and the backend login need from a user's fields.
type Result struct {
	// Want is the pin and group that routing honors.
	Want route.Want
	// Direct is the server the session goes to when the host field names one outside
	// the backends: no assignment and no fence. It is invalid otherwise.
	Direct netip.AddrPort
	// Host is the host field of a direct server, as the field gave it.
	Host string
	// DestUser is the name dovproxy logs in to the backend with and routes by.
	DestUser string
	// Timeout is proxy_timeout, which replaces login_proxy_timeout as the bound of the
	// whole backend login when it is not 0.
	Timeout time.Duration
	// Source is source_ip, the address to connect from, when it is valid.
	Source netip.Addr
	// NotTrusted is proxy_not_trusted: no ID or XCLIENT to the backend.
	NotTrusted bool
	// TLS is how a direct host is reached: TLSNone, TLSSSL or TLSStartTLS. AnyCert
	// skips the check of its certificate.
	TLS     TLSMode
	AnyCert bool
	// Ignored are the ssl and starttls fields of a login that goes to a backend, which
	// dovproxy reaches as backend.tls says.
	Ignored []string
	// FailureAfter is proxy_host_immediate_failure_after, when FailureAfterSet.
	FailureAfter    time.Duration
	FailureAfterSet bool
	// NoSessionCache is dovproxy_session_cache = no.
	NoSessionCache bool
	// Nologin refuses the login with Reason, or Dovecot's own text when there is none.
	Nologin   bool
	Reason    string
	HasReason bool
	// Warnings are field values that change nothing but deserve a log line.
	Warnings []string
}

// TLSMode is how dovproxy reaches a direct host.
type TLSMode int

const (
	TLSNone TLSMode = iota
	// TLSSSL is the ssl field: TLS from the start.
	TLSSSL
	// TLSStartTLS is the starttls field: STARTTLS, or STLS in POP3, after the greeting.
	TLSStartTLS
)

// defaultFailureAfter is LOGIN_PROXY_DEFAULT_HOST_IMMEDIATE_FAILURE_AFTER_SECS.
const defaultFailureAfter = 30 * time.Second

// HostFailureAfter is how long a direct host may have been down before a login to it
// fails at once, 0 for never.
func (r Result) HostFailureAfter() time.Duration {
	if r.FailureAfterSet {
		return r.FailureAfter
	}
	return defaultFailureAfter
}

// Kind is which reply a refused field gives.
type Kind int

const (
	// Invalid is a value Dovecot's login process cannot parse
	// (client_auth_parse_args): the client gets the auth temp failure without the
	// host name and time.
	Invalid Kind = iota
	// Lookup is a host name that did not resolve: auth fails such a login with
	// code=temp_fail.
	Lookup
	// Proxy is a destination the login proxy refuses (proxy_check_start), or one
	// dovproxy cannot reach as asked: the client gets the login proxy's temp failure.
	Proxy
	// Credentials is a destuser with control characters
	// (proxy_has_illegal_credentials): the client gets an authentication failure.
	Credentials
)

// Error is a field that stops the login.
type Error struct {
	Kind  Kind
	Field string
	Msg   string
}

func (e *Error) Error() string { return e.Field + ": " + e.Msg }

func invalid(f Field, msg string) error { return &Error{Kind: Invalid, Field: f.Key, Msg: msg} }

// Decide reads a user's merged fields. It refuses what Dovecot's login process
// refuses, and gives the rest the meaning dovproxy gives them: every login is
// proxied, so a host is where the session goes whether or not proxy is set.
func Decide(ctx context.Context, fields []Field, env Env) (Result, error) {
	r := Result{DestUser: env.User}
	var (
		host                string
		hostSet, proxyMaybe bool
		hostIP              netip.Addr
		port                uint16
		tlsFields           []string
		destSet, proxy      bool
	)
	for _, f := range fields {
		v := f.Value
		switch f.Key {
		case hostField:
			if v == "" {
				return r, invalid(f, "Empty host")
			}
			host, hostSet = v, true
		case hostIPField:
			if v != "" {
				a, ok := doveconf.NetAddr2IP(v)
				if !ok {
					return r, invalid(f, "Not a valid IP address")
				}
				hostIP = a
			}
		case "port":
			n, err := strconv.ParseUint(v, 10, 16)
			if err != nil || n == 0 {
				return r, invalid(f, "Not a valid port number")
			}
			port = uint16(n)
		case "ssl", "starttls":
			// auth_proxy_settings_parse adds each field's flags to the others'.
			tlsFields = append(tlsFields, f.Key)
			if f.Key == "starttls" {
				r.TLS = TLSStartTLS
			} else if r.TLS == TLSNone {
				r.TLS = TLSSSL
			}
			if v == "any-cert" {
				r.AnyCert = true
			}
		case "source_ip":
			if v != "" {
				a, ok := doveconf.NetAddr2IP(v)
				if !ok {
					return r, invalid(f, "Not a valid IP address")
				}
				r.Source = a
			}
		case destUserField:
			r.DestUser, destSet = v, true
		case "proxy_timeout":
			if n, err := strconv.ParseUint(v, 10, 32); err == nil {
				r.Timeout = time.Duration(n) * time.Second
			} else if d, err := doveconf.ParseIntervalMsecs(v); err == nil {
				r.Timeout = d
			} else {
				return r, invalid(f, err.Error())
			}
		case "proxy_host_immediate_failure_after":
			d, err := doveconf.ParseInterval(v)
			if err != nil {
				return r, invalid(f, err.Error())
			}
			r.FailureAfter, r.FailureAfterSet = d, true
		case "proxy_refresh":
			if _, err := strconv.ParseUint(v, 10, 32); err != nil {
				return r, invalid(f, "Not a valid number")
			}
		case "proxy_not_trusted":
			r.NotTrusted = true
		case "proxy":
			proxy = true
		case "proxy_maybe":
			proxyMaybe = true
		case "nologin":
			r.Nologin = true
		case "reason":
			r.Reason, r.HasReason = v, true
		case BackendField:
			r.Want.Backend = v
		case GroupField:
			r.Want.Group = v
		case SessionCacheField:
			// A bare flag means yes, as with Dovecot's other extra fields; anything but
			// yes and no turns the session cache off too.
			switch lv := strings.ToLower(v); {
			case f.Flag || lv == "yes":
				r.NoSessionCache = false
			case lv == "no":
				r.NoSessionCache = true
			default:
				r.NoSessionCache = true
				r.Warnings = append(r.Warnings, fmt.Sprintf("field %s is %q, neither yes nor no; the session cache is off for this login", SessionCacheField, v))
			}
		}
	}
	// client_auth_handle_reply takes the proxy branch before the nologin one.
	if proxy {
		r.Nologin = false
	}
	if r.Nologin {
		r.TLS, r.AnyCert = TLSNone, false
		return r, nil
	}
	ip := hostIP
	if hostSet {
		if a, ok := doveconf.NetAddr2IP(host); ok {
			if ip.IsValid() && a != ip {
				return r, &Error{Kind: Proxy, Field: hostIPField, Msg: "host and hostip are both IPs, but they don't match"}
			}
			ip = a
		}
		// auth_request_proxy_finish: proxy_maybe to this server itself is no proxy,
		// and the proxy fields go. A name counts as this server when any of its
		// addresses is, and the first address is the one to connect to.
		if proxyMaybe {
			addrs := []netip.Addr{ip}
			if !ip.IsValid() {
				as, err := lookup(ctx, env, host)
				if err != nil {
					return r, &Error{Kind: Lookup, Field: hostField, Msg: fmt.Sprintf("DNS lookup for %s failed: %v", host, err)}
				}
				addrs, ip = as, as[0]
			}
			if slices.ContainsFunc(addrs, env.isSelf) && (port == 0 || port == env.Local.Port()) {
				r.DestUser, destSet = env.User, false
				hostSet = false
			}
		}
	}
	if destSet {
		if r.DestUser == "" {
			return r, &Error{Kind: Proxy, Field: destUserField, Msg: "empty destuser"}
		}
		if strings.ContainsFunc(r.DestUser, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
			return r, &Error{Kind: Credentials, Field: destUserField, Msg: "destuser has control characters"}
		}
	}
	if !hostSet {
		return r.toBackend(tlsFields), nil
	}
	b, ok, err := matchBackend(ctx, env, host, ip)
	if !ok && !ip.IsValid() {
		as, lerr := lookup(ctx, env, host)
		if lerr != nil {
			return r, &Error{Kind: Lookup, Field: hostField, Msg: fmt.Sprintf("DNS lookup for %s failed: %v", host, lerr)}
		}
		ip = as[0]
		b, ok, err = matchBackend(ctx, env, host, ip)
	}
	if !ok && err != nil {
		return r, &Error{Kind: Lookup, Field: hostField, Msg: err.Error()}
	}
	if ok {
		if r.Want.Backend != "" && r.Want.Backend != b.ID {
			return r, &Error{Kind: Proxy, Field: hostField, Msg: fmt.Sprintf("host %s is backend %s, but %s is %s", host, b.ID, BackendField, r.Want.Backend)}
		}
		r.Want.Backend = b.ID
		return r.toBackend(tlsFields), nil
	}
	if r.Want.Backend != "" {
		return r, &Error{Kind: Proxy, Field: hostField, Msg: fmt.Sprintf("host %s is no backend, but %s is %s", host, BackendField, r.Want.Backend)}
	}
	if r.Want.Group != "" {
		r.Warnings = append(r.Warnings, fmt.Sprintf("field %s is ignored for host %s, which is no backend", GroupField, host))
		r.Want.Group = ""
	}
	if port == 0 {
		// client_auth_parse_args: the login binary's default port, its TLS port
		// with ssl.
		port = env.Port
		if r.TLS == TLSSSL {
			port = env.SSLPort
		}
	}
	r.Direct = netip.AddrPortFrom(ip, port)
	r.Host = host
	// login_proxy_is_ourself
	if port == env.Local.Port() && ip.Unmap() == env.Local.Addr().Unmap() && r.DestUser == env.User {
		return r, &Error{Kind: Proxy, Field: hostField, Msg: "Proxying loops to itself"}
	}
	return r, nil
}

// toBackend is r for a login that goes to a backend: backend.tls decides dovproxy's
// link to its backends, so the ssl and starttls fields are ignored.
func (r Result) toBackend(tlsFields []string) Result {
	r.TLS, r.AnyCert, r.Ignored = TLSNone, false, tlsFields
	return r
}

// isSelf is auth_request_proxy_ip_is_self: the address the connection reached, or one
// of auth_proxy_self.
func (env Env) isSelf(a netip.Addr) bool {
	if a.Unmap() == env.RealLocal.Unmap() {
		return true
	}
	return slices.ContainsFunc(env.ProxySelf, func(p netip.Addr) bool { return p.Unmap() == a.Unmap() })
}

// matchBackend finds the backend whose address is host, or ip. A backend configured
// by name matches ip when the name resolves to it. err is the failed lookup of a
// backend's name when no backend matched: ip may be that backend's.
func matchBackend(ctx context.Context, env Env, host string, ip netip.Addr) (route.Backend, bool, error) {
	var named []route.Backend
	for _, b := range env.Backends {
		if strings.EqualFold(b.Address, host) {
			return b, true, nil
		}
		a, isIP := doveconf.NetAddr2IP(b.Address)
		if !ip.IsValid() {
			continue
		}
		if !isIP {
			named = append(named, b)
		} else if a.Unmap() == ip.Unmap() {
			return b, true, nil
		}
	}
	var failed error
	for _, b := range named {
		as, err := lookup(ctx, env, b.Address)
		if err != nil {
			if failed == nil {
				failed = fmt.Errorf("DNS lookup for backend %s at %s failed: %w", b.ID, b.Address, err)
			}
			continue
		}
		if slices.ContainsFunc(as, func(a netip.Addr) bool { return a.Unmap() == ip.Unmap() }) {
			return b, true, nil
		}
	}
	return route.Backend{}, false, failed
}

// lookup resolves host to every address it has.
func lookup(ctx context.Context, env Env, host string) ([]netip.Addr, error) {
	look := env.Resolve
	if look == nil {
		look = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	as, err := look(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(as) == 0 {
		return nil, errors.New("no address")
	}
	return as, nil
}
