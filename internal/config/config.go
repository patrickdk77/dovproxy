package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	keepaliveIdleKey     = "backend.keepalive.idle"
	keepaliveIntervalKey = "backend.keepalive.interval"
)

type Config struct {
	Dovecot  Dovecot  `yaml:"dovecot"`
	Backend  Backend  `yaml:"backend"`
	Routing  Routing  `yaml:"routing"`
	Drain    Drain    `yaml:"drain"`
	Cache    Cache    `yaml:"cache"`
	Admin    Admin    `yaml:"admin"`
	Cluster  Cluster  `yaml:"cluster"`
	Moves    Moves    `yaml:"moves"`
	Failover Failover `yaml:"failover"`
	// Fence is read by "dovproxy fence" only; see LoadFence.
	Fence Fence `yaml:"fence"`
	// Submission is nil when dovproxy.yaml has no submission block.
	Submission *Submission `yaml:"submission"`
	// ClusterSet is whether the document has a cluster block.
	ClusterSet bool    `yaml:"-"`
	Doveadm    Doveadm `yaml:"doveadm"`
	Jobs       Jobs    `yaml:"jobs"`
	// Replicate is read by "dovproxy replicate" only; see LoadReplicate.
	Replicate Replicate `yaml:"replicate"`
	Bans      Bans      `yaml:"bans"`
	// BansSet is whether the document has a bans block.
	BansSet bool   `yaml:"-"`
	Valkey  Valkey `yaml:"valkey"`
	// ValkeySet is whether the document has a valkey block.
	ValkeySet bool `yaml:"-"`
}

type Dovecot struct {
	Config   string      `yaml:"config"`
	Doveconf string      `yaml:"doveconf"`
	Auth     DovecotAuth `yaml:"auth"`
}

type DovecotAuth struct {
	ClientSocket string        `yaml:"client_socket"`
	UserdbSocket string        `yaml:"userdb_socket"`
	MasterSocket string        `yaml:"master_socket"`
	Timeout      time.Duration `yaml:"timeout"`
}

type Backend struct {
	Static    []StaticBackend `yaml:"static"`
	DNS       BackendDNSList  `yaml:"dns"`
	Master    Master          `yaml:"master"`
	Probe     Probe           `yaml:"probe"`
	Timeout   BackendTimeout  `yaml:"timeout"`
	Keepalive Keepalive       `yaml:"keepalive"`
	Reuse     BackendReuse    `yaml:"reuse"`
	// TLS is nil when dovproxy.yaml has no backend.tls.
	TLS *BackendTLS `yaml:"tls"`
}

// BackendReuse is backend.reuse: how long an LMTP session to a backend waits idle for
// the next transaction, 0 for not at all, and how many wait for each backend.
type BackendReuse struct {
	Idle    time.Duration `yaml:"idle"`
	MaxIdle int           `yaml:"max_idle"`
}

type StaticBackend struct {
	ID        string   `yaml:"id"`
	Address   string   `yaml:"address"`
	Group     string   `yaml:"group"`
	WeightSet *float64 `yaml:"weight"`
}

type Master struct {
	User         string `yaml:"user"`
	PasswordFile string `yaml:"password_file"`
}

type Probe struct {
	Interval   time.Duration `yaml:"interval"`
	FailRounds int           `yaml:"fail_rounds"`
}

type BackendTimeout struct {
	Connect time.Duration `yaml:"connect"`
	Login   time.Duration `yaml:"login"`
}

type Keepalive struct {
	Idle        time.Duration `yaml:"idle"`
	Interval    time.Duration `yaml:"interval"`
	Count       int           `yaml:"count"`
	UserTimeout time.Duration `yaml:"user_timeout"`
}

type Routing struct {
	File string `yaml:"file"`
}

type Drain struct {
	Delay time.Duration `yaml:"delay"`
	Grace time.Duration `yaml:"grace"`
}

type Admin struct {
	Listen    string `yaml:"listen"`
	TokenFile string `yaml:"token_file"`
}

// Cache is the auth and session caches, for clients in Sources.
type Cache struct {
	Sources []string     `yaml:"sources"`
	Auth    CacheAuth    `yaml:"auth"`
	Session CacheSession `yaml:"session"`
	// SourceNets are Sources parsed; a bare address is a one-address network.
	SourceNets []netip.Prefix `yaml:"-"`
}

type CacheAuth struct {
	TTL time.Duration `yaml:"ttl"`
}

type CacheSession struct {
	TTL            time.Duration `yaml:"ttl"`
	MaxIdlePerUser int           `yaml:"max_idle_per_user"`
	// MaxIdle caps the parked connections of all users.
	MaxIdle         int           `yaml:"max_idle"`
	CheckoutTimeout time.Duration `yaml:"checkout_timeout"`
	Probe           CacheProbe    `yaml:"probe"`
}

type CacheProbe struct {
	Interval time.Duration `yaml:"interval"`
	Timeout  time.Duration `yaml:"timeout"`
}

func Defaults() Config {
	return Config{
		Dovecot: Dovecot{
			Config:   "/etc/dovecot/dovecot.conf",
			Doveconf: "doveconf",
			Auth: DovecotAuth{
				ClientSocket: "/run/dovecot-auth/auth-client",
				UserdbSocket: "/run/dovecot-auth/auth-userdb",
				MasterSocket: "/run/dovecot-auth/auth-master",
				Timeout:      30 * time.Second,
			},
		},
		Backend: Backend{
			Probe:     Probe{Interval: 2 * time.Second, FailRounds: 3},
			Timeout:   BackendTimeout{Connect: 5 * time.Second, Login: 15 * time.Second},
			Keepalive: Keepalive{Idle: 30 * time.Second, Interval: 10 * time.Second, Count: 3, UserTimeout: 60 * time.Second},
			Reuse:     BackendReuse{Idle: 2 * time.Second, MaxIdle: 4},
		},
		Drain: Drain{Delay: 5 * time.Second, Grace: 30 * time.Second},
		Cache: Cache{
			Auth: CacheAuth{TTL: 90 * time.Second},
			Session: CacheSession{TTL: 5 * time.Minute, MaxIdlePerUser: 4, MaxIdle: 1000, CheckoutTimeout: 2 * time.Second,
				Probe: CacheProbe{Interval: 60 * time.Second, Timeout: 5 * time.Second}},
		},
		Admin:    Admin{Listen: ":8080"},
		Cluster:  clusterDefaults(),
		Moves:    movesDefaults(),
		Failover: Failover{Confirm: ConfirmManual},
		Fence:    fenceDefaults(),
		Bans:     bansDefaults(),
		Valkey:   valkeyDefaults(),
	}
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the operator's path, opened as written, as Dovecot does; filepath.Clean would open another file after a symlink
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func Parse(data []byte) (*Config, error) {
	if moved := movedValkeyKeys(data); len(moved) > 0 {
		return nil, errors.New(strings.Join(moved, "; "))
	}
	c := Defaults()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("more than one YAML document")
	}
	c.ClusterSet = hasCluster(data)
	c.markBackendTLS(data)
	c.BansSet = hasBans(data)
	c.ValkeySet = hasTopKey(data, "valkey")
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) validate() error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if c.Dovecot.Config == "" {
		add("dovecot.config is empty")
	}
	if c.Dovecot.Doveconf == "" {
		add("dovecot.doveconf is empty")
	}
	if c.Dovecot.Auth.ClientSocket == "" {
		add("dovecot.auth.client_socket is empty")
	}
	c.validateBackendSources(add)
	c.validateBackendTLS(add)
	seen := map[string]bool{}
	for i, b := range c.Backend.Static {
		if b.ID == "" {
			add("backend.static[%d].id is empty", i)
		}
		if seen[b.ID] {
			add("backend.static[%d].id %q is listed twice", i, b.ID)
		}
		seen[b.ID] = true
		if b.Address == "" {
			add("backend.static[%d].address is empty", i)
		} else if strings.ContainsAny(b.Address, " /[]") {
			add("backend.static[%d].address %q is not a host or IP", i, b.Address)
		} else if _, _, err := net.SplitHostPort(b.Address); err == nil {
			add("backend.static[%d].address %q has a port; ports come from doveconf", i, b.Address)
		}
	}
	if c.Backend.Master.User == "" {
		add("backend.master.user is empty")
	}
	if c.Backend.Master.PasswordFile == "" {
		add("backend.master.password_file is empty")
	}
	c.validateValkey(add)
	c.validateCluster(add)
	c.validateMoves(add)
	c.validateJobs(add)
	c.validateDoveadm(add)
	if c.Admin.Listen == "" {
		add("admin.listen is empty")
	}
	pos := map[string]time.Duration{
		"dovecot.auth.timeout":           c.Dovecot.Auth.Timeout,
		"backend.probe.interval":         c.Backend.Probe.Interval,
		"backend.timeout.connect":        c.Backend.Timeout.Connect,
		"backend.timeout.login":          c.Backend.Timeout.Login,
		keepaliveIdleKey:                 c.Backend.Keepalive.Idle,
		keepaliveIntervalKey:             c.Backend.Keepalive.Interval,
		"backend.keepalive.user_timeout": c.Backend.Keepalive.UserTimeout,
	}
	for _, k := range []string{"dovecot.auth.timeout", "backend.probe.interval", "backend.timeout.connect", "backend.timeout.login", keepaliveIdleKey, keepaliveIntervalKey, "backend.keepalive.user_timeout"} {
		if pos[k] <= 0 {
			add("%s must be greater than zero", k)
		}
	}
	if c.Backend.Keepalive.Count < 1 {
		add("backend.keepalive.count must be at least 1")
	}
	// The kernel refuses TCP_KEEPIDLE and TCP_KEEPINTVL above MAX_TCP_KEEPIDLE and
	// MAX_TCP_KEEPINTVL, 32767 seconds, which Go rounds up to, and TCP_KEEPCNT above
	// MAX_TCP_KEEPCNT; TCP_USER_TIMEOUT is an int of milliseconds.
	for _, k := range []string{keepaliveIdleKey, keepaliveIntervalKey} {
		if (pos[k]+time.Second-1)/time.Second > 32767 {
			add("%s must be at most 32767s, the kernel's limit", k)
		}
	}
	if c.Backend.Keepalive.Count > 127 {
		add("backend.keepalive.count must be at most 127, the kernel's limit")
	}
	if c.Backend.Keepalive.UserTimeout/time.Millisecond > 2147483647 {
		add("backend.keepalive.user_timeout must be at most 2147483647ms, the kernel's limit")
	}
	if c.Backend.Reuse.Idle < 0 {
		add("backend.reuse.idle must not be negative")
	}
	if c.Backend.Reuse.MaxIdle < 1 {
		add("backend.reuse.max_idle must be at least 1")
	}
	if c.Drain.Delay < 0 || c.Drain.Grace < 0 {
		add("drain.delay and drain.grace must not be negative")
	}
	c.Cache.SourceNets = nil
	for i, src := range c.Cache.Sources {
		p, err := ParseSource(src)
		if err != nil {
			add("cache.sources[%d] %q is not an address or network", i, src)
			continue
		}
		c.Cache.SourceNets = append(c.Cache.SourceNets, p)
	}
	if c.Cache.Auth.TTL < 0 || c.Cache.Session.TTL < 0 {
		add("cache.auth.ttl and cache.session.ttl must not be negative")
	}
	if c.Cache.Session.MaxIdlePerUser < 0 || c.Cache.Session.MaxIdle < 0 {
		add("cache.session.max_idle_per_user and cache.session.max_idle must not be negative")
	}
	for _, kv := range []struct {
		k string
		v time.Duration
	}{{"cache.session.checkout_timeout", c.Cache.Session.CheckoutTimeout},
		{"cache.session.probe.interval", c.Cache.Session.Probe.Interval}, {"cache.session.probe.timeout", c.Cache.Session.Probe.Timeout}} {
		if kv.v <= 0 {
			add("%s must be greater than zero", kv.k)
		}
	}
	c.validateSubmission(add)
	c.validateBans(add)
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ParseSource reads a cache source: a network in CIDR form or a single address.
func ParseSource(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Zone() != "" {
			return netip.Prefix{}, errors.New("zone not allowed")
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, errors.New("not an address")
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func ReadSecret(path string) (string, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the operator's path, opened as written, as Dovecot does; filepath.Clean would open another file after a symlink
	if err != nil {
		return "", err
	}
	s := strings.TrimRight(string(b), "\r\n")
	if s == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return s, nil
}
