package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Replicate is the replicate block, read by "dovproxy replicate" only.
type Replicate struct {
	ID       string           `yaml:"id"`
	StateDir string           `yaml:"state_dir"`
	Listen   string           `yaml:"listen"`
	Peer     ReplicatePeer    `yaml:"peer"`
	TLS      ReplicateTLS     `yaml:"tls"`
	Doveadm  ReplicateDoveadm `yaml:"doveadm"`
	Events   ReplicateEvents  `yaml:"events"`
	Fsync    ReplicateFsync   `yaml:"fsync"`
	Sync     ReplicateSync    `yaml:"sync"`
	Sweep    ReplicateSweep   `yaml:"sweep"`
	Metrics  ReplicateMetrics `yaml:"metrics"`
	// Backends are the IDs of the backends on this side's storage, which the
	// replicator reports to the cluster leader.
	Backends []string `yaml:"backends"`
	// Dovecot is the top-level dovecot block, which names doveconf and
	// dovecot.conf; the replicator reads Dovecot's base_dir with them.
	Dovecot Dovecot `yaml:"-"`
}

type ReplicatePeer struct {
	ID      string `yaml:"id"`
	Address string `yaml:"address"`
	Doveadm string `yaml:"doveadm"`
}

// DoveadmDest splits peer.doveadm into its scheme, tcp or tcps, and host:port.
// A value without a scheme is tcp.
func (p ReplicatePeer) DoveadmDest() (scheme, addr string) {
	for _, s := range []string{"tcps", "tcp"} {
		if a, ok := strings.CutPrefix(p.Doveadm, s+":"); ok {
			return s, a
		}
	}
	return "tcp", p.Doveadm
}

type ReplicateTLS struct {
	CAFile   string `yaml:"ca_file"`
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

type ReplicateDoveadm struct {
	URL          string `yaml:"url"`
	APIKeyFile   string `yaml:"api_key_file"`
	PasswordFile string `yaml:"password_file"`
	// OwnField names the event field that Dovecot sets to yes on the events of
	// the commands sent through URL's listener alone. When set, only an event
	// with it is taken for one of the replicator's own Sieve commands.
	OwnField string `yaml:"own_field"`
}

type ReplicateEvents struct {
	File        string `yaml:"file"`
	RotateBytes int64  `yaml:"rotate_bytes"`
}

type ReplicateFsync struct {
	TTL     time.Duration `yaml:"ttl"`
	PeerAck bool          `yaml:"peer_ack"`
}

type ReplicateSync struct {
	Parallel int              `yaml:"parallel"`
	Backoff  ReplicateBackoff `yaml:"backoff"`
}

type ReplicateBackoff struct {
	Min time.Duration `yaml:"min"`
	Max time.Duration `yaml:"max"`
}

type ReplicateSweep struct {
	Interval time.Duration `yaml:"interval"`
	MaxAge   time.Duration `yaml:"max_age"`
}

type ReplicateMetrics struct {
	Listen string `yaml:"listen"`
}

func ReplicateDefaults() Replicate {
	return Replicate{
		StateDir: "/var/lib/dovproxy/replicate",
		Listen:   ":7100",
		Doveadm:  ReplicateDoveadm{URL: "http://127.0.0.1:8080/doveadm/v1"},
		Events:   ReplicateEvents{RotateBytes: 64 << 20},
		Fsync:    ReplicateFsync{TTL: 5 * time.Second, PeerAck: true},
		Sync:     ReplicateSync{Parallel: 4, Backoff: ReplicateBackoff{Min: 10 * time.Second, Max: 10 * time.Minute}},
		Sweep:    ReplicateSweep{Interval: time.Hour, MaxAge: 24 * time.Hour},
		Metrics:  ReplicateMetrics{Listen: ":7101"},
	}
}

// LoadReplicate reads dovproxy.yaml for "dovproxy replicate". It checks the
// replicate block only, so a storage server's file needs no proxy settings.
func LoadReplicate(path string) (*Config, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the operator's path, opened as written, as Dovecot does; filepath.Clean would open another file after a symlink
	if err != nil {
		return nil, err
	}
	c, err := ParseReplicate(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func ParseReplicate(data []byte) (*Config, error) {
	c := Defaults()
	c.Replicate = ReplicateDefaults()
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
	if err := c.Replicate.validate(); err != nil {
		return nil, err
	}
	if err := c.validateReplicateCluster(); err != nil {
		return nil, err
	}
	c.Replicate.Dovecot = c.Dovecot
	return &c, nil
}

func (r *Replicate) validate() error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	id := func(key, v string) {
		if v == "" {
			add("%s is empty", key)
		} else if strings.ContainsAny(v, " \t\r\n") {
			add("%s %q has white space", key, v)
		}
	}
	id("replicate.id", r.ID)
	id("replicate.peer.id", r.Peer.ID)
	if r.ID != "" && r.ID == r.Peer.ID {
		add("replicate.peer.id must differ from replicate.id")
	}
	hostPort := func(key, v string, needHost bool) {
		if v == "" {
			add("%s is empty", key)
			return
		}
		h, p, err := net.SplitHostPort(v)
		if err != nil || p == "" || (needHost && h == "") {
			add("%s %q is not host:port", key, v)
		}
	}
	hostPort("replicate.listen", r.Listen, false)
	hostPort("replicate.peer.address", r.Peer.Address, true)
	if _, dest := r.Peer.DoveadmDest(); r.Peer.Doveadm == "" {
		add("replicate.peer.doveadm is empty")
	} else if h, p, err := net.SplitHostPort(dest); err != nil || h == "" || p == "" {
		add("replicate.peer.doveadm %q is not host:port, tcp:host:port or tcps:host:port", r.Peer.Doveadm)
	}
	if r.Metrics.Listen != "" {
		hostPort("replicate.metrics.listen", r.Metrics.Listen, false)
	}
	for _, kv := range [][2]string{{"replicate.tls.ca_file", r.TLS.CAFile}, {"replicate.tls.cert_file", r.TLS.CertFile}, {"replicate.tls.key_file", r.TLS.KeyFile}} {
		if kv[1] == "" {
			add("%s is empty", kv[0])
		}
	}
	if r.Doveadm.URL == "" {
		add("replicate.doveadm.url is empty")
	} else if u, err := url.Parse(r.Doveadm.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		add("replicate.doveadm.url %q is not an http or https URL", r.Doveadm.URL)
	}
	if strings.ContainsAny(r.Doveadm.OwnField, " \t\r\n") {
		add("replicate.doveadm.own_field %q has white space", r.Doveadm.OwnField)
	}
	switch {
	case r.Doveadm.APIKeyFile == "" && r.Doveadm.PasswordFile == "":
		add("replicate.doveadm needs api_key_file or password_file")
	case r.Doveadm.APIKeyFile != "" && r.Doveadm.PasswordFile != "":
		add("replicate.doveadm.api_key_file and replicate.doveadm.password_file are both set")
	}
	abs := func(key, v string) {
		if v == "" {
			add("%s is empty", key)
		} else if !filepath.IsAbs(v) {
			add("%s %q is not an absolute path", key, v)
		}
	}
	abs("replicate.state_dir", r.StateDir)
	abs("replicate.events.file", r.Events.File)
	if r.Events.RotateBytes < 1 {
		add("replicate.events.rotate_bytes must be at least 1")
	}
	if r.Fsync.TTL < 0 {
		add("replicate.fsync.ttl must not be negative")
	}
	if r.Sync.Parallel < 1 {
		add("replicate.sync.parallel must be at least 1")
	}
	for _, kv := range []struct {
		k string
		v time.Duration
	}{{"replicate.sync.backoff.min", r.Sync.Backoff.Min}, {"replicate.sync.backoff.max", r.Sync.Backoff.Max},
		{"replicate.sweep.interval", r.Sweep.Interval}, {"replicate.sweep.max_age", r.Sweep.MaxAge}} {
		if kv.v <= 0 {
			add("%s must be greater than zero", kv.k)
		}
	}
	if r.Sync.Backoff.Max < r.Sync.Backoff.Min {
		add("replicate.sync.backoff.max must not be less than replicate.sync.backoff.min")
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}
