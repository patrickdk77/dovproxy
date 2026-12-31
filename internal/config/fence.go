package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Fence is the fence block, read by "dovproxy fence" only.
type Fence struct {
	// ID is the backend this agent fences.
	ID      string       `yaml:"id"`
	Listen  string       `yaml:"listen"`
	Storage FenceStorage `yaml:"storage"`
	Metrics FenceMetrics `yaml:"metrics"`
	Doveadm FenceDoveadm `yaml:"doveadm"`
}

type FenceStorage struct {
	Path     string        `yaml:"path"`
	Interval time.Duration `yaml:"interval"`
	Timeout  time.Duration `yaml:"timeout"`
}

type FenceMetrics struct {
	Listen string `yaml:"listen"`
}

// FenceDoveadm is the local Dovecot's doveadm listener, which the agent kicks users
// and lists processes through. Listener is the backend's own ssl doveadm listener,
// tcps:host:port, which a move from another pool copies the user's mail to.
type FenceDoveadm struct {
	Address      string `yaml:"address"`
	PasswordFile string `yaml:"password_file"`
	Listener     string `yaml:"listener"`
}

// SSLListener reports whether v is tcps:host:port and gives its host:port.
func SSLListener(v string) (string, bool) {
	scheme, addr := ReplicatePeer{Doveadm: v}.DoveadmDest()
	h, p, err := net.SplitHostPort(addr)
	return addr, scheme == "tcps" && err == nil && h != "" && p != ""
}

func fenceDefaults() Fence {
	return Fence{Listen: "127.0.0.1:7002", Storage: FenceStorage{Interval: 5 * time.Second, Timeout: 5 * time.Second},
		Metrics: FenceMetrics{Listen: ":7003"}}
}

// LoadFence reads dovproxy.yaml for "dovproxy fence". It checks the fence block and
// the cluster settings the agent uses to reach the proxies, so a backend's file needs
// no proxy settings.
func LoadFence(path string) (*Config, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the operator's path, opened as written, as Dovecot does; filepath.Clean would open another file after a symlink
	if err != nil {
		return nil, err
	}
	c, err := ParseFence(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func ParseFence(data []byte) (*Config, error) {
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
	c.markBackendTLS(data)
	if c.Fence.ID == "" {
		c.Fence.ID = HostID()
	}
	if err := c.validateFence(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) validateFence() error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	f := &c.Fence
	switch {
	case f.ID == "":
		add("fence.id is empty and the host name gives none")
	case strings.ContainsAny(f.ID, " \t\r\n"):
		add("fence.id %q has white space", f.ID)
	}
	if !validHostPort(f.Listen, true) {
		add("fence.listen %q is not host:port", f.Listen)
	}
	if !validHostPort(f.Metrics.Listen, false) {
		add("fence.metrics.listen %q is not host:port", f.Metrics.Listen)
	}
	if f.Storage.Path == "" {
		add("fence.storage.path is empty")
	} else if !filepath.IsAbs(f.Storage.Path) {
		add("fence.storage.path %q is not an absolute path", f.Storage.Path)
	}
	if f.Storage.Interval <= 0 || f.Storage.Timeout <= 0 {
		add("fence.storage.interval and fence.storage.timeout must be greater than zero")
	}
	if !validHostPort(f.Doveadm.Address, true) {
		add("fence.doveadm.address %q is not host:port", f.Doveadm.Address)
	}
	if f.Doveadm.PasswordFile == "" {
		add("fence.doveadm.password_file is empty")
	}
	if _, ok := SSLListener(f.Doveadm.Listener); f.Doveadm.Listener != "" && !ok {
		add("fence.doveadm.listener %q is not tcps:host:port", f.Doveadm.Listener)
	}
	c.validateBackendTLS(add)
	cl := &c.Cluster
	switch {
	case cl.Raft.DNS != "" && len(cl.Raft.Peers) > 0:
		add("cluster.raft.peers and cluster.raft.dns are both set; use one")
	case cl.Raft.DNS == "" && len(cl.Raft.Peers) == 0:
		add("cluster.raft lists no peers and no dns")
	}
	for i, p := range cl.Raft.Peers {
		if p.ID == "" {
			add("cluster.raft.peers[%d].id is empty", i)
		}
		if !validHostPort(p.Address, true) {
			add("cluster.raft.peers[%d].address %q is not host:port", i, p.Address)
		}
	}
	if !validHostPort(cl.RPC.Listen, false) {
		add("cluster.rpc.listen %q is not host:port", cl.RPC.Listen)
	}
	if cl.Lease.TTL <= 0 {
		add("cluster.lease.ttl must be greater than zero")
	}
	for _, kv := range [][2]string{{clusterCAFileKey, cl.TLS.CAFile}, {clusterCertFileKey, cl.TLS.CertFile}, {clusterKeyFileKey, cl.TLS.KeyFile}} {
		if kv[1] == "" {
			add("%s is required; the fence agent reaches the proxies over the cluster's mutual TLS", kv[0])
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}
