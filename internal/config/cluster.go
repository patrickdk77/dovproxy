package config

import (
	"bytes"
	"fmt"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	clusterCAFileKey   = "cluster.tls.ca_file"
	clusterCertFileKey = "cluster.tls.cert_file"
	clusterKeyFileKey  = "cluster.tls.key_file"
)

// Cluster is the cluster block. Without it the routing file routes.
type Cluster struct {
	ID    string       `yaml:"id"`
	Raft  ClusterRaft  `yaml:"raft"`
	RPC   ClusterRPC   `yaml:"rpc"`
	TLS   ClusterTLS   `yaml:"tls"`
	Lease ClusterLease `yaml:"lease"`
}

// The values of cluster.raft.store.
const (
	RaftStoreMemory = "memory"
	RaftStoreDir    = "dir"
	RaftStoreValkey = "valkey"
)

const defaultRaftDataDir = "/var/lib/dovproxy/raft"

type ClusterRaft struct {
	Listen string `yaml:"listen"`
	Store  string `yaml:"store"`
	// DataDir is where store dir keeps the Raft data; empty for the other stores.
	DataDir   string        `yaml:"data_dir"`
	Valkey    RaftValkey    `yaml:"valkey"`
	Peers     []ClusterPeer `yaml:"peers"`
	DNS       string        `yaml:"dns"`
	Voters    int           `yaml:"voters"`
	Bootstrap []string      `yaml:"bootstrap"`
}

// RaftValkey is where store valkey keeps this proxy's Raft log, stable store and
// snapshot: keys that start with Prefix, then the proxy's ID as a hash tag.
type RaftValkey struct {
	Addresses    []string           `yaml:"addresses"`
	User         string             `yaml:"user"`
	PasswordFile string             `yaml:"password_file"`
	Database     int                `yaml:"database"`
	Prefix       string             `yaml:"prefix"`
	Sentinel     RaftValkeySentinel `yaml:"sentinel"`
	TLS          RaftValkeyTLS      `yaml:"tls"`
	Timeout      RaftValkeyTimeout  `yaml:"timeout"`
	Wait         RaftValkeyWait     `yaml:"wait"`
}

// RaftValkeySentinel names the Sentinels that say which node is the primary of
// MasterSet. An empty MasterSet uses none.
type RaftValkeySentinel struct {
	MasterSet    string   `yaml:"master_set"`
	Addresses    []string `yaml:"addresses"`
	User         string   `yaml:"user"`
	PasswordFile string   `yaml:"password_file"`
}

type RaftValkeyTLS struct {
	CAFile   string `yaml:"ca_file"`
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

type RaftValkeyTimeout struct {
	Connect time.Duration `yaml:"connect"`
	Command time.Duration `yaml:"command"`
}

// RaftValkeyWait makes each write wait until Replicas replicas have it, for up to
// Timeout; 0 replicas waits for none.
type RaftValkeyWait struct {
	Replicas int           `yaml:"replicas"`
	Timeout  time.Duration `yaml:"timeout"`
}

type ClusterPeer struct {
	ID      string `yaml:"id"`
	Address string `yaml:"address"`
}

type ClusterRPC struct {
	Listen string `yaml:"listen"`
}

type ClusterTLS struct {
	CAFile   string `yaml:"ca_file"`
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	// AgentCAFile is the CA of the fence agents' and replicators' certificates, which
	// the proxies accept on the agent endpoints only.
	AgentCAFile string `yaml:"agent_ca_file"`
}

// TLSFiles lists the cluster.tls files that are set.
func (c *Cluster) TLSFiles() []string {
	var out []string
	for _, f := range []string{c.TLS.CAFile, c.TLS.CertFile, c.TLS.KeyFile, c.TLS.AgentCAFile} {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

type ClusterLease struct {
	TTL time.Duration `yaml:"ttl"`
}

func clusterDefaults() Cluster {
	return Cluster{
		Raft: ClusterRaft{Listen: ":7000", Store: RaftStoreMemory, Voters: 5, Valkey: RaftValkey{Prefix: "dovproxy:raft:",
			Timeout: RaftValkeyTimeout{Connect: 5 * time.Second, Command: 5 * time.Second}, Wait: RaftValkeyWait{Timeout: time.Second}}},
		RPC:   ClusterRPC{Listen: ":7001"},
		Lease: ClusterLease{TTL: 10 * time.Second},
	}
}

// Weight is the backend's rendezvous weight, 1 unless set.
func (b StaticBackend) Weight() float64 {
	if b.WeightSet == nil {
		return 1
	}
	return *b.WeightSet
}

// hasCluster reports whether the document has a top-level cluster key.
func hasCluster(data []byte) bool {
	var doc struct {
		Cluster *yaml.Node `yaml:"cluster"`
	}
	if yaml.NewDecoder(bytes.NewReader(data)).Decode(&doc) != nil {
		return false
	}
	return doc.Cluster != nil
}

// HostID is the first label of the host name, the default cluster.id.
func HostID() string {
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	id, _, _ := strings.Cut(h, ".")
	return id
}

// NeedsTLS reports whether the cluster has more than one peer, which makes the TLS
// files required. A DNS peer list can always grow.
func (c *Cluster) NeedsTLS() bool { return c.Raft.DNS != "" || len(c.Raft.Peers) > 1 }

// RPCPort is the port of cluster.rpc.listen, which every peer's RPC listener uses.
func (c *Cluster) RPCPort() string {
	_, p, _ := net.SplitHostPort(c.RPC.Listen)
	return p
}

func validHostPort(s string, needHost bool) bool {
	h, p, err := net.SplitHostPort(s)
	if err != nil || (needHost && h == "") {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536
}

func (c *Config) validateCluster(add func(string, ...any)) {
	for i, b := range c.Backend.Static {
		if b.WeightSet != nil && (*b.WeightSet <= 0 || math.IsInf(*b.WeightSet, 0) || math.IsNaN(*b.WeightSet)) {
			add("backend.static[%d].weight must be a finite number greater than zero", i)
		}
	}
	if !c.ClusterSet {
		if c.Routing.File == "" {
			add("routing.file is empty")
		}
		return
	}
	cl := &c.Cluster
	if c.Routing.File != "" {
		add("routing.file must not be set with a cluster block; the cluster's assignment table routes")
	}
	if cl.ID == "" {
		cl.ID = HostID()
	}
	if cl.ID == "" {
		add("cluster.id is empty and the host name gives none")
	}
	cl.validateRaftStore(add)
	if !validHostPort(cl.Raft.Listen, false) {
		add("cluster.raft.listen %q is not host:port", cl.Raft.Listen)
	}
	if !validHostPort(cl.RPC.Listen, false) {
		add("cluster.rpc.listen %q is not host:port", cl.RPC.Listen)
	}
	if cl.Raft.Voters < 1 {
		add("cluster.raft.voters must be at least 1")
	}
	if cl.Lease.TTL < time.Second {
		add("cluster.lease.ttl must be at least 1s")
	}
	switch {
	case cl.Raft.DNS != "" && len(cl.Raft.Peers) > 0:
		add("cluster.raft.peers and cluster.raft.dns are both set; use one")
	case cl.Raft.DNS == "" && len(cl.Raft.Peers) == 0:
		add("cluster.raft lists no peers and no dns")
	}
	seen := map[string]bool{}
	self := false
	for i, p := range cl.Raft.Peers {
		if p.ID == "" {
			add("cluster.raft.peers[%d].id is empty", i)
		}
		if seen[p.ID] {
			add("cluster.raft.peers[%d].id %q is listed twice", i, p.ID)
		}
		seen[p.ID] = true
		self = self || p.ID == cl.ID
		if !validHostPort(p.Address, true) {
			add("cluster.raft.peers[%d].address %q is not host:port", i, p.Address)
		}
	}
	if len(cl.Raft.Peers) > 0 && cl.ID != "" && !self {
		add("cluster.id %q is not in cluster.raft.peers", cl.ID)
	}
	if cl.NeedsTLS() && len(cl.Raft.Bootstrap) == 0 {
		add("cluster.raft.bootstrap is required with more than one peer or with cluster.raft.dns")
	}
	listed := map[string]bool{}
	for i, id := range cl.Raft.Bootstrap {
		switch {
		case id == "":
			add("cluster.raft.bootstrap[%d] is empty", i)
		case listed[id]:
			add("cluster.raft.bootstrap[%d] %q is listed twice", i, id)
		case cl.Raft.DNS == "" && !seen[id]:
			add("cluster.raft.bootstrap[%d] %q is not in cluster.raft.peers", i, id)
		}
		listed[id] = true
	}
	if cl.Raft.Voters >= 1 && len(cl.Raft.Bootstrap) > cl.Raft.Voters {
		add("cluster.raft.bootstrap lists %d IDs, more than cluster.raft.voters (%d)", len(cl.Raft.Bootstrap), cl.Raft.Voters)
	}
	if cl.NeedsTLS() {
		for _, kv := range [][2]string{{clusterCAFileKey, cl.TLS.CAFile}, {clusterCertFileKey, cl.TLS.CertFile}, {clusterKeyFileKey, cl.TLS.KeyFile}} {
			if kv[1] == "" {
				add("%s is required with more than one peer or with cluster.raft.dns", kv[0])
			}
		}
	} else if (cl.TLS.CAFile != "" || cl.TLS.CertFile != "" || cl.TLS.KeyFile != "") &&
		(cl.TLS.CAFile == "" || cl.TLS.CertFile == "" || cl.TLS.KeyFile == "") {
		add("cluster.tls needs ca_file, cert_file and key_file together")
	}
	if cl.TLS.AgentCAFile != "" && cl.TLS.CAFile == "" {
		add("cluster.tls.agent_ca_file needs ca_file, cert_file and key_file")
	}
}

func (cl *Cluster) validateRaftStore(add func(string, ...any)) {
	r := &cl.Raft
	switch r.Store {
	case RaftStoreMemory, RaftStoreValkey:
		if r.DataDir != "" {
			add("cluster.raft.data_dir is set but cluster.raft.store is %s; set store: dir to keep the Raft data there", r.Store)
		}
	case RaftStoreDir:
		if r.DataDir == "" {
			r.DataDir = defaultRaftDataDir
		}
	default:
		add("cluster.raft.store %q is not memory, dir or valkey", r.Store)
		return
	}
	v := &r.Valkey
	sn := &v.Sentinel
	sentinelSet := sn.MasterSet != "" || len(sn.Addresses) > 0 || sn.User != "" || sn.PasswordFile != ""
	if r.Store != RaftStoreValkey {
		if len(v.Addresses) > 0 {
			add("cluster.raft.valkey.addresses is set but cluster.raft.store is %s", r.Store)
		}
		if sentinelSet {
			add("cluster.raft.valkey.sentinel is set but cluster.raft.store is %s", r.Store)
		}
		return
	}
	if sn.MasterSet == "" {
		if sentinelSet {
			add("cluster.raft.valkey.sentinel is set but cluster.raft.valkey.sentinel.master_set is empty")
		}
		if len(v.Addresses) == 0 {
			add("cluster.raft.valkey.addresses is empty")
		}
	} else {
		if len(v.Addresses) > 0 {
			add("cluster.raft.valkey.addresses must be empty with cluster.raft.valkey.sentinel.master_set; the sentinels name the primary")
		}
		if len(sn.Addresses) == 0 {
			add("cluster.raft.valkey.sentinel.addresses is empty")
		}
	}
	for i, a := range v.Addresses {
		if !validHostPort(a, true) {
			add("cluster.raft.valkey.addresses[%d] %q is not host:port", i, a)
		}
	}
	for i, a := range sn.Addresses {
		if !validHostPort(a, true) {
			add("cluster.raft.valkey.sentinel.addresses[%d] %q is not host:port", i, a)
		}
	}
	if v.Database < 0 {
		add("cluster.raft.valkey.database must be at least 0")
	}
	if strings.ContainsAny(v.Prefix, "{}") {
		add("cluster.raft.valkey.prefix %q must not hold { or }; dovproxy adds the proxy's ID as the hash tag", v.Prefix)
	}
	if (v.TLS.CertFile == "") != (v.TLS.KeyFile == "") {
		add("cluster.raft.valkey.tls needs cert_file and key_file together")
	}
	if v.TLS.CertFile != "" && v.TLS.CAFile == "" {
		add("cluster.raft.valkey.tls.cert_file needs ca_file")
	}
	if v.Timeout.Connect <= 0 {
		add("cluster.raft.valkey.timeout.connect must be greater than zero")
	}
	if v.Timeout.Command <= 0 {
		add("cluster.raft.valkey.timeout.command must be greater than zero")
	}
	if v.Wait.Replicas < 0 {
		add("cluster.raft.valkey.wait.replicas must be at least 0")
	}
	if v.Wait.Replicas > 0 && v.Wait.Timeout < time.Millisecond {
		add("cluster.raft.valkey.wait.timeout must be at least 1ms")
	}
}

// ClusterRestartKeys names the cluster settings that differ between a and b and take
// effect only on restart.
func ClusterRestartKeys(a, b *Cluster) []string {
	var out []string
	for _, kv := range []struct {
		k    string
		x, y string
	}{{"cluster.id", a.ID, b.ID}, {"cluster.raft.listen", a.Raft.Listen, b.Raft.Listen},
		{"cluster.raft.store", a.Raft.Store, b.Raft.Store}, {"cluster.raft.data_dir", a.Raft.DataDir, b.Raft.DataDir},
		{"cluster.raft.valkey", fmt.Sprintf("%+v", a.Raft.Valkey), fmt.Sprintf("%+v", b.Raft.Valkey)}, {"cluster.raft.dns", a.Raft.DNS, b.Raft.DNS},
		{"cluster.rpc.listen", a.RPC.Listen, b.RPC.Listen}, {"cluster.tls", fmt.Sprint(a.TLS.CAFile != ""), fmt.Sprint(b.TLS.CAFile != "")}} {
		if kv.x != kv.y {
			out = append(out, kv.k)
		}
	}
	return out
}
