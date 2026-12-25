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

type ClusterRaft struct {
	Listen    string        `yaml:"listen"`
	DataDir   string        `yaml:"data_dir"`
	Peers     []ClusterPeer `yaml:"peers"`
	DNS       string        `yaml:"dns"`
	Voters    int           `yaml:"voters"`
	Bootstrap []string      `yaml:"bootstrap"`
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
		Raft:  ClusterRaft{Listen: ":7000", DataDir: "/var/lib/dovproxy/raft", Voters: 5},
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
	if cl.Raft.DataDir == "" {
		add("cluster.raft.data_dir is empty")
	}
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

// ClusterRestartKeys names the cluster settings that differ between a and b and take
// effect only on restart.
func ClusterRestartKeys(a, b *Cluster) []string {
	var out []string
	for _, kv := range []struct {
		k    string
		x, y string
	}{{"cluster.id", a.ID, b.ID}, {"cluster.raft.listen", a.Raft.Listen, b.Raft.Listen},
		{"cluster.raft.data_dir", a.Raft.DataDir, b.Raft.DataDir}, {"cluster.raft.dns", a.Raft.DNS, b.Raft.DNS},
		{"cluster.rpc.listen", a.RPC.Listen, b.RPC.Listen}, {"cluster.tls", fmt.Sprint(a.TLS.CAFile != ""), fmt.Sprint(b.TLS.CAFile != "")}} {
		if kv.x != kv.y {
			out = append(out, kv.k)
		}
	}
	return out
}
