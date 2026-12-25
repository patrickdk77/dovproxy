package config

import (
	"errors"
	"fmt"
	"strings"
)

// validateReplicateCluster checks replicate.backends and the cluster settings a
// replicator uses to report its side to the cluster leader. Without a cluster block
// the replicator reports nothing, and replicate.backends must be empty.
func (c *Config) validateReplicateCluster() error {
	var errs []string
	add := func(s string, a ...any) { errs = append(errs, fmt.Sprintf(s, a...)) }
	r := &c.Replicate
	seen := map[string]bool{}
	for i, b := range r.Backends {
		switch {
		case b == "" || strings.ContainsAny(b, " \t\r\n"):
			add("replicate.backends[%d] %q is empty or has white space", i, b)
		case seen[b]:
			add("replicate.backends[%d] %q is listed twice", i, b)
		}
		seen[b] = true
	}
	if !c.ClusterSet {
		if len(r.Backends) > 0 {
			add("replicate.backends needs a cluster block, which names the proxies the replicator reports its side to")
		}
	} else {
		if len(r.Backends) == 0 {
			add("replicate.backends is empty; with a cluster block it lists the backends on this side's storage")
		}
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
		for _, kv := range [][2]string{{clusterCAFileKey, cl.TLS.CAFile}, {clusterCertFileKey, cl.TLS.CertFile}, {clusterKeyFileKey, cl.TLS.KeyFile}} {
			if kv[1] == "" {
				add("%s is required; the replicator reaches the proxies over the cluster's mutual TLS", kv[0])
			}
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}
