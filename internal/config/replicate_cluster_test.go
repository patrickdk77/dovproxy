package config

import (
	"slices"
	"strings"
	"testing"
)

const replCluster = `
  backends: [mail-a, mail-a2]
cluster:
  raft:
    peers:
      - id: p1
        address: 192.0.2.21:7000
  tls:
    ca_file: /ca
    cert_file: /crt
    key_file: /key
`

func TestReplicateBackendsAndCluster(t *testing.T) {
	c, err := ParseReplicate([]byte(replMinimal + replCluster))
	if err != nil {
		t.Fatal(err)
	}
	if !c.ClusterSet || !slices.Equal(c.Replicate.Backends, []string{"mail-a", "mail-a2"}) || c.Cluster.RPCPort() != "7001" {
		t.Fatalf("cluster %v backends %v rpc port %q", c.ClusterSet, c.Replicate.Backends, c.Cluster.RPCPort())
	}
	if c, err := ParseReplicate([]byte(replMinimal)); err != nil || c.ClusterSet || len(c.Replicate.Backends) != 0 {
		t.Fatalf("without a cluster block: %v %+v", err, c)
	}
	for _, tc := range []struct{ doc, want string }{
		{replMinimal + "  backends: [mail-a]\n", "replicate.backends needs a cluster block"},
		{replMinimal + strings.Replace(replCluster, "  backends: [mail-a, mail-a2]\n", "", 1), "replicate.backends is empty"},
		{replMinimal + strings.Replace(replCluster, "mail-a2", "mail-a", 1), `replicate.backends[1] "mail-a" is listed twice`},
		{replMinimal + strings.Replace(replCluster, "mail-a2", `"mail a2"`, 1), "has white space"},
		{replMinimal + strings.Replace(replCluster, "    key_file: /key\n", "", 1), "cluster.tls.key_file is required"},
		{replMinimal + strings.Replace(replCluster, "192.0.2.21:7000", "192.0.2.21", 1), "cluster.raft.peers[0].address"},
		{replMinimal + "  backends: [mail-a]\ncluster:\n  rpc:\n    listen: \":7001\"\n  tls: {ca_file: /ca, cert_file: /crt, key_file: /key}\n", "cluster.raft lists no peers and no dns"},
	} {
		if _, err := ParseReplicate([]byte(tc.doc)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("error %v, want %q", err, tc.want)
		}
	}
}
