package config

import (
	"slices"
	"strings"
	"testing"
)

func TestClusterAgentCAFile(t *testing.T) {
	c, err := Parse([]byte(clusterBase + `cluster:
  id: proxy1
  raft:
    peers:
      - id: proxy1
        address: 192.0.2.21:7000
  tls:
    ca_file: /etc/dovproxy/tls/ca.crt
    cert_file: /etc/dovproxy/tls/peer.crt
    key_file: /etc/dovproxy/tls/peer.key
    agent_ca_file: /etc/dovproxy/tls/agent-ca.crt
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Cluster.TLS.AgentCAFile != "/etc/dovproxy/tls/agent-ca.crt" {
		t.Fatalf("tls %+v", c.Cluster.TLS)
	}
	if got := c.Cluster.TLSFiles(); !slices.Equal(got, []string{"/etc/dovproxy/tls/ca.crt", "/etc/dovproxy/tls/peer.crt", "/etc/dovproxy/tls/peer.key", "/etc/dovproxy/tls/agent-ca.crt"}) {
		t.Fatalf("tls files %v", got)
	}
	_, err = Parse([]byte(clusterBase + `cluster:
  id: proxy1
  raft:
    peers:
      - id: proxy1
        address: 192.0.2.21:7000
  tls:
    agent_ca_file: /etc/dovproxy/tls/agent-ca.crt
`))
	if err == nil || !strings.Contains(err.Error(), "cluster.tls.agent_ca_file needs ca_file, cert_file and key_file") {
		t.Fatalf("agent_ca_file alone: %v", err)
	}
}
