package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const clusterBase = `
backend:
  static:
    - id: mail1
      address: 192.0.2.11
      weight: 2.5
    - id: mail2
      address: 192.0.2.12
  master:
    user: dovproxy
    password_file: /etc/dovproxy/master-password
admin:
  token_file: /etc/dovproxy/admin-token
`

func TestClusterBlockDefaults(t *testing.T) {
	c, err := Parse([]byte(clusterBase + `cluster:
  id: proxy1
  raft:
    peers:
      - id: proxy1
        address: 192.0.2.21:7000
`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.ClusterSet || c.Cluster.Raft.Listen != ":7000" || c.Cluster.RPC.Listen != ":7001" || c.Cluster.Raft.Voters != 5 ||
		c.Cluster.Lease.TTL != 10*time.Second || c.Cluster.Raft.Store != RaftStoreMemory || c.Cluster.Raft.DataDir != "" || c.Cluster.RPCPort() != "7001" {
		t.Fatalf("cluster: %+v", c.Cluster)
	}
	if c.Backend.Static[0].Weight() != 2.5 || c.Backend.Static[1].Weight() != 1 {
		t.Fatalf("weights %v %v", c.Backend.Static[0].Weight(), c.Backend.Static[1].Weight())
	}
	if c.Admin.TokenFile != "/etc/dovproxy/admin-token" {
		t.Fatalf("admin: %+v", c.Admin)
	}
	if c.Cluster.NeedsTLS() {
		t.Fatal("one static peer needs TLS")
	}
}

func TestClusterIDDefaultsToTheHostLabel(t *testing.T) {
	id := HostID()
	if id == "" || strings.Contains(id, ".") {
		t.Fatalf("host id %q", id)
	}
	c, err := Parse([]byte(clusterBase + "cluster:\n  raft:\n    peers:\n      - id: " + id + "\n        address: 192.0.2.21:7000\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Cluster.ID != id {
		t.Fatalf("id %q, want %q", c.Cluster.ID, id)
	}
}

func TestWithoutClusterNothingChanges(t *testing.T) {
	c, err := Parse([]byte(full))
	if err != nil {
		t.Fatal(err)
	}
	if c.ClusterSet {
		t.Fatal("a config without a cluster block has one")
	}
	if _, err := Parse([]byte(clusterBase)); err == nil || !strings.Contains(err.Error(), "routing.file is empty") {
		t.Fatalf("no routing file and no cluster: %v", err)
	}
}

func TestClusterConfigErrors(t *testing.T) {
	tls := "  tls:\n    ca_file: /etc/dovproxy/ca.pem\n    cert_file: /etc/dovproxy/proxy.pem\n    key_file: /etc/dovproxy/proxy.key\n"
	three := "  raft:\n    bootstrap: [p1, p2, p3]\n    peers:\n      - id: p1\n        address: 192.0.2.21:7000\n      - id: p2\n        address: 192.0.2.22:7000\n      - id: p3\n        address: 192.0.2.23:7000\n"
	noBoot := strings.Replace(three, "    bootstrap: [p1, p2, p3]\n", "", 1)
	cases := []struct {
		name, doc string
		want      []string
	}{
		{"routing file with a cluster", "routing:\n  file: /etc/dovproxy/routes.yaml\ncluster:\n  id: p1\n" + three + tls,
			[]string{"routing.file must not be set with a cluster block"}},
		{"tls files are required with more than one peer", "cluster:\n  id: p1\n" + three,
			[]string{"cluster.tls.ca_file is required with more than one peer or with cluster.raft.dns", "cluster.tls.cert_file is required", "cluster.tls.key_file is required"}},
		{"dns needs tls and a bootstrap list too", "cluster:\n  id: p1\n  raft:\n    dns: raft.example\n",
			[]string{"cluster.tls.ca_file is required with more than one peer or with cluster.raft.dns",
				"cluster.raft.bootstrap is required with more than one peer or with cluster.raft.dns"}},
		{"no bootstrap list with more than one peer", "cluster:\n  id: p1\n" + noBoot + tls,
			[]string{"cluster.raft.bootstrap is required with more than one peer or with cluster.raft.dns"}},
		{"bad bootstrap list", "cluster:\n  id: p1\n" + strings.Replace(three, "[p1, p2, p3]", `[p1, "", p9, p1]`, 1) + tls,
			[]string{`cluster.raft.bootstrap[1] is empty`, `cluster.raft.bootstrap[2] "p9" is not in cluster.raft.peers`, `cluster.raft.bootstrap[3] "p1" is listed twice`}},
		{"more bootstrap voters than voters", "cluster:\n  id: p1\n" + strings.Replace(three, "  raft:\n", "  raft:\n    voters: 2\n", 1) + tls,
			[]string{"cluster.raft.bootstrap lists 3 IDs, more than cluster.raft.voters (2)"}},
		{"peers and dns", "cluster:\n  id: p1\n  raft:\n    dns: raft.example\n    peers:\n      - id: p1\n        address: 192.0.2.21:7000\n" + tls,
			[]string{"cluster.raft.peers and cluster.raft.dns are both set"}},
		{"no peers", "cluster:\n  id: p1\n" + tls, []string{"cluster.raft lists no peers and no dns"}},
		{"id not in peers", "cluster:\n  id: p9\n" + three + tls, []string{`cluster.id "p9" is not in cluster.raft.peers`}},
		{"bad peer", "cluster:\n  id: p1\n  raft:\n    peers:\n      - id: p1\n        address: 192.0.2.21\n      - id: p1\n        address: \":7000\"\n" + tls,
			[]string{`cluster.raft.peers[0].address "192.0.2.21" is not host:port`, `cluster.raft.peers[1].id "p1" is listed twice`, `cluster.raft.peers[1].address ":7000" is not host:port`}},
		{"bad values", "cluster:\n  id: p1\n  raft:\n    listen: nowhere\n    voters: 0\n    peers:\n      - id: p1\n        address: 192.0.2.21:7000\n  rpc:\n    listen: \":0\"\n  lease:\n    ttl: 0s\n",
			[]string{"cluster.raft.listen", "cluster.raft.voters must be at least 1", "cluster.rpc.listen", "cluster.lease.ttl must be at least 1s"}},
		{"half the tls files", "cluster:\n  id: p1\n  raft:\n    peers:\n      - id: p1\n        address: 192.0.2.21:7000\n  tls:\n    ca_file: /etc/dovproxy/ca.pem\n",
			[]string{"cluster.tls needs ca_file, cert_file and key_file together"}},
		{"unknown key", "cluster:\n  id: p1\n  raft:\n    peer: []\n", []string{"field peer not found"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(clusterBase + c.doc))
			if err == nil {
				t.Fatal("loaded")
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q lacks %q", err, w)
				}
			}
		})
	}
}

// A lease TTL under one second fails the load naming the key; one second loads.
func TestClusterLeaseTTLIsAtLeastOneSecond(t *testing.T) {
	doc := func(ttl string) []byte {
		return []byte(clusterBase + "cluster:\n  id: p1\n  raft:\n    peers:\n      - id: p1\n        address: 192.0.2.21:7000\n  lease:\n    ttl: " + ttl + "\n")
	}
	for _, ttl := range []string{"999ms", "500us"} {
		if _, err := Parse(doc(ttl)); err == nil || !strings.Contains(err.Error(), "cluster.lease.ttl must be at least 1s") {
			t.Errorf("ttl %s: %v", ttl, err)
		}
	}
	c, err := Parse(doc("1s"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Cluster.Lease.TTL != time.Second {
		t.Fatalf("ttl %s", c.Cluster.Lease.TTL)
	}
}

func TestClusterBootstrapList(t *testing.T) {
	c, err := Parse([]byte(clusterBase + "cluster:\n  id: p2\n  raft:\n    voters: 2\n    bootstrap: [p3, p1]\n    peers:\n      - id: p1\n        address: 192.0.2.21:7000\n" +
		"      - id: p2\n        address: 192.0.2.22:7000\n      - id: p3\n        address: 192.0.2.23:7000\n" +
		"  tls:\n    ca_file: /etc/dovproxy/ca.pem\n    cert_file: /etc/dovproxy/proxy.pem\n    key_file: /etc/dovproxy/proxy.key\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Cluster.Raft.Bootstrap, []string{"p3", "p1"}) {
		t.Fatalf("bootstrap %v", c.Cluster.Raft.Bootstrap)
	}
}

func TestBackendWeightMustBePositive(t *testing.T) {
	for _, w := range []string{"0", "-1", ".nan", ".inf"} {
		doc := strings.Replace(full, "address: 192.0.2.12\n", "address: 192.0.2.12\n      weight: "+w+"\n", 1)
		if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), "backend.static[1].weight must be a finite number greater than zero") {
			t.Errorf("weight %s: %v", w, err)
		}
	}
}

func TestClusterRestartKeys(t *testing.T) {
	a := clusterDefaults()
	a.ID = "p1"
	b := a
	b.Raft.Voters, b.Lease.TTL = 3, time.Second
	if k := ClusterRestartKeys(&a, &b); len(k) != 0 {
		t.Fatalf("live settings need a restart: %v", k)
	}
	b.ID, b.RPC.Listen, b.TLS.CAFile = "p2", ":9001", "/etc/dovproxy/ca.pem"
	b.Raft.Store, b.Raft.Valkey.Addresses = RaftStoreValkey, []string{"valkey.example:6379"}
	if k := ClusterRestartKeys(&a, &b); !slices.Equal(k, []string{"cluster.id", "cluster.raft.store", "cluster.raft.valkey", "cluster.rpc.listen", "cluster.tls"}) {
		t.Fatalf("restart keys %v", k)
	}
	b = a
	b.Raft.Valkey.Sentinel.Addresses = []string{"sentinel.example:26379"}
	if k := ClusterRestartKeys(&a, &b); !slices.Equal(k, []string{"cluster.raft.valkey"}) {
		t.Fatalf("restart keys after a change of the sentinels %v", k)
	}
}

const oneRaftPeer = "cluster:\n  id: p1\n  raft:\n    peers:\n      - id: p1\n        address: 192.0.2.21:7000\n"

// cluster.raft.store defaults to memory; dir keeps data_dir, which defaults to
// /var/lib/dovproxy/raft; valkey takes its block with defaults for the rest.
func TestClusterRaftStore(t *testing.T) {
	load := func(raft string) *Config {
		t.Helper()
		c, err := Parse([]byte(clusterBase + strings.Replace(oneRaftPeer, "  raft:\n", "  raft:\n"+raft, 1)))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if r := load("    store: dir\n").Cluster.Raft; r.Store != RaftStoreDir || r.DataDir != "/var/lib/dovproxy/raft" {
		t.Fatalf("dir without data_dir: %+v", r)
	}
	if r := load("    store: dir\n    data_dir: /srv/raft\n").Cluster.Raft; r.DataDir != "/srv/raft" {
		t.Fatalf("dir with data_dir: %+v", r)
	}
	v := load("    store: valkey\n    valkey:\n      addresses: [\"valkey.example:6379\"]\n").Cluster.Raft
	if v.Store != RaftStoreValkey || v.DataDir != "" || v.Valkey.Prefix != "dovproxy:raft:" || v.Valkey.Database != 0 ||
		v.Valkey.Timeout != (RaftValkeyTimeout{Connect: 5 * time.Second, Command: 5 * time.Second}) ||
		v.Valkey.Wait != (RaftValkeyWait{Timeout: time.Second}) {
		t.Fatalf("valkey: %+v", v)
	}
	full := load("    store: valkey\n    valkey:\n      addresses: [\"192.0.2.31:6379\", \"192.0.2.32:6379\"]\n      user: dovproxy\n" +
		"      password_file: /etc/dovproxy/valkey-password\n      database: 2\n      prefix: \"mail:\"\n" +
		"      tls:\n        ca_file: /etc/dovproxy/valkey-ca.pem\n        cert_file: /etc/dovproxy/valkey.pem\n        key_file: /etc/dovproxy/valkey.key\n" +
		"      timeout:\n        connect: 2s\n        command: 3s\n      wait:\n        replicas: 1\n        timeout: 250ms\n").Cluster.Raft.Valkey
	want := "{Addresses:[192.0.2.31:6379 192.0.2.32:6379] User:dovproxy PasswordFile:/etc/dovproxy/valkey-password Database:2 Prefix:mail: " +
		"Sentinel:{MasterSet: Addresses:[] User: PasswordFile:} TLS:{CAFile:/etc/dovproxy/valkey-ca.pem CertFile:/etc/dovproxy/valkey.pem KeyFile:/etc/dovproxy/valkey.key} Timeout:{Connect:2s Command:3s} Wait:{Replicas:1 Timeout:250ms}}"
	if fmt.Sprintf("%+v", full) != want {
		t.Fatalf("valkey block:\n%+v\nwant\n%+v", full, want)
	}
	sn := load("    store: valkey\n    valkey:\n      password_file: /etc/dovproxy/valkey-password\n      sentinel:\n        master_set: mail\n" +
		"        addresses: [\"192.0.2.41:26379\", \"sentinel.example:26379\"]\n        user: watcher\n" +
		"        password_file: /etc/dovproxy/sentinel-password\n").Cluster.Raft.Valkey
	want = "{Addresses:[] User: PasswordFile:/etc/dovproxy/valkey-password Database:0 Prefix:dovproxy:raft: " +
		"Sentinel:{MasterSet:mail Addresses:[192.0.2.41:26379 sentinel.example:26379] User:watcher PasswordFile:/etc/dovproxy/sentinel-password} " +
		"TLS:{CAFile: CertFile: KeyFile:} Timeout:{Connect:5s Command:5s} Wait:{Replicas:0 Timeout:1s}}"
	if fmt.Sprintf("%+v", sn) != want {
		t.Fatalf("valkey block with sentinels:\n%+v\nwant\n%+v", sn, want)
	}
}

func TestClusterRaftStoreErrors(t *testing.T) {
	vk := "    store: valkey\n    valkey:\n      addresses: [\"valkey.example:6379\"]\n"
	sn := "    store: valkey\n    valkey:\n      sentinel:\n        master_set: mail\n"
	snAddr := "        addresses: [\"sentinel.example:26379\"]\n"
	noSet := "cluster.raft.valkey.sentinel is set but cluster.raft.valkey.sentinel.master_set is empty"
	cases := []struct{ name, raft, want string }{
		{"unknown store", "    store: disk\n", `cluster.raft.store "disk" is not memory, dir or valkey`},
		{"data_dir with memory", "    data_dir: /var/lib/dovproxy/raft\n", "cluster.raft.data_dir is set but cluster.raft.store is memory; set store: dir"},
		{"data_dir with valkey", vk + "    data_dir: /srv/raft\n", "cluster.raft.data_dir is set but cluster.raft.store is valkey"},
		{"valkey block with dir", "    store: dir\n    valkey:\n      addresses: [\"valkey.example:6379\"]\n", "cluster.raft.valkey.addresses is set but cluster.raft.store is dir"},
		{"no addresses", "    store: valkey\n", "cluster.raft.valkey.addresses is empty"},
		{"bad address", "    store: valkey\n    valkey:\n      addresses: [\"valkey.example\"]\n", `cluster.raft.valkey.addresses[0] "valkey.example" is not host:port`},
		{"negative database", vk + "      database: -1\n", "cluster.raft.valkey.database must be at least 0"},
		{"brace in prefix", vk + "      prefix: \"a{b}:\"\n", `cluster.raft.valkey.prefix "a{b}:" must not hold { or }`},
		{"cert without key", vk + "      tls:\n        ca_file: /etc/ca.pem\n        cert_file: /etc/c.pem\n", "cluster.raft.valkey.tls needs cert_file and key_file together"},
		{"cert without ca", vk + "      tls:\n        cert_file: /etc/c.pem\n        key_file: /etc/c.key\n", "cluster.raft.valkey.tls.cert_file needs ca_file"},
		{"zero connect timeout", vk + "      timeout:\n        connect: 0s\n", "cluster.raft.valkey.timeout.connect must be greater than zero"},
		{"zero command timeout", vk + "      timeout:\n        command: 0s\n", "cluster.raft.valkey.timeout.command must be greater than zero"},
		{"negative replicas", vk + "      wait:\n        replicas: -1\n", "cluster.raft.valkey.wait.replicas must be at least 0"},
		{"wait without timeout", vk + "      wait:\n        replicas: 1\n        timeout: 0s\n", "cluster.raft.valkey.wait.timeout must be at least 1ms"},
		{"sentinel without addresses", sn, "cluster.raft.valkey.sentinel.addresses is empty"},
		{"sentinel with a bad address", sn + "        addresses: [\"sentinel.example:26379\", \"sentinel.example\"]\n", `cluster.raft.valkey.sentinel.addresses[1] "sentinel.example" is not host:port`},
		{"sentinel and addresses", sn + snAddr + "      addresses: [\"valkey.example:6379\"]\n", "cluster.raft.valkey.addresses must be empty with cluster.raft.valkey.sentinel.master_set"},
		{"sentinel addresses without master_set", vk + "      sentinel:\n" + snAddr, noSet},
		{"sentinel user without master_set", vk + "      sentinel:\n        user: watcher\n", noSet},
		{"sentinel password_file without master_set", vk + "      sentinel:\n        password_file: /etc/s\n", noSet},
		{"no addresses and no master_set", "    store: valkey\n    valkey:\n      sentinel:\n" + snAddr, "cluster.raft.valkey.addresses is empty"},
		{"sentinel with dir", "    store: dir\n    valkey:\n      sentinel:\n        master_set: mail\n", "cluster.raft.valkey.sentinel is set but cluster.raft.store is dir"},
		{"sentinel addresses with memory", "    valkey:\n      sentinel:\n" + snAddr, "cluster.raft.valkey.sentinel is set but cluster.raft.store is memory"},
		{"sentinel user with memory", "    valkey:\n      sentinel:\n        user: watcher\n", "cluster.raft.valkey.sentinel is set but cluster.raft.store is memory"},
		{"sentinel password_file with memory", "    valkey:\n      sentinel:\n        password_file: /etc/s\n", "cluster.raft.valkey.sentinel is set but cluster.raft.store is memory"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(clusterBase + strings.Replace(oneRaftPeer, "  raft:\n", "  raft:\n"+c.raft, 1)))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}
