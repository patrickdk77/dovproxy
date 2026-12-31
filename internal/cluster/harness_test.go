package cluster

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/config"
	"dovproxy/internal/porttest"

	"github.com/hashicorp/raft"
	"github.com/prometheus/client_golang/prometheus"
)

// mldsaKey makes an ML-DSA-87 key, the kind the cluster, agent and replicator
// certificates use.
func mldsaKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type pemFiles struct{ ca, cert, key string }

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// newCA writes a CA and one leaf certificate it signs, with both TLS usages, into dir.
func newCA(t *testing.T, dir, name string) pemFiles {
	t.Helper()
	caKey := mldsaKey(t)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key := mldsaKey(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name + " proxy"},
		IPAddresses: []net.IP{net.ParseIP(peerName)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	f := pemFiles{filepath.Join(dir, name+"-ca.pem"), filepath.Join(dir, name+"-cert.pem"), filepath.Join(dir, name+"-key.pem")}
	writePEM(t, f.ca, "CERTIFICATE", caDER)
	writePEM(t, f.cert, "CERTIFICATE", der)
	writePEM(t, f.key, "PRIVATE KEY", keyDER)
	return f
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type testCluster struct {
	t     *testing.T
	dir   string
	pem   pemFiles
	port  [2]int
	nodes []*Node
	logs  []*syncBuf
	opts  []Options
	reg   []*prometheus.Registry
	// valkey is the valkey block of the peers that use cluster.raft.store valkey; each
	// start opens a client of its own.
	valkey config.Valkey
}

// testPorts finds a Raft and an RPC port free on 127.0.0.1 to 127.0.0.n, so the n
// peers can share them as peers on separate hosts do. They lie below
// ip_local_port_range, so while a peer is stopped no socket that asked the kernel for a
// port can take its ports, and no other test of the package gets them.
func testPorts(t *testing.T, n int) [2]int {
	t.Helper()
	var hosts []string
	for h := 1; h <= n; h++ {
		hosts = append(hosts, fmt.Sprintf("127.0.0.%d", h))
	}
	return [2]int{porttest.Free(t, hosts...), porttest.Free(t, hosts...)}
}

func fastRaft(c *raft.Config) {
	c.HeartbeatTimeout = 300 * time.Millisecond
	c.ElectionTimeout = 300 * time.Millisecond
	c.LeaderLeaseTimeout = 150 * time.Millisecond
	c.CommitTimeout = 20 * time.Millisecond
}

func peerHost(i int) string { return fmt.Sprintf("127.0.0.%d", i+1) }

func (c *testCluster) peerList(n int) []config.ClusterPeer {
	out := make([]config.ClusterPeer, 0, n)
	for i := range n {
		out = append(out, config.ClusterPeer{ID: fmt.Sprintf("p%d", i+1), Address: net.JoinHostPort(peerHost(i), strconv.Itoa(c.port[0]))})
	}
	return out
}

func newTestCluster(t *testing.T, hosts int) *testCluster {
	dir := t.TempDir()
	c := &testCluster{t: t, dir: dir, pem: newCA(t, dir, "cluster"), port: testPorts(t, hosts)}
	t.Cleanup(c.closeAll)
	return c
}

// clusterConfig is peer i's cluster block. The bootstrap list is the first voters peers.
func (c *testCluster) clusterConfig(i int, peers []config.ClusterPeer, voters int) config.Cluster {
	boot := make([]string, 0, min(voters, len(peers)))
	for _, p := range peers[:min(voters, len(peers))] {
		boot = append(boot, p.ID)
	}
	return config.Cluster{ID: fmt.Sprintf("p%d", i+1),
		Raft: config.ClusterRaft{Listen: net.JoinHostPort(peerHost(i), strconv.Itoa(c.port[0])), Store: config.RaftStoreDir, DataDir: filepath.Join(c.dir, fmt.Sprintf("p%d", i+1)),
			Peers: peers, Voters: voters, Bootstrap: boot},
		RPC:   config.ClusterRPC{Listen: net.JoinHostPort(peerHost(i), strconv.Itoa(c.port[1]))},
		TLS:   config.ClusterTLS{CAFile: c.pem.ca, CertFile: c.pem.cert, KeyFile: c.pem.key},
		Lease: config.ClusterLease{TTL: 2 * time.Second}}
}

var testBackends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"}}

// start starts peer i with cl; set changes the options first.
func (c *testCluster) start(i int, cl config.Cluster, set func(*Options)) *Node {
	c.t.Helper()
	tl, err := LoadTLS(&cl)
	if err != nil {
		c.t.Fatal(err)
	}
	for len(c.nodes) <= i {
		c.nodes = append(c.nodes, nil)
		c.logs = append(c.logs, &syncBuf{})
		c.opts = append(c.opts, Options{})
		c.reg = append(c.reg, nil)
	}
	c.reg[i] = prometheus.NewRegistry()
	o := Options{Config: cl, Backends: testBackends, TLS: tl, Log: slog.New(slog.NewTextHandler(c.logs[i], &slog.HandlerOptions{Level: slog.LevelDebug})),
		Registry: c.reg[i], tune: fastRaft}
	if set != nil {
		set(&o)
	}
	if cl.Raft.Store == config.RaftStoreValkey {
		if o.Valkey, err = OpenValkey(c.valkey, o.Log); err != nil {
			c.t.Fatal(err)
		}
		defer o.Valkey.Close()
	}
	n, err := New(o)
	if err != nil {
		c.t.Fatal(err)
	}
	n.Start()
	c.nodes[i], c.opts[i] = n, o
	return n
}

func (c *testCluster) stop(i int) {
	if c.nodes[i] != nil {
		c.nodes[i].Close()
		c.nodes[i] = nil
	}
}

func (c *testCluster) closeAll() {
	for i := range c.nodes {
		c.stop(i)
	}
	if c.t.Failed() {
		for i, l := range c.logs {
			c.t.Logf("p%d log:\n%s", i+1, lastLines(l.String(), 60))
		}
	}
}

func lastLines(s string, n int) string {
	l := strings.Split(s, "\n")
	return strings.Join(l[max(0, len(l)-n):], "\n")
}

func waitUntil(t *testing.T, limit time.Duration, what string, cond func() bool) {
	t.Helper()
	end := time.Now().Add(limit)
	for time.Now().Before(end) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", limit, what)
}

func (c *testCluster) leader() *Node {
	for _, n := range c.nodes {
		if n != nil && n.isLeader() {
			return n
		}
	}
	return nil
}

// waitLeases waits until each peer holds a lease and has every backend it is
// configured with in its table, in one storage pool, then marks those backends up
// through the leader, as a majority of probe reports would, and waits until each peer
// has them up.
func (c *testCluster) waitLeases(idx ...int) {
	c.t.Helper()
	waitUntil(c.t, 20*time.Second, "every lease and backend", func() bool {
		for _, i := range idx {
			n := c.nodes[i]
			if ok, _ := n.LeaseValid(); !ok {
				return false
			}
			for _, b := range n.settings().Backends {
				if _, ok := n.fsm.Backend(b.ID); !ok {
					return false
				}
			}
		}
		return true
	})
	c.samePool(idx...)
	waitUntil(c.t, 20*time.Second, "every configured backend up", func() bool {
		l := c.leader()
		if l == nil {
			return false
		}
		up := true
		for _, i := range idx {
			n := c.nodes[i]
			for _, b := range n.settings().Backends {
				if r, _ := n.fsm.Backend(b.ID); r.Health != HealthUp {
					up = false
					_ = l.commitB(c.t.Context(), opBackendHealth, backendCmd{ID: b.ID, Value: HealthUp, At: time.Now()})
				}
			}
		}
		return up
	})
}

var _ io.Writer = (*syncBuf)(nil)

// The harness's ports lie below ip_local_port_range, so no bind to port 0 or connect in
// another test can take a stopped peer's ports.
func TestHarnessPortsAreBelowTheEphemeralRange(t *testing.T) {
	low := porttest.Low(t)
	for range 20 {
		p := testPorts(t, 3)
		for _, port := range p {
			if port < 1024 || port >= low {
				t.Fatalf("ports %v, want both in [1024, %d)", p, low)
			}
		}
	}
}

func httpPost(ctx context.Context, hc *http.Client, url, contentType string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	return hc.Do(req)
}

func httpGet(ctx context.Context, hc *http.Client, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return hc.Do(req)
}

func serveTest(t *testing.T, srv *http.Server, ln net.Listener) {
	go func() {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	}()
}

func port16(t *testing.T, p int) uint16 {
	t.Helper()
	if p >= 0 && p <= math.MaxUint16 {
		return uint16(p)
	}
	t.Fatalf("port %d is out of range", p)
	return 0
}
