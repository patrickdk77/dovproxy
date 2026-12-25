package cluster

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/config"
)

func tlsStateOf(t *testing.T, f pemFiles) *tlsState {
	t.Helper()
	cl := config.Cluster{TLS: config.ClusterTLS{CAFile: f.ca, CertFile: f.cert, KeyFile: f.key}}
	tl, err := LoadTLS(&cl)
	if err != nil {
		t.Fatal(err)
	}
	s := &tlsState{}
	s.cur.Store(tl)
	return s
}

// rpcGet asks the RPC listener at addr for the lease list with cfg.
func rpcGet(ctx context.Context, addr string, cfg *tls.Config) error {
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}
	res, err := httpGet(ctx, cl, "https://"+addr+"/v1/leases")
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("status %s", res.Status)
	}
	return nil
}

// raftDial connects to the Raft listener at addr with cfg. It succeeds when the server
// keeps the connection open, waiting for an RPC, after the handshake.
func raftDial(ctx context.Context, addr string, cfg *tls.Config) error {
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: cfg}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("the server ended the connection: %w", err)
	}
	return nil
}

// The Raft listener takes only peers whose certificate chains to the cluster CA, as the
// RPC listener does.
func TestMutualTLSOnTheRaftPort(t *testing.T) {
	c := newTestCluster(t, 1)
	n := c.start(0, c.clusterConfig(0, c.peerList(1), 1), nil)
	c.waitLeases(0)
	other := newCA(t, c.dir, "other")
	addr := n.raftLn.Addr().String()
	if err := raftDial(t.Context(), addr, tlsStateOf(t, c.pem).client()); err != nil {
		t.Fatalf("a peer with the cluster's certificate: %v", err)
	}
	if err := raftDial(t.Context(), addr, clientOf(n)); err == nil {
		t.Fatal("a client with no certificate kept its connection")
	}
	foreign := &tlsState{}
	foreign.cur.Store(&TLS{pool: tlsStateOf(t, c.pem).cur.Load().pool, cert: tlsStateOf(t, other).cur.Load().cert})
	if err := raftDial(t.Context(), addr, foreign.client()); err == nil {
		t.Fatal("a client whose certificate chains to another CA kept its connection")
	}
	mixed := tlsStateOf(t, other)
	mixed.cur.Store(&TLS{pool: mixed.cur.Load().pool, cert: n.tls.cur.Load().cert})
	if err := raftDial(t.Context(), addr, mixed.client()); err == nil {
		t.Fatal("a client that trusts another CA accepted the server")
	}
}

// A connection to the Raft listener that never starts its handshake is closed after the
// handshake limit.
func TestRaftHandshakeHasATimeLimit(t *testing.T) {
	c := newTestCluster(t, 1)
	n := c.start(0, c.clusterConfig(0, c.peerList(1), 1), func(o *Options) { o.hsLimit = 300 * time.Millisecond })
	c.waitLeases(0)
	nc, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(t.Context(), "tcp", n.raftLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nc.Close() }()
	start := time.Now()
	if derr := nc.SetReadDeadline(time.Now().Add(5 * time.Second)); derr != nil {
		t.Fatal(derr)
	}
	_, err = nc.Read(make([]byte, 1))
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("a connection that sent nothing was still open after 5s")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("closed after %s with a 300ms limit", d)
	}
}

// A reload swaps the TLS material both listeners use.
func TestReloadSwapsTheTLSMaterial(t *testing.T) {
	c := newTestCluster(t, 1)
	cl := c.clusterConfig(0, c.peerList(1), 1)
	n := c.start(0, cl, nil)
	c.waitLeases(0)
	other := newCA(t, c.dir, "renewed")
	next := cl
	next.TLS = config.ClusterTLS{CAFile: other.ca, CertFile: other.cert, KeyFile: other.key}
	tl, err := LoadTLS(&next)
	if err != nil {
		t.Fatal(err)
	}
	n.Reload(next, Settings{Backends: testBackends}, tl)
	if err := rpcGet(t.Context(), n.rpcLn.Addr().String(), tlsStateOf(t, other).client()); err != nil {
		t.Fatalf("a peer with the reloaded CA's certificate: %v", err)
	}
	if err := rpcGet(t.Context(), n.rpcLn.Addr().String(), tlsStateOf(t, c.pem).client()); err == nil {
		t.Fatal("a peer with the old CA's certificate got an answer after the reload")
	}
	if err := raftDial(t.Context(), n.raftLn.Addr().String(), tlsStateOf(t, other).client()); err != nil {
		t.Fatalf("the Raft port with the reloaded CA's certificate: %v", err)
	}
}

// LoadTLS checks a certificate file that carries an intermediate after the leaf.
func TestLoadTLSReadsTheIntermediate(t *testing.T) {
	dir := t.TempDir()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	issue := func(tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) (*x509.Certificate, []byte) {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	ca := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	}
	rootKey, midKey, leafKey := key(), key(), key()
	root, rootPEM := issue(ca(1, "root"), ca(1, "root"), &rootKey.PublicKey, rootKey)
	mid, midPEM := issue(ca(2, "intermediate"), root, &midKey.PublicKey, rootKey)
	_, leafPEM := issue(&x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "proxy"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}, mid, &leafKey.PublicKey, midKey)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	files := map[string][]byte{"ca.pem": rootPEM, "chain.pem": append(leafPEM, midPEM...), "leaf.pem": leafPEM,
		"key.pem": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cl := config.Cluster{TLS: config.ClusterTLS{CAFile: filepath.Join(dir, "ca.pem"), CertFile: filepath.Join(dir, "chain.pem"), KeyFile: filepath.Join(dir, "key.pem")}}
	if _, err := LoadTLS(&cl); err != nil {
		t.Fatalf("leaf and intermediate: %v", err)
	}
	cl.TLS.CertFile = filepath.Join(dir, "leaf.pem")
	if _, err := LoadTLS(&cl); err == nil || !strings.HasPrefix(err.Error(), "cluster.tls.cert_file:") {
		t.Fatalf("the leaf without its intermediate: %v", err)
	}
}
