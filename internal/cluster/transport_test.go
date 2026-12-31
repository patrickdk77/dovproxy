package cluster

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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

// A proxy reloads to a certificate from a new CA while one RPC is in flight and starts
// another during it. Once the peer drops the old CA, the next RPC still passes: the
// connection of the RPC in flight closes instead of carrying it with the old certificate.
func TestReloadedCertificateReachesTheNextRPC(t *testing.T) {
	c := newTestCluster(t, 1)
	cl := c.clusterConfig(0, c.peerList(1), 1)
	n := c.start(0, cl, nil)
	c.waitLeases(0)
	old := n.tls.cur.Load()
	renewed := tlsStateOf(t, newCA(t, c.dir, "renewed")).cur.Load()
	checkReloadInFlight(t, n.client, old, renewed.pool, func() {
		n.Reload(cl, Settings{Backends: testBackends}, &TLS{pool: old.pool, cert: renewed.cert})
	})
}

// The same holds for a fence agent's SetTLS.
func TestAgentSetTLSReachesTheNextRPC(t *testing.T) {
	dir := t.TempDir()
	old := tlsStateOf(t, newCA(t, dir, "old")).cur.Load()
	renewed := tlsStateOf(t, newCA(t, dir, "renewed")).cur.Load()
	a := NewAgentClient(config.Cluster{}, old, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	checkReloadInFlight(t, a.http, old, renewed.pool, func() { a.SetTLS(&TLS{pool: old.pool, cert: renewed.cert}) })
}

// checkReloadInFlight runs a peer with old's certificate that checks each request's
// client certificate against old's pool and renewed. It sends one RPC through client
// that waits in the peer while reload runs, and one more before it ends. Both replies
// have no body, so net/http hands their connections back before the RPC returns. Then
// the peer drops old's pool, and the next RPC must pass.
func checkReloadInFlight(t *testing.T, client *http.Client, old *TLS, renewed *x509.CertPool, reload func()) {
	t.Helper()
	var dropped atomic.Bool
	started, release := make(chan struct{}), make(chan struct{})
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if verifyChain(r.TLS.PeerCertificates, renewed) != nil && (dropped.Load() || verifyChain(r.TLS.PeerCertificates, old.pool) != nil) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/slow" {
			close(started)
			<-release
		}
	})}
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{old.cert}, ClientAuth: tls.RequireAnyClientCert}
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	rpc := func(path string) error {
		res, err := httpGet(t.Context(), client, "https://"+ln.Addr().String()+path)
		if err != nil {
			return err
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return errors.New(res.Status)
		}
		return nil
	}
	slow := make(chan error, 1)
	go func() { slow <- rpc("/slow") }()
	<-started
	reload()
	if err := rpc("/"); err != nil {
		t.Fatalf("the RPC during the reload: %v", err)
	}
	close(release)
	if err := <-slow; err != nil {
		t.Fatalf("the RPC in flight at the reload: %v", err)
	}
	dropped.Store(true)
	if err := rpc("/"); err != nil {
		t.Fatalf("the RPC after the peer dropped the old CA: %v", err)
	}
}

// LoadTLS checks a certificate file that carries an intermediate after the leaf.
func TestLoadTLSReadsTheIntermediate(t *testing.T) {
	dir := t.TempDir()
	key := func() *mldsa.PrivateKey { return mldsaKey(t) }
	issue := func(tmpl, parent *x509.Certificate, pub any, signer *mldsa.PrivateKey) (*x509.Certificate, []byte) {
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
	root, rootPEM := issue(ca(1, "root"), ca(1, "root"), rootKey.Public(), rootKey)
	mid, midPEM := issue(ca(2, "intermediate"), root, midKey.Public(), rootKey)
	_, leafPEM := issue(&x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "proxy"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}, mid, leafKey.Public(), midKey)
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

// handshake runs a TLS handshake between client and server over a pipe, and returns the
// client's connection state and the first error of either side.
func handshake(t *testing.T, client, server *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	for _, c := range []net.Conn{a, b} {
		if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	cc, sc := tls.Client(a, client), tls.Server(b, server)
	serr := make(chan error, 1)
	go func() {
		err := sc.HandshakeContext(t.Context())
		if err != nil {
			_ = b.Close()
		}
		serr <- err
	}()
	cerr := cc.HandshakeContext(t.Context())
	if cerr != nil {
		_ = a.Close()
	}
	return cc.ConnectionState(), errors.Join(cerr, <-serr)
}

// LoadTLS takes an ML-DSA-87 certificate with a seed-only PKCS#8 key. Both sides of
// the cluster's TLS take only the SecP384r1MLKEM1024 key exchange: two peers agree on
// it, and a peer that offers only X25519MLKEM768 fails, as a client of the Raft and
// RPC listeners and as a server.
func TestClusterTLSKeyExchange(t *testing.T) {
	f := newCA(t, t.TempDir(), "kex")
	data, err := os.ReadFile(f.key)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := pem.Decode(data); b == nil || len(b.Bytes) > 64 {
		t.Fatal("the key file holds no seed-only PKCS#8 key")
	}
	s := tlsStateOf(t, f)
	if k, ok := s.cur.Load().cert.PrivateKey.(*mldsa.PrivateKey); !ok || k.PublicKey().Parameters() != mldsa.MLDSA87() {
		t.Fatalf("LoadTLS loaded a %T", s.cur.Load().cert.PrivateKey)
	}
	only := func(c *tls.Config) *tls.Config {
		c = c.Clone()
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		return c
	}
	for _, tc := range []struct {
		name           string
		client, server *tls.Config
		ok             bool
	}{
		{"peers", s.client(), s.server(), true},
		{"RPC", s.client(), s.rpcServer(), true},
		{"a client that offers only X25519MLKEM768", only(s.client()), s.server(), false},
		{"an RPC client that offers only X25519MLKEM768", only(s.client()), s.rpcServer(), false},
		{"a server that offers only X25519MLKEM768", s.client(), only(s.server()), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := handshake(t, tc.client, tc.server)
			switch {
			case tc.ok && err != nil:
				t.Fatal(err)
			case tc.ok && st.CurveID != tls.SecP384r1MLKEM1024:
				t.Fatalf("key exchange %v", st.CurveID)
			case !tc.ok && err == nil:
				t.Fatalf("the handshake worked with %v", st.CurveID)
			}
		})
	}
}
