package server

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/cluster"
	"dovproxy/internal/config"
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

// freeAddr returns a loopback address with a port nothing listens on.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

// clusterTLS writes a CA and one certificate for the cluster's mutual TLS and returns
// the edit that puts the single peer's Raft address and listener on a free loopback
// port, and the cluster lines for the RPC listener and the TLS files.
func clusterTLS(t *testing.T) (func(string) string, string) {
	t.Helper()
	dir := t.TempDir()
	key := func() *mldsa.PrivateKey { return mldsaKey(t) }
	caKey, peerKey := key(), key()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cluster test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	peer := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "peer"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	peerDER, err := x509.CreateCertificate(rand.Reader, peer, caCert, peerKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(peerKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]*pem.Block{"ca.crt": {Type: "CERTIFICATE", Bytes: caDER}, "peer.crt": {Type: "CERTIFICATE", Bytes: peerDER},
		"peer.key": {Type: "PRIVATE KEY", Bytes: keyDER}} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raft, rpc := freeAddr(t), freeAddr(t)
	edit := func(y string) string {
		y = strings.Replace(y, "address: 192.0.2.21:7000", "address: "+raft, 1)
		return strings.Replace(y, "  raft:\n    data_dir: ", "  raft:\n    listen: "+raft+"\n    data_dir: ", 1)
	}
	return edit, "  rpc:\n    listen: " + rpc + "\n  tls:\n    ca_file: " + filepath.Join(dir, "ca.crt") + "\n    cert_file: " +
		filepath.Join(dir, "peer.crt") + "\n    key_file: " + filepath.Join(dir, "peer.key") + "\n"
}

// poolBackends renews a fence lease for each of ids, as agents whose storage checks
// see each other's files would, until the table puts them in one storage pool. A
// backend in no pool gets no new users.
func poolBackends(t *testing.T, s *Server, ids ...string) {
	t.Helper()
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	tl, err := cluster.LoadTLS(&cfg.Cluster)
	if err != nil {
		t.Fatal(err)
	}
	c := cluster.NewAgentClient(cfg.Cluster, tl, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer c.Close()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		for _, id := range ids {
			others := slices.DeleteFunc(slices.Clone(ids), func(o string) bool { return o == id })
			_, _, _, _ = c.Renew(t.Context(), func() cluster.AgentReport {
				return cluster.AgentReport{ID: id, Storage: cluster.StorageReport{State: cluster.StorageReportOK, Sees: others}}
			})
		}
		st, err := s.cluster.Status(t.Context())
		if err != nil {
			continue
		}
		for _, p := range st.Pools {
			if slices.Equal(p.Backends, ids) {
				return
			}
		}
	}
	t.Fatalf("the backends %v never formed one storage pool", ids)
}
