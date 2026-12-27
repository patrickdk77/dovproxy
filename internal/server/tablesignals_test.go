package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/cache"
	"dovproxy/internal/config"
)

// The table's flush and kick signals reach the session cache through the cluster's
// options: a flush-cache and a user kick committed through the cluster close the parked
// connections.
func TestTableSignalsReachTheSessionCache(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	s := clusterServer(t, authPath, "/run/dovecot-auth/auth-userdb", "")
	waitLease(t, s)
	for u, b := range map[string]string{"alice@example.com": "b1", "bob@example.com": "b2"} {
		if _, err := s.cluster.Assign(t.Context(), u, b); err != nil {
			t.Fatal(err)
		}
	}
	parkOn(t, s, port, "alice@example.com", "b1")
	parkOn(t, s, port, "bob@example.com", "b2")
	if _, err := s.cluster.BackendOp(t.Context(), "flush-cache", "b1", admin.BackendRequest{}); err != nil {
		t.Fatal(err)
	}
	waitParked(t, s, 1, "the flush of b1")
	if got := s.stats.Snapshot().Kills[cache.KillFlush]; got != 1 {
		t.Fatalf("%d flush kills", got)
	}
	putAuth(s, "alice@example.com", "bob@example.com")
	if _, err := s.cluster.KickUser(t.Context(), "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	waitParked(t, s, 0, "bob's kick")
	if got := s.stats.Snapshot().Kills[cache.KillKick]; got != 1 {
		t.Fatalf("%d kick kills", got)
	}
	for end := time.Now().Add(5 * time.Second); s.authCache.Len() != 1; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d auth cache entries after bob's kick, want alice's alone", s.authCache.Len())
		}
	}
}

func waitParked(t *testing.T, s *Server, n int, what string) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); s.pool.Len() != n; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d parked after %s, want %d", s.pool.Len(), what, n)
		}
	}
}

// A backend whose address changes in the table loses its parked connections and the
// open sessions to its old address.
func TestAddressChangeClosesTheOldAddress(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	s := clusterServer(t, authPath, aliceUserdb(t), "")
	s.setReach("b1", true)
	waitLease(t, s)
	probeUp(t, s, "b1", "b2")
	l, r, cl := imapLogin(t, s)
	if l != "a OK [CAPABILITY IMAP4rev1 SASL-IR ID] done\r\n" {
		t.Fatalf("login: %q", l)
	}
	if _, err := s.cluster.Assign(t.Context(), "bob@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	parkOn(t, s, port, "bob@example.com", "b1")
	before := s.stats.Snapshot().Kills[cache.KillBackend]
	s.cluster.SetBackends([]config.StaticBackend{{ID: "b1", Address: "127.0.0.3"}, {ID: "b2", Address: "127.0.0.2"}})
	waitParked(t, s, 0, "b1's address change")
	if got := s.stats.Snapshot().Kills[cache.KillBackend]; got != before+1 {
		t.Fatalf("%d backend kills, want %d", got, before+1)
	}
	noError(t, cl.SetReadDeadline(time.Now().Add(5*time.Second)))
	if l, err := r.ReadString('\n'); !errors.Is(err, io.EOF) {
		t.Fatalf("the session to b1's old address stayed open: %q %v", l, err)
	}
}

// A load with cluster TLS and no cluster.tls.agent_ca_file warns that no fence agent
// can join with an agent certificate.
func TestLoadWarnsWithoutAnAgentCA(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	s := clusterServer(t, authPath, "/run/dovecot-auth/auth-userdb", "")
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cluster"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	crt, kf := filepath.Join(dir, "peer.crt"), filepath.Join(dir, "peer.key")
	mustWriteFile(t, crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	mustWriteFile(t, kf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	var log bytes.Buffer
	s.Log = slog.New(slog.NewTextHandler(&log, nil))
	cfg := &config.Config{ClusterSet: true}
	cfg.Cluster.TLS = config.ClusterTLS{CAFile: crt, CertFile: crt, KeyFile: kf}
	if _, err := s.checkCluster(cfg, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "cluster.tls.agent_ca_file is not set") {
		t.Fatalf("no warning:\n%s", log.String())
	}
	log.Reset()
	cfg.Cluster.TLS.AgentCAFile = crt
	if _, err := s.checkCluster(cfg, false); err != nil || log.Len() != 0 {
		t.Fatalf("with an agent CA: %v %s", err, log.String())
	}
}
