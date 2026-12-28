package server

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/cache"
	"dovproxy/internal/config"
	"dovproxy/internal/frontend"
	"dovproxy/internal/porttest"
)

// waitValidLease waits until s's node holds a lease.
func waitValidLease(t *testing.T, s *Server) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for ok, _ := s.cluster.LeaseValid(); !ok; ok, _ = s.cluster.LeaseValid() {
		if time.Now().After(deadline) {
			t.Fatal("no lease")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// park parks a connection to the fake backend on port for user on backend at epoch.
func park(t *testing.T, s *Server, port int, user, backend string, epoch uint64) {
	t.Helper()
	bc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bc.Close() })
	br := bufio.NewReader(bc)
	mustReadLine(t, br)
	pc := s.pool.Reserve("parked-"+user, user, "", backend, epoch)
	pc.Attach("a OK Logged in", cache.Source{}, bc, br)
	if !s.pool.Park(pc, false) {
		t.Fatalf("could not park a connection for %s on %s at epoch %d", user, backend, epoch)
	}
}

// closedBy reports whether the session behind r ends within 3 seconds.
func closedBy(r *bufio.Reader, cl net.Conn) bool {
	if cl.SetReadDeadline(time.Now().Add(3*time.Second)) != nil {
		return false
	}
	_, err := r.ReadString('\n')
	return errors.Is(err, io.EOF)
}

// A change of a user's assignment drops the user's parked connections and checks the
// open sessions' routes: the start of alice's move puts her in the moving state, which
// closes her session on b1. A snapshot that replaces the table drops every parked
// connection, whoever it belongs to.
func TestTableCallbacksDropParkedAndCheckSessions(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	s := clusterServer(t, authPath, aliceUserdb(t), "")
	s.setReach("b1", true)
	waitValidLease(t, s)
	probeUp(t, s, "b1", "b2")
	ctx := t.Context()
	l, r, cl := imapLogin(t, s)
	if l != "a OK [CAPABILITY IMAP4rev1 SASL-IR ID] done\r\n" {
		t.Fatalf("login %q", l)
	}
	park(t, s, port, "alice@example.com", "b1", 1)
	if _, err := s.cluster.MoveUser(ctx, "alice@example.com", "b2"); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if u, ok, _ := s.cluster.User(ctx, "alice@example.com"); ok && u.Epoch > 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("alice's move did not start")
		}
	}
	waitParked(t, s, 0, "alice's assignment change")
	if !closedBy(r, cl) {
		t.Error("assignment change: the session on b1 stayed open")
	}
	if _, err := s.cluster.Assign(ctx, "bob@example.com", "b2"); err != nil {
		t.Fatal(err)
	}
	park(t, s, port, "bob@example.com", "b2", 1)
	s.onTableReset()
	if n := s.pool.Len(); n != 0 {
		t.Errorf("table reset: %d connections still parked", n)
	}
}

// A reload that moves a backend to another address drops the connections parked to the
// old one, as kills for the backend, and keeps those of other backends.
func TestBackendAddressChangeFlushesParked(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	s := clusterServer(t, authPath, "/run/dovecot-auth/auth-userdb", "")
	waitValidLease(t, s)
	for user, b := range map[string]string{"alice@example.com": "b1", "bob@example.com": "b2"} {
		if _, err := s.cluster.Assign(t.Context(), user, b); err != nil {
			t.Fatal(err)
		}
		park(t, s, port, user, b, 1)
	}
	data, _ := os.ReadFile(s.ConfigPath)
	mustWriteFile(t, s.ConfigPath, []byte(strings.Replace(string(data), "address: 127.0.0.1\n", "address: 127.0.0.3\n", 1)), 0o600)
	before := s.stats.Snapshot().Kills
	if err := s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if n := s.pool.Len(); n != 1 {
		t.Fatalf("%d connections parked after b1 moved, want bob's alone", n)
	}
	after := s.stats.Snapshot().Kills
	if after[cache.KillBackend] != before[cache.KillBackend]+1 || after[cache.KillEpoch] != before[cache.KillEpoch] {
		t.Fatalf("kills by reason %v before the reload, %v after; want one backend kill", before, after)
	}
}

func TestReloadCannotRemoveTheClusterBlock(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	s := clusterServer(t, authPath, "/run/dovecot-auth/auth-userdb", "")
	data, _ := os.ReadFile(s.ConfigPath)
	doc, _, _ := strings.Cut(string(data), "cluster:\n")
	routes := filepath.Join(t.TempDir(), "routes.yaml")
	mustWriteFile(t, routes, []byte("\"*\": b1\n"), 0o600)
	mustWriteFile(t, s.ConfigPath, []byte(doc+"routing:\n  file: "+routes+"\n"), 0o600)
	if err := s.Reload("test"); err == nil || !strings.Contains(err.Error(), "takes a restart") {
		t.Fatalf("reload that removes the cluster block: %v", err)
	}
	if s.cluster == nil || !s.cfg.ClusterSet {
		t.Fatal("the reload dropped the cluster")
	}
}

// Drain runs once however often it is called.
func TestDrainRunsOnce(t *testing.T) {
	e := newTestServer(t)
	e.s.mu.Lock()
	e.s.cfg.Drain.Delay, e.s.cfg.Drain.Grace = 200*time.Millisecond, 0
	e.s.mu.Unlock()
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(e.s.Drain)
	}
	wg.Wait()
	if n := e.log.count("draining: readiness fails now"); n != 1 {
		t.Fatalf("two Drain calls drained %d times", n)
	}
}

// writeClusterTLS writes a CA and a peer certificate it signs, with serial, into dir.
func writeClusterTLS(t *testing.T, dir string, caKey *ecdsa.PrivateKey, ca *x509.Certificate, serial int64) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "proxy"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	for name, b := range map[string][]byte{"ca.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}),
		"cert.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"key.pem":  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})} {
		tmp := filepath.Join(dir, name+".new")
		if err := os.WriteFile(tmp, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(porttest.Free(t)))
}

// The watcher reloads when a cluster TLS file changes, as when a renewed certificate
// replaces the mounted one, and once only.
func TestClusterTLSFilesAreWatched(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	dir, tlsDir := t.TempDir(), t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cluster CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	writeClusterTLS(t, tlsDir, caKey, ca, 2)
	conf, master, yaml := filepath.Join(dir, "dovecot.conf"), filepath.Join(dir, "master"), filepath.Join(dir, "dovproxy.yaml")
	mustWriteFile(t, conf, []byte("# lab\n"), 0o600)
	mustWriteFile(t, master, []byte("secret\n"), 0o600)
	raftAddr := freePort(t)
	mustWriteFile(t, yaml, []byte(fmt.Sprintf("dovecot:\n  config: %s\n  doveconf: %s\n  auth:\n    client_socket: %s\nbackend:\n  static:\n    - id: b1\n      address: 127.0.0.1\n  master:\n    user: dovproxy\n    password_file: %s\n"+
		"cluster:\n  id: p1\n  raft:\n    listen: %s\n    data_dir: %s\n    store: dir\n    peers:\n      - id: p1\n        address: %s\n  rpc:\n    listen: %s\n"+
		"  tls:\n    ca_file: %s\n    cert_file: %s\n    key_file: %s\n  lease:\n    ttl: 2s\n",
		conf, os.Args[0], authPath, master, raftAddr, t.TempDir(), raftAddr, freePort(t),
		filepath.Join(tlsDir, "ca.pem"), filepath.Join(tlsDir, "cert.pem"), filepath.Join(tlsDir, "key.pem"))), 0o600)
	log := &logBuf{}
	s := &Server{ConfigPath: yaml, Log: slog.New(slog.NewTextHandler(log, nil))}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.bound, s.sessions, s.reach = map[lnKey]*boundListener{}, map[*frontend.Session]struct{}{}, map[string]reachState{}
	cfg, err := config.Load(yaml)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.apply(cfg, fileFP(yaml), true, nil, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.cluster.Close()
		s.cancel()
	})
	s.checkWatched()
	if n := log.count("reloading"); n != 0 {
		t.Fatalf("%d reloads with nothing changed", n)
	}
	writeClusterTLS(t, tlsDir, caKey, ca, 3)
	s.checkWatched()
	if n := log.count("reloading"); n != 1 {
		t.Fatalf("%d reloads after the cluster certificate changed, want 1", n)
	}
	s.checkWatched()
	if n := log.count("reloading"); n != 1 {
		t.Fatalf("%d reloads after one change", n)
	}
}

// The server hands the node its own logger: the node's lines carry component=cluster
// and raft's lines their own component, never both.
func TestClusterLinesCarryOneComponent(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	lb := &logBuf{}
	s := clusterServerLog(t, authPath, "/run/dovecot-auth/auth-userdb", "", slog.New(slog.NewTextHandler(lb, &slog.HandlerOptions{Level: slog.LevelDebug})))
	waitValidLease(t, s)
	lb.mu.Lock()
	text := lb.buf.String()
	lb.mu.Unlock()
	var raftLines, nodeLines int
	for _, l := range strings.Split(text, "\n") {
		switch k := strings.Count(l, " component="); {
		case k > 1:
			t.Fatalf("a line with %d component keys: %s", k, l)
		case strings.Contains(l, " component=raft"):
			raftLines++
		case strings.Contains(l, " component=cluster"):
			nodeLines++
		}
	}
	if raftLines == 0 || nodeLines == 0 {
		t.Fatalf("%d raft lines, %d cluster lines:\n%s", raftLines, nodeLines, text)
	}
}
