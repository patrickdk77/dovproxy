package main

import (
	"bytes"
	"crypto/mldsa"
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
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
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

// writeSelfSigned writes a self-signed certificate that is its own CA, with both TLS
// usages, to crt and its key to key.
func writeSelfSigned(t *testing.T, crt, key string, serial int64) {
	t.Helper()
	k := mldsaKey(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "fence agent"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	if err := os.WriteFile(crt+".new", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key+".new", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(key+".new", key); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(crt+".new", crt); err != nil {
		t.Fatal(err)
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

// fenceConfig writes a fence agent's config whose only peer is unreachable.
func fenceConfig(t *testing.T) (conf, crt, key string) {
	t.Helper()
	dir := t.TempDir()
	crt, key = filepath.Join(dir, "agent.crt"), filepath.Join(dir, "agent.key")
	writeSelfSigned(t, crt, key, 1)
	return writeFenceConfig(t, dir, crt, "", crt, key), crt, key
}

// writeFenceConfig writes the config of dovecot-0's fence agent into dir with the
// cluster TLS files given; agentCA "" leaves agent_ca_file out.
func writeFenceConfig(t *testing.T, dir, ca, agentCA, crt, key string) string {
	t.Helper()
	pw := filepath.Join(dir, "doveadm-password")
	if err := os.WriteFile(pw, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	extra := ""
	if agentCA != "" {
		extra = "\n    agent_ca_file: " + agentCA
	}
	conf := filepath.Join(dir, "dovproxy.yaml")
	if err := os.WriteFile(conf, fmt.Appendf(nil, `cluster:
  raft:
    peers:
      - id: proxy1
        address: 192.0.2.21:7000
  tls:
    ca_file: %s
    cert_file: %s
    key_file: %s%s
fence:
  id: dovecot-0
  listen: %s
  metrics:
    listen: %s
  storage:
    path: %s
  doveadm:
    address: 127.0.0.1:1
    password_file: %s
`, ca, crt, key, extra, freePort(t), freePort(t), dir, pw), 0o600); err != nil {
		t.Fatal(err)
	}
	return conf
}

// The agent rereads its TLS files when they change, keeps the ones it has when they do
// not load, and says so once.
func TestFenceTLSReload(t *testing.T) {
	conf, crt, key := fenceConfig(t)
	cfg, err := config.LoadFence(conf)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := cluster.LoadAgentTLS(&cfg.Cluster)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	r := &tlsReloader{cl: cfg.Cluster, cur: cur, client: cluster.NewAgentClient(cfg.Cluster, cur, nil, slog.New(slog.NewTextHandler(io.Discard, nil))),
		log: slog.New(slog.NewTextHandler(&log, nil))}
	r.reload("changed")
	if r.cur != cur || log.Len() != 0 {
		t.Fatalf("a reload of unchanged files: %s", log.String())
	}
	writeSelfSigned(t, crt, key, 2)
	r.reload("changed")
	if r.cur == cur || !strings.Contains(log.String(), "reread the cluster TLS files") {
		t.Fatalf("a renewed certificate was not taken: %s", log.String())
	}
	if err := os.WriteFile(crt, []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.reload("changed")
	r.reload("changed")
	if n := strings.Count(log.String(), "could not reread the cluster TLS files"); n != 1 {
		t.Fatalf("%d warnings for one broken file:\n%s", n, log.String())
	}
}

// syncBuf is a buffer that the child's output and the test may use at once.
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

// runFenceChild runs the agent in a child process with its TLS files checked every
// "every", and returns it with its output once the agent says it is running.
func runFenceChild(t *testing.T, test, every string) (*exec.Cmd, *syncBuf, string, string) {
	t.Helper()
	conf, crt, key := fenceConfig(t)
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+test+"$") // #nosec G204 G702 -- runs this test's own binary
	cmd.Env = append(os.Environ(), "DOVPROXY_TEST_FENCE_CONFIG="+conf, "DOVPROXY_TEST_FENCE_TLS_EVERY="+every)
	out := &syncBuf{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(30 * time.Second); !strings.Contains(out.String(), `msg="fence agent running"`); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the agent never said it was running:\n%s", out.String())
		}
	}
	return cmd, out, crt, key
}

// fenceChild runs the agent when the test runs as the child.
func fenceChild() {
	if conf := os.Getenv("DOVPROXY_TEST_FENCE_CONFIG"); conf != "" {
		if d, err := time.ParseDuration(os.Getenv("DOVPROXY_TEST_FENCE_TLS_EVERY")); err == nil {
			fenceTLSEvery = d
		}
		os.Exit(runFence([]string{"-config", conf}))
	}
}

func endFenceChild(t *testing.T, cmd *exec.Cmd, out *syncBuf) {
	t.Helper()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Errorf("SIGTERM: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the agent ended with %v:\n%s", err, out.String())
		}
	case <-time.After(10 * time.Second):
		if err := cmd.Process.Kill(); err != nil {
			t.Error(err)
		}
		t.Fatalf("the agent did not end on SIGTERM:\n%s", out.String())
	}
}

// A SIGHUP makes a running agent reread its TLS files and does not end it.
func TestFenceSIGHUP(t *testing.T) {
	fenceChild()
	cmd, out, crt, key := runFenceChild(t, "TestFenceSIGHUP", "1h")
	writeSelfSigned(t, crt, key, 2)
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Errorf("SIGHUP: %v", err)
	}
	time.Sleep(2 * time.Second)
	endFenceChild(t, cmd, out)
	if !strings.Contains(out.String(), `msg="reread the cluster TLS files" why=SIGHUP`) {
		t.Fatalf("no reread on SIGHUP:\n%s", out.String())
	}
}

// A running agent rereads its TLS files when they change, with no signal.
func TestFenceTLSWatch(t *testing.T) {
	fenceChild()
	cmd, out, crt, key := runFenceChild(t, "TestFenceTLSWatch", "200ms")
	writeSelfSigned(t, crt, key, 2)
	time.Sleep(2 * time.Second)
	endFenceChild(t, cmd, out)
	if !strings.Contains(out.String(), `msg="reread the cluster TLS files" why=changed`) {
		t.Fatalf("no reread of a renewed certificate:\n%s", out.String())
	}
}

// testCA is a CA that writes certificates with the names a test gives.
type testCA struct {
	path string
	cert *x509.Certificate
	key  *mldsa.PrivateKey
}

func newTestCA(t *testing.T, path string) *testCA {
	t.Helper()
	k := mldsaKey(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: filepath.Base(path)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &testCA{path: path, cert: c, key: k}
}

// issue writes a client certificate with common name cn and the DNS SANs dns to crt,
// and its key to key, each through a rename.
func (ca *testCA) issue(t *testing.T, crt, key, cn string, dns ...string) {
	t.Helper()
	k := mldsaKey(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, DNSNames: dns,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, k.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	if err := os.WriteFile(crt+".new", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key+".new", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(key+".new", key); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(crt+".new", crt); err != nil {
		t.Fatal(err)
	}
}

// agentFiles makes a proxies' CA and an agent CA in a new directory, with an agent
// certificate for dovecot-1, and the config of dovecot-0's agent that presents it.
func agentFiles(t *testing.T) (dir, conf, crt, key string, agents *testCA) {
	t.Helper()
	dir = t.TempDir()
	newTestCA(t, filepath.Join(dir, "ca.crt"))
	agents = newTestCA(t, filepath.Join(dir, "agent-ca.crt"))
	crt, key = filepath.Join(dir, "agent.crt"), filepath.Join(dir, "agent.key")
	agents.issue(t, crt, key, "dovecot-1", "dovecot-1")
	return dir, writeFenceConfig(t, dir, filepath.Join(dir, "ca.crt"), agents.path, crt, key), crt, key, agents
}

// An agent whose certificate from the agent CA does not name its fence.id does not
// start, as with any config that does not load.
func TestFenceRefusesACertificateForAnotherBackend(t *testing.T) {
	if conf := os.Getenv("DOVPROXY_TEST_FENCE_CONFIG"); conf != "" {
		os.Exit(runFence([]string{"-config", conf}))
	}
	_, conf, _, _, _ := agentFiles(t)
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestFenceRefusesACertificateForAnotherBackend$") // #nosec G204 G702 -- runs this test's own binary
	cmd.Env = append(os.Environ(), "DOVPROXY_TEST_FENCE_CONFIG="+conf)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 || !strings.Contains(out.String(), `msg="startup failed"`) ||
			!strings.Contains(out.String(), `does not name fence.id \"dovecot-0\"`) {
			t.Fatalf("the agent ended with %v:\n%s", err, out.String())
		}
	case <-time.After(10 * time.Second):
		if err := cmd.Process.Kill(); err != nil {
			t.Error(err)
		}
		t.Fatalf("the agent started with a certificate for dovecot-1: %v\n%s", <-done, out.String())
	}
}

// The replicator's reload names replicate.id and the replicator when it keeps the
// certificate it has.
func TestReplicatorTLSReloadNamesItsSide(t *testing.T) {
	_, conf, crt, key, agents := agentFiles(t)
	agents.issue(t, crt, key, "dovecot-1", "dovecot-0")
	cfg, err := config.LoadFence(conf)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := cluster.LoadAgentTLS(&cfg.Cluster)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	r := &tlsReloader{cl: cfg.Cluster, id: "dovecot-0", side: true, cur: cur,
		client: cluster.NewAgentClient(cfg.Cluster, cur, nil, slog.New(slog.NewTextHandler(io.Discard, nil))),
		log:    slog.New(slog.NewTextHandler(&log, nil))}
	agents.issue(t, crt, key, "dovecot-0", "dovecot-1")
	r.reload("changed")
	if r.cur != cur || !strings.Contains(log.String(), "could not reread the cluster TLS files; the replicator keeps the ones it has") ||
		!strings.Contains(log.String(), `does not name replicate.id \"dovecot-0\"`) || !strings.Contains(log.String(), "for this side") {
		t.Fatalf("a renewed certificate for dovecot-1: %s", log.String())
	}
}

// A reload keeps the certificate the agent has when the new one does not name its
// fence.id, and takes one that names it by its CN.
func TestFenceTLSReloadKeepsACertificateForItsBackend(t *testing.T) {
	_, conf, crt, key, agents := agentFiles(t)
	agents.issue(t, crt, key, "dovecot-1", "dovecot-0")
	cfg, err := config.LoadFence(conf)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := cluster.LoadAgentTLS(&cfg.Cluster)
	if err != nil || cur.NamesAgent("dovecot-0") != nil {
		t.Fatalf("dovecot-0's certificate: %v", err)
	}
	var log bytes.Buffer
	r := &tlsReloader{cl: cfg.Cluster, id: cfg.Fence.ID, cur: cur, client: cluster.NewAgentClient(cfg.Cluster, cur, nil, slog.New(slog.NewTextHandler(io.Discard, nil))),
		log: slog.New(slog.NewTextHandler(&log, nil))}
	agents.issue(t, crt, key, "dovecot-0", "dovecot-1")
	r.reload("changed")
	r.reload("changed")
	if r.cur != cur || strings.Count(log.String(), "could not reread the cluster TLS files; the agent keeps the ones it has") != 1 ||
		!strings.Contains(log.String(), `does not name fence.id \"dovecot-0\"`) {
		t.Fatalf("a renewed certificate for dovecot-1: %s", log.String())
	}
	agents.issue(t, crt, key, "dovecot-0")
	r.reload("changed")
	if r.cur == cur || !strings.Contains(log.String(), "reread the cluster TLS files") {
		t.Fatalf("a renewed certificate with dovecot-0 as its CN was not taken: %s", log.String())
	}
}
