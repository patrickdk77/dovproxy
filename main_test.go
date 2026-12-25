package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Without the lab tag the proxy installs nothing for SIGUSR1, so Go's default
// handling applies: the runtime catches the signal and does nothing with it.
func TestSIGUSR1KeepsGoDefault(t *testing.T) {
	if slices.Contains(proxySignals, os.Signal(syscall.SIGUSR1)) {
		t.Fatal("runProxy handles SIGUSR1")
	}
	if os.Getenv("DOVPROXY_TEST_SIGUSR1") == "1" {
		labStats(nil)
		if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		os.Exit(0)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSIGUSR1KeepsGoDefault$") // #nosec G204 G702 -- runs this test's own binary
	cmd.Env = append(os.Environ(), "DOVPROXY_TEST_SIGUSR1=1")
	if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("SIGUSR1 did something in the product build: %v %q", err, out)
	}
}

// The replicator reloads its files on SIGHUP and keeps running; SIGTERM ends it.
func TestReplicateSIGHUPReloads(t *testing.T) {
	reloaded := make(chan struct{}, 1)
	ctx, stop := replicateSignals(func() { reloaded <- struct{}{} })
	defer stop()
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reloaded:
	case <-time.After(5 * time.Second):
		t.Fatal("no reload on SIGHUP")
	}
	if ctx.Err() != nil {
		t.Fatal("SIGHUP ended the replicator")
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM did not end the replicator")
	}
}

// A SIGHUP while the replicator starts, here while it waits for the state
// database's lock, does not end the process. The destination is tcps:, so the
// start also logs the OpenSSL version.
func TestReplicateSIGHUPDuringStart(t *testing.T) {
	if conf := os.Getenv("DOVPROXY_TEST_REPLICATE_CONFIG"); conf != "" {
		os.Exit(runReplicate([]string{"-config", conf}))
	}
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "store1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	crt, keyFile, apiKey, state := filepath.Join(dir, "c.crt"), filepath.Join(dir, "c.key"), filepath.Join(dir, "api-key"), filepath.Join(dir, "state")
	if err = os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(apiKey, []byte("k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "dovproxy.yaml")
	if err = os.WriteFile(conf, fmt.Appendf(nil, `replicate:
  id: store1
  state_dir: %s
  peer:
    id: store2
    address: 127.0.0.1:1
    doveadm: tcps:127.0.0.1:2
  tls:
    ca_file: %s
    cert_file: %s
    key_file: %s
  doveadm:
    api_key_file: %s
  events:
    file: %s
`, state, crt, crt, keyFile, apiKey, filepath.Join(dir, "events", "replicate.jsonl")), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := os.OpenFile(filepath.Clean(filepath.Join(state, "state.db")), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err = syscall.Flock(int(db.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestReplicateSIGHUPDuringStart$") // #nosec G204 G702 -- runs this test's own binary
	cmd.Env = append(os.Environ(), "DOVPROXY_TEST_REPLICATE_CONFIG="+conf)
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pr.Close() }()
	cmd.Stdout, cmd.Stderr = pw, pw
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err = pw.Close(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	r := bufio.NewReader(pr)
	for !strings.Contains(out.String(), "msg=OpenSSL") {
		l, rerr := r.ReadString('\n')
		out.WriteString(l)
		if rerr != nil {
			break
		}
	}
	if err = cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if _, err = io.Copy(&out, r); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 1 || !strings.Contains(out.String(), "state database") {
		t.Fatalf("want exit 1 after the state database's lock timed out: %v\n%s", err, out.String())
	}
	// With a tcps: destination the replicator checks OpenSSL and logs its
	// version.
	if !strings.Contains(out.String(), "msg=OpenSSL version=") {
		t.Fatalf("no OpenSSL version logged for a tcps: destination:\n%s", out.String())
	}
}

func TestUsageAligned(t *testing.T) {
	col := -1
	for _, l := range strings.Split(usage, "\n") {
		if !strings.HasPrefix(l, "  ") {
			continue
		}
		name := strings.Fields(l)[0]
		c := strings.Index(l[2+len(name):], strings.Fields(l)[1]) + 2 + len(name)
		if col >= 0 && c != col {
			t.Fatalf("usage line %q starts its text at column %d, not %d", l, c, col)
		}
		col = c
	}
}
