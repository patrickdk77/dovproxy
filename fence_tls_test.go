package main

import (
	"bufio"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/config"
)

// The fence agent kicks over TLS when backend.tls covers its fence.id, and the
// certificate has to name that ID.
func TestFenceDoveadmOverTLS(t *testing.T) {
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "backend CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "dovecot-1"}, DNSNames: []string{"dovecot-1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := tls.NewListener(raw, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13})
	t.Cleanup(func() { _ = ln.Close() })
	kicks := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
				if _, err := io.WriteString(c, "VERSION\tdoveadm-client\t1\t0\n-\n"); err != nil {
					return
				}
				if l, _ := r.ReadString('\n'); l != "PLAIN\t"+base64.StdEncoding.EncodeToString([]byte("\x00doveadm\x00secret"))+"\n" {
					return
				}
				if _, err := io.WriteString(c, "+\n"); err != nil {
					return
				}
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				kicks <- l
				_, _ = io.WriteString(c, "\n+\n3\t")
			}()
		}
	}()
	pw := filepath.Join(t.TempDir(), "doveadm-password")
	if err := os.WriteFile(pw, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	bt := backend.NewTLS(pool, nil, 2*time.Second)
	doveadmAt := config.FenceDoveadm{Address: ln.Addr().String(), PasswordFile: pw}
	if n, err := fenceDovecot(config.Fence{ID: "dovecot-1", Doveadm: doveadmAt}, bt).KickAll(t.Context()); err != nil || n != 3 {
		t.Fatalf("kick over TLS: %d %v", n, err)
	}
	if l := <-kicks; l != "\t\tkick\t*\n" {
		t.Fatalf("the kick sent %q", l)
	}
	var he *backend.HandshakeError
	if _, err := fenceDovecot(config.Fence{ID: "dovecot-2", Doveadm: doveadmAt}, bt).KickAll(t.Context()); !errors.As(err, &he) || !errors.As(err, new(x509.HostnameError)) {
		t.Fatalf("kick with another fence.id: %v", err)
	}
	if _, err := fenceDovecot(config.Fence{ID: "dovecot-1", Doveadm: doveadmAt}, backend.NewTLS(pool, []string{"dovecot-1"}, 2*time.Second)).KickAll(t.Context()); err == nil {
		t.Fatal("a plaintext kick worked on the TLS listener")
	}
}
