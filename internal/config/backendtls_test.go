package config

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// writeCA writes a PEM CA certificate, made with ML-DSA-87, and returns its path.
func writeCA(t *testing.T) string {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "backend CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "backend-ca.crt")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func withBackendTLS(doc, block string) string {
	return strings.Replace(doc, "  master:\n", block+"  master:\n", 1)
}

func TestBackendTLS(t *testing.T) {
	ca := writeCA(t)
	c, err := Parse([]byte(withBackendTLS(minimal, "  tls:\n    ca_file: "+ca+"\n    plaintext: [dovecot-0, dovecot-2]\n")))
	if err != nil {
		t.Fatal(err)
	}
	bt := c.Backend.TLS
	if bt == nil || bt.CAFile != ca || !slices.Equal(bt.Plaintext, []string{"dovecot-0", "dovecot-2"}) || bt.Roots == nil {
		t.Fatalf("backend.tls %+v", bt)
	}
	if c, err = Parse([]byte(withBackendTLS(minimal, "  tls:\n    ca_file: "+ca+"\n"))); err != nil || c.Backend.TLS.Roots == nil || len(c.Backend.TLS.Plaintext) != 0 {
		t.Fatalf("without plaintext: %+v %v", c.Backend.TLS, err)
	}
	if c, err = Parse([]byte(minimal)); err != nil || c.Backend.TLS != nil {
		t.Fatalf("without backend.tls: %+v %v", c.Backend.TLS, err)
	}
}

func TestBackendTLSErrors(t *testing.T) {
	ca := writeCA(t)
	noCert := filepath.Join(t.TempDir(), "no-cert.pem")
	if err := os.WriteFile(noCert, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "missing.crt")
	for _, tc := range []struct {
		name, block, want string
	}{
		{"no ca_file", "  tls:\n    plaintext: [dovecot-0]\n", "backend.tls.ca_file is empty"},
		{"empty block", "  tls: {}\n", "backend.tls.ca_file is empty"},
		{"key with no value", "  tls:\n", "backend.tls.ca_file is empty"},
		{"no certificate", "  tls:\n    ca_file: " + noCert + "\n", "backend.tls.ca_file: no certificate in " + noCert},
		{"missing file", "  tls:\n    ca_file: " + missing + "\n", "backend.tls.ca_file: open " + missing},
		{"empty plaintext entry", "  tls:\n    ca_file: " + ca + "\n    plaintext: ['']\n", "backend.tls.plaintext[0] is empty"},
		{"plaintext twice", "  tls:\n    ca_file: " + ca + "\n    plaintext: [dovecot-0, dovecot-0]\n", `backend.tls.plaintext[1] "dovecot-0" is listed twice`},
		{"unknown key", "  tls:\n    ca_file: " + ca + "\n    cert_file: /x\n", "field cert_file not found"},
		{"flat key", "  tls_ca_file: " + ca + "\n", "field tls_ca_file not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(withBackendTLS(minimal, tc.block)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// The fence agent's file takes backend.tls too, with the same checks.
func TestFenceBackendTLS(t *testing.T) {
	ca := writeCA(t)
	noCert := filepath.Join(t.TempDir(), "no-cert.pem")
	if err := os.WriteFile(noCert, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := ParseFence([]byte(fenceBase + "backend:\n  tls:\n    ca_file: " + ca + "\n    plaintext: [dovecot-0]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if bt := c.Backend.TLS; bt == nil || bt.Roots == nil || !slices.Equal(bt.Plaintext, []string{"dovecot-0"}) {
		t.Fatalf("backend.tls %+v", bt)
	}
	if c, err = ParseFence([]byte(fenceBase)); err != nil || c.Backend.TLS != nil {
		t.Fatalf("without backend.tls: %+v %v", c.Backend.TLS, err)
	}
	for _, tc := range []struct {
		name, block, want string
	}{
		{"no ca_file", "  tls:\n    plaintext: [dovecot-0]\n", "backend.tls.ca_file is empty"},
		{"key with no value", "  tls:\n", "backend.tls.ca_file is empty"},
		{"no certificate", "  tls:\n    ca_file: " + noCert + "\n", "backend.tls.ca_file: no certificate in " + noCert},
		{"plaintext twice", "  tls:\n    ca_file: " + ca + "\n    plaintext: [dovecot-0, dovecot-0]\n", `backend.tls.plaintext[1] "dovecot-0" is listed twice`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseFence([]byte(fenceBase + "backend:\n" + tc.block))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}
