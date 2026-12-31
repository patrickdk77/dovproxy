package lmtp

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"syscall"
	"testing"
	"time"

	"dovproxy/internal/backend"
)

// A cut of a backend connection that runs TLS shuts its socket down both ways without
// closing it: a read waiting on it ends and the backend reads the end of the stream,
// while the socket stays open for its owner to close.
func TestShutdownUnderTLS(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dovecot-0"}, DNSNames: []string{"dovecot-0"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := tls.NewListener(raw, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13})
	t.Cleanup(func() { _ = ln.Close() })
	ended := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			ended <- aerr
			return
		}
		defer func() { _ = c.Close() }()
		if _, aerr = io.WriteString(c, "220 dovecot-0 ready\r\n"); aerr != nil {
			ended <- aerr
			return
		}
		_, aerr = io.Copy(io.Discard, c)
		ended <- aerr
	}()
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	d := &backend.Dialer{Connect: 2 * time.Second, TLS: backend.HoldTLS(backend.NewTLS(pool, nil, 2*time.Second))}
	c, err := d.Dial(t.Context(), "dovecot-0", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	buf := make([]byte, 64)
	if _, err = c.Read(buf); err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() {
		_, rerr := c.Read(buf)
		read <- rerr
	}()
	time.Sleep(50 * time.Millisecond)
	shutdown(c)
	for what, ch := range map[string]chan error{"the waiting read": read, "the backend's read": ended} {
		select {
		case got := <-ch:
			if what == "the backend's read" && got != nil {
				t.Errorf("%s: %v", what, got)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s did not end", what)
		}
	}
	sc, ok := backend.Raw(c).(syscall.Conn)
	if !ok {
		t.Fatalf("the socket is a %T", backend.Raw(c))
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := rc.Control(func(uintptr) {}); err != nil {
		t.Errorf("the socket is closed: %v", err)
	}
}
