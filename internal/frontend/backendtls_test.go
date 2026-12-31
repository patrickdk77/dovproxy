package frontend

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/cache"
	"dovproxy/internal/metrics"
)

// backendTLSFront serves TLS on 127.0.0.1 with a certificate for b1 from a new CA, and
// passes each connection on to the plaintext backend at port. It returns its port and
// the CA.
func backendTLSFront(t *testing.T, port int) (int, *x509.CertPool) {
	t.Helper()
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
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "b1"}, DNSNames: []string{"b1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				tc := tls.Server(c, cfg)
				defer func() { _ = tc.Close() }()
				if tc.HandshakeContext(t.Context()) != nil {
					return
				}
				b, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
				if err != nil {
					return
				}
				defer func() { _ = b.Close() }()
				go func() {
					_, _ = io.Copy(b, tc)
					_ = b.Close()
				}()
				_, _ = io.Copy(tc, b)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, pool
}

// overBackendTLS puts the IMAP backend behind backendTLSFront and gives the dialer a
// backend.tls with its CA.
func overBackendTLS(t *testing.T) func(*Deps, *Config) {
	return func(d *Deps, c *Config) {
		port, pool := backendTLSFront(t, c.BackendPorts["imap"])
		c.BackendPorts["imap"] = port
		dd := *d.Dialer
		dd.TLS = backend.HoldTLS(backend.NewTLS(pool, nil, 2*time.Second))
		d.Dialer = &dd
	}
}

// A session's connection to a TLS backend carries the metrics wrapper, and its writes
// are paced below TLS through that wrapper, so the splice paces nothing above TLS.
func TestSessionBackendPacedBelowTLS(t *testing.T) {
	h := newHarness(t, "imap", labUsers, overBackendTLS(t), func(d *Deps, _ *Config) { d.Metrics = metrics.New() })
	c := h.dial()
	c.line()
	c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); !strings.HasPrefix(l, "a OK ") {
		t.Fatalf("login over TLS: %q", l)
	}
	s := <-h.sessions
	var bc net.Conn
	waitUntil(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		bc = s.backend
		return bc != nil
	})
	if typ := fmt.Sprintf("%T", bc); typ != "*metrics.countedConn" {
		t.Fatalf("the backend connection is a %s, not the metrics wrapper", typ)
	}
	if d := backendProgress(bc, time.Minute); d != 0 {
		t.Fatalf("the splice paces above TLS with %s: no pacing found below TLS through the wrapper", d)
	}
}

// A parked connection to a TLS backend parks, is checked out by the next login, parks
// again, passes its probes and is killed at once.
func TestParkedConnectionOverTLS(t *testing.T) {
	e := newCacheEnvOpts(t, time.Minute, poolCfg, nil, overBackendTLS(t))
	e.parkOne(t)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	if got := c.cmd("2 ENABLE QRESYNC", "2"); got[0] != "* ENABLED QRESYNC" {
		t.Fatalf("ENABLE on the parked connection: %q", got)
	}
	if got := c.cmd("3 NOOP", "3"); got[0] != "3 OK NOOP completed." {
		t.Fatalf("NOOP: %q", got)
	}
	if e.be.nconns() != 1 || e.be.has(1, "DONE") != 1 || e.be.has(1, "3 NOOP") != 1 {
		t.Fatalf("checkout: %d connections, %q", e.be.nconns(), e.be.all())
	}
	probing := poolCfg
	probing.ProbeInterval = 50 * time.Millisecond
	e.pool.SetConfig(probing)
	c.cmd("4 LOGOUT", "4")
	waitUntil(t, func() bool { return e.pool.Len() == 1 })
	waitUntil(t, func() bool { return e.be.has(1, "DONE") >= 3 && e.be.has(1, " IDLE") >= 4 })
	if e.pool.Len() != 1 || e.be.nconns() != 1 {
		t.Fatalf("after the probes: %d parked, %d connections", e.pool.Len(), e.be.nconns())
	}
	if k := e.stats.Snapshot().Kills; len(k) != 0 {
		t.Fatalf("kills %v", k)
	}
	start := time.Now()
	if n := e.pool.FlushAll(cache.KillConfig); n != 1 {
		t.Fatalf("flushed %d", n)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the kill took %s", d)
	}
	waitUntil(t, e.be.allEnded)
	if e.pool.Len() != 0 || e.stats.Snapshot().Kills[cache.KillConfig] != 1 {
		t.Fatalf("after the kill: %d parked, kills %v", e.pool.Len(), e.stats.Snapshot().Kills)
	}
}
