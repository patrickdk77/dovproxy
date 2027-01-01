package doveadm

import (
	"bufio"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/route"
)

// tlsPair makes a CA and a server certificate it issues for name, with ML-DSA-87.
func tlsPair(t *testing.T, name string) (*x509.CertPool, tls.Certificate) {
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
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// startTLSBackend serves f's TCP protocol and HTTP API over TLS with cert and returns
// the two ports.
func startTLSBackend(t *testing.T, f *fakeBackend, cert tls.Certificate) (tcpPort, httpPort int) {
	t.Helper()
	f.t = t
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	tl := tls.NewListener(listenOn(t, f.addr, 0), cfg)
	hl := tls.NewListener(listenOn(t, f.addr, 0), cfg)
	go f.serveTCP(tl)
	srv := &http.Server{Handler: http.HandlerFunc(f.serveHTTP), ReadHeaderTimeout: time.Minute}
	go func() { _ = srv.Serve(hl) }()
	t.Cleanup(func() { _ = srv.Close() })
	return tl.Addr().(*net.TCPAddr).Port, hl.Addr().(*net.TCPAddr).Port
}

// The TCP protocol and the HTTP API reach a TLS backend over TLS, named by its ID, and
// fail on a backend whose certificate names another ID.
func TestDoveadmOverTLS(t *testing.T) {
	pool, cert := tlsPair(t, "dovecot-1")
	f := &fakeBackend{addr: "127.0.0.31", password: "pw", tcp: func(line string) []string {
		switch line {
		case "\t\tkick\t--\talice@example.com":
			return []string{"\n+\n", "1\t"}
		case "\t\twho\t--\tal*ce@example.com":
			return []string{"\n+\n"}
		}
		return []string{"\n-\n"}
	}}
	tcpPort, httpPort := startTLSBackend(t, f, cert)
	cfg := &Config{
		Secrets:  func(netip.Addr, netip.Addr) Secrets { return Secrets{Password: f.password} },
		TCPPort:  tcpPort,
		HTTPPort: httpPort,
		Connect:  2 * time.Second,
		TLS:      backend.HoldTLS(backend.NewTLS(pool, nil, 2*time.Second)),
	}
	b := route.Backend{ID: "dovecot-1", Address: f.addr}
	n, err := NewClient(cfg).Kick(t.Context(), b, "alice@example.com")
	if err != nil || n != 1 {
		t.Fatalf("kick over TLS: %d %v", n, err)
	}
	status, body, err := backendHTTP(t.Context(), cfg, b, http.MethodGet, nil)
	if err != nil || status != http.StatusOK || string(body) != `[{"command":"fake","parameters":[]}]` {
		t.Fatalf("HTTP over TLS: %d %q %v", status, body, err)
	}

	wrong := route.Backend{ID: "dovecot-2", Address: f.addr}
	var he *backend.HandshakeError
	if _, err := NewClient(cfg).Kick(t.Context(), wrong, "alice@example.com"); !errors.As(err, &he) || !errors.As(err, new(x509.HostnameError)) {
		t.Fatalf("kick on a certificate for another ID: %v", err)
	}
	if _, _, err := backendHTTP(t.Context(), cfg, wrong, http.MethodGet, nil); !errors.As(err, &he) || !errors.As(err, new(x509.HostnameError)) {
		t.Fatalf("HTTP on a certificate for another ID: %v", err)
	}
	if got := f.got(); !slices.Equal(got, []string{"\t\twho\t--\tal*ce@example.com", "\t\tkick\t--\talice@example.com"}) {
		t.Fatalf("the backend got %q", got)
	}
}

// On a TLS connection the send queue and the reset reach the socket under TLS: an
// empty queue reads as empty, and the reset sends the backend a reset.
func TestResetAndUnsentUnderTLS(t *testing.T) {
	pool, cert := tlsPair(t, "dovecot-1")
	ln := tls.NewListener(listenOn(t, "127.0.0.1", 0), &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	ended := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ended <- err
			return
		}
		defer func() { _ = c.Close() }()
		if _, err = io.WriteString(c, "+\n"); err != nil {
			ended <- err
			return
		}
		_, err = io.Copy(io.Discard, c)
		ended <- err
	}()
	c, err := backend.NewTLS(pool, nil, 2*time.Second).Dial(t.Context(), &net.Dialer{Timeout: 2 * time.Second}, "dovecot-1", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	b := &backendConn{id: "dovecot-1", c: c, r: bufio.NewReader(c)}
	if l, err := b.r.ReadString('\n'); err != nil || l != "+\n" {
		t.Fatalf("read %q %v", l, err)
	}
	empty := false
	for end := time.Now().Add(2 * time.Second); !empty && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		empty = !b.unsent()
	}
	if !empty {
		t.Error("the send queue never read as empty")
	}
	b.reset()
	select {
	case err := <-ended:
		if !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("the backend read %v, want a reset", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the backend's read did not end")
	}
}

// A client that ends its side during a command's input has that passed on at once to
// a TLS backend that stopped reading, whose send queue is full.
func TestHalfCloseDoesNotWaitOnAStalledBackend(t *testing.T) {
	pool, cert := tlsPair(t, "dovecot-1")
	ln := tls.NewListener(listenOn(t, "127.0.0.1", 0), &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		if c.(*tls.Conn).HandshakeContext(t.Context()) == nil {
			<-t.Context().Done()
		}
	}()
	c, err := backend.NewTLS(pool, nil, 2*time.Second).Dial(t.Context(), &net.Dialer{Timeout: 2 * time.Second}, "dovecot-1", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	buf := make([]byte, 64<<10)
	for {
		if err := c.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(buf); err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
			break
		}
	}
	client, gone := net.Pipe()
	defer func() { _ = client.Close() }()
	_ = gone.Close()
	s := &tcpSession{c: client, r: bufio.NewReader(client)}
	stop := s.forwardDot(&backendConn{id: "dovecot-1", c: c, r: bufio.NewReader(c)}, time.Now().Add(time.Minute))
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	st := stop()
	if !st.gone {
		t.Fatalf("stopped at %+v before the client's end", st)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("the half-close took %s", d)
	}
}

// A client that goes away during a save's input to a TLS backend has its end passed on:
// the backend reads the end of the input, a FIN under TLS, at once.
func TestClientGoneDuringSaveEndsTheTLSBackendsInput(t *testing.T) {
	started, ended := make(chan struct{}, 1), make(chan error, 1)
	f := &fakeBackend{addr: "127.0.0.32", password: "pw", raw: func(line string, c net.Conn) bool {
		if line != "x\tproxy-ttl=5\tinput@example.com\tsave" {
			return false
		}
		started <- struct{}{}
		if err := c.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
			ended <- err
			return true
		}
		_, err := io.Copy(io.Discard, c)
		ended <- err
		return true
	}}
	tp := newTestProxy(t, inputUsers(), f)
	pool, cert := tlsPair(t, "mail1")
	tcpPort, _ := startTLSBackend(t, f, cert)
	cfg := *tp.cfg
	cfg.TCPPort = tcpPort
	cfg.TLS = backend.HoldTLS(backend.NewTLS(pool, nil, 2*time.Second))
	tp.p.SetConfig(&cfg)
	c := tp.dial(t)
	c.login(4)
	c.send("x\tproxy-ttl=5\tinput@example.com\tsave\nSubject: x\r\n")
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the save never reached the backend")
	}
	if err := c.c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ended:
		if err != nil {
			t.Fatalf("the backend's read of the input ended with %v, want the end of the input", err)
		}
	case <-time.After(time.Second):
		t.Fatal("the backend saw no end of the input within 1s of the client going away")
	}
}
