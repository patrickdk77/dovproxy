package backend

import (
	"bufio"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"dovproxy/internal/kex"
)

type testCA struct {
	cert *x509.Certificate
	key  *mldsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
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
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key}
}

func (ca *testCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

// issue makes a server certificate for the DNS name.
func (ca *testCA) issue(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serveBanner greets each connection with a banner, over TLS with cfg when cfg is set,
// and reads until the client goes.
func serveBanner(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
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
				if cfg != nil {
					c = tls.Server(c, cfg)
				}
				defer func() { _ = c.Close() }()
				if _, err := io.WriteString(c, "* OK ready\r\n"); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func readBanner(t *testing.T, c net.Conn) string {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	l, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimRight(l, "\r\n")
}

func tlsDialer(bt *TLS) *Dialer {
	d := *dialer
	d.TLS = HoldTLS(bt)
	return &d
}

// A backend whose certificate the CA issued for its ID gets TLS 1.3 with the ID as the
// server name and the SecP384r1MLKEM1024 key exchange, on a socket with the keepalive
// settings; a second connection resumes the session.
func TestDialTLSToTheBackendID(t *testing.T) {
	ca := newTestCA(t)
	addr := serveBanner(t, &tls.Config{Certificates: []tls.Certificate{ca.issue(t, "dovecot-1")}, MinVersion: tls.VersionTLS13})
	d := tlsDialer(NewTLS(ca.pool(), []string{"dovecot-0"}, 2*time.Second))
	for i, resume := range []bool{false, true} {
		c, err := d.Dial(t.Context(), "dovecot-1", addr)
		if err != nil {
			t.Fatal(err)
		}
		tc, ok := c.(*tlsConn)
		if !ok {
			t.Fatalf("dial %d gave a %T", i, c)
		}
		if b := readBanner(t, c); b != "* OK ready" {
			t.Fatalf("banner %q", b)
		}
		st := tc.Conn.(*tls.Conn).ConnectionState()
		if st.Version != tls.VersionTLS13 || st.ServerName != "dovecot-1" || st.DidResume != resume || st.CurveID != tls.SecP384r1MLKEM1024 {
			t.Errorf("dial %d: version %x, server name %q, resumed %v, key exchange %v", i, st.Version, st.ServerName, st.DidResume, st.CurveID)
		}
		if !Paced(c) {
			t.Errorf("dial %d: writes not paced below TLS", i)
		}
		raw, ok := Raw(c).(*net.TCPConn)
		if !ok {
			t.Fatalf("dial %d: the socket is a %T", i, Raw(c))
		}
		sc, err := raw.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var keep, ut int
		var gerr, uerr error
		if err := sc.Control(func(fd uintptr) {
			keep, gerr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
			ut, uerr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeout)
		}); err != nil || gerr != nil || uerr != nil {
			t.Fatal(err, gerr, uerr)
		}
		if keep != 1 || ut != 61000 {
			t.Errorf("dial %d: SO_KEEPALIVE %d, TCP_USER_TIMEOUT %d", i, keep, ut)
		}
		_ = c.Close()
	}
}

// The dial offers SecP384r1MLKEM1024 and MLKEM1024 with Go's default suites. A backend
// with the same groups, and one that takes only SecP384r1MLKEM1024 with Go's default
// suites, as dovproxy v0.3.2 did, get SecP384r1MLKEM1024 with no HelloRetryRequest. A
// CNSA 2.0 backend, with only MLKEM1024, only TLS_AES_256_GCM_SHA384 and an ML-DSA-87
// certificate, gets both. A backend that takes only TLS_AES_128_GCM_SHA256 gets it.
func TestDialTLSKeyExchange(t *testing.T) {
	ca := newTestCA(t)
	for _, c := range []struct {
		name   string
		curves []tls.CurveID
		suites []uint16
		curve  tls.CurveID
		suite  uint16
		retry  bool
	}{
		{"the same groups", kex.Groups(), nil, tls.SecP384r1MLKEM1024, 0, false},
		{"only SecP384r1MLKEM1024", []tls.CurveID{tls.SecP384r1MLKEM1024}, nil, tls.SecP384r1MLKEM1024, 0, false},
		{"CNSA 2.0", []tls.CurveID{tls.MLKEM1024}, []uint16{tls.TLS_AES_256_GCM_SHA384}, tls.MLKEM1024, tls.TLS_AES_256_GCM_SHA384, true},
		{"only TLS_AES_128_GCM_SHA256", nil, []uint16{tls.TLS_AES_128_GCM_SHA256}, tls.SecP384r1MLKEM1024, tls.TLS_AES_128_GCM_SHA256, false},
	} {
		addr := serveBanner(t, &tls.Config{Certificates: []tls.Certificate{ca.issue(t, "dovecot-1")}, MinVersion: tls.VersionTLS13,
			CurvePreferences: c.curves, CipherSuites: c.suites})
		conn, err := tlsDialer(NewTLS(ca.pool(), nil, 2*time.Second)).Dial(t.Context(), "dovecot-1", addr)
		if err != nil {
			t.Errorf("a backend with %s: %v", c.name, err)
			continue
		}
		st := conn.(*tlsConn).Conn.(*tls.Conn).ConnectionState()
		if st.CurveID != c.curve || c.suite != 0 && st.CipherSuite != c.suite || st.HelloRetryRequest != c.retry {
			t.Errorf("a backend with %s: key exchange %v, suite %s, HelloRetryRequest %v", c.name, st.CurveID, tls.CipherSuiteName(st.CipherSuite), st.HelloRetryRequest)
		}
		_ = conn.Close()
	}
}

// A certificate from another CA, one for another ID, a server that stops at TLS 1.2
// and a server that offers only X25519MLKEM768 or only X25519 each fail the dial with
// the TLS error.
func TestDialTLSRefuses(t *testing.T) {
	ca, other := newTestCA(t), newTestCA(t)
	bt := NewTLS(ca.pool(), nil, 2*time.Second)
	for _, tc := range []struct {
		name     string
		cert     tls.Certificate
		min, max uint16
		curves   []tls.CurveID
		want     func(error) bool
	}{
		{"another CA", other.issue(t, "dovecot-1"), tls.VersionTLS13, tls.VersionTLS13, nil,
			func(err error) bool { return errors.As(err, new(x509.UnknownAuthorityError)) }},
		{"another ID", ca.issue(t, "dovecot-2"), tls.VersionTLS13, tls.VersionTLS13, nil,
			func(err error) bool { return errors.As(err, new(x509.HostnameError)) }},
		{"TLS 1.2 only", ca.issue(t, "dovecot-1"), tls.VersionTLS12, tls.VersionTLS12, nil,
			func(err error) bool { return strings.Contains(err.Error(), "protocol version") }},
		{"X25519MLKEM768 only", ca.issue(t, "dovecot-1"), tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768},
			func(err error) bool { return strings.Contains(err.Error(), "handshake failure") }},
		{"X25519 only", ca.issue(t, "dovecot-1"), tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{tls.X25519},
			func(err error) bool { return strings.Contains(err.Error(), "handshake failure") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := serveBanner(t, &tls.Config{Certificates: []tls.Certificate{tc.cert}, MinVersion: tc.min, MaxVersion: tc.max, CurvePreferences: tc.curves})
			c, err := tlsDialer(bt).Dial(t.Context(), "dovecot-1", addr)
			if err == nil {
				_ = c.Close()
				t.Fatal("the dial worked")
			}
			var he *HandshakeError
			if !errors.As(err, &he) || he.ID != "dovecot-1" || !tc.want(err) || !strings.HasPrefix(err.Error(), "TLS handshake: ") {
				t.Fatalf("error %v", err)
			}
		})
	}
}

// A backend in plaintext, a host outside the backends and every backend without
// backend.tls get a plain connection.
func TestDialPlaintext(t *testing.T) {
	ca := newTestCA(t)
	addr := serveBanner(t, nil)
	for _, tc := range []struct {
		name, id string
		bt       *TLS
	}{
		{"listed in plaintext", "dovecot-0", NewTLS(ca.pool(), []string{"dovecot-0"}, 2*time.Second)},
		{"outside the backends", "", NewTLS(ca.pool(), nil, 2*time.Second)},
		{"no backend.tls", "dovecot-1", nil},
		{"no roots", "dovecot-1", NewTLS(nil, nil, 2*time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := tlsDialer(tc.bt).Dial(t.Context(), tc.id, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			if _, ok := c.(*net.TCPConn); !ok {
				t.Fatalf("dial gave a %T", c)
			}
			if b := readBanner(t, c); b != "* OK ready" {
				t.Fatalf("banner %q", b)
			}
		})
	}
}

// A handshake whose dial has no connect timeout and whose context has no deadline
// ends at the TLS timeout.
func TestDialTLSHandshakeHasADeadline(t *testing.T) {
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func() {
				_, _ = io.Copy(io.Discard, c)
				_ = c.Close()
			}()
		}
	}()
	d := tlsDialer(NewTLS(newTestCA(t).pool(), nil, 300*time.Millisecond))
	d.Connect = 0
	start := time.Now()
	c, err := d.Dial(context.Background(), "dovecot-1", ln.Addr().String())
	if err == nil {
		_ = c.Close()
		t.Fatal("the handshake worked")
	}
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Fatalf("after %s: %v", time.Since(start), err)
	}
}

// A write below TLS goes on while the peer takes some bytes within each pacing
// interval, fails when it takes nothing for one, and keeps to a deadline set from
// above.
func TestPacedWrites(t *testing.T) {
	t.Run("slow reader", func(t *testing.T) {
		a, b := net.Pipe()
		defer func() { _ = a.Close(); _ = b.Close() }()
		p := &pacedConn{Conn: a, d: 400 * time.Millisecond}
		go func() {
			one := make([]byte, 1)
			for range 8 {
				time.Sleep(100 * time.Millisecond)
				if _, err := b.Read(one); err != nil {
					return
				}
			}
		}()
		if n, err := p.Write([]byte("12345678")); n != 8 || err != nil {
			t.Fatalf("wrote %d: %v", n, err)
		}
	})
	t.Run("stalled reader", func(t *testing.T) {
		a, b := net.Pipe()
		defer func() { _ = a.Close(); _ = b.Close() }()
		p := &pacedConn{Conn: a, d: 200 * time.Millisecond}
		if n, err := p.Write([]byte("x")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("wrote %d: %v", n, err)
		}
	})
	t.Run("deadline from above", func(t *testing.T) {
		a, b := net.Pipe()
		defer func() { _ = a.Close(); _ = b.Close() }()
		p := &pacedConn{Conn: a, d: time.Hour}
		if err := p.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if _, err := p.Write([]byte("x")); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > 5*time.Second {
			t.Fatalf("after %s: %v", time.Since(start), err)
		}
	})
}

// stalledTLS serves TLS with cert on 127.0.0.1 and reads nothing after the handshake.
func stalledTLS(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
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
				defer func() { _ = c.Close() }()
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
				if tc.HandshakeContext(t.Context()) == nil {
					<-t.Context().Done()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// Close of a TLS connection to a backend that stopped reading, whose send queue is
// full after a write that timed out, returns at once.
func TestCloseDoesNotWaitOnAStalledBackend(t *testing.T) {
	ca := newTestCA(t)
	addr := stalledTLS(t, ca.issue(t, "dovecot-1"))
	c, err := tlsDialer(NewTLS(ca.pool(), nil, 2*time.Second)).Dial(t.Context(), "dovecot-1", addr)
	if err != nil {
		t.Fatal(err)
	}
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
	start := time.Now()
	_ = c.Close()
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("Close took %s", d)
	}
}
