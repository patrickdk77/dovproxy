package server

import (
	"bufio"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/frontend"
)

type backendCA struct {
	cert *x509.Certificate
	key  *mldsa.PrivateKey
}

func newBackendCA(t *testing.T) *backendCA {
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
	return &backendCA{cert: cert, key: key}
}

func (ca *backendCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

// file writes the CA certificate as PEM and returns its path.
func (ca *backendCA) file(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "backend-ca.crt")
	mustWriteFile(t, p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}), 0o600)
	return p
}

func (ca *backendCA) issue(t *testing.T, name string) tls.Certificate {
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

// greeter writes greet on each connection, over TLS with cert when cert is set, and
// reads until the probe goes.
func greeter(cert *tls.Certificate, greet string) func(net.Conn) {
	return func(c net.Conn) {
		if cert != nil {
			c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS13})
		}
		if _, err := io.WriteString(c, greet); err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, c)
	}
}

// The banner probe of a TLS backend reads each greeting over TLS. A certificate from
// another CA and a listener that answers in plaintext fail it, and a backend in
// plaintext is probed in plaintext.
func TestBannerProbeOverTLS(t *testing.T) {
	ca, other := newBackendCA(t), newBackendCA(t)
	cert, otherCert := ca.issue(t, "dovecot-1"), other.issue(t, "dovecot-1")
	bt := backend.HoldTLS(backend.NewTLS(ca.pool(), []string{"dovecot-0"}, 2*time.Second))
	sieve := "\"IMPLEMENTATION\" \"Dovecot Pigeonhole\"\r\n\"SIEVE\" \"fileinto\"\r\nOK \"Dovecot ready.\"\r\n"
	for _, tc := range []struct {
		name, id, proto string
		serve           func(net.Conn)
		ok              bool
	}{
		{"imap", "dovecot-1", "imap", greeter(&cert, "* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n"), true},
		{"pop3", "dovecot-1", "pop3", greeter(&cert, "+OK Dovecot ready.\r\n"), true},
		{"sieve", "dovecot-1", "sieve", greeter(&cert, sieve), true},
		{"another CA", "dovecot-1", "imap", greeter(&otherCert, "* OK Dovecot ready.\r\n"), false},
		{"plaintext listener", "dovecot-1", "imap", greeter(nil, "* OK Dovecot ready.\r\n"), false},
		{"backend in plaintext", "dovecot-0", "imap", greeter(nil, "* OK Dovecot ready.\r\n"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port, _ := fakeBackendPort(t, tc.serve)
			if got := bannerProbe(bt, tc.id, "127.0.0.1", map[string]int{tc.proto: port}, 2*time.Second); got != tc.ok {
				t.Fatalf("reachable %v, want %v", got, tc.ok)
			}
		})
	}
}

// setBackendTLS writes block as backend.tls, or drops backend.tls for "", and reloads.
func (e *testEnv) setBackendTLS(t *testing.T, block string) error {
	data, err := os.ReadFile(e.s.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	head, rest, _ := strings.Cut(string(data), "  master:\n")
	if i := strings.Index(head, "  tls:\n"); i >= 0 {
		head = head[:i]
	}
	mustWriteFile(t, e.s.ConfigPath, []byte(head+block+"  master:\n"+rest), 0o600)
	return e.s.Reload("test")
}

// A reload applies a changed backend.tls to the probes.
func TestBackendTLSReload(t *testing.T) {
	ca, other := newBackendCA(t), newBackendCA(t)
	cert := ca.issue(t, "b1")
	login, _ := fakeBackendPort(t, greeter(&cert, "* OK Dovecot ready.\r\n"))
	e := probeEnv(t, login)
	if ok, _ := e.probe(); ok || e.s.btls.Load() != nil {
		t.Fatal("reachable in plaintext, or a backend.tls without the block")
	}
	for _, tc := range []struct {
		name, block string
		ok          bool
	}{
		{"the backend's CA", "  tls:\n    ca_file: " + ca.file(t) + "\n", true},
		{"another CA", "  tls:\n    ca_file: " + other.file(t) + "\n", false},
		{"b1 in plaintext", "  tls:\n    ca_file: " + ca.file(t) + "\n    plaintext: [b1]\n", false},
		{"the backend's CA again", "  tls:\n    ca_file: " + ca.file(t) + "\n", true},
		{"no backend.tls", "", false},
	} {
		if err := e.setBackendTLS(t, tc.block); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if ok, _ := e.probe(); ok != tc.ok {
			t.Errorf("%s: reachable %v, want %v", tc.name, ok, tc.ok)
		}
	}
}

// addUserdb points dovecot.auth.userdb_socket at a userdb that knows alice. The next
// reload applies it.
func (e *testEnv) addUserdb(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile(e.s.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, e.s.ConfigPath, []byte(strings.Replace(string(data), "dovecot:\n", "dovecot:\n  auth:\n    userdb_socket: "+aliceUserdb(t)+"\n", 1)), 0o600)
}

// tlsHandshake starts TLS with cert as the server on c, and gives the handshake 3 s.
func tlsHandshake(t *testing.T, c net.Conn, cert tls.Certificate) (*tls.Conn, bool) {
	tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if c.SetDeadline(time.Now().Add(3*time.Second)) != nil || tc.HandshakeContext(t.Context()) != nil {
		return nil, false
	}
	return tc, c.SetDeadline(time.Now().Add(20*time.Second)) == nil
}

// lmtpOverTLS serves LMTP over TLS with cert, and sends got a value for each message
// it saves.
func lmtpOverTLS(t *testing.T, cert tls.Certificate, got chan<- struct{}) int {
	t.Helper()
	port, _ := fakeBackendPort(t, func(c net.Conn) {
		tc, ok := tlsHandshake(t, c, cert)
		if !ok {
			return
		}
		r := bufio.NewReader(tc)
		if _, err := io.WriteString(tc, "220 b1 Dovecot ready.\r\n"); err != nil {
			return
		}
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			reply := "250 2.0.0 OK\r\n"
			cmd, _, _ := strings.Cut(strings.TrimRight(strings.ToUpper(l), "\r\n"), " ")
			switch cmd {
			case "LHLO":
				reply = "250-b1\r\n250 PIPELINING\r\n"
			case "DATA":
				if _, err = io.WriteString(tc, "354 OK\r\n"); err != nil {
					return
				}
				for l != ".\r\n" {
					if l, err = r.ReadString('\n'); err != nil {
						return
					}
				}
				select {
				case got <- struct{}{}:
				default:
				}
				reply = "250 2.0.0 <alice@example.com> Saved\r\n"
			case "QUIT":
				_, _ = io.WriteString(tc, "221 2.0.0 Bye\r\n")
				return
			}
			if _, err = io.WriteString(tc, reply); err != nil {
				return
			}
		}
	})
	return port
}

// An LMTP client connection accepted before a reload that turns on TLS for its backend
// dials that backend over TLS for its next transaction.
func TestLMTPSessionUsesReloadedBackendTLS(t *testing.T) {
	ca := newBackendCA(t)
	got := make(chan struct{}, 1)
	port := lmtpOverTLS(t, ca.issue(t, "b1"), got)
	e := newTestServer(t)
	e.addUserdb(t)
	if err := e.setBackends(t, "b1", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	fc, err := BuildFrontendConfig(sampleSnapshot(t))
	if err != nil {
		t.Fatal(err)
	}
	fc.BackendPorts["lmtp"] = port
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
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
			go frontend.Serve(e.s.ctx, e.s.deps.Load(), fc, frontend.Listener{Proto: "lmtp", Name: "lmtp"}, c)
		}
	}()
	cl, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cl.Close() }()
	noError(t, cl.SetDeadline(time.Now().Add(30*time.Second)))
	br := bufio.NewReader(cl)
	reply := func() string {
		var sb strings.Builder
		for {
			l, rerr := br.ReadString('\n')
			sb.WriteString(l)
			if rerr != nil {
				return sb.String() + "<" + rerr.Error() + ">"
			}
			if len(l) < 4 || l[3] != '-' {
				return sb.String()
			}
		}
	}
	if g := reply(); !strings.HasPrefix(g, "220 ") {
		t.Fatalf("greeting %q", g)
	}
	mustWriteString(t, cl, "LHLO postfix.example\r\n")
	if g := reply(); !strings.HasPrefix(g, "250") {
		t.Fatalf("LHLO: %q", g)
	}
	if err := e.setBackendTLS(t, "  tls:\n    ca_file: "+ca.file(t)+"\n"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"MAIL FROM:<>", "RCPT TO:<alice@example.com>", "DATA"} {
		mustWriteString(t, cl, c+"\r\n")
		if g := reply(); !strings.HasPrefix(g, "250") && !strings.HasPrefix(g, "354") {
			t.Fatalf("%s after the reload: %q", c, g)
		}
	}
	mustWriteString(t, cl, "Subject: tls\r\n\r\nbody\r\n.\r\n")
	if g := reply(); !strings.HasPrefix(g, "250 ") {
		t.Fatalf("the message after the reload: %q", g)
	}
	select {
	case <-got:
	default:
		t.Fatal("the backend saved no message over TLS")
	}
}

// doveadmOverTLS serves the doveadm TCP protocol over TLS with cert on ln, answers every
// command with success, and sends got each command line.
func doveadmOverTLS(t *testing.T, ln net.Listener, cert tls.Certificate, got chan<- string) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				tc, ok := tlsHandshake(t, c, cert)
				if !ok {
					return
				}
				r := bufio.NewReader(tc)
				if l, rerr := r.ReadString('\n'); rerr != nil || !strings.HasPrefix(l, "VERSION\tdoveadm-server\t1\t") {
					return
				}
				if _, werr := io.WriteString(tc, "VERSION\tdoveadm-client\t1\t0\n-\n"); werr != nil {
					return
				}
				if _, rerr := r.ReadString('\n'); rerr != nil {
					return
				}
				if _, werr := io.WriteString(tc, "+\n"); werr != nil {
					return
				}
				for {
					l, rerr := r.ReadString('\n')
					if rerr != nil {
						return
					}
					select {
					case got <- strings.TrimSuffix(l, "\n"):
					default:
					}
					if _, werr := io.WriteString(tc, "\n+\n"); werr != nil {
						return
					}
				}
			}()
		}
	}()
}

// A doveadm client connection accepted before a reload that turns on TLS for a backend
// dials that backend over TLS for its next command.
func TestDoveadmSessionUsesReloadedBackendTLS(t *testing.T) {
	ca := newBackendCA(t)
	bl, imap := listenTwinPort(t), listenTwinPort(t)
	t.Cleanup(func() { _ = bl.Close(); _ = imap.Close() })
	got := make(chan string, 1)
	doveadmOverTLS(t, bl, ca.issue(t, "b1"), got)
	port := strconv.Itoa(bl.Addr().(*net.TCPAddr).Port)
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(imap.Addr().(*net.TCPAddr).Port))
	t.Setenv(fakeEnv+"_DOVEADM", port)
	t.Setenv(fakeEnv+"_DOVEADMPASS", "pw")
	e := newTestServer(t)
	t.Cleanup(func() {
		e.s.mu.Lock()
		for _, b := range e.s.bound {
			_ = b.ln.Close()
		}
		e.s.mu.Unlock()
	})
	e.addUserdb(t)
	mustAppend(t, e.s.ConfigPath, "doveadm:\n  proxy: true\n")
	if err := e.setBackends(t, "b1", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(t.Context(), "tcp", "127.0.0.3:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	noError(t, c.SetDeadline(time.Now().Add(30*time.Second)))
	r := bufio.NewReader(c)
	line := func(want, what string) {
		t.Helper()
		if l, rerr := r.ReadString('\n'); l != want {
			t.Fatalf("%s: %q %v, want %q", what, l, rerr, want)
		}
	}
	mustWriteString(t, c, "VERSION\tdoveadm-server\t1\t0\n")
	line("-\n", "handshake")
	mustWriteString(t, c, "PLAIN\t"+base64.StdEncoding.EncodeToString([]byte("\x00doveadm\x00pw"))+"\n")
	line("+\n", "authentication")
	if err := e.setBackendTLS(t, "  tls:\n    ca_file: "+ca.file(t)+"\n"); err != nil {
		t.Fatal(err)
	}
	mustWriteString(t, c, "\t\twho\n")
	line("\n", "who after the reload")
	line("+\n", "who after the reload")
	select {
	case l := <-got:
		if l != "\t\twho" {
			t.Fatalf("the backend got %q", l)
		}
	default:
		t.Fatal("the backend got no command over TLS")
	}
}

// imapOverTLS serves IMAP over TLS with cert on ln, answers every command with OK, and
// sends got a value for each command.
func imapOverTLS(t *testing.T, ln net.Listener, cert tls.Certificate, got chan<- struct{}) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				tc, ok := tlsHandshake(t, c, cert)
				if !ok {
					return
				}
				if _, werr := io.WriteString(tc, "* OK [CAPABILITY IMAP4rev1 SASL-IR ID] ready\r\n"); werr != nil {
					return
				}
				r := bufio.NewReader(tc)
				for {
					l, rerr := r.ReadString('\n')
					if rerr != nil {
						return
					}
					select {
					case got <- struct{}{}:
					default:
					}
					tag, _, _ := strings.Cut(l, " ")
					if _, werr := io.WriteString(tc, tag+" OK done\r\n"); werr != nil {
						return
					}
				}
			}()
		}
	}()
}

// An IMAP client connection accepted before a reload that turns on TLS for its backend
// dials that backend over TLS at its login.
func TestIMAPSessionUsesReloadedBackendTLS(t *testing.T) {
	ca := newBackendCA(t)
	bl := listenTwinPort(t)
	t.Cleanup(func() { _ = bl.Close() })
	got := make(chan struct{}, 1)
	imapOverTLS(t, bl, ca.issue(t, "b1"), got)
	port := strconv.Itoa(bl.Addr().(*net.TCPAddr).Port)
	authPath, _ := startFakes(t)
	t.Setenv(fakeEnv+"_PORT", port)
	e := newTestServer(t)
	t.Cleanup(func() {
		e.s.mu.Lock()
		for _, b := range e.s.bound {
			_ = b.ln.Close()
		}
		e.s.mu.Unlock()
	})
	data, err := os.ReadFile(e.s.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	udb := aliceUserdb(t)
	mustWriteFile(t, e.s.ConfigPath, []byte(strings.Replace(string(data), "dovecot:\n",
		"dovecot:\n  auth:\n    client_socket: "+authPath+"\n    userdb_socket: "+udb+"\n    master_socket: "+udb+"\n", 1)), 0o600)
	e.s.mu.Lock()
	master := e.s.cfg.Backend.Master.PasswordFile
	e.s.mu.Unlock()
	mustWriteFile(t, master, []byte("secret\n"), 0o600)
	if err = e.setBackends(t, "b1", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(t.Context(), "tcp", "127.0.0.3:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	noError(t, c.SetDeadline(time.Now().Add(30*time.Second)))
	r := bufio.NewReader(c)
	if l, rerr := r.ReadString('\n'); !strings.HasPrefix(l, "* OK ") {
		t.Fatalf("greeting: %q %v", l, rerr)
	}
	if err = e.setBackendTLS(t, "  tls:\n    ca_file: "+ca.file(t)+"\n"); err != nil {
		t.Fatal(err)
	}
	mustWriteString(t, c, "a LOGIN alice@example.com x\r\n")
	if l, rerr := r.ReadString('\n'); l != "a OK [CAPABILITY IMAP4rev1 SASL-IR ID] done\r\n" {
		t.Fatalf("login after the reload: %q %v", l, rerr)
	}
	select {
	case <-got:
	default:
		t.Fatal("the backend got no command over TLS")
	}
}

// An admin reload that waits while another full reload runs does not skip its own when
// backend.tls.ca_file changed after that reload read it, and the new CA is trusted
// after it.
func TestAdminReloadAfterABackendCAChange(t *testing.T) {
	e := newTestServer(t)
	ca, next := newBackendCA(t), newBackendCA(t)
	caFile := ca.file(t)
	if err := e.setBackendTLS(t, "  tls:\n    ca_file: "+caFile+"\n"); err != nil {
		t.Fatal(err)
	}
	hold := filepath.Join(t.TempDir(), "hold")
	mustAppend(t, e.conf, "# changed\n")
	t.Setenv(fakeEnv+"_HOLD", hold)
	before, skips := e.log.count("configuration loaded"), e.log.count("skipped a reload")
	watched := make(chan error, 1)
	go func() { watched <- e.s.cycle(false, "a watched file changed") }()
	eventually(t, "the watcher's reload to reach the held run", func() bool {
		_, err := os.Stat(hold + ".started")
		return err == nil
	})
	mustWriteFile(t, caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: next.cert.Raw}), 0o600)
	res := make(chan error, 1)
	go func() { res <- e.s.adminReload("admin API") }()
	eventually(t, "the admin reload to wait", waitingAdminReload)
	mustWriteFile(t, hold, nil, 0o600)
	if err, werr := <-res, <-watched; err != nil || werr != nil {
		t.Fatalf("admin reload: %v; watcher's reload: %v", err, werr)
	}
	if n, s := e.log.count("configuration loaded")-before, e.log.count("skipped a reload")-skips; n != 2 || s != 0 {
		t.Fatalf("%d full reloads and %d skips, want 2 and 0", n, s)
	}
	if !e.s.btls.Load().Config("b1").RootCAs.Equal(next.pool()) {
		t.Error("the running backend.tls does not trust the new CA")
	}
}
