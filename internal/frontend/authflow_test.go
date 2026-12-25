package frontend

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/tlsconf"
)

// handshakeAuth is an auth server that finishes the handshake and then reads lines.
// stop closes its listener and every connection.
type handshakeAuth struct {
	path  string
	mu    sync.Mutex
	ln    net.Listener
	conns []net.Conn
}

func startHandshakeAuth(t *testing.T) *handshakeAuth {
	a := &handshakeAuth{path: filepath.Join(t.TempDir(), "auth-client")}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", a.path)
	if err != nil {
		t.Fatal(err)
	}
	a.ln = ln
	t.Cleanup(a.stop)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			a.mu.Lock()
			a.conns = append(a.conns, c)
			a.mu.Unlock()
			go func() {
				if _, err := c.Write([]byte("VERSION\t1\t3\nMECH\tPLAIN\tplaintext\nSPID\t1\nCUID\t1\nCOOKIE\t00\nDONE\n")); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return a
}

func (a *handshakeAuth) stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.ln.Close()
	for _, c := range a.conns {
		_ = c.Close()
	}
	a.conns = nil
}

// A wait for an auth client keeps the pre-login deadline on the socket.
func TestPreLoginDeadlineKeptAfterAuthWait(t *testing.T) {
	srv := startHandshakeAuth(t)
	var cur atomic.Pointer[authclient.Client]
	cur.Store(&authclient.Client{Path: srv.path, Timeout: 5 * time.Second})
	h := newHarness(t, "imap", labUsers, func(d *Deps, cfg *Config) {
		d.Auth, d.CurrentAuth = cur.Load(), cur.Load
		cfg.PreLoginTimeout = 2 * time.Second
	})
	c := h.dial()
	c.line()
	// A client that has never dialed: the next command waits for its dial.
	cur.Store(&authclient.Client{Path: srv.path, Timeout: 5 * time.Second})
	c.send("a LOGIN alice")
	if err := c.c.SetReadDeadline(time.Now().Add(6 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if l := c.until("* BYE"); l[len(l)-1] != "* BYE Disconnected for inactivity." {
		t.Errorf("half a command after an auth wait: %q", l)
	}
}

// A session waiting on an auth client that a reload closes goes on with the
// current client.
func TestAuthReplacedWhileWaiting(t *testing.T) {
	srvA := startHandshakeAuth(t)
	var cur atomic.Pointer[authclient.Client]
	a := &authclient.Client{Path: srvA.path, Timeout: 5 * time.Second}
	cur.Store(a)
	h := newHarness(t, "imap", labUsers, func(d *Deps, _ *Config) { d.Auth, d.CurrentAuth = a, cur.Load })
	c := h.dial()
	c.line()
	srvA.stop()
	for i := 0; i < 250 && a.Connected(); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	c.send("a CAPABILITY\r\n")
	if l := c.line(); l != strings.TrimSuffix(authWaitingMsg, "\r\n") {
		t.Fatalf("with auth gone: %q", l)
	}
	srvB := startHandshakeAuth(t)
	cur.Store(&authclient.Client{Path: srvB.path, Timeout: 5 * time.Second})
	a.Close()
	if err := c.c.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if l := c.line(); !strings.HasPrefix(l, "* CAPABILITY ") {
		t.Errorf("after the reload replaced the auth client: %q", l)
	}
}

// A session asks auth for the mechanism list once; after a failed ask
// only a login asks again.
func TestMechListRetryRule(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth-client")
	s := &Session{d: &Deps{Auth: &authclient.Client{Path: path, Timeout: time.Second}}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	if _, err := s.authMechs(ctx, false); err == nil {
		t.Fatal("asked with auth down")
	}
	srv := &handshakeAuth{path: path}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv.ln = ln
	t.Cleanup(srv.stop)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srv.mu.Lock()
			srv.conns = append(srv.conns, c)
			srv.mu.Unlock()
			if _, err := c.Write([]byte("VERSION\t1\t3\nMECH\tPLAIN\tplaintext\nSPID\t1\nCUID\t1\nCOOKIE\t00\nDONE\n")); err != nil {
				_ = c.Close()
			}
		}
	}()
	if _, err := s.authMechs(ctx, false); err == nil {
		t.Error("a second ask that is no login asked auth again")
	}
	if m, err := s.authMechs(ctx, true); err != nil || len(m) != 1 {
		t.Fatalf("a login after a failed ask: %v %v", m, err)
	}
	srv.stop()
	if m, err := s.authMechs(ctx, true); err != nil || len(m) != 1 {
		t.Errorf("the list was asked again after it came: %v %v", m, err)
	}
}

// tlsFiles writes a self-signed certificate and its key for name into dir as
// <name>.crt and <name>.key.
func tlsFiles(t *testing.T, dir, name string) []byte {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		IPAddresses: []net.IP{net.ParseIP(testNoSNI)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	testTrust(t, der)
	kder, _ := x509.MarshalECPrivateKey(key)
	if err := os.WriteFile(filepath.Join(dir, name+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
	return der
}

// clientCertTLS makes every context ask for a client certificate checked against
// caFile, with hash as the fingerprint hash.
func clientCertTLS(t *testing.T, caFile, hash string) func(*Deps, *Config) {
	dir := t.TempDir()
	tlsFiles(t, dir, "lab.test")
	return func(_ *Deps, cfg *Config) {
		c := tlsconf.NewCache()
		for _, st := range cfg.Snap.AllSettings() {
			st.CertFile, st.KeyFile, st.DHFile = filepath.Join(dir, "lab.test.crt"), filepath.Join(dir, "lab.test.key"), ""
			st.AltCertFile, st.AltKeyFile, st.CAFile, st.RequestClientCert, st.FingerprintHash = "", "", caFile, "yes", hash
			st.LoginTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}
			b, err := c.Build(st)
			if err != nil || b.Err != nil {
				t.Fatal(err, b.Err)
			}
			cfg.TLS[st] = b
		}
	}
}

func idSend(v string) func(*Deps, *Config) {
	return func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.IMAPIDSend = [][2]string{{"name", v}}
		}
	}
}

func tlsSession(t *testing.T, h *harness, crt *tls.Certificate) *client {
	c := h.dial()
	cfg := &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI}
	if crt != nil {
		// Sent whatever CA names the server asks for, as an OpenSSL client sends it.
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return crt, nil }
	}
	tc := tls.Client(c.c, cfg)
	tl := &client{t: t, c: tc, r: bufio.NewReader(tc)}
	tl.line()
	return tl
}

func selfSignedClient(t *testing.T) (tls.Certificate, []byte) {
	ckey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "outsider"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ckey.PublicKey, ckey)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: ckey}, der
}

// %{secured} is "TLS" after the handshake, without the certificate error that
// openssl_iostream_handshake has dropped by then.
func TestSecuredWithoutCertError(t *testing.T) {
	ca := t.TempDir()
	tlsFiles(t, ca, "ca")
	crt, _ := selfSignedClient(t)
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers,
		clientCertTLS(t, filepath.Join(ca, "ca.crt"), ""), idSend("[%{secured}]"))
	c := tlsSession(t, h, &crt)
	transcript(t, c, [][2]string{
		{"a ID (\"x-originating-port\" \"4000\")\r\n", "* ID (\"name\" \"[TLS handshaking]\")\na OK Trusted ID completed."},
		{"b ID NIL\r\n", "* ID (\"name\" \"[TLS]\")\nb OK Trusted ID completed."},
	})
}

// With a client certificate and no fingerprint hash, %{ssl_client_cert_fp}
// fails the expansion, and the reload with it; without a certificate it is empty, and
// a login still works without the fingerprint.
func TestCertFingerprintVariable(t *testing.T) {
	ca := t.TempDir()
	tlsFiles(t, ca, "ca")
	crt, der := selfSignedClient(t)
	fp := sha256.Sum256(der)
	for _, c := range []struct {
		name, hash string
		crt        *tls.Certificate
		reload     string
		want       string
	}{
		{"no hash, certificate", "", &crt, "x NO [SERVERBUG] Failed to reload configuration", ""},
		{"no hash, no certificate", "", nil, "x OK Trusted ID completed.", "* ID (\"name\" \"[]\")"},
		{"sha256, certificate", "sha256", &crt, "x OK Trusted ID completed.", "* ID (\"name\" \"[" + hex.EncodeToString(fp[:]) + "]\")"},
	} {
		h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers,
			clientCertTLS(t, filepath.Join(ca, "ca.crt"), c.hash), idSend("[%{ssl_client_cert_fp}]"))
		s := tlsSession(t, h, c.crt)
		s.send("x ID (\"x-originating-port\" \"4000\")\r\n")
		if l := s.until("x "); l[len(l)-1] != c.reload {
			t.Errorf("%s: reload %q, want %q", c.name, l, c.reload)
			continue
		}
		if c.want == "" {
			continue
		}
		s.send("a ID NIL\r\n")
		if l := s.until("a "); l[0] != c.want {
			t.Errorf("%s: %q, want %q", c.name, l, c.want)
		}
	}
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers,
		clientCertTLS(t, filepath.Join(ca, "ca.crt"), ""), idSend("[%{ssl_client_cert_fp}]"))
	s := tlsSession(t, h, &crt)
	s.send("b LOGIN alice@example.com lab-alice-pass\r\n")
	if l := s.until("b "); !strings.HasPrefix(l[len(l)-1], "b OK ") {
		t.Errorf("login with a certificate and no hash: %q", l)
	}
	if a := h.auth.find("AUTH\t"); strings.Contains(a, "ssl_client_cert_fp") {
		t.Errorf("fingerprint sent without a hash: %q", a)
	}
}

// Local_name keeps the client's spelling; only the settings filters compare
// it without case.
func TestLocalNameKeepsSpelling(t *testing.T) {
	h := newHarness(t, "imap", labUsers, trustAll, idSend("[%{local_name}]"))
	c := h.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"a ID (\"x-connected-name\" \"Plus.Test\")\r\n", "* ID (\"name\" \"[]\")\na OK Trusted ID completed."},
		{"b ID NIL\r\n", "* ID (\"name\" \"[Plus.Test]\")\nb OK Trusted ID completed."},
	})
	c.send("c LOGIN alice@example.com lab-alice-pass\r\n")
	c.until("c ")
	if a := h.auth.find("AUTH\t") + "\t"; !strings.Contains(a, "\tlocal_name=Plus.Test\t") {
		t.Errorf("auth request %q", a)
	}
}

// Mechanism names compare ASCII-only, as musl's strcasecmp does.
func TestMechanismNamesASCII(t *testing.T) {
	ms := []authclient.Mech{{Name: "ANONYMOUS"}, {Name: "SCRAM-SHA-256"}, {Name: "PLAIN"}}
	for in, ok := range map[string]bool{"anonymous": true, "ANONYMOU\u017f": false, "\u017fCRAM-SHA-256": false, "plain": true, "PLA\u0131N": false} {
		if _, got := findMech(ms, in); got != ok {
			t.Errorf("%q: %v", in, got)
		}
	}
}

// A ManageSieve command word ends at a NUL and upper-cases ASCII-only.
func TestSieveCommandWord(t *testing.T) {
	h := newHarness(t, "sieve", labUsers)
	c := h.dial()
	c.until("OK ")
	transcript(t, c, [][2]string{
		{"NOOP\x00x\r\n", `OK "NOOP Completed"`},
		{"CAPAB\u0131LITY\r\n", `NO "Error in MANAGESIEVE command received by server."`},
		{"\u017fTARTTLS\r\n", `NO "Error in MANAGESIEVE command received by server."`},
	})
}

// ID and XCLIENT keys compare ASCII-only.
func TestForwardKeysASCII(t *testing.T) {
	h := newHarness(t, "imap", labUsers, trustAll)
	c := h.dial()
	c.line()
	c.send("a ID (\"x-or\u0130ginating-ip\" \"192.0.2.9\")\r\n")
	c.until("a ")
	c.send("b LOGIN alice@example.com lab-alice-pass\r\n")
	c.until("b ")
	if a := h.auth.find("AUTH\t") + "\t"; strings.Contains(a, "\trip=192.0.2.9\t") {
		t.Errorf("an ID key with U+0130 set the address: %q", a)
	}
	p := newHarness(t, "pop3", labUsers, trustAll)
	c = p.dial()
	c.line()
	c.send("XCLIENT CL\u0130ENT-TRANSPORT=insecure ADDR=192.0.2.8\r\n")
	c.line()
	c.send("USER alice@example.com\r\nPASS lab-alice-pass\r\n")
	c.line()
	c.line()
	if a := p.auth.find("AUTH\t") + "\t"; !strings.Contains(a, "\trip=192.0.2.8\t") || !strings.Contains(a, "\tsecured") {
		t.Errorf("XCLIENT with U+0130 in a key: %q", a)
	}
}

// A login refused before auth sets %{user} and %{mechanism} as cmd_login,
// cmd_user and cmd_authenticate do.
func TestRefusalSetsUserAndMechanism(t *testing.T) {
	req := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.SSL, st.AllowCleartext = "required", false
			st.LoginTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}
			st.IMAPIDSend = [][2]string{{"name", "[%{user}] [%{mechanism}]"}}
		}
	}
	h := newHarness(t, "imap", labUsers, req)
	// From another loopback address: ssl = required secures only a client on the
	// local address itself.
	c := h.dialFrom("127.0.0.2")
	c.line()
	c.send("a LOGIN bob x\r\n")
	c.until("a ")
	c.send("b AUTHENTICATE plain\r\n")
	c.until("b ")
	transcript(t, c, [][2]string{
		{"c ID (\"x-originating-port\" \"4000\")\r\n", "* ID (\"name\" \"[] []\")\nc OK Trusted ID completed."},
		{"d ID NIL\r\n", "* ID (\"name\" \"[bob] [plain]\")\nd OK Trusted ID completed."},
	})
}

// The providers lib-var-expand has built in.
func TestBuiltInProviders(t *testing.T) {
	vars := map[string]string{"event:protocol": "imap"}
	for in, want := range map[string]string{"%{event:protocol}": "imap"} {
		if got, err := varExpand(in, vars); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", in, got, err, want)
		}
	}
	// Call_value_provider prefixes a provider's error with its name.
	for in, want := range map[string]string{"%{event:local_ip}": "event: No such field 'local_ip' in event",
		"%{generate:nosuch}": "generate: Unsupported field 'nosuch'"} {
		if _, err := varExpand(in, vars); err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %q", in, err, want)
		}
	}
	for in, n := range map[string]int{"%{generate:uuid}": 36, "%{generate:uuid:compact}": 32, "%{generate:uuid:microsoft}": 38, "%{generate:guid128}": 32} {
		if got, err := varExpand(in, vars); err != nil || len(got) != n {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	a, _ := varExpand("%{generate:guid}", vars)
	b, _ := varExpand("%{generate:guid}", vars)
	if a == b || !strings.HasSuffix(a, "."+strconv.FormatInt(int64(os.Getpid()), 16)+"."+hostname) {
		t.Errorf("guids %q %q", a, b)
	}
	for _, ok := range []string{"%{event:protocol}", "%{generate:uuid:compact}"} {
		if err := VarExpandCheck("login_greeting", ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if v, err := HAProxyExpand("198.51.100.0/24 %{event:protocol}", "pop3"); err != nil || v != "198.51.100.0/24 pop3" {
		t.Errorf("haproxy_trusted_networks: %q %v", v, err)
	}
	if _, err := HAProxyExpand("%{remote_ip}", "imap"); err == nil || err.Error() != "master_service settings: Failed to parse configuration: Failed to expand haproxy_trusted_networks setting variables: Unknown variable 'remote_ip'" {
		t.Errorf("a client variable in haproxy_trusted_networks: %v", err)
	}
	if v, err := MasterExpand("listen", "%{event:protocol}"); err != nil || v != "master" {
		t.Errorf("master setting: %q %v", v, err)
	}
}

// Haproxy_trusted_networks expanded at load decides who may send a header.
func TestHAProxyNetworksFromLoad(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.HAProxyTrustedNetworks = nil
		}
		cfg.HAProxyNets = map[string][]doveconf.Network{"imap": {{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}}
	})
	c := h.dial()
	c.send("PROXY TCP4 203.0.113.7 127.0.0.1 4000 143\r\n")
	if l := c.line(); !strings.HasPrefix(l, "* OK ") {
		t.Errorf("header from a network trusted by the expanded value: %q", l)
	}
}
