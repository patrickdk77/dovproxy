package frontend

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
)

// U1: an ssl setting with a variable whose value can differ between connections, or a
// file setting with any variable, fails the load; the rest are expanded once.
func TestTLSAtLoad(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(*doveconf.Settings)
		want string
	}{
		{"local_name", func(s *doveconf.Settings) { s.CertFile = "/tls/%{local_name}.crt" }, "%{local_name} can differ"},
		{"remote_ip", func(s *doveconf.Settings) { s.CipherList = "%{remote_ip}" }, "%{remote_ip} can differ"},
		{"event", func(s *doveconf.Settings) { s.CipherList = "%{event:protocol}" }, "%{event:protocol} can differ"},
		{"date", func(s *doveconf.Settings) { s.CipherList = "%{date:year}" }, "%{date:year} can differ"},
		{"generate", func(s *doveconf.Settings) { s.KeyPassword = "%{generate:uuid}" }, "%{generate:uuid} can differ"},
		{"passdb", func(s *doveconf.Settings) { s.CipherList = "%{passdb:x}" }, "%{passdb:x} can differ"},
		{"lookup", func(s *doveconf.Settings) { s.CipherList = "%{lookup('user')}" }, "%{user} can differ"},
		{"lookup by variable", func(s *doveconf.Settings) { s.CipherList = "%{lookup(system:os)}" }, "lookup() with a variable name"},
		{"default argument", func(s *doveconf.Settings) { s.CipherList = "%{system:os | default(local_ip)}" }, "%{local_ip} can differ"},
		// The ssl parser's ssl_client_* settings too.
		{"ssl_client_ca_dir", func(s *doveconf.Settings) { s.ClientCADir = "/ca/%{local_ip}" }, "ssl_client_ca_dir = /ca/%{local_ip}: %{local_ip} can differ"},
		{"ssl_client_ca_file", func(s *doveconf.Settings) { s.ClientCAFile = "/ca/%{system:os}.crt" }, "ssl_client_ca_file = /ca/%{system:os}.crt: the login process reads this file again"},
		{"file", func(s *doveconf.Settings) { s.KeyFile = "/tls/%{system:os}.key" }, "ssl_server_key_file = /tls/%{system:os}.key: the login process reads this file again"},
		{"unported filter", func(s *doveconf.Settings) { s.CipherList = "%{system:os | sha256}" }, "ssl_cipher_list: filter 'sha256' is not supported by dovproxy"},
	} {
		st := &doveconf.Settings{SSL: "yes"}
		c.set(st)
		_, _, err := TLSAtLoad(st)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	st := &doveconf.Settings{SSL: "yes", CipherList: "HIGH:%{dovecot:version}", CertUsernameField: "%{system:os}", // #nosec G101 -- the KeyPassword fields hold test variables, not a credential
		CryptoDevice: "%{nosuch | default('d')}", KeyPassword: "%{dovecot:name}-%{dovecot:version}", ClientKeyPassword: "%{dovecot:support-email}"}
	out, expErr, err := TLSAtLoad(st)
	if err != nil || expErr != nil {
		t.Fatal(err, expErr)
	}
	if out == st || out.CipherList != "HIGH:2.4.5" || out.CertUsernameField != "Linux" || out.CryptoDevice != "d" ||
		out.KeyPassword != "Dovecot-2.4.5" || out.ClientKeyPassword != "dovecot@dovecot.org" || st.CipherList != "HIGH:%{dovecot:version}" {
		t.Errorf("expanded %+v", out)
	}
	plain := &doveconf.Settings{SSL: "yes", CipherList: "HIGH"}
	if out, _, err = TLSAtLoad(plain); out != plain || err != nil {
		t.Errorf("settings without variables: %p %v", out, err)
	}
	_, expErr, err = TLSAtLoad(&doveconf.Settings{SSL: "yes", CurveList: "%{system:nosuch}"})
	if err != nil || expErr == nil || expErr.Error() != "ssl settings: Failed to parse configuration: Failed to expand ssl_curve_list setting variables: system: Unsupported field 'nosuch'" {
		t.Errorf("expansion error: %v %v", err, expErr)
	}
}

// U1: a context whose ssl settings fail to expand at each lookup closes the
// connection before the greeting, as client_alloc's settings lookup fails.
func TestSSLExpandErrorAtAlloc(t *testing.T) {
	h := newHarness(t, "imap", labUsers, func(_ *Deps, cfg *Config) {
		cfg.SSLErr = map[*doveconf.Settings]error{}
		for _, st := range cfg.Snap.AllSettings() {
			cfg.SSLErr[st] = errors.New("ssl settings: Failed to parse configuration: Failed to expand ssl_curve_list setting variables: system: Unsupported field 'nosuch'")
		}
	})
	c := h.dial()
	if err := c.c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if l, err := c.r.ReadString('\n'); err != io.EOF {
		t.Errorf("greeting %q, %v; want a close", l, err)
	}
}

func loginGreeting(v string) func(*Deps, *Config) {
	return func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.LoginGreeting = v
		}
	}
}

// Login_greeting is read at client_alloc, before the connection's state is
// set; imap_id_send and the ManageSieve settings at client_init, after it.
func TestInitSettingsSeeAllocState(t *testing.T) {
	both := func(d *Deps, cfg *Config) {
		loginGreeting("G[%{secured}][%{local_name}]")(d, cfg)
		idSend("[%{secured}] [%{local_name}] [%{ssl_security}]")(d, cfg)
		for _, st := range cfg.Snap.AllSettings() {
			st.ImplementationString = "I[%{secured}]"
		}
	}
	h := newHarness(t, "imap", labUsers, both)
	c := h.dial()
	if l := c.line(); !strings.HasSuffix(l, "] G[][]") {
		t.Errorf("greeting %q", l)
	}
	transcript(t, c, [][2]string{{"a ID NIL\r\n", "* ID (\"name\" \"[secured] [] []\")\na OK ID completed."}})
	c = h.dialFrom("127.0.0.2")
	c.line()
	transcript(t, c, [][2]string{{"a ID NIL\r\n", "* ID (\"name\" \"[] [] []\")\na OK ID completed."}})

	p := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, both, trustLoopback)
	c = p.dial()
	if _, err := c.c.Write(proxyV2With(tlv(0x02, []byte("plus.test")))); err != nil {
		t.Fatal(err)
	}
	if l := c.line(); !strings.HasSuffix(l, "] G[][]") {
		t.Errorf("greeting behind an authority TLV %q", l)
	}
	transcript(t, c, [][2]string{{"a ID NIL\r\n", "* ID (\"name\" \"[secured] [plus.test] []\")\na OK ID completed."}})
	c = p.dial()
	if _, err := c.c.Write(proxyV2With(sslTLV(1, 0))); err != nil {
		t.Fatal(err)
	}
	c.line()
	transcript(t, c, [][2]string{{"a ID NIL\r\n", "* ID (\"name\" \"[TLS] [] [(proxied)]\")\na OK ID completed."}})

	s := newHarness(t, "sieve", labUsers, both)
	c = s.dial()
	if got := strings.Join(c.until("OK "), "\n"); !strings.Contains(got, `"IMPLEMENTATION" "I[secured]"`) {
		t.Errorf("ManageSieve greeting %q", got)
	}
}

// %{env:...}, %{process:...} and %{home} in a login setting fail the load with
// the setting's name and the variable.
func TestRefusedVariables(t *testing.T) {
	for _, v := range []string{"%{env:X}", "%{env:}", "[%{env:PATH | lower}]", "%{lookup('env:X')}", "%{process:uid}", "%{process:gid}", "%{process:pid}",
		"%{home}", "%{home | default('x')}", "%{user | default(home)}"} {
		name := "login_greeting"
		err := VarExpandCheck(name, v)
		if err == nil || !strings.HasPrefix(err.Error(), name+": %{") || !strings.HasSuffix(err.Error(), "} is not supported by dovproxy") {
			t.Errorf("%q: %v", v, err)
		}
	}
	if err := VarExpandCheck("login_greeting", "%{env:UID}"); err == nil || err.Error() != "login_greeting: %{env:UID} is not supported by dovproxy" {
		t.Errorf("message: %v", err)
	}
	if err := VarExpandCheck("login_greeting", "%{process:uid}"); err == nil || err.Error() != "login_greeting: %{process:uid} is not supported by dovproxy" {
		t.Errorf("message: %v", err)
	}
	if err := VarExpandCheck("login_greeting", "%{home}"); err == nil || err.Error() != "login_greeting: %{home} is not supported by dovproxy" {
		t.Errorf("message: %v", err)
	}
	_, _, err := TLSAtLoad(&doveconf.Settings{SSL: "yes", CipherList: "%{env:X}"})
	if err == nil || err.Error() != "ssl_cipher_list: %{env:X} is not supported by dovproxy" {
		t.Errorf("ssl setting: %v", err)
	}
	for _, v := range []string{"%{envx}", "%{processor}", "%{event:protocol}"} {
		if err := VarExpandCheck("login_greeting", v); err != nil {
			t.Errorf("%q: %v", v, err)
		}
	}
	for _, v := range []string{"%{lookup(user)}", "%{lookup(user) | default('d')}"} {
		_, err := varExpand(v, map[string]string{"user": "env:X"})
		if err == nil || err.Error() != "lookup: %{env:X} is not supported by dovproxy" {
			t.Errorf("%q: %v", v, err)
		}
	}
}

// A handshake without SNI empties the event's local_name once a PROXY
// authority set it, as event_add_str does with NULL.
func TestNoSNIEmptiesEventLocalName(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, trustLoopback, withTLS(t), idSend("[%{event:local_name}]"))
	c := h.dial()
	if _, err := c.c.Write(proxyV2With(tlv(0x02, []byte("plus.test")))); err != nil {
		t.Fatal(err)
	}
	c.line()
	transcript(t, c, [][2]string{{"a ID NIL\r\n", "* ID (\"name\" \"[plus.test]\")\na OK ID completed."}})
	c.send("s STARTTLS\r\n")
	if l := c.line(); l != "s OK Begin TLS negotiation now." {
		t.Fatalf("STARTTLS: %q", l)
	}
	tc := tls.Client(c.c, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI})
	if err := tc.HandshakeContext(t.Context()); err != nil {
		t.Fatalf("handshake without SNI: %v", err)
	}
	c.c, c.r = tc, bufio.NewReader(tc)
	transcript(t, c, [][2]string{{"b ID NIL\r\n", "* ID (\"name\" \"[]\")\nb OK ID completed."}})
}

// An XCLIENT key with U+0130 is not SESSION.
func TestXClientKeyASCII(t *testing.T) {
	p := newHarness(t, "pop3", labUsers, trustAll)
	c := p.dial()
	c.line()
	c.send("XCLIENT SESS\u0130ON=abc\r\n")
	c.line()
	c.send("USER alice@example.com\r\nPASS lab-alice-pass\r\n")
	c.line()
	c.line()
	if a := p.auth.find("AUTH\t") + "\t"; strings.Contains(a, "\tsession=abc\t") {
		t.Errorf("XCLIENT with U+0130 in SESSION: %q", a)
	}
}

// POP3 USER and AUTH and ManageSieve AUTHENTICATE refused before auth set
// %{user} and %{mechanism}, as cmd_user and cmd_authenticate do.
func TestRefusalSetsUserAndMechanismPOP3Sieve(t *testing.T) {
	req := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.SSL, st.AllowCleartext = "required", false
		}
	}
	for _, c := range []struct {
		proto, cmd, quit string
		user, mech       string
	}{
		{"pop3", "USER bob\r\n", "QUIT\r\n", "bob", ""},
		{"pop3", "AUTH plain\r\n", "QUIT\r\n", "", "plain"},
		{"sieve", "AUTHENTICATE \"plain\"\r\n", "LOGOUT\r\n", "", "plain"},
	} {
		h := newHarness(t, c.proto, labUsers, req)
		cl := h.dialFrom("127.0.0.2")
		s := <-h.sessions
		if c.proto == "sieve" {
			cl.until("OK ")
		} else {
			cl.line()
		}
		cl.send(c.cmd)
		cl.line()
		cl.send(c.quit)
		<-h.ended
		if derefOr(s.virtualUser) != c.user || s.authMech != c.mech {
			t.Errorf("%s %q: user %q mechanism %q", c.proto, c.cmd, derefOr(s.virtualUser), s.authMech)
		}
	}
}

// The pop3 process reads a command as a C string, so a NUL ends it.
func TestPOP3TrackerCommandEndsAtNUL(t *testing.T) {
	for _, cmd := range []string{"CAPA\x00\r\n", "LIST \x00junk\r\n", "UIDL\x00\r\n"} {
		tr := newPOP3Tracker()
		tr.client([]byte(cmd))
		tr.feed([]byte("+OK\r\n"))
		if tr.safe() {
			t.Errorf("%q: safe after the +OK line of a multi-line reply", cmd)
		}
		tr.feed([]byte("x\r\n.\r\n"))
		if !tr.safe() {
			t.Errorf("%q: not safe after the reply", cmd)
		}
	}
}

// On a haproxy listener the pre-login timer starts after the header.
func TestPreLoginTimerAfterProxyHeader(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "pop3", Name: "pop3_haproxy", HAProxy: true}, labUsers, trustLoopback, func(_ *Deps, cfg *Config) {
		cfg.PreLoginTimeout = 2 * time.Second
	})
	c := h.dial()
	if err := c.c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond)
	sent := time.Now()
	c.send("PROXY TCP4 203.0.113.7 127.0.0.1 4100 110\r\n")
	if l := c.line(); !strings.HasPrefix(l, "+OK") {
		t.Fatalf("greeting %q", l)
	}
	l, _ := c.r.ReadString('\n')
	if d := time.Since(sent); d < 1800*time.Millisecond || !strings.Contains(l, "Disconnected for inactivity") {
		t.Errorf("%q %v after the header, want the inactivity notice 2s after it", l, d)
	}
}

// Haproxy_trusted_networks expands with the built-in providers only; dovproxy's
// own refusals say so.
func TestHAProxyExpandRefusals(t *testing.T) {
	if _, err := HAProxyExpand("%{passdb:x}", "pop3"); err == nil || err.Error() != "master_service settings: Failed to parse configuration: Failed to expand haproxy_trusted_networks setting variables: Unsupported prefix 'passdb'" {
		t.Errorf("passdb in haproxy_trusted_networks: %v", err)
	}
	if _, err := HAProxyExpand("%{system:os | sha256}", "pop3"); err == nil || err.Error() != "haproxy_trusted_networks: filter 'sha256' is not supported by dovproxy" {
		t.Errorf("unported filter in haproxy_trusted_networks: %v", err)
	}
	if _, err := HAProxyExpand("%{env:X}", "pop3"); err == nil || err.Error() != "haproxy_trusted_networks: %{env:X} is not supported by dovproxy" {
		t.Errorf("env in haproxy_trusted_networks: %v", err)
	}
}

// A client Certificate message over max_cert_list fails the handshake, as
// OpenSSL refuses it before it looks at the certificates.
func TestLongClientCertificateList(t *testing.T) {
	ca, caKey, caFile := testCA(t)
	crt := clientCert(t, ca, caKey, "alice@example.com")
	fkey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ftmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "filler"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	filler, err := x509.CreateCertificate(rand.Reader, ftmpl, ftmpl, &fkey.PublicKey, fkey)
	if err != nil {
		t.Fatal(err)
	}
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, clientCertTLS(t, caFile, ""))
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		n := 0
		for size := 3 + 3 + len(crt.Certificate[0]); size <= 100*1024; size += 3 + len(filler) {
			n++
		}
		for _, k := range []int{n - 2, n} {
			chain := append([][]byte{}, crt.Certificate[0])
			for range k {
				chain = append(chain, filler)
			}
			c := h.dial()
			tc := tls.Client(c.c, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI, MinVersion: v, MaxVersion: v,
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return &tls.Certificate{Certificate: chain, PrivateKey: crt.PrivateKey}, nil
				}})
			err := tc.HandshakeContext(t.Context())
			if err == nil {
				_, err = bufio.NewReader(tc).ReadString('\n')
			}
			if (err == nil) != (k < n) {
				t.Errorf("version %x, %d filler certificates: %v", v, k, err)
			}
		}
	}
}
