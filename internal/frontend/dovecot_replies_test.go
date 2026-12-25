package frontend

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/tlsconf"
)

// transcript sends each command and reads the lines its reply needs.
func transcript(t *testing.T, c *client, steps [][2]string) {
	t.Helper()
	for _, st := range steps {
		c.send(st[0])
		for _, want := range strings.Split(st[1], "\n") {
			if l := c.line(); l != want {
				t.Errorf("%q: got %q, want %q", st[0], l, want)
			}
		}
	}
}

// Replies follow imap-login and its parser.
func TestIMAPParserReplies(t *testing.T) {
	h := newHarness(t, "imap", labUsers)
	c := h.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"a LOGIN \"x\r\n", "a BAD Missing '\"'"},
		{"b LOGIN x\"y z\r\n", "b BAD Invalid characters in atom"},
		{"c NOOP \x80\r\n", "c BAD 8bit data in atom"},
		{"d ENABLE UTF8=ACCEPT\r\n", "* ENABLED\nd OK ENABLE ignored in non-authenticated state."},
		{"e AUTHENTICATE PLAIN {5}\r\n", "e BAD Invalid base64 data in initial response"},
		{"f FOO ((x))\r\n", "f BAD Too many '('"},
		{"x ID (\"" + strings.Repeat("k", 31) + "\" \"v\")\r\n", "x BAD Invalid ID parameters"},
		{"y ID (\"k\" (\"v\") \"k2\" (\"v2\"))\r\n", "y BAD Invalid ID parameters"},
		{"g NOOP\r\n", "g OK NOOP completed."},
		{"h ((x))\r\n", "h BAD Error in IMAP command received by server."},
		{strings.Repeat("t", 127) + " NOOP\r\n", "* BAD Error in IMAP command received by server."},
		{strings.Repeat("t", 126) + " NOOP\r\n", strings.Repeat("t", 126) + " OK NOOP completed."},
		{"i ((x))\r\n", "* BYE Too many invalid IMAP commands."},
	})
	c = h.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"a LOGIN {9000}\r\n", "* BYE Literal size too large"},
	})
}

// ManageSieve counts an unknown command without parsing it, and its fatal
// parser errors end the session.
func TestSieveParserReplies(t *testing.T) {
	h := newHarness(t, "sieve", labUsers)
	c := h.dial()
	c.until("OK ")
	transcript(t, c, [][2]string{
		{"NOOP \"a\\b\"\r\n", `NO "Escaped quoted string character is not a QUOTED-SPECIAL."`},
		{"NOOP (x)\r\n", `NO "Invalid characters in atom"`},
		{"FOO (x)\r\n", `NO "Error in MANAGESIEVE command received by server."`},
		{"(x)\r\n", `NO "Error in MANAGESIEVE command received by server."`},
		{"FOO ((x))\r\n", `BYE "Too many invalid MANAGESIEVE commands."`},
	})
	c = h.dial()
	c.until("OK ")
	transcript(t, c, [][2]string{{"NOOP {9000+}\r\n", `BYE "Literal size too large"`}})
}

// POP3 commands as pop3-login reads them.
func TestPOP3Commands(t *testing.T) {
	h := newHarness(t, "pop3", labUsers)
	c := h.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"USER\r\n", "+OK"},
		{"APOP a b\r\n", "-ERR APOP not enabled."},
		{"AUTH FOO\r\n", "-ERR [AUTH] Unsupported authentication mechanism."},
		{"AUTH PLAIN a b\r\n", "-ERR [AUTH] Invalid base64 data in initial response"},
		{"USER alice\x00x\r\n", "+OK"},
		{"CAPA\x00\r\n", "+OK\nCAPA\nTOP\nUIDL\nRESP-CODES\nPIPELINING\nAUTH-RESP-CODE\nUSER\nSASL PLAIN LOGIN SCRAM-SHA-256\n."},
		{"\x00x\r\n", "-ERR Unknown command."},
		{"AUTH  PLAIN x\r\n", "+OK\nPLAIN\nLOGIN\nSCRAM-SHA-256\n."},
		{"\x00y\r\n", "-ERR Unknown command."},
	})
	c.send("\x00z\r\n")
	if got := c.until("-ERR Too"); got[len(got)-1] != "-ERR Too many invalid bad commands." {
		t.Errorf("third unknown command: %q", got)
	}
}

// Pop3-login's STLS keeps the USER.
func TestPOP3UserKeptAcrossSTLS(t *testing.T) {
	h := newHarness(t, "pop3", labUsers, withTLS(t))
	c := h.dial()
	c.line()
	transcript(t, c, [][2]string{{"USER alice@example.com\r\n", "+OK"}, {"STLS\r\n", "+OK Begin TLS negotiation now."}})
	tc := tls.Client(c.c, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI})
	if err := tc.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	tl := &client{t: t, c: tc, r: newReader(tc)}
	tl.send("PASS lab-alice-pass\r\n")
	if l := tl.line(); l != "+OK Logged in." {
		t.Errorf("PASS after STLS: %q", l)
	}
}

// Failures map as client_auth_handle_reply maps them.
func TestAuthFailCodes(t *testing.T) {
	for _, c := range []struct{ fields, imap, pop3, sieve string }{
		{"code=pass_expired", "a NO [EXPIRED] Authentication failed.", "-ERR [AUTH] Authentication failed.", `NO "Authentication failed."`},
		{"code=pass_expired|reason=Change it", "a NO [EXPIRED] Change it", "-ERR [AUTH] Change it", `NO "Change it"`},
		{"code=user_disabled", "a NO [AUTHENTICATIONFAILED] Authentication failed.", "-ERR [AUTH] Authentication failed.", `NO "Authentication failed."`},
		{"code=user_disabled|reason=Gone", "a NO [ALERT] Gone", "-ERR [AUTH] Gone", `NO "Gone"`},
		{"code=authz_fail", "a NO [AUTHORIZATIONFAILED] Authorization failed", "-ERR [AUTH] Authorization failed", `NO "Authorization failed"`},
		{"reason=[CODE] x", "a NO [CODE] x", "-ERR [CODE] x", `NO "[CODE] x"`},
		{"reason=Client didn't present valid SSL certificate", "a NO [ALERT] Client didn't present valid SSL certificate",
			"-ERR [AUTH] Client didn't present valid SSL certificate", `NO "Client didn't present valid SSL certificate"`},
		{"code=anonymous_denied", "a NO [CONTACTADMIN] Authentication failed.", "-ERR Authentication failed.", `NO "Authentication failed."`},
		{"code=auth_mech_invalid", "a NO [ALERT] Authentication failed.", "-ERR [AUTH] Authentication failed.", `NO "Authentication failed."`},
		{"code=invalid_base64", "a BAD Authentication failed.", "-ERR [AUTH] Authentication failed.", `NO "Authentication failed."`},
		{"nologin|code=temp_fail", "a NO [CONTACTADMIN] Login disabled for this user", "-ERR [AUTH] Login disabled for this user", `NO "Login disabled for this user"`},
	} {
		f := mapFail(parseReply(t, "FAIL\t1\t"+strings.ReplaceAll(c.fields, "|", "\t")))
		if l := imapFailLine("a", f); l != c.imap+"\r\n" {
			t.Errorf("%s imap: %q", c.fields, l)
		}
		if l := pop3FailLine(f); l != c.pop3+"\r\n" {
			t.Errorf("%s pop3: %q", c.fields, l)
		}
		if l := sieveFailLine(f); l != c.sieve+"\r\n" {
			t.Errorf("%s sieve: %q", c.fields, l)
		}
	}
	f := mapFail(parseReply(t, "FAIL\t1\tcode=temp_fail\treason=ignored"))
	if !isTemp(imapFailLine("a", f), "a NO [UNAVAILABLE] ", "\r\n") {
		t.Errorf("temp_fail: %q", imapFailLine("a", f))
	}
	for proto, want := range map[string]string{"imap": "b NO [ALERT] Invalid base64 in response", "pop3": "-ERR [AUTH] Invalid base64 in response", "sieve": `NO "Invalid base64 in response"`} {
		h := newHarness(t, proto, labUsers)
		c := h.dial()
		switch proto {
		case "imap":
			c.line()
			c.send("b AUTHENTICATE PLAIN\r\n")
			c.line()
			c.send("%%%\r\n")
		case "pop3":
			c.line()
			c.send("AUTH PLAIN\r\n")
			c.line()
			c.send("%%%\r\n")
		default:
			c.until("OK ")
			c.send("AUTHENTICATE \"PLAIN\"\r\n")
			c.line()
			c.send("\"%%%\"\r\n")
		}
		if l := c.line(); l != want {
			t.Errorf("%s bad continued response: %q", proto, l)
		}
	}
}

func parseReply(t *testing.T, line string) (r authclient.Reply) {
	t.Helper()
	f := strings.Split(line, "\t")
	r.Kind = f[0]
	for _, kv := range f[2:] {
		k, v, _ := strings.Cut(kv, "=")
		r.Fields = append(r.Fields, authclient.KV(k, v))
	}
	return r
}

// Front-end limits keep every auth line under the auth server's limit, so one
// client cannot close the shared auth connection under another session's login.
func TestOversizedInputCannotBreakOtherLogins(t *testing.T) {
	h := newHarness(t, "imap", labUsers)
	b := h.dial()
	b.line()
	b.send("b AUTHENTICATE PLAIN\r\n")
	if l := b.line(); l != "+ " {
		t.Fatalf("challenge %q", l)
	}
	a := h.dial()
	a.line()
	a.send("a AUTHENTICATE PLAIN " + strings.Repeat("A", 17000) + "\r\n")
	if rest := readClosed(t, a, 5*time.Second); rest != "" {
		t.Errorf("an oversized initial response got %q; Dovecot closes without a reply", rest)
	}
	b.send(b64("\x00alice@example.com\x00lab-alice-pass") + "\r\n")
	if l := b.line(); !strings.HasPrefix(l, "b OK ") {
		t.Errorf("the other session's login: %q", l)
	}
	for _, l := range h.auth.all() {
		if strings.HasPrefix(l, "CLOSED") {
			t.Errorf("auth connection closed: %s", l)
		}
	}
	c := h.dial()
	c.line()
	c.send("c LOGIN alice@example.com " + strings.Repeat("p", 1100) + "\r\n")
	if l := c.line(); l != "* BYE Input buffer full, aborting" {
		t.Errorf("a password over LOGIN_MAX_INBUF_SIZE: %q", l)
	}
}

// A trusted client's ID or XCLIENT forwards its address; an untrusted one's
// does not.
func TestTrustedForwarding(t *testing.T) {
	trust := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.LoginTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}
		}
	}
	h := newHarness(t, "imap", labUsers, trust)
	c := h.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"a ID (\"x-originating-ip\" \"192.0.2.77\" \"x-originating-port\" \"4000\" \"x-session-id\" \"sess1\" \"x-forward-foo\" \"bar\")\r\n",
			"* ID (\"name\" \"Dovecot\")\na OK Trusted ID completed."},
		{"b ID (\"x-originating-ip\" \"192.0.2.88\")\r\n", "* ID (\"name\" \"Dovecot\")\nb OK Trusted ID completed."},
		{"c LOGIN alice@example.com lab-alice-pass\r\n", "c OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in"},
	})
	a := h.auth.find("AUTH\t")
	for _, want := range []string{"\trip=192.0.2.77\t", "\trport=4000\t", "\tsession=sess1\t", "\treal_rip=127.0.0.1\t", "\tforward_fields=foo=bar"} {
		if !strings.Contains(a+"\t", want) {
			t.Errorf("auth request lacks %q: %q", want, a)
		}
	}
	if id := h.backend.find("P1 ID "); !strings.Contains(id, `"x-originating-ip" "192.0.2.77"`) || !strings.Contains(id, `"x-session-ext-id" "sess1"`) {
		t.Errorf("backend ID %q", id)
	}
	bad := h.dial()
	bad.line()
	transcript(t, bad, [][2]string{{"a ID (\"x-originating-port\" \"0\")\r\n", "a BAD Invalid ID parameters"}})

	u := newHarness(t, "imap", labUsers)
	c = u.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"a ID (\"x-originating-ip\" \"192.0.2.77\" \"x-originating-port\" \"0\")\r\n", "* ID (\"name\" \"Dovecot\")\na OK ID completed."},
		{"c LOGIN alice@example.com lab-alice-pass\r\n", "c OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in"},
	})
	if a := u.auth.find("AUTH\t"); !strings.Contains(a, "\trip=127.0.0.1\t") {
		t.Errorf("an untrusted ID moved the address: %q", a)
	}

	p := newHarness(t, "pop3", labUsers, trust)
	c = p.dial()
	if l := c.line(); l != "+OK [XCLIENT] Dovecot ready." {
		t.Errorf("trusted POP3 greeting %q", l)
	}
	transcript(t, c, [][2]string{
		{"XCLIENT ADDR=192.0.2.9 PORT=x\r\n", "-ERR Invalid parameters"},
		{"XOIP 192.0.2.9\r\n", "+OK Updated"},
		{"XCLIENT PORT=4100\r\n", "+OK Updated"},
		{"USER alice@example.com\r\n", "+OK"},
		{"PASS lab-alice-pass\r\n", "+OK Logged in."},
	})
	if a := p.auth.find("AUTH\t"); !strings.Contains(a, "\trip=192.0.2.9\t") || !strings.Contains(a, "\trport=4100\t") {
		t.Errorf("POP3 XCLIENT: %q", a)
	}
	pu := newHarness(t, "pop3", labUsers)
	c = pu.dial()
	c.line()
	transcript(t, c, [][2]string{{"XCLIENT ADDR=192.0.2.9\r\n", "+OK You are not from trusted IP - ignoring"}})

	sv := newHarness(t, "sieve", labUsers, trust)
	c = sv.dial()
	if g := c.until("OK "); g[len(g)-2] != `"XCLIENT"` {
		t.Errorf("trusted ManageSieve capabilities %q", g)
	}
	transcript(t, c, [][2]string{
		{"XCLIENT ADDR=192.0.2.10 \"x\"\r\n", `NO "Error in MANAGESIEVE command received by server."`},
		{"XCLIENT ADDR=192.0.2.10\r\n", `OK "Updated"`},
	})
}

// The capability list and the LITERAL- limit come from the settings.
func TestIMAPCapabilitySettings(t *testing.T) {
	set := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.IMAPCapability, st.IMAPLiteralMinus = "IMAP4rev1 XLAB LITERAL-", true
		}
	}
	h := newHarness(t, "imap", labUsers, set)
	c := h.dial()
	if l := c.line(); !strings.HasPrefix(l, "* OK [CAPABILITY IMAP4rev1 XLAB LITERAL- AUTH=PLAIN ") {
		t.Errorf("greeting %q", l)
	}
	transcript(t, c, [][2]string{{"a LOGIN {4097+}\r\n", "* BYE Non-synchronizing literal size too large"}})
}

// Haproxy's verified client certificate reaches auth.
func TestHAProxyClientCert(t *testing.T) {
	for _, c := range []struct {
		client byte
		verify uint32
		valid  bool
	}{{0x05, 0, true}, {0x03, 0, true}, {0x05, 1, false}, {0x01, 0, false}} {
		h := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, trustLoopback)
		cl := h.dial()
		cl.send(string(proxyV2SSL(c.client, c.verify, "alice@example.com")))
		cl.line()
		cl.send("a AUTHENTICATE PLAIN " + b64("\x00alice@example.com\x00lab-alice-pass") + "\r\n")
		cl.until("a ")
		a := h.auth.find("AUTH\t") + "\t"
		if got := strings.Contains(a, "\tvalid-client-cert\t") && strings.Contains(a, "\tcert_username=alice@example.com\t"); got != c.valid {
			t.Errorf("client %#x verify %d: %q", c.client, c.verify, a)
		}
	}
}

func trustLoopback(_ *Deps, cfg *Config) {
	for _, st := range cfg.Snap.AllSettings() {
		st.HAProxyTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}
	}
}

func proxyV2SSL(client byte, verify uint32, cn string) []byte {
	b := []byte("\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x00")
	sub := append([]byte{0x22}, chU16(len(cn))...)
	sub = append(sub, cn...)
	ssl := make([]byte, 5, 5+len(sub))
	ssl[0] = client
	binary.BigEndian.PutUint32(ssl[1:], verify)
	ssl = append(ssl, sub...)
	body := make([]byte, 0, 15+len(ssl))
	body = append(body, 203, 0, 113, 7, 127, 0, 0, 1, 0x9c, 0x41, 0, 143, 0x20)
	body = append(body, chU16(len(ssl))...)
	body = append(body, ssl...)
	copy(b[14:], chU16(len(body)))
	return append(b, body...)
}

// Where Dovecot's TLS context fails to load, the handshake fails as Dovecot's does.
func TestBrokenTLSContext(t *testing.T) {
	broken := func(_ *Deps, cfg *Config) {
		c := tlsconf.NewCache()
		for _, st := range cfg.Snap.AllSettings() {
			st.CertFile, st.KeyFile, st.DHFile = "/nonexistent.crt", "/nonexistent.key", ""
			b, _ := c.Build(st)
			cfg.TLS[st] = b
		}
	}
	h := newHarness(t, "imap", labUsers, broken)
	c := h.dial()
	if l := c.line(); !strings.Contains(l, " STARTTLS ") {
		t.Errorf("STARTTLS not offered: %q", l)
	}
	c.send("a STARTTLS\r\n")
	if got := readRest(t, c, 3*time.Second); got != "a OK Begin TLS negotiation now.\r\n* BYE [UNAVAILABLE] TLS initialization failed.\r\n" {
		t.Errorf("STARTTLS with a broken context: %q", got)
	}
	i := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, broken)
	c = i.dial()
	if got := readRest(t, c, 3*time.Second); got != "" {
		t.Errorf("implicit TLS with a broken context: %q", got)
	}
}

// With ssl_peer_certificate_fingerprint_hash set, auth gets the fingerprints of
// any certificate the client presents.
func TestCertificateFingerprints(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeSelfSigned(t, dir, "lab.test")
	ckey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "nobody"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ckey.PublicKey, ckey)
	opt := func(_ *Deps, cfg *Config) {
		c := tlsconf.NewCache()
		for _, st := range cfg.Snap.AllSettings() {
			st.CertFile, st.KeyFile, st.DHFile, st.RequestClientCert, st.FingerprintHash = certFile, keyFile, "", "any-cert", "sha256"
			st.AltCertFile, st.AltKeyFile, st.CAFile = "", "", ""
			b, err := c.Build(st)
			if err != nil || b.Err != nil {
				t.Fatal(err, b.Err)
			}
			cfg.TLS[st] = b
		}
	}
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, opt)
	c := h.dial()
	tc := tls.Client(c.c, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: ckey}}})
	tl := &client{t: t, c: tc, r: newReader(tc)}
	tl.line()
	tl.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	tl.until("a ")
	crt, _ := x509.ParseCertificate(der)
	fp, pk := sha256.Sum256(der), sha256.Sum256(crt.RawSubjectPublicKeyInfo)
	a := h.auth.find("AUTH\t") + "\t"
	if !strings.Contains(a, "\tssl_client_cert_fp="+hex.EncodeToString(fp[:])+"\t") || !strings.Contains(a, "\tssl_client_cert_pubkey_fp="+hex.EncodeToString(pk[:])+"\t") || strings.Contains(a, "valid-client-cert") {
		t.Errorf("auth request %q", a)
	}
}

func writeSelfSigned(t *testing.T, dir, name string) (string, string) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		IPAddresses: []net.IP{net.ParseIP(testNoSNI)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	testTrust(t, der)
	kder, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// Only the pre-login timer bounds the TLS handshake; Dovecot has no 30
// second handshake limit.
func TestHandshakeBoundOnlyByPreLoginTimer(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 32 seconds")
	}
	t.Parallel()
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t),
		func(_ *Deps, cfg *Config) { cfg.PreLoginTimeout = time.Minute })
	c := h.dial()
	if err := c.c.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(32 * time.Second)
	tc := tls.Client(c.c, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI})
	if err := tc.HandshakeContext(t.Context()); err != nil {
		t.Errorf("a handshake that starts after 32 seconds: %v", err)
	}
}

// A spliced write is bounded by progress. With TLS on top of the wrapper, a
// reader that takes 1 KiB a second gets a 100 KiB write through with a two second
// bound, and a reader that stops fails the write after the bound.
func TestWritesBoundByProgress(t *testing.T) {
	if testing.Short() {
		t.Skip("takes about 100 seconds")
	}
	t.Parallel()
	certFile, keyFile := writeSelfSigned(t, t.TempDir(), "lab.test")
	crt, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, stall := range []bool{false, true} {
		cs, ss := net.Pipe()
		pc := &progressConn{Conn: ss}
		srv := tls.Server(pc, &tls.Config{Certificates: []tls.Certificate{crt}})
		cl := tls.Client(cs, &tls.Config{RootCAs: testRoots(), ServerName: "lab.test"})
		hs := make(chan error, 1)
		go func() { hs <- cl.HandshakeContext(t.Context()) }()
		if err := srv.HandshakeContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-hs; err != nil {
			t.Fatal(err)
		}
		pc.setProgress(2 * time.Second)
		go func() {
			if stall {
				return
			}
			// The client end reads the records as raw bytes, 1 KiB a second.
			buf := make([]byte, 128)
			for {
				if _, err := io.ReadFull(cs, buf); err != nil {
					return
				}
				time.Sleep(time.Second / 8)
			}
		}()
		start := time.Now()
		n, err := srv.Write(make([]byte, 100<<10))
		switch {
		case !stall && (err != nil || n != 100<<10):
			t.Errorf("a reader taking 1 KiB a second: %d bytes after %v: %v", n, time.Since(start), err)
		case stall && (err == nil || time.Since(start) > 4*time.Second):
			t.Errorf("a reader that stopped: %v after %v", err, time.Since(start))
		}
		_ = cs.Close()
		_ = ss.Close()
	}
}

func newReader(c net.Conn) *bufio.Reader { return bufio.NewReader(c) }

// readClosed reads to the end of a connection the server closed, with or without a reset.
func readClosed(t *testing.T, c *client, within time.Duration) string {
	t.Helper()
	if err := c.c.SetReadDeadline(time.Now().Add(within)); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(c.r)
	if err != nil && !strings.Contains(err.Error(), "connection reset") {
		t.Fatalf("connection not closed within %v: %v (read %q)", within, err, b)
	}
	return string(b)
}
