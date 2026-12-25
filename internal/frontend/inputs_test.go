package frontend

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/tlsconf"
)

func trustAll(_ *Deps, cfg *Config) {
	for _, st := range cfg.Snap.AllSettings() {
		st.LoginTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}
	}
}

// ID keys and values are C strings, so each ends at a NUL in a literal.
func TestIDStopsAtNUL(t *testing.T) {
	h := newHarness(t, "imap", labUsers, trustAll)
	c := h.dial()
	c.line()
	c.send("a ID (\"x-originating-ip\" {13+}\r\n192.0.2.1\x00abc)\r\n")
	if l := c.until("a "); l[len(l)-1] != "a OK Trusted ID completed." {
		t.Errorf("value with a NUL: %q", l)
	}
	c.send("b LOGIN alice@example.com lab-alice-pass\r\n")
	c.until("b ")
	if a := h.auth.find("AUTH\t") + "\t"; !strings.Contains(a, "\trip=192.0.2.1\t") {
		t.Errorf("forwarded address cut at the NUL not applied: %q", a)
	}
	retain := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.IMAPIDRetain = true
		}
	}
	h = newHarness(t, "imap", labUsers, retain)
	c = h.dial()
	c.line()
	c.send("a ID ({17+}\r\nx-connected-name\x00 \"evil.example\")\r\n")
	c.until("a ")
	c.send("b LOGIN alice@example.com lab-alice-pass\r\n")
	c.until("b ")
	if b := h.backend.find("P1 ID "); strings.Contains(b, "evil.example") {
		t.Errorf("an internal key with a NUL was retained for the backend: %q", b)
	}
}

// A reload after a failed login sees the user and the mechanism.
func TestReloadSeesFailedLogin(t *testing.T) {
	set := func(d *Deps, cfg *Config) {
		trustAll(d, cfg)
		for _, st := range cfg.Snap.AllSettings() {
			st.IMAPIDSend = [][2]string{{"name", "[%{user}] [%{mechanism}] [%{auth_user}]"}}
		}
	}
	h := newHarness(t, "imap", labUsers, set)
	c := h.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"b AUTHENTICATE PLAIN " + b64("\x00bob@example.com\x00wrong") + "\r\n", "b NO [AUTHENTICATIONFAILED] Authentication failed."},
		{"c ID (\"x-originating-port\" \"4000\")\r\n", `* ID ("name" "[] [] []")` + "\nc OK Trusted ID completed."},
		{"d ID NIL\r\n", `* ID ("name" "[someone] [PLAIN] [someone]")` + "\nd OK Trusted ID completed."},
	})
}

// Managesieve-login refuses the anonymous user whatever the mechanism.
func TestSieveRefusesAnonymousUser(t *testing.T) {
	sv := newHarness(t, "sieve", labUsers)
	c := sv.dial()
	c.until("OK ")
	c.send(`AUTHENTICATE "PLAIN" "` + b64("\x00anon@example.com\x00x") + "\"\r\n")
	if l := c.line(); l != `NO "Anonymous login denied"` {
		t.Errorf("ManageSieve anonymous user: %q", l)
	}
	if n := sv.backend.count(); n != 0 {
		t.Errorf("ManageSieve anonymous user reached the backend %d times", n)
	}
	im := newHarness(t, "imap", labUsers)
	c = im.dial()
	c.line()
	c.send("a AUTHENTICATE PLAIN " + b64("\x00anon@example.com\x00x") + "\r\n")
	if l := c.line(); l != "a OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in" {
		t.Errorf("IMAP anonymous user: %q", l)
	}
}

// Without TLS the binding a CONT asks for fails with
// ssl_iostream_get_channel_binding's text.
func TestChannelBindingWithoutTLS(t *testing.T) {
	rec := &recorder{}
	auth := func(d *Deps, _ *Config) {
		d.Auth = &authclient.Client{Path: scriptedAuthMech(t, rec, "tls-exporter", "SCRAM-SHA-256\tmutual-auth"), Timeout: 5 * time.Second}
	}
	h := newHarness(t, "imap", labUsers, auth)
	c := h.dial()
	c.line()
	c.send("a AUTHENTICATE SCRAM-SHA-256 " + b64("n,,n=alice,r=x") + "\r\n")
	if l := c.line(); l != "a NO [ALERT] Channel binding failed: Channel binding not available for insecure channel" {
		t.Errorf("binding without TLS: %q", l)
	}
	s := &Session{}
	if _, err := s.channelBinding("tls-exporter"); err == nil || err.Error() != "Channel binding not available for insecure channel" {
		t.Errorf("channelBinding without TLS: %v", err)
	}
}

// Forwarded addresses go through net_addr2ip.
func TestForwardedAddressForms(t *testing.T) {
	for addr, want := range map[string]string{
		"192.000.002.010": "+OK Updated", "192.513": "+OK Updated", "0xc0000202": "+OK Updated",
		"::ffff:192.0.2.3": "+OK Updated", "2001:db8::1%3": "+OK Updated",
		"fe80::1%bogus": "-ERR Invalid parameters", "2001:db8::1%lo": "-ERR Invalid parameters",
	} {
		p := newHarness(t, "pop3", labUsers, trustAll)
		c := p.dial()
		c.line()
		c.send("XCLIENT ADDR=" + addr + "\r\n")
		if l := c.line(); l != want {
			t.Errorf("ADDR=%s: %q, want %q", addr, l, want)
			continue
		}
		if !strings.HasPrefix(want, "+OK") {
			continue
		}
		c.send("USER alice@example.com\r\nPASS lab-alice-pass\r\n")
		c.line()
		c.line()
		rip := map[string]string{"192.000.002.010": "192.0.2.10", "192.513": "192.0.2.1", "0xc0000202": "192.0.2.2",
			"::ffff:192.0.2.3": "::ffff:192.0.2.3", "2001:db8::1%3": "2001:db8::1%3"}[addr]
		if a := p.auth.find("AUTH\t") + "\t"; !strings.Contains(a, "\trip="+rip+"\t") {
			t.Errorf("ADDR=%s reached auth as %q", addr, a)
		}
	}
}

// A connection still waiting for its PROXY header gets no drain BYE.
func TestByeBeforeProxyHeader(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, trustLoopback)
	c := h.dial()
	s := <-h.sessions
	time.Sleep(100 * time.Millisecond)
	s.Bye()
	if err := c.c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(c.r); len(b) != 0 {
		t.Errorf("BYE before the PROXY header: %q", b)
	}
}

// Filters check their parameters, and a failing filter after a delayed error
// fails at once.
func TestFilterParameterChecks(t *testing.T) {
	vars := map[string]string{"protocol": "imap", "local_name": ""}
	for in, want := range map[string]string{
		"%{protocol | upper('x')}":                     "upper: Too many positional parameters",
		"%{protocol | lower(k='x')}":                   "lower: Unsupported key 'k'",
		"%{literal('') | default('a', 'b')}":           "default: Too many positional parameters",
		"%{protocol | literal(k='a')}":                 "literal: Unsupported key 'k'",
		"%{nosuch | default('a', 'b')}":                "Unknown variable 'nosuch'",
		"%{lookup('nosuch') | lower | default('x')}":   "lookup: Unknown variable 'nosuch'",
		"%{lookup(k='protocol')}":                      "lookup: Unsupported key 'k'",
		"%{lookup(local_name) | lower | default('x')}": "lookup: Unknown variable ''",
	} {
		if got, err := varExpand(in, vars); err == nil || err.Error() != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	if got, err := varExpand("%{nosuch | default('x')}", vars); err != nil || got != "x" {
		t.Errorf("default after a failed lookup: %q %v", got, err)
	}
}

// The lexer checks UTF-8 in the runs between escapes, not in escaped bytes.
func TestLexerUTF8Runs(t *testing.T) {
	if got, err := varExpand(`%{literal('\xff')}`, nil); err != nil || got != "\xff" {
		t.Errorf("escaped byte: %q %v", got, err)
	}
	if _, err := varExpand("%{literal('\xc3\\x80')}", nil); err == nil {
		t.Error("a raw run ending in half a UTF-8 sequence passed")
	}
}

// OpenSSL refuses use_srtp in a TLS ClientHello with illegal_parameter.
func TestUseSRTPRefused(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t))
	nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nc.Close() }()
	if err := nc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := nc.Write(clientHelloWithSRTP()); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 7)
	if _, err := io.ReadFull(nc, b); err != nil {
		t.Fatalf("reply % x: %v", b, err)
	}
	if want := []byte{0x15, 3, 3, 0, 2, 2, 47}; !bytes.Equal(b, want) {
		t.Errorf("reply % x, want % x", b, want)
	}
}

func clientHelloWithSRTP() []byte {
	ext := func(t uint16, d []byte) []byte {
		e := append(binary.BigEndian.AppendUint16(nil, t), chU16(len(d))...)
		return append(e, d...)
	}
	exts := ext(10, []byte{0, 4, 0, 29, 0, 23})
	exts = append(exts, ext(11, []byte{1, 0})...)
	exts = append(exts, ext(13, []byte{0, 4, 4, 3, 8, 4})...)
	exts = append(exts, ext(14, []byte{0, 2, 0, 1, 0})...)
	body := binary.BigEndian.AppendUint16(nil, tls.VersionTLS12)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, 0, 4, 0xc0, 0x2b, 0x13, 0x01, 1, 0)
	body = append(body, chU16(len(exts))...)
	body = append(body, exts...)
	hs := append([]byte{1, 0}, chU16(len(body))...)
	hs = append(hs, body...)
	rec := append([]byte{0x16, 3, 1}, chU16(len(hs))...)
	return append(rec, hs...)
}

// A CAPABILITY before login and before STARTTLS gets the capabilities untagged.
func TestPostLoginCapabilityAfterCapability(t *testing.T) {
	h := newHarness(t, "imap", labUsers)
	c := h.dial()
	c.line()
	c.send("a CAPABILITY\r\n")
	c.until("a ")
	transcript(t, c, [][2]string{{"b LOGIN alice@example.com lab-alice-pass\r\n", "* CAPABILITY IMAP4rev1 BACKEND-CAP\nb OK Logged in"}})
	h = newHarness(t, "imap", labUsers)
	c = h.dial()
	c.line()
	transcript(t, c, [][2]string{{"b LOGIN alice@example.com lab-alice-pass\r\n", "b OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in"}})
}

// A backend login refused for mail_max_userip_connections reaches the client
// as the backend wrote it, and the connection ends.
func TestBackendLimitReachesClient(t *testing.T) {
	for proto, w := range map[string][2]string{
		"imap":  {"a AUTHENTICATE PLAIN " + b64("\x00limit@example.com\x00x") + "\r\n", "a NO [LIMIT] Maximum number of connections from user+IP exceeded (mail_max_userip_connections=1)"},
		"pop3":  {"AUTH PLAIN " + b64("\x00limit@example.com\x00x") + "\r\n", "-ERR [IN-USE] Maximum number of connections from user+IP exceeded (mail_max_userip_connections=1)"},
		"sieve": {`AUTHENTICATE "PLAIN" "` + b64("\x00limit@example.com\x00x") + "\"\r\n", `NO (LIMIT/CONNECTIONS) "Maximum number of connections from user+IP exceeded (mail_max_userip_connections=1)"`},
	} {
		h := newHarness(t, proto, labUsers)
		c := h.dial()
		if proto == "sieve" {
			c.until("OK ")
		} else {
			c.line()
		}
		c.send(w[0])
		if l := c.line(); l != w[1] {
			t.Errorf("%s: %q, want %q", proto, l, w[1])
		}
		if r := readClosed(t, c, 2*time.Second); r != "" {
			t.Errorf("%s: connection open after the limit: %q", proto, r)
		}
	}
}

// Mechanism names and ManageSieve strings end at a NUL.
func TestNULEndsMechanismAndSieveStrings(t *testing.T) {
	im := newHarness(t, "imap", labUsers)
	c := im.dial()
	c.line()
	c.send("a AUTHENTICATE PLAIN\x00x " + b64("\x00alice@example.com\x00lab-alice-pass") + "\r\n")
	if l := c.line(); l != "a OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in" {
		t.Errorf("IMAP: %q", l)
	}
	sv := newHarness(t, "sieve", labUsers)
	c = sv.dial()
	c.until("OK ")
	transcript(t, c, [][2]string{
		{"NOOP {3+}\r\na\x00b\r\n", `OK (TAG "a") "Done"`},
		{"AUTHENTICATE {1+}\r\n\x00\r\n", `NO "Error in MANAGESIEVE command received by server."`},
		{"AUTHENTICATE {6+}\r\nPLAIN\x00 \"" + b64("\x00alice@example.com\x00lab-alice-pass") + "\"\r\n", `OK "Logged in."`},
	})
}

// Literal sizes stop only on a uint64 overflow.
func TestLiteralSizeOverflow(t *testing.T) {
	h := newHarness(t, "imap", labUsers)
	c := h.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"a NOOP {9999999999999999999x}\r\n", "a BAD Invalid literal size"},
		{"b NOOP\r\n", "b OK NOOP completed."},
		{"c NOOP {99999999999999999999}\r\n", "* BYE Literal size too large"},
	})
	sv := newHarness(t, "sieve", labUsers)
	c = sv.dial()
	c.until("OK ")
	transcript(t, c, [][2]string{{"NOOP {9999999999999999999}\r\n", `BYE "Literal size too large"`}})
}

// PROXY header addresses keep their IPv4-mapped form.
func TestMappedProxyAddresses(t *testing.T) {
	set := func(d *Deps, cfg *Config) {
		trustLoopback(d, cfg)
		for _, st := range cfg.Snap.AllSettings() {
			st.LoginGreeting = "G %{remote_ip}"
		}
	}
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, set)
	c := h.dial()
	c.send("PROXY TCP6 ::ffff:203.0.113.7 ::ffff:203.0.113.30 4000 143\r\n")
	if l := c.line(); !strings.HasSuffix(l, "] G ::ffff:203.0.113.7") {
		t.Errorf("greeting %q", l)
	}
	c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	c.until("a ")
	if a := h.auth.find("AUTH\t") + "\t"; !strings.Contains(a, "\trip=::ffff:203.0.113.7\t") {
		t.Errorf("auth request %q", a)
	}
}

// The proxy TTL goes to the backend less one, and at 1 the login stops.
func TestProxyTTL(t *testing.T) {
	h := newHarness(t, "imap", labUsers, trustAll)
	c := h.dial()
	c.line()
	transcript(t, c, [][2]string{{"a LOGIN alice@example.com lab-alice-pass\r\n", "a OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in"}})
	if b := h.backend.find("P1 ID "); !strings.Contains(b, `"x-proxy-ttl" "6"`) {
		t.Errorf("default TTL: %q", b)
	}
	h = newHarness(t, "imap", labUsers, trustAll)
	c = h.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"a ID (\"x-proxy-ttl\" \"3\")\r\n", "* ID (\"name\" \"Dovecot\")\na OK Trusted ID completed."},
		{"b LOGIN alice@example.com lab-alice-pass\r\n", "b OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in"},
	})
	if b := h.backend.find("P1 ID "); !strings.Contains(b, `"x-proxy-ttl" "2"`) {
		t.Errorf("TTL 3: %q", b)
	}
	h = newHarness(t, "imap", labUsers, trustAll)
	c = h.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"a ID (\"x-proxy-ttl\" \"1\")\r\n", "* ID (\"name\" \"Dovecot\")\na OK Trusted ID completed."},
		{"b LOGIN alice@example.com lab-alice-pass\r\n", "b NO [SERVERBUG] Account is temporarily unavailable."},
	})
	p := newHarness(t, "pop3", labUsers, trustAll)
	c = p.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"XCLIENT TTL=1\r\n", "+OK Updated"},
		{"USER alice@example.com\r\n", "+OK"},
		{"PASS lab-alice-pass\r\n", "-ERR Account is temporarily unavailable."},
	})
}

// List keys expand with the session's variables.
func TestListKeysExpand(t *testing.T) {
	set := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.IMAPCapability = "IMAP4rev1 X-%{protocol}"
			st.IMAPCapabilityOther = st.IMAPCapability
		}
	}
	h := newHarness(t, "imap", labUsers, set)
	c := h.dial()
	if l := c.line(); !strings.HasPrefix(l, "* OK [CAPABILITY IMAP4rev1 X-imap ") {
		t.Errorf("greeting %q", l)
	}
}

// The no-certificate alert takes the minimum version from the context before
// SNI, as OpenSSL does when it picks the version.
func TestNoCertAlertUsesVersionBeforeSNI(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), noKeyForName(t, "alt.lab.test"))
	nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nc.Close() }()
	if err = nc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(nc, &tls.Config{ServerName: "alt.lab.test", RootCAs: testRoots(), MinVersion: tls.VersionTLS12})
	err = tc.HandshakeContext(t.Context())
	if err == nil || !strings.Contains(err.Error(), "handshake failure") {
		t.Errorf("client offering TLS 1.2 and 1.3: %v, want handshake_failure (40)", err)
	}
}

// noKeyForName gives the SNI name TLSv1.3 as its minimum and an alternative EC
// certificate without a key, which takes the EC slot's key away: no usable certificate.
func noKeyForName(t *testing.T, name string) func(*Deps, *Config) {
	dir := t.TempDir()
	alt, _ := writeSelfSigned(t, dir, "alt")
	return func(_ *Deps, cfg *Config) {
		named := cfg.Snap.Settings("imap", netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1"), name)
		c := tlsconf.NewCache()
		for _, st := range cfg.Snap.AllSettings() {
			st.MinProtocol = "TLSv1.2"
			if st == named {
				st.MinProtocol, st.AltCertFile = "TLSv1.3", alt
			}
			b, err := c.Build(st)
			if err != nil {
				t.Fatal(err)
			}
			cfg.TLS[st] = b
		}
	}
}

// Imap_literal_minus is read once, before SNI, for the parser and the
// capability list, and the parser after STARTTLS has no LITERAL- limit.
func TestLiteralMinusBeforeSNIAndSTARTTLS(t *testing.T) {
	minus := func(_ *Deps, cfg *Config) {
		named := cfg.Snap.Settings("imap", netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1"), "alt.lab.test")
		for _, st := range cfg.Snap.AllSettings() {
			st.IMAPLiteralMinus, st.IMAPCapability, st.IMAPCapabilityOther = st != named, "IMAP4rev1 LITERAL-", "IMAP4rev1 LITERAL+"
			if st == named {
				st.IMAPCapability, st.IMAPCapabilityOther = st.IMAPCapabilityOther, st.IMAPCapability
			}
		}
	}
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), minus)
	nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(nc, &tls.Config{ServerName: "alt.lab.test", RootCAs: testRoots()})
	c := &client{t: t, c: tc, r: bufio.NewReader(tc)}
	if err := tc.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if l := c.line(); !strings.Contains(l, "LITERAL-") {
		t.Errorf("greeting after SNI: %q", l)
	}
	c.send("b NOOP {5000+}\r\n")
	if l := c.line(); l != "* BYE Non-synchronizing literal size too large" {
		t.Errorf("LITERAL+ of 5000 after SNI: %q", l)
	}
	h = newHarness(t, "imap", labUsers, withTLS(t), minus)
	c = h.dial()
	c.line()
	c.send("s STARTTLS\r\n")
	c.line()
	tc = tls.Client(c.c, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI})
	c = &client{t: t, c: tc, r: bufio.NewReader(tc)}
	if err := tc.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	c.send("a CAPABILITY\r\n")
	if l := strings.Join(c.until("a "), "\n"); !strings.Contains(l, "LITERAL-") {
		t.Errorf("CAPABILITY after STARTTLS: %q", l)
	}
	c.send("b NOOP {5000+}\r\n")
	if l, err := c.tryLine(500 * time.Millisecond); err == nil {
		t.Errorf("LITERAL+ of 5000 after STARTTLS: %q", l)
	}
}

// Auth_client_request_continue sends the binding once, with the response
// after it is made, and not with the later ones.
func TestChannelBindingSentOnce(t *testing.T) {
	rec := &recorder{}
	path := filepath.Join(t.TempDir(), "auth-client")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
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
				r := bufio.NewReader(c)
				if _, err := c.Write([]byte("VERSION\t1\t3\nMECH\tSCRAM-SHA-256-PLUS\tmutual-auth\tchannel-binding\nSPID\t1\nCUID\t1\nCOOKIE\t00\nDONE\n")); err != nil {
					return
				}
				conts := 0
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					l = strings.TrimSuffix(l, "\n")
					rec.add(l)
					f := strings.Split(l, "\t")
					var reply string
					switch {
					case f[0] == "AUTH":
						reply = "CONT\t" + f[1] + "\t" + b64("server-first") + "\tchannel_binding=tls-exporter\n"
					case f[0] == "CONT" && conts == 0:
						conts++
						reply = "CONT\t" + f[1] + "\t" + b64("server-second") + "\n"
					case f[0] == "CONT":
						reply = "FAIL\t" + f[1] + "\n"
					}
					if reply == "" {
						continue
					}
					if _, err := io.WriteString(c, reply); err != nil {
						return
					}
				}
			}()
		}
	}()
	auth := func(d *Deps, _ *Config) { d.Auth = &authclient.Client{Path: path, Timeout: 5 * time.Second} }
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), auth)
	cl, _ := tlsClient(t, h, &tls.Config{MinVersion: tls.VersionTLS13})
	cl.line()
	cl.send("a AUTHENTICATE SCRAM-SHA-256-PLUS " + b64("p=tls-exporter,,n=alice,r=x") + "\r\n")
	cl.line()
	cl.send(b64("first") + "\r\n")
	cl.line()
	cl.send(b64("second") + "\r\n")
	cl.line()
	var conts []string
	for _, l := range rec.all() {
		if strings.HasPrefix(l, "CONT\t") {
			conts = append(conts, l)
		}
	}
	if len(conts) != 2 || !strings.Contains(conts[0], "\tchannel_binding=") || strings.Contains(conts[1], "channel_binding") {
		t.Errorf("CONT lines %q, want the binding on the first only", conts)
	}
}
