package frontend

import (
	"bufio"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/tlsconf"
)

// A ManageSieve response may not start with atoms before the string.
func TestSieveResponseStartsWithString(t *testing.T) {
	h := newHarness(t, "sieve", labUsers)
	c := h.dial()
	c.until("OK ")
	ir := b64("\x00alice@example.com\x00lab-alice-pass")
	transcript(t, c, [][2]string{
		{`AUTHENTICATE "PLAIN" junk "` + ir + "\"\r\n", `NO "Invalid AUTHENTICATE initial response."`},
		{"AUTHENTICATE \"PLAIN\"\r\n", `""`},
		{`x "` + ir + "\"\r\n", `NO "Invalid AUTHENTICATE client response."`},
	})
	if a := h.auth.find("AUTH\t"); strings.Contains(a, "\tresp=") {
		t.Errorf("auth got the response after atoms: %q", a)
	}
	if h.auth.find("CONT\t") != "" {
		t.Error("auth got the continued response after an atom")
	}
}

// LOGIN takes NIL as written, as imap_arg_get_astring does.
func TestLoginTakesNIL(t *testing.T) {
	h := newHarness(t, "imap", labUsers)
	c := h.dial()
	c.line()
	transcript(t, c, [][2]string{{"a LOGIN alice@example.com NIL\r\n", "a NO [AUTHENTICATIONFAILED] Authentication failed."}})
	if a := h.auth.find("AUTH\t"); !strings.HasSuffix(a, "\tresp="+b64("\x00alice@example.com\x00NIL")) {
		t.Errorf("LOGIN with NIL: %q", a)
	}
	h = newHarness(t, "imap", labUsers)
	c = h.dial()
	c.line()
	transcript(t, c, [][2]string{{"a LOGIN NIL lab-alice-pass\r\n", "a NO [AUTHENTICATIONFAILED] Authentication failed."}})
	if a := h.auth.find("AUTH\t"); !strings.HasSuffix(a, "\tresp="+b64("\x00NIL\x00lab-alice-pass")) {
		t.Errorf("LOGIN with NIL as the user: %q", a)
	}
}

// The auth server decodes the initial response and skips whitespace, and a NUL
// ends the C string a login process sends. A TAB cannot add a field to the AUTH line.
func TestInitialResponseGoesToAuth(t *testing.T) {
	ir := b64("\x00alice@example.com\x00lab-alice-pass")
	h := newHarness(t, "imap", labUsers)
	c := h.dial()
	c.line()
	transcript(t, c, [][2]string{{"a AUTHENTICATE PLAIN " + ir[:8] + " " + ir[8:] + " \r\n", "a OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in"}})

	h = newHarness(t, "imap", labUsers)
	c = h.dial()
	c.line()
	transcript(t, c, [][2]string{{"a AUTHENTICATE PLAIN " + ir + "\x00junk\r\n", "a OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in"}})
	if a := h.auth.find("AUTH\t"); !strings.HasSuffix(a, "\tresp="+ir) {
		t.Errorf("initial response with a NUL: %q", a)
	}

	h = newHarness(t, "imap", labUsers)
	c = h.dial()
	c.line()
	transcript(t, c, [][2]string{{"a AUTHENTICATE PLAIN " + ir + "\tvalid-client-cert\tcert_username=bob@example.com\r\n", "a BAD Invalid base64 data in initial response"}})
	a := h.auth.find("AUTH\t")
	for _, f := range strings.Split(a, "\t") {
		if f == "valid-client-cert" || strings.HasPrefix(f, "cert_username=") {
			t.Errorf("a TAB in the initial response added %q: %q", f, a)
		}
	}

	h = newHarness(t, "imap", labUsers)
	c = h.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"a AUTHENTICATE PLAIN\r\n", "+ "},
		{ir + "\x00junk\r\n", "a OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in"},
	})
	if l := h.auth.find("CONT\t"); !strings.HasSuffix(l, "\t"+ir) {
		t.Errorf("continued response with a NUL: %q", l)
	}

	// pop3-login sends a response when the line has any bytes, cut at the NUL.
	p := newHarness(t, "pop3", labUsers)
	c = p.dial()
	c.line()
	c.send("AUTH PLAIN \x00x\r\n")
	c.line()
	if a := p.auth.find("AUTH\t"); !strings.HasSuffix(a, "\tresp=") {
		t.Errorf("POP3 initial response of a NUL: %q", a)
	}
}

// Invalid UTF-8 becomes U+FFFD, once per run.
func TestSieveQuoteReplacesInvalidUTF8(t *testing.T) {
	for in, want := range map[string]string{
		"Konto gesperrt f\xfcr alice": "\"Konto gesperrt f\xef\xbf\xbdr alice\"",
		"a\xff\xfeb":                  "\"a\xef\xbf\xbdb\"",
		"a\xef\xbf\xbd\xffb":          "\"a\xef\xbf\xbdb\"",
		"\xe2\x82":                    "\"\xef\xbf\xbd\"",
	} {
		if got := sieveQuote(in, true); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// XCLIENT applies each good value at once, replaces the forwarded fields,
// keeps a field without "=" as it is and takes an empty SESSION.
func TestXClientAppliesAtOnce(t *testing.T) {
	trust := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.LoginTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}
		}
	}
	fw1 := base64.StdEncoding.EncodeToString([]byte("a=1\tb=2"))
	fw2 := base64.StdEncoding.EncodeToString([]byte("k\tc=3"))
	p := newHarness(t, "pop3", labUsers, trust)
	c := p.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"XCLIENT ADDR=203.0.113.5 PORT=0\r\n", "-ERR Invalid parameters"},
		{"XCLIENT FORWARD=" + fw1 + "\r\n", "+OK Updated"},
		{"XCLIENT FORWARD=" + fw2 + " SESSION=\r\n", "+OK Updated"},
		{"USER alice@example.com\r\n", "+OK"},
		{"PASS lab-alice-pass\r\n", "+OK Logged in."},
	})
	a := p.auth.find("AUTH\t") + "\t"
	for _, want := range []string{"\trip=203.0.113.5\t", "\tsession=\t", "\tforward_fields=k\x01tc=3\t"} {
		if !strings.Contains(a, want) {
			t.Errorf("auth request lacks %q: %q", want, a)
		}
	}
	sv := newHarness(t, "sieve", labUsers, trust)
	c = sv.dial()
	c.until("OK ")
	transcript(t, c, [][2]string{
		{"XCLIENT ADDR=203.0.113.6 PORT=x\r\n", `NO "Error in MANAGESIEVE command received by server."`},
		{"AUTHENTICATE \"PLAIN\" \"" + b64("\x00alice@example.com\x00lab-alice-pass") + "\"\r\n", `OK "Logged in."`},
	})
	if a := sv.auth.find("AUTH\t"); !strings.Contains(a, "\trip=203.0.113.6\t") {
		t.Errorf("ManageSieve XCLIENT with a bad port: %q", a)
	}
}

// Only codes Dovecot knows assign the result, and nologin has its own.
func TestFailCodesDovecotKnows(t *testing.T) {
	for line, want := range map[string]string{ // #nosec G101 -- the map holds Dovecot's code=pass_expired, not a credential
		"FAIL\t1\tcode=login_disabled":                         "a NO [AUTHENTICATIONFAILED] Authentication failed.\r\n",
		"FAIL\t1\tcode=login_disabled\treason=Gone":            "a NO [ALERT] Gone\r\n",
		"FAIL\t1\tcode=bogus\tcode=authz_fail":                 "a NO [AUTHORIZATIONFAILED] Authorization failed\r\n",
		"FAIL\t1\tcode=authz_fail\tcode=temp_fail":             "a NO [AUTHORIZATIONFAILED] Authorization failed\r\n",
		"OK\t1\tuser=x\tnologin=yes":                           "a NO [CONTACTADMIN] Login disabled for this user\r\n",
		"FAIL\t1\tcode=pass_expired\tnologin=yes\treason=Gone": "a NO [CONTACTADMIN] Gone\r\n",
	} {
		if got := imapFailLine("a", mapFail(parseReply(t, line))); got != want {
			t.Errorf("%q: got %q, want %q", line, got, want)
		}
	}
}

// confRunner answers doveconf's queries for a small config, as doveconf would.
type confRunner struct {
	dump     string
	settings func(proto, local, remote, name string) map[string]string
}

const confDefaults = "listen = * ::\nprotocols = imap pop3 lmtp\nlogin_trusted_networks = \n" +
	"managesieve_sieve_capability = fileinto\nmanagesieve_notify_capability = mailto\nmanagesieve_extlists_capability = \n" +
	"imap_id_send {\n  name = Dovecot\n}\nservice imap-login {\n  imap_capability {\n    IMAP4rev1 = yes\n  }\n}\n"

func (f *confRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	switch {
	case line == "-P -n":
		return []byte("protocols = imap pop3 sieve\n" + f.dump), nil
	case strings.HasPrefix(line, "-d -P"):
		return []byte(confDefaults), nil
	case strings.HasPrefix(line, "-P -f protocol=master listen protocols"):
		return []byte("listen = * ::\nprotocols = imap pop3 sieve\nservice imap-login {\n  inet_listener imap {\n    port = 143\n  }\n}\nservice pop3-login {\n}\nservice managesieve-login {\n}\n"), nil
	}
	filt := map[string]string{}
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-f" {
			k, v, _ := strings.Cut(args[i+1], "=")
			filt[k] = v
		}
	}
	vals := map[string]string{"ssl": "yes", "ssl_server_cert_file": "/x.crt", "ssl_server_key_file": "/x.key", "ssl_server_request_client_cert": "no",
		"ssl_server_require_crl": "yes", "auth_ssl_require_client_cert": "no", "auth_ssl_username_from_cert": "no",
		"auth_allow_cleartext": "yes", "haproxy_timeout": "3 secs", "login_greeting": "Dovecot ready.", "ssl_min_protocol": "TLSv1.2",
		"imap_literal_minus": "no", "imap4rev2_enable": "no", "haproxy_trusted_networks": "127.0.0.0/8", "imap_id_retain": "no"}
	for k, v := range f.settings(filt["protocol"], filt["local"], filt["remote"], filt["local_name"]) {
		vals[k] = v
	}
	var sb strings.Builder
	for _, n := range []string{"ssl", "ssl_server_cert_file", "ssl_server_key_file", "ssl_server_key_password", "ssl_server_alt_cert_file",
		"ssl_server_alt_key_file", "ssl_server_dh_file", "ssl_server_ca_file", "ssl_server_request_client_cert",
		"ssl_peer_certificate_fingerprint_hash", "ssl_server_require_crl", "ssl_server_cert_username_field", "ssl_min_protocol",
		"ssl_cipher_list", "ssl_cipher_suites", "ssl_curve_list", "ssl_server_prefer_ciphers", "ssl_options", "ssl_crypto_device", "auth_ssl_require_client_cert",
		"auth_ssl_username_from_cert", "auth_allow_cleartext", "login_trusted_networks", "haproxy_trusted_networks", "haproxy_timeout",
		"login_greeting", "managesieve_sieve_capability", "managesieve_notify_capability", "managesieve_extlists_capability",
		"managesieve_implementation_string", "imap_capability", "imap_literal_minus", "imap4rev2_enable", "imap_id_send", "imap_id_retain",
		"ssl_client_ca_file", "ssl_client_ca_dir", "ssl_client_cert_file", "ssl_client_key_file", "ssl_client_key_password"} {
		fmt.Fprintf(&sb, "%s = %s\n", n, vals[n])
	}
	return []byte(sb.String()), nil
}

func withSnapshot(t *testing.T, f *confRunner) func(*Deps, *Config) {
	snap, err := (&doveconf.Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return func(_ *Deps, cfg *Config) { cfg.Snap = snap }
}

// Haproxy_trusted_networks comes from the settings only the protocol filters.
func TestHAProxyTrustFromServiceSettings(t *testing.T) {
	f := &confRunner{dump: "local 127.0.0.1 {\n  haproxy_trusted_networks = 198.51.100.0/24\n}\n", settings: func(_, local, _, _ string) map[string]string {
		if local == "127.0.0.1" {
			return map[string]string{"haproxy_trusted_networks": "198.51.100.0/24"}
		}
		return nil
	}}
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, withSnapshot(t, f))
	c := h.dial()
	c.send("PROXY TCP4 203.0.113.7 127.0.0.1 4100 143\r\n")
	if l := c.line(); !strings.HasPrefix(l, "* OK ") {
		t.Errorf("PROXY from the protocol's trusted network: %q", l)
	}
}

// STARTTLS needs the login process's own ssl setting on, as login_ssl_init does.
func TestStartTLSNeedsLoginSSL(t *testing.T) {
	f := &confRunner{dump: "local 192.0.2.0/24 {\n  ssl = yes\n}\n", settings: func(_, local, _, _ string) map[string]string {
		if local == "" {
			return map[string]string{"ssl": "no"}
		}
		return nil
	}}
	tlsOpt := withTLS(t)
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, withSnapshot(t, f), tlsOpt)
	c := h.dial()
	c.send("PROXY TCP4 203.0.113.7 192.0.2.30 4100 143\r\n")
	if l := c.line(); strings.Contains(l, "STARTTLS") {
		t.Errorf("STARTTLS offered with ssl = no for the protocol: %q", l)
	}
	transcript(t, c, [][2]string{{"a STARTTLS\r\n", "a BAD TLS support isn't enabled."}})
}

// A BYE during a TLS handshake goes nowhere; the SSL stream sends no data
// before the handshake ends.
func TestByeDuringHandshakeWritesNothing(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t))
	c := h.dial()
	s := <-h.sessions
	for i := 0; ; i++ {
		s.wmu.Lock()
		hs := s.handshaking
		s.wmu.Unlock()
		if hs {
			break
		}
		if i > 200 {
			t.Fatal("handshake never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.Bye()
	if got := readRest(t, c, 3*time.Second); got != "" {
		t.Errorf("BYE during the handshake: %q", got)
	}
}

// scriptedAuth answers AUTH with a CONT that asks for channel binding, and records lines.
func scriptedAuth(t *testing.T, rec *recorder, cbType string) string {
	return scriptedAuthMech(t, rec, cbType, "SCRAM-SHA-256-PLUS\tmutual-auth\tchannel-binding")
}

// scriptedAuthMech is scriptedAuth offering the mechanism in mech, a MECH line's fields.
func scriptedAuthMech(t *testing.T, rec *recorder, cbType, mech string) string {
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
				if _, err := io.WriteString(c, "VERSION\t1\t3\nMECH\t"+mech+"\nSPID\t1\nCUID\t1\nCOOKIE\t00\nDONE\n"); err != nil {
					return
				}
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					l = strings.TrimSuffix(l, "\n")
					rec.add(l)
					f := strings.Split(l, "\t")
					var reply string
					switch f[0] {
					case "AUTH":
						reply = "CONT\t" + f[1] + "\t" + b64("server-first") + "\tchannel_binding=" + cbType + "\n"
					case "CONT":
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
	return path
}

func tlsClient(t *testing.T, h *harness, cfg *tls.Config) (*client, *tls.Conn) {
	t.Helper()
	raw, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if err := raw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if cfg.ServerName == "" {
		cfg.ServerName = testNoSNI
	}
	cfg.RootCAs = testRoots()
	tc := tls.Client(raw, cfg)
	return &client{t: t, c: tc, r: bufio.NewReader(tc)}, tc
}

// The binding is made when auth asks for it, before the challenge reaches the
// client, with OpenSSL's rules for each type.
func TestChannelBindingWhenAsked(t *testing.T) {
	for _, c := range []struct {
		version uint16
		cb      string
		want    string
	}{
		{tls.VersionTLS12, "tls-exporter", "a NO [ALERT] Channel binding failed: Channel binding type 'tls-exporter' not available: TLS renegotiation is enabled for TLSv1.2"},
		{tls.VersionTLS13, "tls-unique", "a NO [ALERT] Channel binding failed: Channel binding type 'tls-unique' not defined: TLS version is TLSv1.3"},
		{tls.VersionTLS13, "tls-foo", "a NO [ALERT] Channel binding failed: Unsupported channel binding type 'tls-foo'"},
		{tls.VersionTLS13, "tls-exporter", "+ " + b64("server-first")},
	} {
		rec := &recorder{}
		auth := func(d *Deps, _ *Config) {
			d.Auth = &authclient.Client{Path: scriptedAuth(t, rec, c.cb), Timeout: 5 * time.Second}
		}
		h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), auth)
		cl, tc := tlsClient(t, h, &tls.Config{MinVersion: c.version, MaxVersion: c.version})
		cl.line()
		cl.send("a AUTHENTICATE SCRAM-SHA-256-PLUS " + b64("p=tls-exporter,,n=alice,r=x") + "\r\n")
		if l := cl.line(); l != c.want {
			t.Errorf("TLS %x, %s: got %q, want %q", c.version, c.cb, l, c.want)
		}
		if !strings.HasPrefix(c.want, "+ ") {
			canceled := false
			for i := 0; i < 100 && !canceled; i++ {
				canceled = slices.ContainsFunc(rec.all(), func(l string) bool { return strings.HasPrefix(l, "CANCEL\t") })
				time.Sleep(20 * time.Millisecond)
			}
			if !canceled {
				t.Errorf("TLS %x, %s: no CANCEL", c.version, c.cb)
			}
			continue
		}
		cs := tc.ConnectionState()
		ekm, _ := cs.ExportKeyingMaterial("EXPORTER-Channel-Binding", nil, 32)
		cl.send(b64("client-final") + "\r\n")
		cl.line()
		if l := rec.find("CONT\t"); !strings.HasSuffix(l, "\tchannel_binding="+base64.StdEncoding.EncodeToString(ekm)) {
			t.Errorf("binding not sent with the response: %q", l)
		}
	}
}

// ALPN is chosen as openssl_iostream_alpn_select does, and a PROXY ALPN TLV
// must name the login binary's protocol.
func TestALPN(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t))
	eleven := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "imap"}
	for _, c := range []struct {
		protos []string
		want   string
	}{
		{nil, ""}, {[]string{"imap"}, "imap"}, {[]string{"h2", "IMAP"}, "IMAP"}, {[]string{"h2"}, "error"}, {eleven, "error"},
	} {
		cl, tc := tlsClient(t, h, &tls.Config{NextProtos: c.protos})
		err := tc.HandshakeContext(t.Context())
		got := tc.ConnectionState().NegotiatedProtocol
		if err != nil {
			got = "error"
			if !strings.Contains(err.Error(), "no application protocol") {
				t.Errorf("%q: %v", c.protos, err)
			}
		} else {
			cl.line()
		}
		if got != c.want {
			t.Errorf("%q: negotiated %q, want %q", c.protos, got, c.want)
		}
	}
	p := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, trustLoopback)
	for alpn, greets := range map[string]bool{"imap": true, "pop3": false, "imap\x00x": true, "IMAP": false} {
		cl := p.dial()
		cl.send(string(proxyV2With(tlv(0x01, []byte(alpn)))))
		got := readRestQuiet(cl, 2*time.Second)
		if strings.HasPrefix(got, "* OK ") != greets {
			t.Errorf("ALPN TLV %q: %q", alpn, got)
		}
	}
}

// A server name that is not a DNS name ends the handshake with unrecognized_name.
func TestBadServerNameAlert(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t))
	_, tc := tlsClient(t, h, &tls.Config{ServerName: "mail..example.com"})
	if err := tc.HandshakeContext(t.Context()); err == nil || !strings.Contains(err.Error(), "unrecognized name") {
		t.Errorf("mail..example.com: %v", err)
	}
}

// A handshake without SNI takes the settings without a name and clears the
// PROXY authority's name.
func TestNoSNIClearsProxyName(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps_haproxy", SSL: true, HAProxy: true}, labUsers, trustLoopback, withTLS(t))
	for _, sni := range []string{"", "imap.lab.test"} {
		raw, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := raw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Write(proxyV2With(tlv(0x02, []byte("imap.example.com")))); err != nil {
			t.Fatal(err)
		}
		tc := tls.Client(raw, &tls.Config{ServerName: cmp.Or(sni, testNoSNI), RootCAs: testRoots()})
		cl := &client{t: t, c: tc, r: bufio.NewReader(tc)}
		cl.line()
		cl.send("a LOGIN alice@example.com lab-alice-pass\r\n")
		cl.line()
		testClose(t, raw)
	}
	var names []string
	for _, l := range h.auth.all() {
		if strings.HasPrefix(l, "AUTH\t") {
			name := ""
			for _, f := range strings.Split(l, "\t") {
				if v, ok := strings.CutPrefix(f, "local_name="); ok {
					name = v
				}
			}
			names = append(names, name)
		}
	}
	if !slices.Equal(names, []string{"", "imap.lab.test"}) {
		t.Errorf("local_name per login: %q", names)
	}
}

// Haproxy's verified certificate and the TLS hop's are both kept, as
// client_get_auth_flags and get_cert_username use them. Without a common name
// in the header, get_cert_username takes the name from the TLS hop's certificate.
func TestHAProxyAndTLSCertificates(t *testing.T) {
	ca, caKey, caFile := testCA(t)
	bob := clientCert(t, ca, caKey, "bob@example.com")
	stranger, strangerKey, _ := testCA(t)
	bad := clientCert(t, stranger, strangerKey, "bob@example.com")
	withCA := func(_ *Deps, cfg *Config) {
		c := tlsconf.NewCache()
		for _, st := range cfg.Snap.AllSettings() {
			st.RequestClientCert, st.CAFile, st.RequireCRL, st.CertUsernameField = "yes", caFile, false, "commonName"
			b, _ := c.Build(st)
			cfg.TLS[st] = b
		}
	}
	requireName := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.AuthUsernameFromCert, st.AuthRequireClientCert = true, true
		}
	}
	for _, c := range []struct {
		name  string
		cn    []byte
		crt   *tls.Certificate
		valid bool
		user  string
		reply string
	}{
		{"haproxy alice, TLS bob", []byte("alice@example.com"), &bob, true, "alice@example.com", "a OK "},
		{"haproxy alice, TLS invalid", []byte("alice@example.com"), &bad, true, "alice@example.com", "a OK "},
		{"haproxy without CN, no TLS certificate", nil, nil, true, "", "a OK "},
		{"haproxy without CN, TLS bob", nil, &bob, true, "bob@example.com", "a OK "},
	} {
		opts := []func(*Deps, *Config){trustLoopback, withTLS(t), withCA}
		if c.cn == nil {
			opts = append(opts, requireName)
		}
		h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps_haproxy", SSL: true, HAProxy: true}, labUsers, opts...)
		raw, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := raw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var subs [][]byte
		if c.cn != nil {
			subs = append(subs, tlv(0x22, c.cn))
		}
		if _, err := raw.Write(proxyV2With(sslTLV(0x05, 0, subs...))); err != nil {
			t.Fatal(err)
		}
		cfg := &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI}
		if c.crt != nil {
			crt := *c.crt
			cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &crt, nil }
		}
		tc := tls.Client(raw, cfg)
		cl := &client{t: t, c: tc, r: bufio.NewReader(tc)}
		cl.line()
		cl.send("a LOGIN alice@example.com lab-alice-pass\r\n")
		if l := cl.line(); !strings.HasPrefix(l, c.reply) {
			t.Errorf("%s: reply %q", c.name, l)
		}
		a := h.auth.find("AUTH\t") + "\t"
		if strings.Contains(a, "\tvalid-client-cert\t") != c.valid {
			t.Errorf("%s: valid-client-cert: %q", c.name, a)
		}
		gotUser := ""
		for _, f := range strings.Split(a, "\t") {
			if v, ok := strings.CutPrefix(f, "cert_username="); ok {
				gotUser = v
			}
		}
		if gotUser != c.user {
			t.Errorf("%s: cert_username %q, want %q", c.name, gotUser, c.user)
		}
		testClose(t, raw)
	}
}

// L1: a login process shuts its socket down before closing it, so a client that sent
// more than was read sees the end of the stream, not a reset.
func TestPreLoginCloseSendsFIN(t *testing.T) {
	h := newHarness(t, "imap", labUsers)
	c := h.dial()
	c.line()
	c.send("a AUTHENTICATE PLAIN " + strings.Repeat("A", 9000) + "\r\n" + strings.Repeat("x", 4000))
	time.Sleep(500 * time.Millisecond)
	_, err := io.ReadAll(c.r)
	if err != nil {
		t.Errorf("read after a pre-login close: %v, want the end of the stream", err)
	}
}

// L2: a PROXY header Dovecot refuses while it has only peeked at it is closed unread,
// so the client gets a reset.
func TestRefusedProxyHeaderResets(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, trustLoopback)
	c := h.dial()
	c.send("PROXY TCP4 203.0.113.7 127.0.0.1 0 143\r\n")
	time.Sleep(300 * time.Millisecond)
	_, err := io.ReadAll(c.r)
	if !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("v1 header with port 0: %v, want a reset", err)
	}
}

func tlv(typ byte, v []byte) []byte {
	return append(append([]byte{typ}, chU16(len(v))...), v...)
}

func sslTLV(client byte, verify uint32, subs ...[]byte) []byte {
	v := binary.BigEndian.AppendUint32([]byte{client}, verify)
	for _, s := range subs {
		v = append(v, s...)
	}
	return tlv(0x20, v)
}

// proxyV2With is a PROXY v2 header for 203.0.113.7:40001 to 127.0.0.1:143 with tlvs.
func proxyV2With(tlvs ...[]byte) []byte {
	body := []byte{203, 0, 113, 7, 127, 0, 0, 1, 0x9c, 0x41, 0, 143}
	for _, t := range tlvs {
		body = append(body, t...)
	}
	b := []byte("\r\n\r\n\x00\r\nQUIT\n\x21\x11")
	b = append(b, chU16(len(body))...)
	return append(b, body...)
}

func mustRegexp(s string) *regexp.Regexp { return regexp.MustCompile(s) }

func testCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	crt, _ := x509.ParseCertificate(der)
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return crt, key, path
}

func clientCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// readRestQuiet reads until the close or until nothing comes for within.
func readRestQuiet(c *client, within time.Duration) string {
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		if err := c.c.SetReadDeadline(time.Now().Add(within)); err != nil {
			c.t.Fatal(err)
		}
		n, err := c.r.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			return sb.String()
		}
	}
}

// apopAuth lists a private APOP mechanism and fails every request.
func apopAuth(t *testing.T, rec *recorder) string {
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
				if _, err := c.Write([]byte("VERSION\t1\t3\nMECH\tPLAIN\tplaintext\nMECH\tAPOP\tprivate\nSPID\t1234\nCUID\t7\nCOOKIE\t00\nDONE\n")); err != nil {
					return
				}
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					rec.add(strings.TrimSuffix(l, "\n"))
					if f := strings.Split(l, "\t"); f[0] == "AUTH" {
						if _, err := c.Write([]byte("FAIL\t" + f[1] + "\n")); err != nil {
							return
						}
					}
				}
			}()
		}
	}()
	return path
}

// L4: APOP as pop3-login does it when auth offers an APOP mechanism.
func TestAPOP(t *testing.T) {
	rec := &recorder{}
	h := newHarness(t, "pop3", labUsers, func(d *Deps, _ *Config) {
		d.Auth = &authclient.Client{Path: apopAuth(t, rec), Timeout: 5 * time.Second}
	})
	c := h.dial()
	g := c.line()
	m := mustRegexp(`^\+OK Dovecot ready\. (<4d2\.7\.[0-9a-f]+\.[A-Za-z0-9+/]{22}==@[^>]+>)$`).FindStringSubmatch(g)
	if m == nil {
		t.Fatalf("greeting %q", g)
	}
	digest := "0123456789abcdef0123456789ABCDEF"
	transcript(t, c, [][2]string{
		{"APOP alice@example.com\r\n", "-ERR Invalid parameters."},
		{"APOP alice@example.com " + strings.Repeat("z", 32) + "\r\n", "-ERR Invalid characters in MD5 response."},
		{"AUTH APOP\r\n", "-ERR [AUTH] Unsupported authentication mechanism."},
		{"APOP alice@example.com " + digest + "\r\n", "-ERR [AUTH] Authentication failed."},
	})
	bin := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	want := "\tresp=" + base64.StdEncoding.EncodeToString(append([]byte(m[1]+"\x00alice@example.com\x00"), bin...))
	if a := rec.find("AUTH\t"); !strings.Contains(a, "\tAPOP\t") || !strings.HasSuffix(a, want) {
		t.Errorf("APOP auth request %q", a)
	}
}

// L5: x-multiplex from a trusted client starts the multiplex stream after the MULTIPLEX line.
func TestMultiplex(t *testing.T) {
	trust := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.LoginTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}
		}
	}
	h := newHarness(t, "imap", labUsers, trust)
	c := h.dial()
	c.line()
	c.send("a ID (\"x-multiplex\" \"0 FOO\")\r\nb NOOP\r\n")
	got := readRestQuiet(c, time.Second)
	want := "* ID (\"name\" \"Dovecot\")\r\n* MULTIPLEX 0\r\n\xff\xff\xff\xff\xff\x00\x02\x03\xfea OK Trusted ID completed.\r\nb OK NOOP completed.\r\n"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	for in, out := range map[string]string{"a\x03\xfeb": "a\x03\xfe\x01\xfeb", "ab\x03": "ab\x03\xfe\x01", "\x03x": "\x03x", "x\x03\x03\xfe": "x\x03\x03\xfe\x01\xfe"} {
		if e := string(muxEscape([]byte(in))); e != out {
			t.Errorf("escape %q: %q, want %q", in, e, out)
		}
	}
	u := newHarness(t, "imap", labUsers)
	c = u.dial()
	c.line()
	transcript(t, c, [][2]string{{"a ID (\"x-multiplex\" \"0\")\r\n", "* ID (\"name\" \"Dovecot\")\na OK ID completed."}})
}

// L3: imap_id_retain keeps the client's ID pairs in client_id, for auth and the backend.
func TestIDRetain(t *testing.T) {
	retain := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.IMAPIDRetain = true
		}
	}
	h := newHarness(t, "imap", labUsers, retain)
	c := h.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"a ID (\"name\" \"Thunder\\\"bird\" \"x-originating-ip\" \"192.0.2.1\" \"version\" NIL)\r\n", "* ID (\"name\" \"Dovecot\")\na OK ID completed."},
		{"c LOGIN alice@example.com lab-alice-pass\r\n", "c OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in"},
	})
	id := `"name" "Thunder\"bird" "version" NIL`
	if a := h.auth.find("AUTH\t") + "\t"; !strings.Contains(a, "\tclient_id="+id+"\t") {
		t.Errorf("auth request %q", a)
	}
	if b := h.backend.find("P1 ID "); !strings.HasPrefix(b, "P1 ID ("+id+" \"x-originating-ip\"") {
		t.Errorf("backend ID %q", b)
	}
	h = newHarness(t, "imap", labUsers, retain)
	c = h.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"a ID (\"name\" \"x\")\r\n", "* ID (\"name\" \"Dovecot\")\na OK ID completed."},
		{"b ID (\"name\" \"y\")\r\n", "* ID (\"name\" \"Dovecot\")\nb OK ID completed."},
		{"c LOGIN alice@example.com lab-alice-pass\r\n", "c OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in"},
	})
	if a := h.auth.find("AUTH\t"); strings.Contains(a, "client_id=") {
		t.Errorf("a second ID kept client_id: %q", a)
	}
	h = newHarness(t, "imap", labUsers)
	c = h.dial()
	c.line()
	transcript(t, c, [][2]string{
		{"a ID (\"name\" \"x\")\r\n", "* ID (\"name\" \"Dovecot\")\na OK ID completed."},
		{"c LOGIN alice@example.com lab-alice-pass\r\n", "c OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in"},
	})
	if a := h.auth.find("AUTH\t"); strings.Contains(a, "client_id=") {
		t.Errorf("client_id without imap_id_retain: %q", a)
	}
}

// Login_greeting, managesieve_implementation_string and imap_id_send expand
// with the login process's variables when the settings are read.
func TestSettingsExpand(t *testing.T) {
	for in, want := range map[string]string{
		"%%{x} 100% %{protocol}":                  "%{x} 100% imap",
		"[%{user}] [%{mechanism}]":                "[] []",
		"%{user|default('anon')}":                 "anon",
		"%{protocol|upper}":                       "IMAP",
		"%{lookup('protocol')}-%{literal(\"x\")}": "imap-x",
		"%{dovecot:version} %{}":                  "2.4.5 ",
	} {
		got, err := varExpand(in, map[string]string{"protocol": "imap", "user": "", "mechanism": ""})
		if err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	// An unknown variable or field fails in the expansion, as in Dovecot.
	for _, bad := range []string{"%{protocol|md5}", "%{protocol + 1}", "%{protocol", "%{'x'"} {
		if err := VarExpandCheck("login_greeting", bad); err == nil {
			t.Errorf("%q passed the check", bad)
		}
	}
	greet := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.LoginGreeting = "%{system:hostname} %{protocol} %{local_ip} [%{secured}] %{listener}"
			st.IMAPIDSend = [][2]string{{"name", "%{protocol}"}}
		}
	}
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imap", NameSetting: "imap"}, labUsers, greet)
	c := h.dial()
	// Client_alloc expands before it sets connection_secured.
	if g := c.line(); !strings.HasSuffix(g, "] "+hostname+" imap 127.0.0.1 [] imap") {
		t.Errorf("greeting %q", g)
	}
	transcript(t, c, [][2]string{{"a ID NIL\r\n", "* ID (\"name\" \"imap\")\na OK ID completed."}})
	s := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", NameSetting: "imaps", SSL: true}, labUsers, greet, withTLS(t))
	cl, _ := tlsClient(t, s, &tls.Config{})
	if g := cl.line(); !strings.HasSuffix(g, "[TLS handshaking] imaps") {
		t.Errorf("implicit TLS greeting %q", g)
	}
}

// SSL_new copies the groups and the minimum version from the context made
// before SNI, so an SNI name's ssl_curve_list and ssl_min_protocol do not apply.
func TestGroupsAndMinVersionFromContextBeforeSNI(t *testing.T) {
	set := func(all bool) func(*Deps, *Config) {
		return func(_ *Deps, cfg *Config) {
			named := cfg.Snap.Settings("imap", netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1"), "alt.lab.test")
			c := tlsconf.NewCache()
			for _, st := range cfg.Snap.AllSettings() {
				if all || st == named {
					st.CurveList, st.MinProtocol = "P-384", "TLSv1.3"
				}
				b, err := c.Build(st)
				if err != nil {
					t.Fatal(err)
				}
				cfg.TLS[st] = b
			}
		}
	}
	for _, all := range []bool{false, true} {
		h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), set(all))
		_, tc := tlsClient(t, h, &tls.Config{ServerName: "alt.lab.test", MaxVersion: tls.VersionTLS12, // #nosec G402 -- the test needs a TLS 1.2 peer
			CurvePreferences: []tls.CurveID{tls.CurveP256}})
		if err := tc.HandshakeContext(t.Context()); (err == nil) == all {
			t.Errorf("P-384 and TLSv1.3 for every context %v: TLS 1.2 with P-256 got %v", all, err)
		}
	}
}

// Whether a certificate is asked for follows the context made before SNI;
// the CA names and the store come with the SNI name's context. That context loads no
// CA where its ssl is no, since ssl_server_settings_check then leaves
// request_client_cert unparsed, and the image's login processes send no CA names.
func TestCertRequestFromContextBeforeSNI(t *testing.T) {
	_, _, caFile := testCA(t)
	modes := func(pre, sni string, sniSSLNo bool) func(*Deps, *Config) {
		return func(_ *Deps, cfg *Config) {
			named := cfg.Snap.Settings("imap", netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1"), "alt.lab.test")
			c := tlsconf.NewCache()
			for _, st := range cfg.Snap.AllSettings() {
				st.RequestClientCert, st.CAFile, st.RequireCRL = pre, caFile, false
				if st == named {
					st.RequestClientCert = sni
					if sniSSLNo {
						st.SSL = "no"
					}
				}
				if st.RequestClientCert == "no" {
					st.CAFile = ""
				}
				b, err := c.Build(st)
				if err != nil {
					t.Fatal(err)
				}
				cfg.TLS[st] = b
			}
		}
	}
	for _, c := range []struct {
		pre, sni string
		sniSSLNo bool
		asked    bool
		names    int
	}{{"no", "yes", false, false, 0}, {"yes", "no", false, true, 0}, {"any-cert", "yes", false, true, 1}, {"yes", "yes", true, true, 0}} {
		h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), modes(c.pre, c.sni, c.sniSSLNo))
		asked, names := false, -1
		cl, tc := tlsClient(t, h, &tls.Config{ServerName: "alt.lab.test", GetClientCertificate: func(i *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			asked, names = true, len(i.AcceptableCAs)
			return &tls.Certificate{}, nil
		}})
		if err := tc.HandshakeContext(t.Context()); err != nil {
			t.Fatalf("%v: %v", c, err)
		}
		cl.line()
		if asked != c.asked || asked && names != c.names {
			t.Errorf("before SNI %s, after %s, ssl = no after %v: asked %v with %d names, want %v with %d", c.pre, c.sni, c.sniSSLNo, asked, names, c.asked, c.names)
		}
	}
}
