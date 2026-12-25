package frontend

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
	"dovproxy/internal/tlsconf"
)

// The session reads the fingerprint hash as TLSAtLoad expanded it. A hash
// from an unset variable is empty, so a client certificate's missing fingerprint does
// not refuse the login, as in sasl_proxy_auth_request_info_fill.
func TestFingerprintHashExpandedAtLoad(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeSelfSigned(t, dir, "lab.test")
	ckey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "nobody"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ckey.PublicKey, ckey)
	opt := func(_ *Deps, cfg *Config) {
		c := tlsconf.NewCache()
		cfg.SSLSet = map[*doveconf.Settings]*doveconf.Settings{}
		for _, st := range cfg.Snap.AllSettings() {
			st.CertFile, st.KeyFile, st.DHFile, st.RequestClientCert, st.FingerprintHash = certFile, keyFile, "", "any-cert", "%{nosuch | default('')}"
			st.AltCertFile, st.AltKeyFile, st.CAFile = "", "", ""
			tst, expErr, err := TLSAtLoad(st)
			if err != nil || expErr != nil || tst.FingerprintHash != "" {
				t.Fatal(err, expErr, tst)
			}
			b, err := c.Build(tst)
			if err != nil || b.Err != nil {
				t.Fatal(err, b.Err)
			}
			b.Settings = st
			cfg.TLS[st], cfg.SSLSet[st] = b, tst
		}
	}
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, opt)
	c := h.dial()
	tc := tls.Client(c.c, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: ckey}}})
	tl := &client{t: t, c: tc, r: newReader(tc)}
	tl.line()
	tl.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	reply := tl.until("a ")
	a := h.auth.find("AUTH\t")
	if a == "" || strings.Contains(a, "ssl_client_cert_fp") || strings.Contains(strings.Join(reply, " "), "Unable to validate certificate") {
		t.Errorf("auth request %q, reply %q", a, reply)
	}
}

// The enum and bool ssl settings take load-time variables too, and are parsed
// after the expansion; a value that does not parse fails each lookup.
func TestTLSAtLoadEnumsAndBools(t *testing.T) {
	st := &doveconf.Settings{SSL: "yes", RequestClientCert: "%{literal('yes')}", RequireCRLRaw: "%{literal('no')}", PreferCiphers: "%{literal('server')}",
		ClientRequireValidCert: "%{literal('yes')}"}
	out, expErr, err := TLSAtLoad(st)
	if err != nil || expErr != nil || out.RequestClientCert != "yes" || out.RequireCRL || out.PreferCiphers != "server" || out.ClientRequireValidCert != "yes" {
		t.Fatalf("expanded %+v %v %v", out, expErr, err)
	}
	for _, c := range []struct {
		set  func(*doveconf.Settings)
		want string
	}{
		{func(s *doveconf.Settings) { s.RequestClientCert = "%{literal('maybe')}" },
			"ssl_server settings: Failed to parse configuration: Invalid setting ssl_server_request_client_cert=maybe (before expansion: %{literal('maybe')}): Invalid value: maybe"},
		{func(s *doveconf.Settings) { s.ClientRequireValidCert = "%{nosuch | default('')}" },
			"ssl settings: Failed to parse configuration: Invalid setting ssl_client_require_valid_cert= (before expansion: %{nosuch | default('')}): Invalid boolean value:  (use yes or no)"},
		{func(s *doveconf.Settings) { s.RequireCRLRaw = "%{literal('maybe')}" },
			"ssl_server settings: Failed to parse configuration: Invalid setting ssl_server_require_crl=maybe (before expansion: %{literal('maybe')}): Invalid boolean value: maybe (use yes or no)"},
	} {
		st := &doveconf.Settings{SSL: "yes", RequestClientCert: "no"}
		c.set(st)
		_, expErr, err := TLSAtLoad(st)
		if err != nil || expErr == nil || expErr.Error() != c.want {
			t.Errorf("%v %v, want %s", expErr, err, c.want)
		}
	}
	if _, _, err := TLSAtLoad(&doveconf.Settings{SSL: "yes", RequestClientCert: "%{user}"}); err == nil {
		t.Error("a per-connection variable in ssl_server_request_client_cert loaded")
	}
}

func quietSession() *Session {
	return &Session{cfg: &Config{}, ln: Listener{Proto: "imap"}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// A reload expands login_trusted_networks again and fails when that fails.
func TestReloadExpandsTrustedNetworks(t *testing.T) {
	s := quietSession()
	s.tls, s.certFPErr = &tls.ConnectionState{}, "No hash algorithm configured"
	st := &doveconf.Settings{LoginTrustedNetworksRaw: []string{"127.0.0.0/8", "%{ssl_client_cert_fp}"}}
	if err := s.expandSettings(st, "", expandAlloc); err != nil {
		t.Errorf("client_alloc: %v", err)
	}
	err := s.expandSettings(st, "", expandReload)
	if err == nil || err.Error() != "Failed to parse configuration: Failed to expand login_trusted_networks list key variables: No hash algorithm configured" {
		t.Errorf("reload: %v", err)
	}
}

// The login settings dovproxy does not use fail each lookup whose expansion
// fails.
func TestUnusedLoginSettingsExpanded(t *testing.T) {
	s := quietSession()
	for _, c := range []struct{ name, value, want string }{
		{"login_proxy_rawlog_dir", "/tmp/%{nosuch}", "Failed to parse configuration: Failed to expand login_proxy_rawlog_dir setting variables: Unknown variable 'nosuch'"},
		{"login_plugins", "%{system:}", "Failed to parse configuration: Failed to expand login_plugins list key variables: system: Unsupported field ''"},
	} {
		st := &doveconf.Settings{LoginUnused: [][2]string{{c.name, c.value}}}
		for _, mode := range []expandMode{expandAlloc, expandReload, expandHandshake} {
			if err := s.expandSettings(st, "", mode); err == nil || err.Error() != c.want {
				t.Errorf("%s, mode %d: %v", c.name, mode, err)
			}
		}
	}
	if err := s.expandSettings(&doveconf.Settings{LoginUnused: [][2]string{{"login_socket_path", "%{protocol}"}}}, "", expandAlloc); err != nil {
		t.Error(err)
	}
}

// Only Dovecot's filters dovproxy does not port, and arithmetic, refuse the
// load; any other name fails in the expansion with Dovecot's text.
func TestUnknownNamesFailInTheExpansion(t *testing.T) {
	for _, v := range []string{"%{nosuch}", "%{system:nosuch}", "%{system:os | nosuch}", "%{nosuch(1)}", "%{protocol | default(missing)}"} {
		if err := VarExpandCheck("ssl_cipher_list", v); err != nil {
			t.Errorf("%q: %v", v, err)
		}
		if err := vxUnported("ssl_cipher_list", v); err != nil {
			t.Errorf("%q: %v", v, err)
		}
	}
	for _, v := range []string{"%{system:os | sha256}", "%{md5}", "%{protocol + 1}"} {
		if err := VarExpandCheck("x", v); err == nil || !strings.Contains(err.Error(), "by dovproxy") {
			t.Errorf("%q: %v", v, err)
		}
	}
	if _, err := varExpand("%{user | nosuch}", map[string]string{"user": "x"}); err == nil || err.Error() != "No such function 'nosuch'" {
		t.Errorf("unknown function: %v", err)
	}
	for v, want := range map[string]string{
		"%{nosuch}":        "ssl settings: Failed to parse configuration: Failed to expand ssl_cipher_list setting variables: Unknown variable 'nosuch'",
		"%{system:nosuch}": "ssl settings: Failed to parse configuration: Failed to expand ssl_cipher_list setting variables: system: Unsupported field 'nosuch'",
	} {
		_, expErr, err := TLSAtLoad(&doveconf.Settings{SSL: "yes", CipherList: v})
		if err != nil || expErr == nil || expErr.Error() != want {
			t.Errorf("%q: %v %v", v, err, expErr)
		}
	}
}

// The pop3 process skips every space before an argument, so LIST with 12
// spaces before the number is LIST 1, a one-line reply.
func TestPOP3TrackerSkipsSpaces(t *testing.T) {
	for _, cmd := range []string{"LIST" + strings.Repeat(" ", 12) + "1\r\n", "UIDL" + strings.Repeat(" ", 30) + "2\r\n"} {
		tr := newPOP3Tracker()
		tr.client([]byte(cmd))
		tr.feed([]byte("+OK 1 20\r\n"))
		if !tr.safe() {
			t.Errorf("%q: not safe after a one-line reply", cmd)
		}
	}
	tr := newPOP3Tracker()
	tr.client([]byte("LIST" + strings.Repeat(" ", 12) + "\r\n"))
	tr.feed([]byte("+OK\r\n"))
	if tr.safe() {
		t.Error("LIST with spaces only: safe after the +OK line of a listing")
	}
}
