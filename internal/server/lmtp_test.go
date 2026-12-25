package server

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"dovproxy/internal/config"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/tlsconf"
)

// The lmtp contexts get their TLS contexts and PROXY settings like the login
// protocols, and the backends' plain lmtp listener is the port LMTP connects to. The
// sample config has no lmtp listener, so the test adds one.
func TestFrontendConfigCoversLMTP(t *testing.T) {
	snap := sampleSnapshot(t)
	snap.Listeners = append(snap.Listeners, doveconf.Listener{Protocol: "lmtp", Name: "lmtp", Port: 24, Listen: []string{"*", "::"}})
	fc, err := BuildFrontendConfig(snap)
	if err != nil {
		t.Fatal(err)
	}
	if fc.BackendPorts["lmtp"] != 24 {
		t.Errorf("lmtp backend port %d", fc.BackendPorts["lmtp"])
	}
	st := snap.LMTPTLSSettings(netip.Addr{}, netip.MustParseAddr("198.51.100.7"), "")
	if st == nil || fc.TLS[st] == nil {
		t.Errorf("no TLS context for lmtp settings %v", st)
	}
	if g := snap.Settings("lmtp", netip.MustParseAddr("192.0.2.158"), netip.MustParseAddr("198.51.100.7"), ""); g == st || fc.TLS[g] != nil {
		t.Errorf("a TLS context for the lmtp settings of a network group, %v", g)
	}
	if _, ok := fc.HAProxyNets["lmtp"]; !ok {
		t.Error("no haproxy_trusted_networks for lmtp")
	}
}

// lmtp applies a remote network block to no TLS setting, and no lmtp session takes
// the context of its group, so a setting Go's handshake cannot honor there loads. The
// fixture is dovproxy config -record in the image on a config with an lmtp listener and
// remote 198.51.100.0/24 { protocol lmtp { ssl_crypto_device = example } }.
func TestLMTPNetworkGroupNotBuilt(t *testing.T) {
	snap := fixtureSnapshot(t, "testdata/lmtp-network-crypto-device.txt")
	g := snap.Settings("lmtp", netip.Addr{}, netip.MustParseAddr("198.51.100.7"), "")
	if g == nil || g.CryptoDevice != "example" {
		t.Fatalf("the network group's lmtp settings %+v", g)
	}
	fc, err := BuildFrontendConfig(snap)
	if err != nil {
		t.Fatal(err)
	}
	if fc.TLS[g] != nil {
		t.Error("a TLS context for the network group's lmtp settings")
	}
}

// lmtp starts its handshake on the context of its addresses whatever its ssl, so a
// setting Go's handshake cannot honor in a context with ssl = no fails the load where an
// lmtp session takes that context, and loads in the context of a network group. The
// fixture's remote 198.51.100.10 block sets ssl = no.
func TestLMTPSSLNoUnsupportedFailsLoad(t *testing.T) {
	const suite = "TLS_AES_256_GCM_SHA384"
	for _, c := range []struct {
		what   string
		remote string
		fail   bool
	}{{"a remote block of one address", "198.51.100.10", true}, {"a remote network block", "198.51.100.9", false}} {
		snap := fixtureSnapshot(t, "../doveconf/testdata/lmtp-tls-blocks.txt")
		st := snap.Settings("lmtp", netip.Addr{}, netip.MustParseAddr(c.remote), "")
		st.SSL, st.CipherSuites = "no", suite
		_, err := BuildFrontendConfig(snap)
		var uns *tlsconf.Unsupported
		if c.fail != (err != nil) || err != nil && (!errors.As(err, &uns) || !strings.Contains(err.Error(), "ssl_cipher_suites '"+suite+"'")) {
			t.Errorf("%s: %v", c.what, err)
		}
	}
}

// my_hostdomain is resolved only when dovproxy serves LMTP: protocols lists lmtp and the
// master binds an lmtp listener.
func TestLMTPHostDomainOnlyWithLMTP(t *testing.T) {
	n := 0
	old := hostDomain
	hostDomain = func() string { n++; return "host.example.com" }
	t.Cleanup(func() { hostDomain = old })
	cfg := config.Defaults()
	s := &Server{}
	snap := fixtureSnapshot(t, "../doveconf/testdata/lmtp-tls-blocks.txt")
	listeners := snap.Listeners
	snap.Listeners = slices.DeleteFunc(slices.Clone(listeners), func(ln doveconf.Listener) bool { return ln.Protocol == "lmtp" })
	if !snap.LMTP || lmtpServed(snap) {
		t.Fatalf("protocols list lmtp: %v; served without an lmtp listener: %v", snap.LMTP, lmtpServed(snap))
	}
	s.applyLMTP(&cfg, lmtpServed(snap))
	if n != 0 {
		t.Errorf("resolved %d times without an lmtp listener", n)
	}
	snap.Listeners = listeners
	s.applyLMTP(&cfg, lmtpServed(snap))
	if n != 1 || s.lmtp.deps.Load().Hostname != "host.example.com" {
		t.Errorf("resolved %d times with lmtp, host %q", n, s.lmtp.deps.Load().Hostname)
	}
}

// A variable dovproxy does not have in an lmtp setting fails the load, as it does in the
// login settings, except in a string dovproxy has no use for: there the process and env
// variables Dovecot never fails for, and filters dovproxy does not port, pass. home is a
// variable Dovecot's lmtp decides on per connection. Without an lmtp listener dovproxy
// serves no LMTP, and the lmtp settings are not checked.
func TestLMTPSettingsVariablesChecked(t *testing.T) {
	run := func(kv ...string) func(*doveconf.Settings) {
		return func(s *doveconf.Settings) {
			s.LMTP.Run = map[string]string{}
			for i := 0; i+1 < len(kv); i += 2 {
				s.LMTP.Run[kv[i]] = kv[i+1]
			}
		}
	}
	for _, c := range []struct {
		name  string
		proto string
		set   func(*doveconf.Settings)
		err   string
	}{
		{"hostname", "lmtp", func(s *doveconf.Settings) { s.LMTP.Hostname = "%{env:HOME}" }, "hostname: %{env:HOME} is not supported by dovproxy"},
		{"unused string", "lmtp", run("lmtp_rawlog_dir", "/tmp/rawlog/%{process:pid}", "lda_original_recipient_header", "X-%{env:NOPE}",
			"mail_home", "/m/%{user | rfill(2, '_')}"), ""},
		{"filter after env", "lmtp", run("lmtp_rawlog_dir", "/tmp/%{env:X | upper}"), "lmtp_rawlog_dir: %{env:X} is not supported by dovproxy"},
		{"process field", "lmtp", run("mail_temp_dir", "/tmp/%{process:foo}"), "mail_temp_dir: %{process:foo} is not supported by dovproxy"},
		{"unused boolean", "lmtp", run("lmtp_proxy", "%{env:PROXY}"), "lmtp_proxy: %{env:PROXY} is not supported by dovproxy"},
		{"unused number", "lmtp", run("mail_max_keyword_length", "%{literal('5') | rfill(2)}"), "mail_max_keyword_length: filter 'rfill' is not supported by dovproxy"},
		{"function first", "lmtp", run("mail_temp_dir", "/tmp/%{concat(user, '-x')}"), "mail_temp_dir: filter 'concat' is not supported by dovproxy"},
		{"function first in lda", "lmtp", run("lda_original_recipient_header", "X-%{concat(protocol, 'y')}"),
			"lda_original_recipient_header: filter 'concat' is not supported by dovproxy"},
		{"if first", "lmtp", run("lmtp_rawlog_dir", "/tmp/%{if('a', 'eq', 'a', 'x', 'y') | lower}"), "lmtp_rawlog_dir: filter 'if' is not supported by dovproxy"},
		{"function name alone", "lmtp", run("mail_temp_dir", "/tmp/%{concat}"), ""},
		{"quota root", "lmtp", func(s *doveconf.Settings) {
			s.LMTP.MailPlugins = []string{"quota"}
			s.LMTP.QuotaRoots = []doveconf.QuotaRoot{{Name: "A", Set: map[string]string{"quota_storage_size": "%{env:Q}"}}}
		}, "quota_storage_size: %{env:Q} is not supported by dovproxy"},
		{"quota root without the plugin", "lmtp", func(s *doveconf.Settings) {
			s.LMTP.QuotaRoots = []doveconf.QuotaRoot{{Name: "A", Set: map[string]string{"quota_storage_size": "%{env:Q}"}}}
		}, ""},
		{"quota_mail_size", "lmtp", func(s *doveconf.Settings) {
			s.LMTP.MailPlugins, s.LMTP.QuotaMailSizeRaw = []string{"quota"}, "%{env:SIZE}"
		},
			"quota_mail_size: %{env:SIZE} is not supported by dovproxy"},
		{"home in lmtp", "lmtp", func(s *doveconf.Settings) {
			s.LoginGreeting, s.LMTP.Hostname, s.LMTP.QuotaMailSizeRaw = "%{home}", "%{home}", "%{home}"
			run("lmtp_rawlog_dir", "%{home}")(s)
		}, ""},
		{"home in imap", "imap", func(s *doveconf.Settings) { s.LoginGreeting = "%{home}" }, "login_greeting: %{home} is not supported by dovproxy"},
	} {
		snap := sampleSnapshot(t)
		c.set(snap.Settings(c.proto, netip.Addr{}, netip.Addr{}, ""))
		if _, err := BuildFrontendConfig(snap); c.proto == "lmtp" && err != nil {
			t.Errorf("%s: without an lmtp listener: %v", c.name, err)
		}
		snap.Listeners = append(snap.Listeners, doveconf.Listener{Protocol: "lmtp", Name: "lmtp", Port: 24, Listen: []string{"*", "::"}})
		_, err := BuildFrontendConfig(snap)
		if got := fmt.Sprint(err); c.err == "" && err != nil || c.err != "" && got != c.err {
			t.Errorf("%s: load error %v, want %q", c.name, err, c.err)
		}
	}
}

// lmtp reads the TLS settings of a context only for a handshake: on an ssl listener the
// master binds, or at STARTTLS, which it offers only where its base settings have ssl
// on. Where neither can start, a setting Go's handshake cannot honor loads.
func TestLMTPContextsNeedHandshake(t *testing.T) {
	for _, c := range []struct {
		what               string
		globalSSL, baseSSL string
		fail               bool
	}{
		{"no ssl listener and ssl = no", "no", "no", false},
		{"an ssl listener", "yes", "no", true},
		{"STARTTLS", "no", "yes", true},
	} {
		snap := fixtureSnapshot(t, "../doveconf/testdata/lmtp-tls-blocks.txt")
		snap.GlobalSSL = c.globalSSL
		snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "").SSL = c.baseSSL
		st := snap.LMTPTLSSettings(netip.Addr{}, netip.MustParseAddr("198.51.100.11"), "")
		st.CryptoDevice = "example"
		fc, err := BuildFrontendConfig(snap)
		if c.fail {
			if err == nil || !strings.Contains(err.Error(), "ssl_crypto_device 'example'") {
				t.Errorf("%s: %v", c.what, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.what, err)
		} else if fc.TLS[st] != nil {
			t.Errorf("%s: a TLS context for lmtp", c.what)
		}
	}
}

// Each lmtp process reads its base ssl settings when it starts. Where they fail to
// expand or their context fails to load, it logs that SSL is disabled and offers no
// STARTTLS, and an ssl listener still starts each handshake on the settings of its
// connection. A variable that can differ between connections has no value at the
// process start, so without an ssl listener it disables SSL the same way, whatever
// ssl says; with one, each connection would expand it, which dovproxy refuses at load.
// So does a file setting with a variable unless no handshake can start and ssl is no.
// The log lines are the image's.
func TestLMTPBaseSSLDisabled(t *testing.T) {
	curve := func(st *doveconf.Settings) { st.CurveList = "%{system:nosuch}" }
	ciphers := func(st *doveconf.Settings) { st.CipherList = "BOGUS" }
	const expand = "ssl settings: Failed to parse configuration: Failed to expand ssl_curve_list setting variables: system: Unsupported field 'nosuch' - disabling SSL"
	const load = "SSL context initialization failed, disabling SSL: Couldn't initialize SSL server context: Can't set cipher list to 'BOGUS' (ssl_cipher_list setting): "
	for _, c := range []struct {
		what      string
		set       func(*doveconf.Settings)
		globalSSL string
		log       string
	}{
		{"a setting that fails to expand", curve, "no", expand},
		{"a setting that fails to expand, with an ssl listener", curve, "yes", expand},
		{"a context that fails to load", ciphers, "no", load},
		{"a context that fails to load, with an ssl listener", ciphers, "yes", load},
	} {
		snap := fixtureSnapshot(t, "../doveconf/testdata/lmtp-tls-blocks.txt")
		snap.GlobalSSL = c.globalSSL
		base := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "")
		c.set(base)
		st := snap.LMTPTLSSettings(netip.Addr{}, netip.MustParseAddr("198.51.100.11"), "")
		fc, err := BuildFrontendConfig(snap)
		if err != nil {
			t.Errorf("%s: %v", c.what, err)
			continue
		}
		if !strings.HasPrefix(fc.LMTPSSLDisabled, c.log) {
			t.Errorf("%s: logs %q, want %q", c.what, fc.LMTPSSLDisabled, c.log)
		}
		listener := c.globalSSL == "yes"
		if b := fc.TLS[base]; listener && (b == nil || b.Err == nil) || !listener && b != nil {
			t.Errorf("%s: base TLS context %+v", c.what, b)
		}
		if b := fc.TLS[st]; listener && (b == nil || b.Err != nil) || !listener && b != nil {
			t.Errorf("%s: TLS context of remote 198.51.100.11 %+v", c.what, b)
		}
	}
	perConn := func(st *doveconf.Settings) { st.KeyPassword = "x%{local_ip}" }
	file := func(st *doveconf.Settings) { st.CertFile = "/etc/ssl/%{system:hostname}.pem" }
	const unknown = "ssl_server settings: Failed to parse configuration: Failed to expand ssl_server_key_password setting variables: Unknown variable 'local_ip' - disabling SSL"
	for _, c := range []struct {
		what               string
		set                func(*doveconf.Settings)
		globalSSL, baseSSL string
		log, refusal       string
	}{
		{"a variable of the connection", perConn, "no", "yes", unknown, ""},
		{"a variable of the connection, with ssl no", perConn, "no", "no", unknown, ""},
		{"a variable of the connection, with an ssl listener", perConn, "yes", "yes", "", "%{local_ip} can differ between connections"},
		{"a file with a variable, with ssl no", file, "no", "no", "", ""},
		{"a file with a variable", file, "no", "yes", "", "dovproxy supports no variable in an ssl file setting"},
	} {
		snap := fixtureSnapshot(t, "../doveconf/testdata/lmtp-tls-blocks.txt")
		snap.GlobalSSL = c.globalSSL
		base := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "")
		base.SSL = c.baseSSL
		c.set(base)
		fc, err := BuildFrontendConfig(snap)
		switch {
		case c.refusal != "":
			if err == nil || !strings.Contains(err.Error(), c.refusal) {
				t.Errorf("%s: %v, want the load refused with %q", c.what, err, c.refusal)
			}
		case err != nil:
			t.Errorf("%s: %v", c.what, err)
		case fc.LMTPSSLDisabled != c.log:
			t.Errorf("%s: logs %q, want %q", c.what, fc.LMTPSSLDisabled, c.log)
		}
	}
}
