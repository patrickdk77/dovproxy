package doveconf

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseDumps(t *testing.T) {
	svc, err := Parse(readFile(t, "testdata/sample-P-service.txt"))
	if err != nil {
		t.Fatal(err)
	}
	il := svc.Child("service", "imap-login")
	if il == nil {
		t.Fatal("no service imap-login")
	}
	lns := il.Children("inet_listener")
	names := make([]string, 0, len(lns))
	for _, l := range lns {
		names = append(names, l.Name)
	}
	if !slices.Equal(names, []string{"imap_haproxy", "imaps_haproxy", "imap", "imaps"}) {
		t.Errorf("imap-login listeners %v", names)
	}
	imaps := il.Child("inet_listener", "imaps")
	if p, _ := imaps.Get("port"); p != "993" {
		t.Errorf("imaps port %q", p)
	}
	if v, _ := imaps.Get("ssl"); v != "yes" {
		t.Errorf("imaps ssl %q", v)
	}
	if il.Child("unix_listener", "srv.imap-login/%{pid}") == nil {
		t.Error("quoted unix_listener name not unquoted")
	}
	if c := il.Child("imap_capability", ""); c == nil {
		t.Error("nested boolean list block missing")
	} else if v, _ := c.Get("LITERAL+"); v != "yes" {
		t.Errorf("LITERAL+ = %q", v)
	}

	for _, f := range []string{"sample-P-s.txt", "sample-n.txt"} {
		root, err := Parse(readFile(t, "testdata/"+f))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		n := 0
		root.Walk(func(_ []*Block, b *Block) {
			if b.Type == "local_name" {
				n++
			}
		})
		if n != 7 {
			t.Errorf("%s: %d local_name blocks, want 7", f, n)
		}
		lb := root.Child("local_name", "imap.example.com")
		if lb == nil {
			t.Fatalf("%s: no local_name imap.example.com", f)
		}
		if v, _ := lb.Child("ssl_server", "").Get("cert_file"); v != "/etc/dovecot/tls/imap.example.com.crt" {
			t.Errorf("%s: SNI cert %q", f, v)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for name, in := range map[string]string{
		"unbalanced close": "a = b\n}\n",
		"unterminated":     "service x {\n  a = b\n",
		"garbage":          "this is not doveconf\n",
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	root, err := Parse([]byte("login_greeting = Dovecot ready.\nhaproxy_trusted_networks = \nmail_home = /var/mail/%{user | domain}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := root.Get("login_greeting"); v != "Dovecot ready." {
		t.Errorf("greeting %q", v)
	}
	if v, ok := root.Get("haproxy_trusted_networks"); !ok || v != "" {
		t.Errorf("empty value %q %v", v, ok)
	}
	if v, _ := root.Get("mail_home"); v != "/var/mail/%{user | domain}" {
		t.Errorf("value ending in } parsed as %q", v)
	}
}

func sampleSnapshot(t *testing.T) (*Snapshot, *FixtureRunner) {
	t.Helper()
	fx, err := ReadFixture(readFile(t, "testdata/sample.txt"))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := (&Loader{Runner: fx}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return snap, fx
}

func TestLoadSampleFixture(t *testing.T) {
	snap, fx := sampleSnapshot(t)
	if !slices.Equal(snap.Protocols, []string{"imap", "pop3", "sieve"}) {
		t.Errorf("protocols %v", snap.Protocols)
	}
	if !slices.Equal(snap.Listen, []string{"*", "::"}) {
		t.Errorf("listen %v", snap.Listen)
	}
	var got []string
	for _, l := range snap.Listeners {
		got = append(got, fmt.Sprintf("%s/%s:%d ssl=%v haproxy=%v listen=%v", l.Protocol, l.Name, l.Port, l.SSL, l.HAProxy, l.Listen))
	}
	want := []string{
		"imap/imap_haproxy:10143 ssl=false haproxy=true listen=[* ::]",
		"imap/imaps_haproxy:10993 ssl=true haproxy=true listen=[* ::]",
		"imap/imap:143 ssl=false haproxy=false listen=[* ::]",
		"imap/imaps:993 ssl=true haproxy=false listen=[* ::]",
		"pop3/pop3_haproxy:10110 ssl=false haproxy=true listen=[* ::]",
		"pop3/pop3:110 ssl=false haproxy=false listen=[* ::]",
		"pop3/pop3s:995 ssl=true haproxy=false listen=[* ::]",
		"sieve/sieve:4190 ssl=false haproxy=false listen=[* ::]",
		"sieve/sieve_haproxy:14190 ssl=false haproxy=true listen=[* ::]",
	}
	if !slices.Equal(got, want) {
		t.Errorf("listeners:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(snap.LocalNames) != 7 {
		t.Errorf("%d local names", len(snap.LocalNames))
	}
	// The local blocks set login_greeting and ssl, so every name gets its own runs;
	// the -n dump and the listener queries also run without -x. lmtp adds 14: service
	// lmtp twice, ten contexts, the list defaults and one run of the lmtp settings.
	if snap.Runs != 119 || len(fx.Out) != 119 {
		t.Errorf("runs %d, fixture entries %d, want 119", snap.Runs, len(fx.Out))
	}

	pod := netip.MustParseAddr("192.0.2.158")
	client := netip.MustParseAddr("203.0.113.7")
	st := snap.Settings("imap", pod, client, "")
	if st == nil {
		t.Fatal("no settings")
	}
	if st.SSL != "yes" || st.CertFile != "/etc/dovecot/tls/default.crt" || st.KeyFile != "/etc/dovecot/tls/default.key" {
		t.Errorf("base TLS settings %+v", st)
	}
	if st.MinProtocol != "ANY" || !strings.HasPrefix(st.CipherList, "ALL:!aNULL") || !st.AllowCleartext {
		t.Errorf("ssl_min_protocol %q cipher %q cleartext %v", st.MinProtocol, st.CipherList, st.AllowCleartext)
	}
	if st.LoginGreeting != "Dovecot ready." || st.HAProxyTimeout != 3*time.Second {
		t.Errorf("greeting %q haproxy_timeout %v", st.LoginGreeting, st.HAProxyTimeout)
	}
	if fmt.Sprint(st.LoginTrustedNetworks) != "[192.0.2.128/25 203.0.113.99/32]" || fmt.Sprint(st.HAProxyTrustedNetworks) != "[192.0.2.128/26]" {
		t.Errorf("networks %v %v", st.LoginTrustedNetworks, st.HAProxyTrustedNetworks)
	}
	if st.RequestClientCert != "no" || st.AuthRequireClientCert || !st.RequireCRL || st.CertUsernameField != "commonName" {
		t.Errorf("client cert settings %+v", st)
	}
	if st.IMAPCapability != "IMAP4rev1 LOGIN-REFERRALS ID ENABLE IDLE SASL-IR LITERAL+" || fmt.Sprint(st.IMAPIDSend) != "[[name Dovecot]]" || st.IMAPLiteralMinus {
		t.Errorf("imap-login settings %q %v %v", st.IMAPCapability, st.IMAPIDSend, st.IMAPLiteralMinus)
	}
	rem := netip.MustParseAddr("198.51.100.7")
	if r := snap.Settings("imap", pod, rem, ""); r.IMAPCapability != "IMAP4rev1 XTEST LOGIN-REFERRALS ID ENABLE SASL-IR LITERAL-" ||
		fmt.Sprint(r.IMAPIDSend) != "[[name Test] [version 2]]" || !r.IMAPLiteralMinus {
		t.Errorf("remote block imap-login settings %q %v %v", r.IMAPCapability, r.IMAPIDSend, r.IMAPLiteralMinus)
	}
	if r := snap.Settings("sieve", pod, rem, ""); r.NotifyCapability != "xtest mailto" || r.ExtlistsCapability != "test-list" {
		t.Errorf("remote block sieve settings %q %q", r.NotifyCapability, r.ExtlistsCapability)
	}
	if a := snap.Settings("imap", netip.MustParseAddr("192.0.2.30"), client, ""); a.RequestClientCert != "any-cert" || a.FingerprintHash != "sha512" || a.DHFile != "/etc/dovecot/tls/dh.pem" {
		t.Errorf("local block client cert settings %+v", a)
	}
	if a := snap.Settings("imap", pod, client, "alt.lab.test"); a.AltCertFile != "/etc/dovecot/tls/alt-rsa.crt" || a.AltKeyFile != "/etc/dovecot/tls/alt-rsa.key" {
		t.Errorf("alt cert settings %+v", a)
	}
	sv := snap.Settings("sieve", pod, client, "")
	if sv.ImplementationString != "Dovecot Pigeonhole" || sv.NotifyCapability != "mailto" || !strings.HasPrefix(sv.SieveCapability, "fileinto reject envelope") {
		t.Errorf("sieve settings %+v", sv)
	}

	for _, c := range []struct{ proto, name, cert string }{
		{"imap", "imap.example.com", "/etc/dovecot/tls/imap.example.com.crt"},
		{"imap", "IMAP.Example.COM", "/etc/dovecot/tls/imap.example.com.crt"},
		// Dovecot keeps a trailing dot, so the name matches no local_name block.
		{"imap", "IMAP.Example.COM.", "/etc/dovecot/tls/default.crt"},
		{"imap", "alt.lab.test", "/etc/dovecot/tls/alt.lab.test.crt"},
		{"pop3", "pop3.example.net", "/etc/dovecot/tls/pop3.example.net.crt"},
		{"sieve", "sieve.example.org", "/etc/dovecot/tls/sieve.example.org.crt"},
		{"imap", "mail.example.com", "/etc/dovecot/tls/mail.example.com.crt"},
		{"imap", "unknown.example.com", "/etc/dovecot/tls/default.crt"},
		{"imap", "", "/etc/dovecot/tls/default.crt"},
	} {
		for _, ip := range []string{"192.0.2.158", "127.0.0.1", "192.0.2.99"} {
			got := snap.Settings(c.proto, netip.MustParseAddr(ip), client, c.name)
			if got == nil || got.CertFile != c.cert {
				t.Errorf("%s %s on %s: cert %v, want %s", c.proto, c.name, ip, got, c.cert)
			}
		}
	}
	for _, c := range []struct{ local, remote, greeting string }{
		{"192.0.2.30", "203.0.113.7", "Test local 192.0.2.0/25"},
		{"192.0.2.158", "198.51.100.7", "Test remote 198.51.100.0/24"},
		{"192.0.2.30", "198.51.100.7", "Test remote 198.51.100.0/24"},
		{"203.0.113.30", "203.0.113.7", "Dovecot ready."},
	} {
		if g := snap.Settings("imap", netip.MustParseAddr(c.local), netip.MustParseAddr(c.remote), "").LoginGreeting; g != c.greeting {
			t.Errorf("local %s remote %s: greeting %q, want %q", c.local, c.remote, g, c.greeting)
		}
	}
	out := snap.Settings("pop3", netip.MustParseAddr("203.0.113.158"), client, "")
	if out.SSL != "required" || out.AllowCleartext || out.RequestClientCert != "yes" || out.CAFile != "/etc/dovecot/tls/ca.crt" {
		t.Errorf("203.0.113.128/25 block not applied: %+v", out)
	}
	if snap.local.of(pod) != "192.0.2.128" || snap.local.of(netip.MustParseAddr("127.0.0.1")) != "" || snap.local.of(netip.MustParseAddr("203.0.113.158")) != "203.0.113.128" {
		t.Errorf("local groups %v", snap.local.rep)
	}
}

type fakeConf struct {
	greeting map[string]string
	fail     string
	drop     string
	mu       sync.Mutex
	calls    []string
}

func (f *fakeConf) Run(_ context.Context, args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	f.mu.Lock()
	f.calls = append(f.calls, line)
	f.mu.Unlock()
	if f.fail != "" && strings.Contains(line, f.fail) {
		return nil, errors.New("doveconf: Fatal: lab failure")
	}
	if line == "-d -P lmtp_client_workarounds mail_plugins" {
		return []byte("lmtp_client_workarounds = \nmail_plugins = \n"), nil
	}
	if strings.HasPrefix(line, "-d -P") {
		return []byte(fakeDefaults), nil
	}
	if line == "-P -f protocol=master service/lmtp" {
		return []byte("service lmtp {\n  unix_listener lmtp {\n    mode = 0666\n  }\n}\n"), nil
	}
	if strings.HasSuffix(line, " hostname recipient_delimiter lmtp_client_workarounds mail_plugins quota_mail_size mail_utf8_extensions") {
		return []byte("hostname = \nrecipient_delimiter = +\nlmtp_client_workarounds = \nmail_plugins = \nquota_mail_size = unlimited\nmail_utf8_extensions = no\n"), nil
	}
	if line == "-P -n" {
		return []byte("protocols = imap pop3 lmtp\nlocal 192.0.2.0/24 {\n  login_greeting = local\n}\nlocal_name a.example.com {\n  ssl_server {\n    cert_file = /a.crt\n  }\n}\nlocal_name b.example.com {\n  ssl_server {\n    cert_file = /a.crt\n  }\n}\nlocal_name c.example.com {\n  ssl_server {\n    cert_file = /c.crt\n  }\n}\n"), nil
	}
	if strings.HasPrefix(line, "-P -f protocol=master listen protocols") {
		return []byte("listen = * ::\nprotocols = imap pop3 lmtp\nservice imap-login {\n  inet_listener imap {\n    port = 143\n  }\n  inet_listener imap_disabled {\n    port = 0\n  }\n}\nservice pop3-login {\n  inet_listener pop3 {\n    listen = 192.0.2.5\n    port = 110\n  }\n}\nservice managesieve-login {\n  inet_listener sieve {\n    port = 4190\n  }\n}\n"), nil
	}
	proto, local, name := "", "", ""
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-f" {
			k, v, _ := strings.Cut(args[i+1], "=")
			switch k {
			case "protocol":
				proto = v
			case "local":
				local = v
			case "local_name":
				name = v
			}
		}
	}
	greet := "Dovecot ready."
	if g, ok := f.greeting[proto]; ok {
		greet = g
	}
	if strings.HasPrefix(local, "192.0.2.") {
		greet = "local"
	}
	cert := "/base.crt"
	switch name {
	case "a.example.com", "b.example.com":
		cert = "/a.crt"
	case "c.example.com":
		cert = "/c.crt"
	}
	var sb strings.Builder
	for _, n := range settingNames {
		if n == f.drop {
			continue
		}
		v := map[string]string{
			"ssl": "yes", "ssl_server_cert_file": cert, "ssl_server_key_file": "/k", "ssl_server_request_client_cert": "no",
			"ssl_server_require_crl": "yes", "auth_ssl_require_client_cert": "no", "auth_ssl_username_from_cert": "no",
			"auth_allow_cleartext": "no", "haproxy_timeout": "3 secs", "login_greeting": greet, "ssl_min_protocol": "TLSv1.2",
			"imap_literal_minus": "no", "imap4rev2_enable": "no", "imap_id_retain": "no",
		}[n]
		fmt.Fprintf(&sb, "%s = %s\n", n, v)
	}
	return []byte(sb.String()), nil
}

// fakeDefaults is what doveconf -d prints for the lists the loader builds.
const fakeDefaults = "listen = * ::\nprotocols = imap pop3 lmtp\nlogin_trusted_networks = \n" +
	"managesieve_sieve_capability = fileinto reject\nmanagesieve_notify_capability = mailto\nmanagesieve_extlists_capability = \n" +
	"imap_id_send {\n  name = Dovecot\n}\nservice imap-login {\n  imap_capability {\n    IMAP4rev1 = yes\n    IMAP4rev2 = yes\n" +
	"    LOGIN-REFERRALS = yes\n    ID = yes\n    ENABLE = yes\n    IDLE = yes\n    SASL-IR = yes\n    LITERAL+ = yes\n    LITERAL- = yes\n  }\n}\n"

func TestLocalFilterAndGrouping(t *testing.T) {
	f := &fakeConf{}
	snap, err := (&Loader{Runner: f, Parallel: 1}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(snap.Protocols, []string{"imap", "pop3"}) {
		t.Errorf("protocols %v (sieve is not in protocols)", snap.Protocols)
	}
	if len(snap.Listeners) != 2 || snap.Listeners[1].Listen[0] != "192.0.2.5" {
		t.Errorf("listeners %+v (port 0 must be dropped, pop3 keeps its own listen)", snap.Listeners)
	}
	for ip, want := range map[string]string{"192.0.2.5": "local", "192.0.2.6": "local", "127.0.0.1": "Dovecot ready.", "198.51.100.7": "Dovecot ready.", "203.0.113.1": "Dovecot ready."} {
		if g := snap.Settings("imap", netip.MustParseAddr(ip), netip.Addr{}, "").LoginGreeting; g != want {
			t.Errorf("greeting on %s = %q, want %q", ip, g, want)
		}
	}
	locals := map[string]bool{}
	for _, c := range f.calls {
		for _, f := range strings.Fields(c) {
			if v, ok := strings.CutPrefix(f, "local="); ok {
				locals[v] = true
			}
		}
	}
	if len(locals) != 1 || !locals["192.0.2.0"] {
		t.Errorf("local runs %v, want one run for 192.0.2.0/24", locals)
	}
	if c := snap.Settings("pop3", netip.MustParseAddr("192.0.2.5"), netip.Addr{}, "b.example.com"); c.CertFile != "/a.crt" {
		t.Errorf("b.example.com cert %q", c.CertFile)
	}
	if c := snap.Settings("pop3", netip.MustParseAddr("192.0.2.5"), netip.Addr{}, "c.example.com"); c.CertFile != "/c.crt" {
		t.Errorf("c.example.com cert %q", c.CertFile)
	}
	ownRun := false
	for _, c := range f.calls {
		ownRun = ownRun || strings.Contains(c, "local_name=b.example.com")
		if strings.Contains(c, "local_name=") && strings.Contains(c, "protocol=pop3") {
			t.Errorf("protocols agree, so local_name runs should use one protocol: %s", c)
		}
	}
	if !ownRun {
		t.Error("the local block sets login_greeting, so b.example.com needs its own run")
	}
}

func TestProtocolDifferenceKeepsPerProtocolRuns(t *testing.T) {
	f := &fakeConf{greeting: map[string]string{"pop3": "POP ready."}}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	pop := 0
	for _, c := range f.calls {
		if strings.Contains(c, "local_name=") && strings.Contains(c, "protocol=pop3") {
			pop++
		}
	}
	if pop == 0 {
		t.Error("protocols differ, but no per-protocol local_name run happened")
	}
	if g := snap.Settings("pop3", netip.MustParseAddr("198.51.100.7"), netip.Addr{}, "c.example.com").LoginGreeting; g != "POP ready." {
		t.Errorf("pop3 SNI greeting %q", g)
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := (&Loader{Runner: &fakeConf{drop: "login_greeting"}}).Load(context.Background()); err == nil || !strings.Contains(err.Error(), "login_greeting") {
		t.Errorf("missing setting: %v", err)
	}
	if _, err := (&Loader{Runner: &fakeConf{fail: "local_name=c.example.com"}}).Load(context.Background()); err == nil {
		t.Error("doveconf failure was ignored")
	}
	if _, err := parseSettings(&Block{Settings: []KV{{Key: "ssl", Value: "maybe"}}}); err == nil {
		t.Error("ssl = maybe accepted")
	}
}

func TestParseDurationAndNetworks(t *testing.T) {
	// str_parse_get_interval_full takes any prefix of the unit names, in any case.
	for in, want := range map[string]time.Duration{"3 secs": 3 * time.Second, "3000 msecs": 3 * time.Second, "3000 milliseconds": 3 * time.Second,
		"3000 MilliS": 3 * time.Second, "3000ms": 3 * time.Second, "5 seco": 5 * time.Second, "5 SECONDS": 5 * time.Second, "5s": 5 * time.Second,
		"2 minu": 2 * time.Minute, "2m": 2 * time.Minute, "1 hour": time.Hour, "1 h": time.Hour, "1 da": 24 * time.Hour, "1 wee": 7 * 24 * time.Hour, "0": 0} {
		if got, err := ParseDuration(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "secs", "3 fortnights", "5", "100 msecs", "3 sx", "3 secondsx", "-3 secs"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	nets, bad, ok := TrustedNetworks([]string{"198.51.100.0/24", "203.0.113.221", "2001:db8::/32", "::ffff:192.0.2.1"})
	if !ok {
		t.Fatal(bad)
	}
	if fmt.Sprint(nets) != "[198.51.100.0/24 203.0.113.221/32 2001:db8::/32 ::ffff:192.0.2.1/128]" {
		t.Errorf("nets %v", nets)
	}
	if !ContainsIP(nets, netip.MustParseAddr("::ffff:198.51.100.1")) || ContainsIP(nets, netip.MustParseAddr("203.0.113.1")) || ContainsIP(nets, netip.MustParseAddr("192.0.2.1")) {
		t.Error("ContainsIP wrong")
	}
	if _, _, ok := TrustedNetworks([]string{"198.51.100.0/33"}); ok {
		t.Error("bad prefix accepted")
	}
}

// scriptConf answers doveconf queries from a -n dump and a function of the
// filters, the way doveconf would for that dump.
type scriptConf struct {
	dump     string
	protos   string
	settings func(proto, local, remote, name string) map[string]string
	mu       sync.Mutex
	calls    []string
	// master is what the listener query, run as protocol "master", adds.
	master string
}

func (f *scriptConf) Run(_ context.Context, args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	f.mu.Lock()
	f.calls = append(f.calls, line)
	f.mu.Unlock()
	if line == "-P -n" {
		return []byte("protocols = " + f.protos + "\n" + f.dump), nil
	}
	if strings.HasPrefix(line, "-d -P") {
		return []byte(fakeDefaults), nil
	}
	if strings.HasPrefix(line, "-P -f protocol=master listen protocols") {
		return []byte("listen = * ::\nprotocols = " + f.protos + "\n" + f.master + "service imap-login {\n  inet_listener imap {\n    port = 143\n  }\n}\nservice pop3-login {\n  inet_listener pop3 {\n    port = 110\n  }\n}\nservice managesieve-login {\n}\n"), nil
	}
	filt := map[string]string{}
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-f" {
			k, v, _ := strings.Cut(args[i+1], "=")
			filt[k] = v
		}
	}
	vals := map[string]string{"ssl": "yes", "ssl_server_cert_file": "/base.crt", "ssl_server_key_file": "/k", "ssl_server_request_client_cert": "no",
		"ssl_server_require_crl": "yes", "auth_ssl_require_client_cert": "no", "auth_ssl_username_from_cert": "no",
		"auth_allow_cleartext": "no", "haproxy_timeout": "3 secs", "login_greeting": "base", "ssl_min_protocol": "TLSv1.2",
		"imap_literal_minus": "no", "imap4rev2_enable": "no", "imap_id_retain": "no"}
	for k, v := range f.settings(filt["protocol"], filt["local"], filt["remote"], filt["local_name"]) {
		vals[k] = v
	}
	var sb strings.Builder
	for _, n := range settingNames {
		fmt.Fprintf(&sb, "%s = %s\n", n, vals[n])
	}
	return []byte(sb.String()), nil
}

func TestNoLoginProtocol(t *testing.T) {
	f := &scriptConf{protos: "lmtp", settings: func(_, _, _, _ string) map[string]string { return nil }}
	_, err := (&Loader{Runner: f}).Load(context.Background())
	if err == nil || !strings.Contains(err.Error(), "none of imap, pop3 and sieve") {
		t.Errorf("protocols = lmtp: %v", err)
	}
}

func inNet(ip, network string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && netip.MustParsePrefix(network).Contains(a)
}

// Dovecot evaluates local blocks against the PROXY destination and remote
// blocks against the client, at any address. Where both match, the later block wins.
func TestLocalAndRemoteGroups(t *testing.T) {
	f := &scriptConf{
		protos: "imap pop3",
		dump:   "local 192.0.2.0/24 {\n  login_greeting = L24\n}\nlocal 192.0.2.128/25 {\n  login_greeting = L25\n}\nlocal 192.0.2.0/25 {\n  login_greeting = L25low\n}\nremote 198.51.100.0/24 {\n  login_greeting = R\n}\nremote 2001:db8::/32 {\n  login_greeting = R6\n}\n",
		settings: func(_, local, remote, _ string) map[string]string {
			g := "base"
			switch {
			case inNet(local, "192.0.2.128/25"):
				g = "L25"
			case inNet(local, "192.0.2.0/25"):
				g = "L25low"
			case inNet(local, "192.0.2.0/24"):
				g = "L24"
			}
			if inNet(remote, "198.51.100.0/24") {
				g = "R"
			}
			if inNet(remote, "2001:db8::/32") {
				g = "R6"
			}
			return map[string]string{"login_greeting": g}
		},
	}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ local, remote, want string }{
		{"192.0.2.30", "203.0.113.7", "L25low"},
		{"192.0.2.200", "203.0.113.7", "L25"},
		{"203.0.113.1", "203.0.113.7", "base"},
		{"192.0.2.30", "198.51.100.7", "R"},
		{"203.0.113.30", "198.51.100.7", "R"},
		{"203.0.113.30", "2001:db8::7", "R6"},
		{"203.0.113.30", "::ffff:198.51.100.9", "R"},
	} {
		st := snap.Settings("pop3", netip.MustParseAddr(c.local), netip.MustParseAddr(c.remote), "")
		if st == nil || st.LoginGreeting != c.want {
			t.Errorf("local %s remote %s: %v, want %s", c.local, c.remote, st, c.want)
		}
	}
	if _, err := (&Loader{Runner: &scriptConf{protos: "imap", dump: "remote mail.example.com {\n}\n", settings: f.settings}}).Load(context.Background()); err == nil {
		t.Error("a remote block that is not an address loaded")
	}
}

func TestWildcardLocalName(t *testing.T) {
	f := &scriptConf{
		protos: "imap",
		dump:   "local_name *.example.test {\n  login_greeting = wild\n}\nlocal_name a.example.test {\n  login_greeting = exact\n}\n",
		settings: func(_, _, _, name string) map[string]string {
			switch {
			case strings.EqualFold(name, "a.example.test"):
				return map[string]string{"login_greeting": "exact"}
			case name == "*.example.test":
				return map[string]string{"login_greeting": "wild"}
			}
			return nil
		},
	}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// dns_match_wildcard keeps a trailing dot, so such a name matches no block.
	for name, want := range map[string]string{"x.example.test": "wild", "X.Example.TEST.": "base", "a.example.test.": "base", "a.example.test": "exact", "A.EXAMPLE.TEST": "exact", "a.b.example.test": "base", "example.test": "base", "xexample.test": "base"} {
		if g := snap.Settings("imap", netip.Addr{}, netip.Addr{}, name).LoginGreeting; g != want {
			t.Errorf("SNI %s: %q, want %q", name, g, want)
		}
	}
	for _, bad := range []string{"mail.*", "a*.example.test", "?.example.test", "*.*.example.test"} {
		f.dump = "local_name " + bad + " {\n  login_greeting = x\n}\n"
		if _, err := (&Loader{Runner: f}).Load(context.Background()); err == nil {
			t.Errorf("local_name %s loaded", bad)
		}
	}
	for _, c := range []struct {
		name, mask string
		want       bool
	}{{"a.example.test", "*.example.test", true}, {"a.b.example.test", "*.example.test", false}, {"ab.example.test", "?b.example.test", true}, {"mail.", "mail.*", true}, {"mail.example.org", "mail.*", false}} {
		if got := dnsMatchWildcard(c.name, c.mask); got != c.want {
			t.Errorf("dnsMatchWildcard(%q, %q) = %v", c.name, c.mask, got)
		}
	}
}

// A protocol block that sets a setting dovproxy reads can override a
// local_name block, so the local_name runs must stay per protocol.
func TestProtocolBlockKeepsNameRunsPerProtocol(t *testing.T) {
	f := &scriptConf{
		protos: "imap pop3",
		dump:   "local_name x.example.com {\n  ssl_min_protocol = TLSv1.3\n}\nprotocol imap {\n  ssl_min_protocol = TLSv1.2\n}\n",
		settings: func(proto, _, _, name string) map[string]string {
			if name == "x.example.com" && proto != "imap" {
				return map[string]string{"ssl_min_protocol": "TLSv1.3"}
			}
			return nil
		},
	}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for proto, want := range map[string]string{"imap": "TLSv1.2", "pop3": "TLSv1.3"} {
		if got := snap.Settings(proto, netip.Addr{}, netip.Addr{}, "x.example.com").MinProtocol; got != want {
			t.Errorf("%s with x.example.com: %s, want %s", proto, got, want)
		}
	}
	if !setsRead(&Block{Type: "protocol", Name: "imap", Blocks: []*Block{{Type: "ssl_server", Settings: []KV{{Key: "cert_file", Value: "/x.crt"}}}}}, "") {
		t.Error("ssl_server { cert_file } is ssl_server_cert_file")
	}
	if setsRead(&Block{Type: "protocol", Name: "imap", Blocks: []*Block{{Type: "mail_plugins", Settings: []KV{{Key: "imap_quota", Value: "yes"}}}}}, "") {
		t.Error("mail_plugins is not read")
	}
}

// Two local_name blocks with the same content give different answers when a
// filter block that sets a read key sits between them.
func TestFilterBlockKeepsNameRunsApart(t *testing.T) {
	for _, c := range []struct {
		mid     string
		matches func(proto, local, remote string) bool
	}{
		{"protocol imap", func(p, _, _ string) bool { return p == "imap" }},
		{"local 192.0.2.0/24", func(_, l, _ string) bool { return inNet(l, "192.0.2.0/24") }},
		{"remote 198.51.100.0/24", func(_, _, r string) bool { return inNet(r, "198.51.100.0/24") }},
	} {
		f := &scriptConf{
			protos: "imap pop3",
			dump:   "local_name a.example.com {\n  ssl_min_protocol = TLSv1.3\n}\n" + c.mid + " {\n  ssl_min_protocol = TLSv1.2\n}\nlocal_name b.example.com {\n  ssl_min_protocol = TLSv1.3\n}\n",
			settings: func(proto, local, remote, name string) map[string]string {
				if name == "b.example.com" || name == "a.example.com" && !c.matches(proto, local, remote) {
					return map[string]string{"ssl_min_protocol": "TLSv1.3"}
				}
				return nil
			},
		}
		snap, err := (&Loader{Runner: f}).Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		local, remote := netip.MustParseAddr("192.0.2.30"), netip.MustParseAddr("198.51.100.7")
		if got := snap.Settings("imap", local, remote, "a.example.com").MinProtocol; got != "TLSv1.2" {
			t.Errorf("%s: a.example.com gets %s, want TLSv1.2 from the later block", c.mid, got)
		}
		if got := snap.Settings("imap", local, remote, "b.example.com").MinProtocol; got != "TLSv1.3" {
			t.Errorf("%s: b.example.com gets %s, want TLSv1.3 from its own block", c.mid, got)
		}
	}
	f := &scriptConf{
		protos: "imap pop3",
		dump:   "local_name a.example.com {\n  ssl_min_protocol = TLSv1.3\n}\nlocal 203.0.113.0/24 {\n  doveadm_password = x\n}\nlocal_name b.example.com {\n  ssl_min_protocol = TLSv1.3\n}\n",
		settings: func(_, _, _, name string) map[string]string {
			if name != "" {
				return map[string]string{"ssl_min_protocol": "TLSv1.3"}
			}
			return nil
		},
	}
	if _, err := (&Loader{Runner: f}).Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "local_name=b.example.com") {
			t.Errorf("no filter block sets a read key, so b.example.com should share a.example.com's run: %s", c)
		}
	}
}

// AllSettings has one order, so the first build error names the same file every time.
func TestAllSettingsOrder(t *testing.T) {
	a, b, c := &Settings{CertFile: "/a"}, &Settings{CertFile: "/b"}, &Settings{CertFile: "/c"}
	snap := &Snapshot{contexts: map[ctxKey]*Settings{
		{"imap", "", "198.51.100.0", ""}: b,
		{"imap", "", "", ""}:             a,
		{"imap", "", "203.0.113.0", ""}:  c,
	}}
	for i := 0; i < 50; i++ {
		all := snap.AllSettings()
		got := make([]string, 0, len(all))
		for _, st := range all {
			got = append(got, st.CertFile)
		}
		if !slices.Equal(got, []string{"/a", "/b", "/c"}) {
			t.Fatalf("run %d: order %v", i, got)
		}
	}
}

// The master refuses to start with listen set empty, and so does the load.
func TestEmptyListenRefused(t *testing.T) {
	fx, err := ReadFixture(readFile(t, "testdata/sample.txt"))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, k := range []string{"doveconf -P -n", "doveconf [raw] -P -n"} {
		if v, ok := fx.Out[k]; ok {
			fx.Out[k], n = append(append([]byte{}, v...), "listen = \n"...), n+1
		}
	}
	if n == 0 {
		t.Fatal("the fixture has no -n dump")
	}
	if _, err := (&Loader{Runner: fx}).Load(context.Background()); err == nil || err.Error() != "listen can't be set empty" {
		t.Fatalf("got %v", err)
	}
}
