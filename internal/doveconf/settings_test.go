package doveconf

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// An outer "no" cannot remove what an inner level added; the lab's
// imap-login greeted with IDLE and XLAB for this config.
func TestOuterNoKeepsInnerYes(t *testing.T) {
	defaults, _ := Parse([]byte(fakeDefaults))
	dump, err := Parse([]byte("imap_capability {\n  IDLE = no\n}\nremote 127.0.0.0/8 {\n  imap_capability {\n    IDLE = yes\n    XLAB = yes\n  }\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := imapCapability(dump, defaults, filterCtx{proto: "imap", remote: netip.MustParseAddr("127.0.0.1")}, false)
	if want := "IMAP4rev1 IDLE XLAB LOGIN-REFERRALS ID ENABLE SASL-IR LITERAL+"; err != nil || strings.Join(got, " ") != want {
		t.Errorf("got %q %v, want %q", strings.Join(got, " "), err, want)
	}
	nets, _ := mergedList(mustParse(t, "login_trusted_networks {\n  198.51.100.0/24 = no\n}\nlocal 192.0.2.0/24 {\n  login_trusted_networks {\n    198.51.100.0/24 = yes\n  }\n}\n"), defaults,
		filterCtx{proto: "imap", local: netip.MustParseAddr("192.0.2.5")}, "login_trusted_networks")
	if !slices.Equal(nets, []string{"198.51.100.0/24"}) {
		t.Errorf("networks %q", nets)
	}
}

func mustParse(t *testing.T, s string) *Block {
	b, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// "imap_id_send =" clears the list and stops it, as the lab showed.
func TestIDSendClearForm(t *testing.T) {
	defaults, _ := Parse([]byte(fakeDefaults))
	f := filterCtx{proto: "imap", remote: netip.MustParseAddr("127.0.0.1")}
	for dump, want := range map[string]string{
		"imap_id_send = \n": "[]",
		"imap_id_send {\n  version = 1\n}\nremote 127.0.0.0/8 {\n  imap_id_send = \n  imap_id_send {\n    name = Lab\n  }\n}\n": "[[name Lab]]",
		"imap_id_send {\n  version = 1\n}\n": "[[version 1] [name Dovecot]]",
	} {
		if got := fmt.Sprint(strList(mustParse(t, dump), defaults, f, "imap_id_send")); got != want {
			t.Errorf("%q: %s, want %s", dump, got, want)
		}
	}
}

// A listen in the login service's block sits between the listener and the top.
func TestServiceLevelListen(t *testing.T) {
	ln, err := (&Loader{}).parseListener("imap", mustParse(t, "port = 143\n"), mustParse(t, "listen = 127.0.0.2\n"), mustParse(t, "listen = 127.0.0.1\n"), mustParse(t, "listen = * ::\n"))
	if err != nil || !slices.Equal(ln.Listen, []string{"127.0.0.2"}) {
		t.Errorf("listen %q %v", ln.Listen, err)
	}
}

// %{listener} is the listener's name setting, which Pigeonhole's built-in sieve
// listener lacks unless the config has its own block.
func TestListenerNameSetting(t *testing.T) {
	sieve := mustParse(t, "inet_listener sieve {\n  port = 4190\n}\n").Blocks[0]
	imap := mustParse(t, "inet_listener imap {\n  port = 143\n}\n").Blocks[0]
	for _, c := range []struct {
		proto string
		b     *Block
		dump  string
		want  string
	}{
		{"sieve", sieve, "", ""},
		{"sieve", sieve, "service managesieve-login {\n  inet_listener sieve {\n    port = 4190\n  }\n}\n", "sieve"},
		{"sieve", sieve, "service imap-login {\n  inet_listener sieve {\n    port = 4190\n  }\n}\n", ""},
		{"imap", imap, "", "imap"},
	} {
		ln, err := (&Loader{}).parseListener(c.proto, c.b, mustParse(t, ""), mustParse(t, c.dump), mustParse(t, "listen = *\n"))
		if err != nil || ln.NameSetting != c.want || ln.Name != c.b.Name {
			t.Errorf("%s %q: name %q setting %q %v, want %q", c.proto, c.dump, ln.Name, ln.NameSetting, err, c.want)
		}
	}
}

// Heredoc file settings are content, kept as "inline:".
func TestInlineFileSettings(t *testing.T) {
	var sb strings.Builder
	for _, n := range settingNames {
		switch n {
		case "ssl_server_cert_file":
			sb.WriteString(n + " = <<EOT\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\nEOT\n")
		case "ssl_server_ca_file":
			sb.WriteString(n + " = inline:abc\n")
		case "ssl", "ssl_server_request_client_cert", "ssl_server_require_crl", "auth_ssl_require_client_cert",
			"auth_ssl_username_from_cert", "auth_allow_cleartext", "imap_literal_minus", "imap_id_retain", "imap4rev2_enable":
			v := map[string]string{"ssl": "yes", "ssl_server_request_client_cert": "no"}[n]
			if v == "" {
				v = "no"
			}
			sb.WriteString(n + " = " + v + "\n")
		case "haproxy_timeout":
			sb.WriteString(n + " = 3 secs\n")
		default:
			sb.WriteString(n + " = /x/" + n + "\n")
		}
	}
	st, err := parseSettings(mustParse(t, sb.String()))
	if err != nil {
		t.Fatal(err)
	}
	if st.CertFile != "inline:-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" || st.CAFile != "inline:abc" || st.KeyFile != "/x/ssl_server_key_file" {
		t.Errorf("cert %q ca %q key %q", st.CertFile, st.CAFile, st.KeyFile)
	}
}

// "[::]" and bracketed IPv6 addresses, and brackets around IPv4 refused.
func TestBracketedListen(t *testing.T) {
	for in, want := range map[string]string{"[::]": "[::]", "[2001:db8::1]": "[2001:db8::1]", "::": "[::]", "127.0.0.1": "[127.0.0.1]"} {
		got, err := ResolveListen(in)
		if err != nil || fmt.Sprint(got) != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	if _, err := ResolveListen("[127.0.0.3]"); err == nil {
		t.Error("[127.0.0.3] resolved")
	}
}

// Network entries as net_parse_range reads them; the list stops at the first
// bad entry, so it never widens.
func TestTrustedNetworkEntries(t *testing.T) {
	nets, bad, ok := TrustedNetworks([]string{"198.51.100.0/024", "[2001:db8::]/32", "bogus", "203.0.113.0/24"})
	if ok || bad != "bogus" || fmt.Sprint(nets) != "[198.51.100.0/24 2001:db8::/32]" {
		t.Errorf("%v %q", nets, bad)
	}
	if _, _, ok := TrustedNetworks([]string{"198.51.100.0/24\t192.0.2.0/24"}); ok {
		t.Error("an entry with a tab inside parsed")
	}
	for in, want := range map[string]string{"0300.513": "192.0.2.1", "192.513": "192.0.2.1", "0xc0.0.2.1": "192.0.2.1", "3221225985": "192.0.2.1", "192.0.2.010": "192.0.2.10"} {
		if ip, ok := NetAddr2IP(in); !ok || ip.String() != want {
			t.Errorf("%s: %v %v", in, ip, ok)
		}
	}
	for _, in := range []string{"[192.0.2.1]", "1.2.3.4.5", "256.0.0.1", "fe80::1%nosuchif0", "2001:db8::1%lo"} {
		if _, ok := NetAddr2IP(in); ok {
			t.Errorf("%s parsed", in)
		}
	}
	for in, want := range map[string]time.Duration{"infinite": time.Duration(^uint32(0)) * time.Second, "unlimited": time.Duration(^uint32(0)) * time.Second} {
		if d, err := ParseDuration(in); err != nil || d != want {
			t.Errorf("%s: %v %v", in, d, err)
		}
	}
}

// Through Load, a bad network entry is a warning, not a failed load.
func TestBadNetworkIsAWarning(t *testing.T) {
	f := &scriptConf{protos: "imap", settings: func(_, _, _, _ string) map[string]string {
		return map[string]string{"haproxy_trusted_networks": "198.51.100.0/24, bogus 192.0.2.0/24"}
	}}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st := snap.Settings("imap", netip.Addr{}, netip.Addr{}, "")
	if fmt.Sprint(st.HAProxyTrustedNetworks) != "[198.51.100.0/24]" || len(snap.Warnings) != 1 || !strings.Contains(snap.Warnings[0], "'bogus'") {
		t.Errorf("%v %q", st.HAProxyTrustedNetworks, snap.Warnings)
	}
}

// The global ssl is the master's, which doveconf gives as protocol
// "master", where a "protocol !imap" block applies.
func TestGlobalSSL(t *testing.T) {
	f := &scriptConf{protos: "imap", dump: "ssl = yes\nprotocol !imap {\n  ssl = no\n}\n", master: "ssl = no\n",
		settings: func(_, _, _, _ string) map[string]string { return nil }}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil || snap.GlobalSSL != "no" {
		t.Errorf("global ssl %q %v", snap.GlobalSSL, err)
	}
}

// List blocks keep their order in the name sharing shape.
func TestListOrderKeepsNamesApart(t *testing.T) {
	a := mustParse(t, "local_name a {\n  imap_capability {\n    XA = yes\n    XB = yes\n  }\n}\n").Blocks[0]
	b := mustParse(t, "local_name b {\n  imap_capability {\n    XB = yes\n    XA = yes\n  }\n}\n").Blocks[0]
	if blockShape(a) == blockShape(b) {
		t.Error("lists in another order share a shape")
	}
	c := mustParse(t, "local_name c {\n  login_greeting = x\n  ssl = yes\n}\n").Blocks[0]
	d := mustParse(t, "local_name d {\n  ssl = yes\n  login_greeting = x\n}\n").Blocks[0]
	if blockShape(c) != blockShape(d) {
		t.Error("settings in another order got different shapes")
	}
}

// A doveconf run may take 60 seconds.
func TestDoveconfTimeout(t *testing.T) {
	// ExecRunner runs Path -x -c Config, so the shell runs Config with tracing on.
	r := ExecRunner{Path: "/bin/sh", Config: "sleep 11"}
	start := time.Now()
	if _, err := r.Run(context.Background()); err != nil {
		t.Errorf("a run stopped after %v: %v", time.Since(start), err)
	}
}
