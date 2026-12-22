package doveconf

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// The login settings dovproxy does not use and
// ssl_client_require_valid_cert come from the -n dump's levels for each context, when
// their values hold a variable.
func TestDumpLevelSettings(t *testing.T) {
	f := &scriptConf{protos: "imap pop3", settings: func(_, _, _, _ string) map[string]string { return nil },
		dump: "login_proxy_rawlog_dir = /tmp/%{env:Y}\nlogin_source_ips = 127.0.0.1 %{env:Z}\nssl_client {\n  require_valid_cert = %{env:X}\n}\n" +
			"local 192.0.2.1 {\n  login_plugins = a %{env:V}\n  ssl_client {\n    require_valid_cert = %{env:W}\n  }\n}\n" +
			"protocol !imap {\n  login_plugin_dir = /x/%{env:T}\n}\n"}
	snap, err := (&Loader{Runner: f, Parallel: 1}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		proto, local, crvc, unused string
	}{
		{"imap", "", "%{env:X}", "[[login_source_ips %{env:Z}] [login_proxy_rawlog_dir /tmp/%{env:Y}]]"},
		{"pop3", "", "%{env:X}", "[[login_source_ips %{env:Z}] [login_plugin_dir /x/%{env:T}] [login_proxy_rawlog_dir /tmp/%{env:Y}]]"},
		{"imap", "192.0.2.1", "%{env:W}", "[[login_source_ips %{env:Z}] [login_plugins %{env:V}] [login_proxy_rawlog_dir /tmp/%{env:Y}]]"},
	} {
		var local netip.Addr
		if c.local != "" {
			local = netip.MustParseAddr(c.local)
		}
		st := snap.Settings(c.proto, local, netip.Addr{}, "")
		if st.ClientRequireValidCert != c.crvc || fmt.Sprint(st.LoginUnused) != c.unused {
			t.Errorf("%s %s: %q %v", c.proto, c.local, st.ClientRequireValidCert, st.LoginUnused)
		}
	}
}

// Doveconf keeps an enum or bool ssl value with a variable as written.
func TestSSLEnumWithVariable(t *testing.T) {
	f := &scriptConf{protos: "imap", settings: func(_, _, _, _ string) map[string]string {
		return map[string]string{"ssl_server_request_client_cert": "%{env:REQ}", "ssl_server_require_crl": "%{env:CRL}"}
	}}
	snap, err := (&Loader{Runner: f, Parallel: 1}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st := snap.Settings("imap", netip.Addr{}, netip.Addr{}, "")
	if st.RequestClientCert != "%{env:REQ}" || st.RequireCRLRaw != "%{env:CRL}" {
		t.Errorf("%q %q", st.RequestClientCert, st.RequireCRLRaw)
	}
}

// Listen takes the protocol blocks that match the master, the later one
// first; a filter with no protocol would miss "protocol master".
func TestMasterReadsProtocolBlocks(t *testing.T) {
	dump := "listen = 127.0.0.1\nprotocol !imap {\n  listen = 127.0.0.2\n}\nprotocol master {\n  listen = 127.0.0.3\n}\n"
	f := &funcConf{fn: func(k string) (string, bool) {
		switch {
		case k == "-P -n" || k == "[raw] -P -n":
			return "protocols = imap pop3\n" + dump, true
		case strings.Contains(k, "-P -f protocol=master listen protocols"):
			return "listen = 127.0.0.3\nprotocols = imap pop3\nservice imap-login {\n  inet_listener imap {\n    port = 143\n  }\n}\n" +
				"service pop3-login {\n  inet_listener pop3 {\n    port = 110\n  }\n}\nservice managesieve-login {\n}\n", true
		}
		return "", false
	}}
	snap, err := (&Loader{Runner: f, Parallel: 1}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(snap.Listen, []string{"127.0.0.3"}) || len(snap.Listeners) != 2 || !slices.Equal(snap.Listeners[0].Listen, []string{"127.0.0.3"}) {
		t.Errorf("listen %q, listeners %+v", snap.Listen, snap.Listeners)
	}
}
