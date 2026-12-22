package doveconf

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// The master drops a service whose protocol protocols leaves out, with its
// settings, so only the login services of enabled protocols are checked.
func TestServiceBlockOfDisabledProtocol(t *testing.T) {
	conf := func(protos, blocks string) *funcConf {
		return &funcConf{fn: func(k string) (string, bool) {
			switch {
			case k == "-P -n" || k == "[raw] -P -n":
				return "protocols = " + protos + "\n" + blocks, true
			case strings.Contains(k, "-P -f protocol=master listen protocols"):
				return "listen = *\nprotocols = " + protos + "\nservice imap-login {\n  inet_listener imap {\n    port = 143\n  }\n}\n" +
					"service pop3-login {\n  inet_listener pop3 {\n    port = 110\n  }\n}\nservice managesieve-login {\n}\n", true
			}
			return "", false
		}}
	}
	pop3Sieve := "service pop3-login {\n  login_greeting = svcgreet\n}\nservice managesieve-login {\n  auth_allow_cleartext = no\n}\n"
	imap := "service imap-login {\n  auth_allow_cleartext = no\n}\n"
	for _, c := range []struct{ protos, blocks, want string }{
		{"imap", pop3Sieve, ""},
		{"pop3", imap, ""},
		{"imap pop3", pop3Sieve, "service pop3-login: login_greeting"},
		{"imap sieve", pop3Sieve, "service managesieve-login: auth_allow_cleartext"},
		{"pop3 imap", imap, "service imap-login: auth_allow_cleartext"},
	} {
		_, err := (&Loader{Runner: conf(c.protos, c.blocks), Parallel: 1}).Load(context.Background())
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("protocols = %s, %q: %v", c.protos, c.blocks, err)
		}
	}
}

// When the -x dump falls back to the raw one, the settings read from the
// dump's levels get the values doveconf -x -h prints. The dumps and the -h output are
// the image's for this config.
func TestDumpFallbackExpandsLevelSettings(t *testing.T) {
	raw := "login_greeting = $ENV:G\nlogin_plugin_dir = $ENV:PD\nlogin_plugins = $ENV:P\nlogin_proxy_notify_path = $ENV:NP\n" +
		"login_proxy_rawlog_dir = $SET:mail_temp_dir\nlogin_socket_path = $ENV:SP\nlogin_source_ips = $ENV:IPS\n" +
		"mail_temp_dir = /tmp/%{nosuch}\nprotocols = imap\nssl_client {\n  require_valid_cert = $ENV:V\n}\n"
	x := "login_greeting = a\nb = c\nlogin_plugin_dir = /d/%{nosuch}\nlogin_plugins = \"a#b\" %{nosuch}\nlogin_proxy_notify_path = /n/%{nosuch}\n" +
		"login_proxy_rawlog_dir = /tmp/%{nosuch}\nlogin_socket_path = /s/%{nosuch}\nlogin_source_ips = 127.0.0.1 \"a#%{nosuch}\"\n" +
		"mail_temp_dir = /tmp/%{nosuch}\nprotocols = imap\nssl_client {\n  require_valid_cert = %{nosuch}\n}\n"
	out := map[string]string{"-P -n": x, "[raw] -P -n": raw}
	for k, v := range map[string][2]string{
		"login_source_ips":              {"$ENV:IPS", `127.0.0.1 "a#%{nosuch}"`},
		"login_proxy_notify_path":       {"$ENV:NP", "/n/%{nosuch}"},
		"login_plugin_dir":              {"$ENV:PD", "/d/%{nosuch}"},
		"login_plugins":                 {"$ENV:P", `"a#b" %{nosuch}`},
		"login_proxy_rawlog_dir":        {"$SET:mail_temp_dir", "/tmp/%{nosuch}"},
		"login_socket_path":             {"$ENV:SP", "/s/%{nosuch}"},
		"ssl_client/require_valid_cert": {"$ENV:V", "%{nosuch}"},
	} {
		out["[raw] -h -P "+k], out["-h -P "+k] = v[0]+"\n", v[1]+"\n"
	}
	f := &optsConf{out: out}
	snap, err := (&Loader{Runner: f, Parallel: 1}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !f.called("-h -P ssl_client/require_valid_cert") || f.called("-h -P login_greeting") {
		t.Errorf("-h queries %q", f.calls)
	}
	st := snap.Settings("imap", netip.Addr{}, netip.Addr{}, "")
	want := "[[login_source_ips a#%{nosuch}] [login_proxy_notify_path /n/%{nosuch}] [login_plugin_dir /d/%{nosuch}] " +
		"[login_plugins %{nosuch}] [login_proxy_rawlog_dir /tmp/%{nosuch}] [login_socket_path /s/%{nosuch}]]"
	if got := fmt.Sprint(st.LoginUnused); got != want || st.ClientRequireValidCert != "%{nosuch}" {
		t.Errorf("unused %s, ssl_client_require_valid_cert %q", got, st.ClientRequireValidCert)
	}
}
