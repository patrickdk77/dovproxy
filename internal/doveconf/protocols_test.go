package doveconf

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func masterConf(dump string) *funcConf {
	return &funcConf{fn: func(k string) (string, bool) {
		switch {
		case k == "-P -n" || k == "[raw] -P -n":
			return "protocols = imap pop3\n" + dump, true
		case strings.Contains(k, "-P -f protocol=master listen protocols"):
			return "listen = *\nprotocols = imap pop3\nservice imap-login {\n  inet_listener imap {\n    port = 143\n  }\n}\n" +
				"service pop3-login {\n  inet_listener pop3 {\n    port = 110\n  }\n}\nservice managesieve-login {\n}\n", true
		}
		return "", false
	}}
}

// Protocols comes from the master's view, protocol "master".
func TestMasterReadsProtocols(t *testing.T) {
	for _, c := range []struct {
		dump string
		want []string
	}{
		{"protocol master {\n  protocols = pop3\n}\n", []string{"pop3"}},
		{"protocol !master {\n  protocols = pop3\n}\n", []string{"imap", "pop3"}},
	} {
		snap, err := (&Loader{Runner: masterConf(c.dump), Parallel: 1}).Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(snap.Protocols, c.want) {
			t.Errorf("%q: protocols %v, want %v", c.dump, snap.Protocols, c.want)
		}
	}
}

// A login service block that sets a setting dovproxy reads fails the load;
// the settings dovproxy does not read keep loading.
func TestLoginServiceBlockSettings(t *testing.T) {
	for _, c := range []struct{ dump, want string }{
		{"service pop3-login {\n  login_greeting = svcgreet\n}\n", "service pop3-login: login_greeting"},
		{"service imap-login {\n  auth_allow_cleartext = no\n}\n", "service imap-login: auth_allow_cleartext"},
		{"service pop3-login {\n  ssl_min_protocol = TLSv1.3\n}\n", "service pop3-login: ssl_min_protocol"},
		{"service imap-login {\n  ssl_server {\n    cert_file = /x.crt\n  }\n}\n", "service imap-login: ssl_server_cert_file"},
	} {
		_, err := (&Loader{Runner: masterConf(c.dump), Parallel: 1}).Load(context.Background())
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v", c.dump, err)
		}
	}
	ok := "service imap-login {\n  process_limit = 10\n  client_limit = 100\n  user = dovenull\n  chroot = login\n  imap_capability {\n    IMAP4rev1 = yes\n  }\n" +
		"  inet_listener imap {\n    port = 143\n    ssl = yes\n  }\n  unix_listener x {\n    mode = 0600\n  }\n}\n"
	if _, err := (&Loader{Runner: masterConf(ok), Parallel: 1}).Load(context.Background()); err != nil {
		t.Errorf("settings dovproxy does not read: %v", err)
	}
}

// Imap4rev2_enable with a variable fails the load.
func TestIMAP4rev2EnableVariableFailsLoad(t *testing.T) {
	f := &scriptConf{protos: "imap", settings: func(_, _, _, _ string) map[string]string {
		return map[string]string{"imap4rev2_enable": "%{literal('yes')}"}
	}}
	_, err := (&Loader{Runner: f, Parallel: 1}).Load(context.Background())
	if err == nil || !strings.Contains(err.Error(), "imap4rev2_enable") {
		t.Errorf("load: %v", err)
	}
}
