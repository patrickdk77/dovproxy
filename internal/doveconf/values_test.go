package doveconf

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Heredoc and quoted values and keys, as doveconf prints them.
func TestHeredocAndQuotedValues(t *testing.T) {
	b, err := Parse([]byte("login_greeting = \"  sp # x\\\"q  \"\nlocal 192.0.2.0/24 {\n  login_greeting = <<EOT\nline # one\n}\n  line two\nEOT\n  login_trusted_networks {\n    \"a b\" = yes\n  }\n}\nmanagesieve_notify_capability = \"a b\" c,d\n"))
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := b.Get("login_greeting"); v != "  sp # x\"q  " {
		t.Errorf("quoted value %q", v)
	}
	loc := b.Child("local", "192.0.2.0/24")
	if v, _ := loc.Get("login_greeting"); v != "line # one\n}\n  line two\n" {
		t.Errorf("heredoc %q", v)
	}
	if l := loc.Child("login_trusted_networks", ""); l == nil || l.Settings[0].Key != "a b" {
		t.Errorf("quoted key %+v", l)
	}
	lv, err := levelOf(b, "managesieve_notify_capability")
	// Doveconf prints parsed elements; a comma in one is part of it.
	if err != nil || !slices.Equal(lv.elems, []string{"a b", "c,d"}) {
		t.Errorf("one-line list %+v %v", lv, err)
	}
	if _, err := Parse([]byte("login_greeting = <<EOT\nno end\n")); err == nil {
		t.Error("an unterminated heredoc parsed")
	}
}

// Booleans follow str_parse_get_bool and ports the in_port_t parser.
func TestTypedValues(t *testing.T) {
	for in, want := range map[string]bool{"yes": true, "Y": true, "YES": true, "1": true, "no": false, "No": false} {
		if got, err := ParseBool(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"0", "true", "false", "", "n"} {
		if _, err := ParseBool(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if p, err := parsePort("0143"); err != nil || p != 143 {
		t.Errorf("port 0143: %d %v", p, err)
	}
	for _, bad := range []string{"65536", "", "1a", "-1"} {
		if _, err := parsePort(bad); err == nil {
			t.Errorf("port %q accepted", bad)
		}
	}
}

// "protocol !pop3" is a protocol block that sets a read key.
func TestNegatedProtocolBlock(t *testing.T) {
	dump := "local_name x.example.com {\n  ssl_min_protocol = TLSv1.3\n}\nprotocol !pop3 {\n  ssl_min_protocol = TLSv1.2\n}\n"
	f := &scriptConf{protos: "imap pop3", dump: dump, settings: func(proto, _, _, name string) map[string]string {
		if name == "x.example.com" && proto == "pop3" {
			return map[string]string{"ssl_min_protocol": "TLSv1.3"}
		}
		return nil
	}}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st := snap.Settings("pop3", netip.Addr{}, netip.Addr{}, "x.example.com"); st.MinProtocol != "TLSv1.3" {
		t.Errorf("pop3 on x.example.com: %s, doveconf gives TLSv1.3", st.MinProtocol)
	}
	if !(filterCtx{proto: "imap"}).matches(&Block{Type: "protocol", Name: "!pop3"}) || (filterCtx{proto: "pop3"}).matches(&Block{Type: "protocol", Name: "!pop3"}) {
		t.Error("!pop3 matching")
	}
}

// Lists written as blocks load, and the levels merge as Dovecot merges them.
func TestListBlocks(t *testing.T) {
	dump := "login_trusted_networks {\n  198.51.100.0/24 = yes\n}\nlisten = 127.0.0.1\nlocal 192.0.2.0/24 {\n  login_trusted_networks {\n    203.0.113.0/24 = yes\n  }\n}\n"
	f := &listConf{scriptConf: scriptConf{protos: "imap", dump: dump, settings: func(_, _, _, _ string) map[string]string { return nil }}}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st := snap.Settings("imap", netip.MustParseAddr("192.0.2.5"), netip.Addr{}, ""); fmt.Sprint(st.LoginTrustedNetworks) != "[203.0.113.0/24 198.51.100.0/24]" {
		t.Errorf("local block: %v", st.LoginTrustedNetworks)
	}
	if st := snap.Settings("imap", netip.MustParseAddr("127.0.0.1"), netip.Addr{}, ""); fmt.Sprint(st.LoginTrustedNetworks) != "[198.51.100.0/24]" {
		t.Errorf("global: %v", st.LoginTrustedNetworks)
	}
	if len(snap.Listeners) != 1 || !slices.Equal(snap.Listeners[0].Listen, []string{"127.0.0.2", "127.0.0.1"}) {
		t.Errorf("listener listen %+v", snap.Listeners)
	}
}

// listConf prints list settings in block form, as doveconf does for a block in the config.
type listConf struct{ scriptConf }

func (f *listConf) Run(ctx context.Context, args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	if strings.HasPrefix(line, "-P -f protocol=master listen protocols") {
		return []byte("listen = 127.0.0.1\nprotocols = imap\nservice imap-login {\n  inet_listener imap {\n    port = 143\n    listen {\n      127.0.0.2 = yes\n    }\n  }\n}\n"), nil
	}
	out, err := f.scriptConf.Run(ctx, args...)
	if err != nil || strings.HasPrefix(line, "-P -n") || strings.HasPrefix(line, "-d ") {
		return out, err
	}
	s := strings.Replace(string(out), "login_trusted_networks = \n", "login_trusted_networks {\n  198.51.100.0/24 = yes\n}\n", 1)
	return []byte(s), nil
}

// The merges the lab showed imap-login and managesieve-login doing.
func TestCapabilityMerges(t *testing.T) {
	defaults, _ := Parse([]byte(fakeDefaults))
	for _, c := range []struct {
		dump  string
		minus bool
		want  string
	}{
		{"", false, "IMAP4rev1 LOGIN-REFERRALS ID ENABLE IDLE SASL-IR LITERAL+"},
		{"", true, "IMAP4rev1 LOGIN-REFERRALS ID ENABLE IDLE SASL-IR LITERAL-"},
		{"imap_capability = IMAP4rev1 XFOO\n", false, "IMAP4rev1 XFOO"},
		{"imap_capability = IMAP4rev1 LITERAL+\n", true, "IMAP4rev1"},
		{"imap_capability {\n  XFOO = yes\n  IDLE = no\n}\n", false, "IMAP4rev1 XFOO LOGIN-REFERRALS ID ENABLE SASL-IR LITERAL+"},
		{"imap_capability {\n  IMAP4rev1 = no\n  XFOO = yes\n}\n", false, "XFOO LOGIN-REFERRALS ID ENABLE IDLE SASL-IR LITERAL+"},
		{"imap_capability {\n  ID = yes\n  XFOO = yes\n}\n", false, "IMAP4rev1 ID XFOO LOGIN-REFERRALS ENABLE IDLE SASL-IR LITERAL+"},
		{"imap_capability {\n  XFOO = yes\n}\nprotocol imap {\n  imap_capability {\n    XBAR = yes\n  }\n}\n", false, "IMAP4rev1 XBAR XFOO LOGIN-REFERRALS ID ENABLE IDLE SASL-IR LITERAL+"},
		{"imap_capability = IMAP4rev1 XFOO\nprotocol imap {\n  imap_capability {\n    XBAR = yes\n  }\n}\n", false, "IMAP4rev1 XBAR XFOO"},
		{"imap_capability {\n  XFOO = yes\n}\nprotocol imap {\n  imap_capability = A B\n}\n", false, "A B"},
		{"service imap-login {\n  imap_capability {\n    IMAP4rev1 = yes\n    IMAP4rev2 = yes\n    LOGIN-REFERRALS = yes\n    ID = yes\n    ENABLE = yes\n    IDLE = yes\n    SASL-IR = yes\n    LITERAL+ = yes\n    LITERAL- = yes\n    XFOO = yes\n  }\n}\n", false,
			"IMAP4rev1 IMAP4rev2 LOGIN-REFERRALS ID ENABLE IDLE SASL-IR LITERAL+ LITERAL- XFOO"},
	} {
		dump, err := Parse([]byte(c.dump))
		if err != nil {
			t.Fatal(err)
		}
		got, err := imapCapability(dump, defaults, filterCtx{proto: "imap"}, c.minus)
		if err != nil || strings.Join(got, " ") != c.want {
			t.Errorf("%q minus=%v:\n got %q\nwant %q", c.dump, c.minus, strings.Join(got, " "), c.want)
		}
	}
	dump, _ := Parse([]byte("managesieve_notify_capability {\n  xfoo = yes\n}\nprotocol sieve {\n  managesieve_notify_capability {\n    xbar = yes\n  }\n}\n"))
	if got, _ := mergedList(dump, defaults, filterCtx{proto: "sieve"}, "managesieve_notify_capability"); strings.Join(got, " ") != "xbar xfoo mailto" {
		t.Errorf("notify %q", got)
	}
}
