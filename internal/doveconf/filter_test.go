package doveconf

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

// Doveconf -f applies the filter blocks that are not nested first and
// the nested ones after them, and merges a nested block into a top-level block with
// the same filter; the login process applies the blocks in the order of the file. Each
// fixture is dovproxy config -record in the image, on a config with imap only and an
// ssl listener that takes PROXY headers, and the blocks its name says. A nested block
// sets ssl_cipher_list to ECDHE-ECDSA-AES256-GCM-SHA384. In a refused layout a
// top-level block with its filter before it ("twin"), or another block after it
// ("after", "sibling"), sets ECDHE-ECDSA-CHACHA20-POLY1305; in "before" protocol imap
// sets that first. Every nesting Dovecot 2.4.5 allows is here.
func TestNestedFilterBlocks(t *testing.T) {
	const twin = "dovproxy does not support a nested filter block with the filter of a top-level block"
	const after = "dovproxy does not support a nested filter block that sets ssl_cipher_list where "
	for _, c := range []struct{ fixture, refused, other string }{
		{"name-rem-twin", "local_name a.lab.test { remote 198.51.100.0/24 { } }: " + twin, "remote 198.51.100.0/24 { }"},
		{"rem-proto-twin", "remote 198.51.100.0/24 { protocol imap { } }: " + twin, "protocol imap { }"},
		{"loc-name-twin", "local 192.0.2.0/24 { local_name a.lab.test { } }: " + twin, "local_name a.lab.test { }"},
		{"rem16-rem-twin", "remote 198.51.100.0/24 { remote 198.51.100.4/30 { } }: " + twin, "remote 198.51.100.4/30 { }"},
		{"loc-rem-after", "local 192.0.2.0/24 { remote 198.51.100.0/24 { } }: " + after, "protocol imap { } sets it too"},
		{"name-proto-after", "local_name a.lab.test { protocol imap { } }: " + after, "remote 198.51.100.0/24 { } sets it too"},
		{"loc-proto-after", "local 192.0.2.0/24 { protocol imap { } }: " + after, "remote 198.51.100.0/24 { } sets it too"},
		{"loc16-loc-after", "local 192.0.2.0/24 { local 192.0.2.16/28 { } }: " + after, "protocol imap { } sets it too"},
		{"loc-name-rem-sibling", "local 192.0.2.0/24 { local_name a.lab.test { remote 198.51.100.0/24 { } } }: " + after,
			"local 192.0.2.0/24 { remote 198.51.100.0/24 { } } sets it too"},
		{"name-rem-alone", "", ""},
		{"rem-proto-alone", "", ""},
		{"loc-name-alone", "", ""},
		{"rem16-rem-alone", "", ""},
		{"loc-rem-alone", "", ""},
		{"name-proto-alone", "", ""},
		{"loc-proto-alone", "", ""},
		{"loc16-loc-alone", "", ""},
		{"name-rem-before", "", ""},
	} {
		t.Run(c.fixture, func(t *testing.T) {
			fx, err := ReadFixture(readFile(t, "testdata/"+c.fixture+".txt"))
			if err != nil {
				t.Fatal(err)
			}
			snap, err := (&Loader{Runner: fx}).Load(context.Background())
			if c.refused != "" {
				if err == nil || !strings.HasPrefix(err.Error(), c.refused) || !strings.Contains(err.Error(), c.other) {
					t.Fatalf("got %v, want an error starting %q and naming %q", err, c.refused, c.other)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			st := snap.Settings("imap", netip.MustParseAddr("192.0.2.30"), netip.MustParseAddr("198.51.100.7"), "a.lab.test")
			if st.CipherList != "ECDHE-ECDSA-AES256-GCM-SHA384" {
				t.Errorf("ssl_cipher_list %q, where the image applies the nested block's", st.CipherList)
			}
		})
	}
}

// nestedFilterError counts a setting in a nested block only where a process reads it and
// applies the block to it: lmtp reads login_greeting through an event with no address,
// pop3-login reads no imap-login setting, and every process reads haproxy_timeout
// through an event with only the protocol. A list a process reads still counts.
func TestNestedFilterReadScope(t *testing.T) {
	const twin = "dovproxy does not support a nested filter block with the filter of a top-level block"
	const after = "dovproxy does not support a nested filter block that sets "
	lmtpTwin := "protocol lmtp {\n  lmtp_save_to_detail_mailbox = yes\n}\n"
	for _, c := range []struct{ name, dump, refused string }{
		{"a greeting in a local block for lmtp", lmtpTwin + "local 192.0.2.0/24 {\n  protocol lmtp {\n    login_greeting = from-local\n  }\n}\n", ""},
		{"an imap-login value in a pop3 block", "protocol pop3 {\n  login_greeting = hi\n}\nlocal_name x.example {\n  protocol pop3 {\n    imap_literal_minus = yes\n  }\n}\n", ""},
		{"an imap-login list in a pop3 block", "protocol pop3 {\n  login_greeting = hi\n}\nlocal_name x.example {\n  protocol pop3 {\n    imap_capability = IMAP4rev1\n  }\n}\n", ""},
		{"haproxy_timeout behind a top-level block", "protocol imap {\n  haproxy_timeout = 8 secs\n}\nlocal_name x.example {\n  protocol imap {\n    haproxy_timeout = 1 secs\n  }\n}\n", ""},
		{"haproxy_timeout in two nested blocks", "local 192.0.2.0/24 {\n  protocol imap {\n    haproxy_timeout = 1 secs\n  }\n}\n" +
			"local_name x.example {\n  protocol imap {\n    haproxy_timeout = 1 secs\n  }\n}\n", ""},
		{"greetings for two protocols", "local 192.0.2.0/24 {\n  protocol imap {\n    login_greeting = a\n  }\n}\nlocal_name x.example {\n  protocol pop3 {\n    login_greeting = b\n  }\n}\n", ""},
		{"a greeting in a local block for imap", "protocol imap {\n  imap_literal_minus = yes\n}\nlocal 192.0.2.0/24 {\n  protocol imap {\n    login_greeting = from-local\n  }\n}\n",
			"local 192.0.2.0/24 { protocol imap { } }: " + twin},
		{"an imap-login value in an imap block", "protocol imap {\n  login_greeting = hi\n}\nlocal_name x.example {\n  protocol imap {\n    imap_literal_minus = yes\n  }\n}\n",
			"local_name x.example { protocol imap { } }: " + twin},
		{"a certificate in a remote block of one address for lmtp", lmtpTwin + "remote 198.51.100.7 {\n  protocol lmtp {\n    ssl_server {\n      cert_file = /r.crt\n    }\n  }\n}\n",
			"remote 198.51.100.7 { protocol lmtp { } }: " + twin + ": doveconf -f merges it into protocol lmtp { }, where lmtp applies it on its own"},
		{"a certificate in a local block of one address for lmtp", lmtpTwin + "local 192.0.2.7 {\n  protocol lmtp {\n    ssl_server {\n      cert_file = /l.crt\n    }\n  }\n}\n",
			"local 192.0.2.7 { protocol lmtp { } }: " + twin + ": doveconf -f merges it into protocol lmtp { }, where lmtp applies it on its own"},
		{"a certificate in a local network block for lmtp", lmtpTwin + "local 192.0.2.0/24 {\n  protocol lmtp {\n    ssl_server {\n      cert_file = /l.crt\n    }\n  }\n}\n", ""},
		{"trusted networks in a nested block and a later top-level one", "local 192.0.2.0/24 {\n  protocol imap {\n    login_trusted_networks = 198.51.100.0/24\n  }\n}\n" +
			"remote 203.0.113.0/24 {\n  login_trusted_networks = 203.0.113.0/24\n}\n",
			"local 192.0.2.0/24 { protocol imap { } }: " + after + "login_trusted_networks where remote 203.0.113.0/24 { } sets it too"},
		{"a greeting in a block inside a nested block with a top-level twin", "local_name x.example {\n  imap_literal_minus = yes\n}\n" +
			"local 192.0.2.0/24 {\n  local_name x.example {\n    remote 198.51.100.0/24 {\n      login_greeting = a\n    }\n  }\n}\n",
			"local 192.0.2.0/24 { local_name x.example { } }: " + twin},
		{"greetings for one protocol", "local 192.0.2.0/24 {\n  protocol imap {\n    login_greeting = a\n  }\n}\nlocal_name x.example {\n  protocol imap {\n    login_greeting = b\n  }\n}\n",
			"local 192.0.2.0/24 { protocol imap { } }: " + after + "login_greeting where local_name x.example { protocol imap { } } sets it too"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dump, err := Parse([]byte(c.dump))
			if err != nil {
				t.Fatal(err)
			}
			err = nestedFilterError(dump, ProtocolOrder, "the login process")
			if err == nil {
				err = nestedFilterError(dump, []string{"lmtp"}, "lmtp")
			}
			if c.refused == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.HasPrefix(err.Error(), c.refused) {
				t.Fatalf("got %v, want an error starting %q", err, c.refused)
			}
		})
	}
}

// Load's pass counts only the login processes protocols enables: pop3-login applies
// the nested pop3 block before the wildcard block, and imap-login applies neither's
// greeting differently from doveconf -f.
func TestNestedFilterLoginProtocols(t *testing.T) {
	const dump = "local_name x.example {\n  protocol pop3 {\n    login_greeting = a\n  }\n}\nlocal_name *.example {\n  login_greeting = b\n}\n"
	for _, protos := range []string{"imap", "imap pop3"} {
		f := &scriptConf{protos: protos, dump: dump, settings: func(proto, _, _, name string) map[string]string {
			switch {
			case proto == "pop3" && name == "x.example":
				return map[string]string{"login_greeting": "a"}
			case name != "":
				return map[string]string{"login_greeting": "b"}
			}
			return nil
		}}
		_, err := (&Loader{Runner: f}).Load(context.Background())
		const refused = "local_name x.example { protocol pop3 { } }: dovproxy does not support a nested filter block that sets login_greeting where local_name *.example { } sets it too"
		if protos == "imap" && err != nil || protos != "imap" && (err == nil || !strings.HasPrefix(err.Error(), refused)) {
			t.Errorf("protocols = %s: %v", protos, err)
		}
	}
}

// These layouts load in full: lmtp's greeting in a local block behind a top-level
// protocol lmtp block that sets something else, and haproxy_timeout in nested blocks,
// which imap-login takes from the protocol blocks alone.
func TestNestedFilterLoads(t *testing.T) {
	for _, c := range []struct {
		name, dump string
		login      map[string]string
		timeout    string
	}{
		{"a greeting in a local block for lmtp", "protocol lmtp {\n  lmtp_save_to_detail_mailbox = yes\n}\nlocal 192.0.2.0/24 {\n  protocol lmtp {\n" +
			"    login_greeting = from-local\n  }\n}\n", nil, "3 secs"},
		{"haproxy_timeout behind a top-level block", "protocol imap {\n  haproxy_timeout = 8 secs\n}\nlocal_name x.example {\n  protocol imap {\n" +
			"    haproxy_timeout = 1 secs\n  }\n}\n", map[string]string{"haproxy_timeout": "8 secs"}, "8 secs"},
		{"haproxy_timeout in two nested blocks", "local 192.0.2.0/24 {\n  protocol imap {\n    haproxy_timeout = 1 secs\n  }\n}\n" +
			"local_name x.example {\n  protocol imap {\n    haproxy_timeout = 1 secs\n  }\n}\n", nil, "3 secs"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &lmtpConf{dump: c.dump,
				login: func(string, string, string) map[string]string { return c.login },
				extra: func(string, string) map[string]string { return map[string]string{"lmtp_save_to_detail_mailbox": "yes"} }}
			snap, err := (&Loader{Runner: f}).Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if d := snap.Settings("imap", netip.Addr{}, netip.Addr{}, "").HAProxyTimeout; d.String() != strings.ReplaceAll(c.timeout, " secs", "s") {
				t.Errorf("haproxy_timeout %v, want %s", d, c.timeout)
			}
		})
	}
}
