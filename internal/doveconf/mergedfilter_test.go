package doveconf

import (
	"net/netip"
	"strings"
	"testing"
)

// config_parse_merge_filters merges a nested block into the block nearer the top with
// its filter, and loses the values it takes there when it has applied that block
// already, also where that block holds nothing and doveconf -n does not print it. The
// login process and lmtp apply the nested block on its own, for the settings each of
// them reads and where it applies that kind of block: lmtp applies a local or remote
// block only to its TLS settings and only for one address, a local one after XCLIENT,
// and the master service settings such as haproxy_timeout take only protocol blocks.
// Each dump is the image's, with RFC networks, and each run gives the value the image's
// doveconf -x -f printed for its filters. In each refused layout the nested block's
// value is not that value. In each loaded one doveconf -f printed the value of the block
// that applies, the other runs printed the values of theirs, or the block is one the
// run's process does not apply to the setting. A run lmtp's TLS settings come from, one
// whose filters name the address of a block of one address, refuses a value from a
// network block, which lmtp never applies there.
func TestFilterValuesMergedAway(t *testing.T) {
	type run struct{ proto, local, name, key, value, remote string }
	const twin = ": dovproxy does not support a nested filter block with the filter of a block nearer the top where it holds "
	const network = ": dovproxy does not support "
	greeting := func(x, y, none, pop3 string, local ...string) []run {
		rs := make([]run, 0, 4+len(local))
		rs = append(rs, run{"imap", "", "x.example", "login_greeting", x, ""}, run{"imap", "", "y.example", "login_greeting", y, ""},
			run{"imap", "", "", "login_greeting", none, ""}, run{"pop3", "", "x.example", "login_greeting", pop3, ""})
		for _, v := range local {
			rs = append(rs, run{"imap", "192.0.2.1", "x.example", "login_greeting", v, ""})
		}
		return rs
	}
	lmtp := func(m map[string][2]string) []run {
		rs := make([]run, 0, 6)
		for _, n := range []string{"x.example", "y.example", ""} {
			rs = append(rs, run{"lmtp", "", n, "recipient_delimiter", m[n][0], ""}, run{"lmtp", "", n, "lda_original_recipient_header", m[n][1], ""})
		}
		return rs
	}
	const ready = "Dovecot ready."
	for _, c := range []struct {
		name, dump string
		runs       []run
		refused    string
	}{
		{"an empty protocol block above a deeper one", "local_name *.example {\n  local_name x.example {\n    protocol imap {\n      login_greeting = nested\n    }\n  }\n}\n",
			greeting(ready, ready, ready, ready, ready),
			"local_name *.example { local_name x.example { protocol imap { } } }" + twin + "login_greeting: doveconf -f merges it into that block, where the login process applies it on its own"},
		{"an empty top-level protocol block", "local_name x.example {\n  protocol imap {\n    login_greeting = nested\n  }\n}\n",
			greeting(ready, ready, ready, ready, ready), "local_name x.example { protocol imap { } }" + twin + "login_greeting"},
		{"a protocol block above a deeper one", "local_name *.example {\n  protocol imap {\n    imap_idle_notify_interval = 3 mins\n  }\n" +
			"  local_name x.example {\n    protocol imap {\n      login_greeting = nested\n    }\n  }\n}\n",
			greeting(ready, ready, ready, ready, ready), "local_name *.example { local_name x.example { protocol imap { } } }" + twin + "login_greeting"},
		{"a block inside one with its filter", "local_name *.example {\n  local_name x.example {\n    imap_idle_notify_interval = 3 mins\n" +
			"    local_name x.example {\n      login_greeting = inner\n    }\n  }\n}\n",
			greeting(ready, ready, ready, ready, ready), "local_name *.example { local_name x.example { local_name x.example { } } }" + twin + "login_greeting"},
		{"a block inside one with its filter, alone", "local_name *.example {\n  local_name x.example {\n    local_name x.example {\n      login_greeting = inner\n    }\n  }\n}\n",
			greeting(ready, ready, ready, ready, ready), "local_name *.example { local_name x.example { local_name x.example { } } }" + twin + "login_greeting"},
		{"a protocol block in another top-level block", "local_name *.example {\n  protocol imap {\n    imap_idle_notify_interval = 3 mins\n  }\n}\n" +
			"local 192.0.2.0/24 {\n  local_name x.example {\n    protocol imap {\n      login_greeting = deep\n    }\n  }\n}\n",
			greeting(ready, ready, ready, ready, ready), "local 192.0.2.0/24 { local_name x.example { protocol imap { } } }" + twin + "login_greeting"},
		{"the value in a block inside", "local 192.0.2.0/24 {\n  local_name x.example {\n    imap_idle_notify_interval = 3 mins\n  }\n" +
			"  local_name *.example {\n    local_name x.example {\n      protocol imap {\n        login_greeting = deep\n      }\n    }\n  }\n}\n",
			greeting(ready, ready, ready, ready, ready), "local 192.0.2.0/24 { local_name *.example { local_name x.example { protocol imap { } } } }" + twin + "login_greeting"},
		{"a value in a named block", "local_name x.example {\n  protocol imap {\n    ssl_server {\n      cert_file = /etc/x.crt\n    }\n  }\n}\n",
			[]run{{"imap", "", "x.example", "ssl_server_cert_file", "", ""}}, "local_name x.example { protocol imap { } }" + twin + "ssl_server_cert_file"},
		{"names that never meet", "local_name y.example {\n  protocol imap {\n    imap_idle_notify_interval = 3 mins\n  }\n}\n" +
			"local_name *.example {\n  local_name x.example {\n    protocol imap {\n      login_greeting = deep\n    }\n  }\n}\n",
			greeting("deep", ready, ready, ready, "deep"), ""},
		{"local networks that never meet", "local 198.51.100.0/24 {\n  local_name x.example {\n    imap_idle_notify_interval = 3 mins\n  }\n}\n" +
			"local 192.0.2.0/24 {\n  local_name *.example {\n    local_name x.example {\n      login_greeting = deep\n    }\n  }\n}\n",
			greeting(ready, ready, ready, ready, "deep"), ""},
		{"blocks at one depth", "local_name *.example {\n  protocol imap {\n    login_greeting = wild\n  }\n}\n" +
			"local_name x.example {\n  protocol imap {\n    imap_idle_notify_interval = 3 mins\n  }\n}\n",
			greeting("wild", "wild", ready, ready, "wild"), ""},
		{"the deeper block first", "local_name *.example {\n  local_name x.example {\n    protocol imap {\n      login_greeting = nested\n    }\n  }\n" +
			"  protocol imap {\n    imap_idle_notify_interval = 3 mins\n  }\n}\n",
			greeting("nested", ready, ready, ready, "nested"), ""},
		{"the other top-level block last", "local 192.0.2.0/24 {\n  local_name x.example {\n    protocol imap {\n      login_greeting = deep\n    }\n  }\n}\n" +
			"local_name *.example {\n  protocol imap {\n    imap_idle_notify_interval = 3 mins\n  }\n}\n",
			greeting(ready, ready, ready, ready, "deep"), ""},
		{"the block with the filter last", "local 192.0.2.0/24 {\n  local_name *.example {\n    local_name x.example {\n      protocol imap {\n        login_greeting = deep\n      }\n    }\n  }\n" +
			"  local_name x.example {\n    imap_idle_notify_interval = 3 mins\n  }\n}\n",
			greeting(ready, ready, ready, ready, "deep"), ""},
		{"three blocks inside each other", "local_name *.example {\n  local_name x.example {\n    local_name x.example {\n      protocol imap {\n        login_greeting = inner\n      }\n    }\n  }\n}\n",
			greeting("inner", ready, ready, ready, "inner"), ""},
		{"a list, which dovproxy builds from the dump", "local_name *.example {\n  protocol imap {\n    imap_idle_notify_interval = 3 mins\n  }\n" +
			"  local_name x.example {\n    protocol imap {\n      login_trusted_networks = 192.0.2.0/24\n    }\n  }\n}\n",
			[]run{{"imap", "", "x.example", "login_trusted_networks", "", ""}}, ""},
		{"an empty top-level protocol lmtp block", "local_name x.example {\n  protocol lmtp {\n    recipient_delimiter = -\n  }\n}\n",
			lmtp(map[string][2]string{"x.example": {"+", ""}, "y.example": {"+", ""}, "": {"+", ""}}),
			"local_name x.example { protocol lmtp { } }" + twin + "recipient_delimiter: doveconf -f merges it into that block, where lmtp applies it on its own"},
		{"an empty protocol lmtp block above a deeper one", "local_name *.example {\n  local_name x.example {\n    protocol lmtp {\n      recipient_delimiter = -\n    }\n  }\n}\n",
			lmtp(map[string][2]string{"x.example": {"+", ""}, "y.example": {"+", ""}, "": {"+", ""}}),
			"local_name *.example { local_name x.example { protocol lmtp { } } }" + twin + "recipient_delimiter"},
		{"a top-level protocol lmtp block first", "protocol lmtp {\n  lda_original_recipient_header = X-Orig\n}\n" +
			"local_name x.example {\n  protocol lmtp {\n    lda_original_recipient_header = X-%{bad}\n    recipient_delimiter = -\n  }\n}\n",
			lmtp(map[string][2]string{"x.example": {"+", "X-Orig"}, "y.example": {"+", "X-Orig"}, "": {"+", "X-Orig"}}),
			"local_name x.example { protocol lmtp { } }" + twin + "recipient_delimiter"},
		{"a top-level protocol lmtp block first, not setting it", "protocol lmtp {\n  lmtp_add_received_header = no\n}\n" +
			"local_name x.example {\n  lda_original_recipient_header = X-Orig\n  protocol lmtp {\n    lda_original_recipient_header = X-%{bad}\n  }\n}\n",
			lmtp(map[string][2]string{"x.example": {"+", "X-Orig"}, "y.example": {"+", ""}, "": {"+", ""}}),
			"local_name x.example { protocol lmtp { } }" + twin + "lda_original_recipient_header"},
		{"a protocol lmtp block above a deeper one", "local_name *.example {\n  protocol lmtp {\n    lmtp_add_received_header = no\n  }\n" +
			"  local_name x.example {\n    protocol lmtp {\n      lda_original_recipient_header = X-%{bad}\n    }\n  }\n}\n",
			lmtp(map[string][2]string{"x.example": {"+", ""}, "y.example": {"+", ""}, "": {"+", ""}}),
			"local_name *.example { local_name x.example { protocol lmtp { } } }" + twin + "lda_original_recipient_header"},
		{"an lmtp block inside one with its filter", "local_name x.example {\n  local_name x.example {\n    lda_original_recipient_header = X-%{bad}\n  }\n}\n",
			lmtp(map[string][2]string{"x.example": {"+", ""}, "y.example": {"+", ""}, "": {"+", ""}}),
			"local_name x.example { local_name x.example { } }" + twin + "lda_original_recipient_header"},
		{"a top-level block with the filter of a deeper lmtp one", "local_name x.example {\n  lmtp_add_received_header = no\n}\n" +
			"local_name *.example {\n  local_name x.example {\n    protocol lmtp {\n      lda_original_recipient_header = X-%{bad}\n    }\n  }\n}\n",
			lmtp(map[string][2]string{"x.example": {"+", ""}, "y.example": {"+", ""}, "": {"+", ""}}),
			"local_name *.example { local_name x.example { protocol lmtp { } } }" + twin + "lda_original_recipient_header"},
		{"the lmtp block in a wildcard block, a top-level twin after", "local_name *.example {\n  local_name x.example {\n    protocol lmtp {\n      recipient_delimiter = -\n    }\n  }\n}\n" +
			"local_name x.example {\n  lmtp_add_received_header = no\n}\nprotocol lmtp {\n  lmtp_verbose_replies = yes\n}\n",
			lmtp(map[string][2]string{"x.example": {"-", ""}, "y.example": {"+", ""}, "": {"+", ""}}), ""},
		{"a wildcard lmtp block first", "local_name *.example {\n  recipient_delimiter = _\n}\nlocal_name x.example {\n  protocol lmtp {\n    recipient_delimiter = -\n  }\n}\n",
			lmtp(map[string][2]string{"x.example": {"-", ""}, "y.example": {"_", ""}, "": {"+", ""}}), ""},
		{"a top-level protocol lmtp block last", "local_name x.example {\n  protocol lmtp {\n    recipient_delimiter = -\n  }\n}\nprotocol lmtp {\n  lmtp_add_received_header = no\n}\n",
			lmtp(map[string][2]string{"x.example": {"-", ""}, "y.example": {"+", ""}, "": {"+", ""}}), ""},
		{"lmtp names that never meet", "local_name x.example {\n  protocol lmtp {\n    recipient_delimiter = -\n  }\n}\nlocal_name y.example {\n  recipient_delimiter = _\n}\n",
			lmtp(map[string][2]string{"x.example": {"-", ""}, "y.example": {"_", ""}, "": {"+", ""}}), ""},
		{"lmtp blocks inside each other", "local_name *.example {\n  recipient_delimiter = _\n  local_name x.example {\n    protocol lmtp {\n      recipient_delimiter = -\n    }\n  }\n}\n",
			lmtp(map[string][2]string{"x.example": {"-", ""}, "y.example": {"_", ""}, "": {"+", ""}}), ""},
		{"top-level local_name blocks", "local_name *.example {\n  recipient_delimiter = _\n}\nlocal_name x.example {\n  recipient_delimiter = -\n}\n",
			lmtp(map[string][2]string{"x.example": {"-", ""}, "y.example": {"_", ""}, "": {"+", ""}}), ""},
		{"a block for another protocol", "local_name x.example {\n  protocol imap {\n    recipient_delimiter = -\n  }\n}\nlocal_name *.example {\n  recipient_delimiter = _\n}\n",
			lmtp(map[string][2]string{"x.example": {"_", ""}, "y.example": {"_", ""}, "": {"+", ""}}), ""},
		{"local and remote blocks", "remote 192.0.2.0/24 {\n  recipient_delimiter = _\n}\nlocal 192.0.2.0/24 {\n  local_name x.example {\n    recipient_delimiter = -\n  }\n}\n" +
			"local_name x.example {\n  remote 192.0.2.0/24 {\n    recipient_delimiter = _\n  }\n}\n",
			lmtp(map[string][2]string{"x.example": {"+", ""}, "y.example": {"+", ""}, "": {"+", ""}}), ""},
		{"a block 5 deep", "local 192.0.2.0/24 {\n  local_name *.example {\n    local_name x.example {\n      remote 198.51.100.0/24 {\n" +
			"        protocol imap {\n          login_greeting = deep\n        }\n      }\n      protocol pop3 {\n        imap_idle_notify_interval = 3 mins\n      }\n    }\n  }\n}\n",
			[]run{{"imap", "192.0.2.1", "x.example", "login_greeting", ready, "198.51.100.1"}},
			"local 192.0.2.0/24 { local_name *.example { local_name x.example { remote 198.51.100.0/24 { protocol imap { } } } } }" + twin + "login_greeting"},
		{"a value only imap-login reads, in a pop3 block", "local_name x.example {\n  protocol pop3 {\n    imap_literal_minus = yes\n  }\n}\n",
			[]run{{"pop3", "", "x.example", "imap_literal_minus", "no", ""}}, ""},
		{"a value only imap-login reads, in an imap block", "local_name x.example {\n  protocol imap {\n    imap_literal_minus = yes\n  }\n}\n",
			[]run{{"imap", "", "x.example", "imap_literal_minus", "no", ""}}, "local_name x.example { protocol imap { } }" + twin + "imap_literal_minus"},
		{"a value only managesieve-login reads, in an imap block", "local_name x.example {\n  protocol imap {\n    managesieve_implementation_string = X\n  }\n}\n",
			[]run{{"imap", "", "x.example", "managesieve_implementation_string", "Dovecot Pigeonhole", ""}}, ""},
		{"a value only managesieve-login reads, in a sieve block", "local_name x.example {\n  protocol sieve {\n    managesieve_implementation_string = X\n  }\n}\n",
			[]run{{"sieve", "", "x.example", "managesieve_implementation_string", "Dovecot Pigeonhole", ""}},
			"local_name x.example { protocol sieve { } }" + twin + "managesieve_implementation_string"},
		{"master service settings in nested blocks", "local_name x.example {\n  protocol imap {\n    haproxy_timeout = 1 secs\n  }\n}\n" +
			"local 192.0.2.0/24 {\n  protocol imap {\n    haproxy_trusted_networks = 192.0.2.0/24\n  }\n}\n",
			[]run{{"imap", "", "x.example", "haproxy_timeout", "3 secs", ""}, {"imap", "192.0.2.1", "", "haproxy_trusted_networks", "", ""}}, ""},
		{"a greeting in a local block, for imap", "local 192.0.2.0/24 {\n  protocol imap {\n    login_greeting = from-local\n  }\n}\n",
			[]run{{"imap", "192.0.2.1", "", "login_greeting", ready, ""}}, "local 192.0.2.0/24 { protocol imap { } }" + twin + "login_greeting"},
		{"a greeting in a local block, for lmtp", "local 192.0.2.0/24 {\n  protocol lmtp {\n    login_greeting = from-local\n  }\n}\n",
			[]run{{"lmtp", "192.0.2.1", "", "login_greeting", ready, ""}}, ""},
		{"a greeting in a remote block of one address, for lmtp", "remote 198.51.100.7 {\n  protocol lmtp {\n    login_greeting = from-remote\n  }\n}\n",
			[]run{{"lmtp", "", "", "login_greeting", ready, "198.51.100.7"}}, ""},
		{"values lmtp does not read", "local_name x.example {\n  protocol lmtp {\n    auth_allow_cleartext = yes\n    imap_literal_minus = yes\n" +
			"    managesieve_implementation_string = X\n  }\n}\n",
			[]run{{"lmtp", "", "x.example", "auth_allow_cleartext", "no", ""}, {"lmtp", "", "x.example", "imap_literal_minus", "no", ""},
				{"lmtp", "", "x.example", "managesieve_implementation_string", "Dovecot Pigeonhole", ""}}, ""},
		{"a certificate in a local block, for lmtp", "local 192.0.2.0/24 {\n  protocol lmtp {\n    ssl_server {\n      cert_file = /l.crt\n    }\n  }\n}\n",
			[]run{{"lmtp", "192.0.2.1", "", "ssl_server_cert_file", "/base.crt", ""}}, ""},
		{"a certificate in a remote network block, for lmtp", "remote 198.51.100.0/24 {\n  protocol lmtp {\n    ssl_server {\n      cert_file = /r.crt\n    }\n  }\n}\n",
			[]run{{"lmtp", "", "", "ssl_server_cert_file", "/base.crt", "198.51.100.1"}}, ""},
		{"a certificate in a remote block of one address in a local block, for lmtp", "local 192.0.2.0/24 {\n  remote 198.51.100.7 {\n    protocol lmtp {\n" +
			"      ssl_server {\n        cert_file = /r.crt\n      }\n    }\n  }\n}\n",
			[]run{{"lmtp", "192.0.2.1", "", "ssl_server_cert_file", "/base.crt", "198.51.100.7"}}, ""},
		{"a certificate in a remote block of one address, for lmtp", "remote 198.51.100.7 {\n  protocol lmtp {\n    ssl_server {\n      cert_file = /r.crt\n    }\n  }\n}\n",
			[]run{{"lmtp", "", "", "ssl_server_cert_file", "/base.crt", "198.51.100.7"}},
			"remote 198.51.100.7 { protocol lmtp { } }" + twin + "ssl_server_cert_file: doveconf -f merges it into that block, where lmtp applies it on its own"},
		{"a remote network block after a remote block of one address, for lmtp", "remote 198.51.100.7 {\n  ssl_server {\n    cert_file = /r1.crt\n  }\n}\n" +
			"remote 198.51.100.0/24 {\n  ssl_server {\n    cert_file = /rn.crt\n  }\n}\n",
			[]run{{"lmtp", "", "", "ssl_server_cert_file", "/rn.crt", "198.51.100.7"}},
			"remote 198.51.100.0/24 { }" + network + "ssl_server_cert_file in a network block that covers the address of a block of one address: doveconf -f applies it to that address, where lmtp applies only the block of one address to its TLS settings"},
		{"a remote block of one address after a remote network block, for lmtp", "remote 198.51.100.0/24 {\n  ssl_server {\n    cert_file = /rn.crt\n  }\n}\n" +
			"remote 198.51.100.7 {\n  ssl_server {\n    cert_file = /r1.crt\n  }\n}\n",
			[]run{{"lmtp", "", "", "ssl_server_cert_file", "/r1.crt", "198.51.100.7"}}, ""},
		{"a value only a remote network block sets, for lmtp", "remote 198.51.100.0/24 {\n  ssl_server {\n    cert_file = /rn.crt\n  }\n}\n" +
			"remote 198.51.100.7 {\n  ssl_server {\n    request_client_cert = yes\n  }\n}\n",
			[]run{{"lmtp", "", "", "ssl_server_cert_file", "/rn.crt", "198.51.100.7"}}, "remote 198.51.100.0/24 { }" + network + "ssl_server_cert_file"},
		{"a value only a remote network block sets, for imap", "remote 198.51.100.0/24 {\n  ssl_server {\n    cert_file = /rn.crt\n  }\n}\n" +
			"remote 198.51.100.7 {\n  ssl_server {\n    request_client_cert = yes\n  }\n}\n",
			[]run{{"imap", "", "", "ssl_server_cert_file", "/rn.crt", "198.51.100.7"}}, ""},
		{"a certificate in a local block of one address, for lmtp", "local 192.0.2.7 {\n  ssl_server {\n    cert_file = /l1.crt\n  }\n}\n",
			[]run{{"lmtp", "192.0.2.7", "", "ssl_server_cert_file", "/l1.crt", ""}}, ""},
		{"a certificate in a local block of one address, merged away, for lmtp", "local 192.0.2.7 {\n  protocol lmtp {\n    ssl_server {\n      cert_file = /l1.crt\n    }\n  }\n}\n",
			[]run{{"lmtp", "192.0.2.7", "", "ssl_server_cert_file", "/base.crt", ""}}, "local 192.0.2.7 { protocol lmtp { } }" + twin + "ssl_server_cert_file"},
		{"a local network block after a local block of one address, for lmtp", "local 192.0.2.7 {\n  ssl_server {\n    request_client_cert = yes\n  }\n}\n" +
			"local 192.0.2.0/24 {\n  protocol lmtp {\n    ssl_server {\n      cert_file = /ln.crt\n    }\n  }\n}\n",
			[]run{{"lmtp", "192.0.2.7", "", "ssl_server_cert_file", "/ln.crt", ""}}, "local 192.0.2.0/24 { protocol lmtp { } }" + network + "ssl_server_cert_file"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dump, err := Parse([]byte(c.dump))
			if err != nil {
				t.Fatal(err)
			}
			var runs []filterRun
			for _, r := range c.runs {
				f := filterCtx{proto: r.proto, name: r.name}
				if r.local != "" {
					f.local = netip.MustParseAddr(r.local)
				}
				if r.remote != "" {
					f.remote = netip.MustParseAddr(r.remote)
				}
				runs = append(runs, filterRun{f, &Block{Settings: []KV{{Key: r.key, Value: r.value, Raw: r.value}}}})
			}
			who := "the login process"
			if c.runs[0].proto == "lmtp" {
				who = "lmtp"
			}
			err = valueCheck{dump: dump, exact: true}.check(runs, who)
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
