package doveconf

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// A block that holds nothing is in doveconf -f's merge and missing from the dump: here
// an empty protocol imap block under *.example, and an empty top-level protocol lmtp
// block. Each fixture is dovproxy config -record in the image with the build before
// this check, which loaded them. imap-login greets with the nested block's greeting
// after a handshake with x.example, where doveconf -f prints the default. The lmtp
// layout is refused where service lmtp has an inet listener, and loads where it has
// none, since dovproxy then serves no LMTP.
func TestFilterValuesEmptyTwins(t *testing.T) {
	const twin = ": dovproxy does not support a nested filter block with the filter of a block nearer the top where it holds "
	for _, c := range []struct{ fixture, want string }{
		{"empty-twin-login", "local_name *.example { local_name x.example { protocol imap { } } }" + twin +
			"login_greeting: doveconf -f merges it into that block, where the login process applies it on its own"},
		{"empty-twin-lmtp-listener", "local_name x.example { protocol lmtp { } }" + twin +
			"recipient_delimiter: doveconf -f merges it into that block, where lmtp applies it on its own"},
		{"empty-twin-lmtp", ""},
	} {
		fx, err := ReadFixture(readFile(t, "testdata/"+c.fixture+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (&Loader{Runner: fx}).Load(context.Background()); c.want == "" && err != nil || c.want != "" && (err == nil || err.Error() != c.want) {
			t.Errorf("%s: got %v, want %q", c.fixture, err, c.want)
		}
	}
}

// Each named run counts: doveconf -f prints the outer greeting for x.example, where the
// nested block's applies.
func TestFilterValuesNamedRuns(t *testing.T) {
	f := &scriptConf{protos: "imap pop3", dump: "local_name x.example {\n  protocol imap {\n    login_greeting = nested\n  }\n}\n",
		settings: func(_, _, _, _ string) map[string]string { return nil }}
	_, err := (&Loader{Runner: f}).Load(context.Background())
	if want := "local_name x.example { protocol imap { } }: dovproxy does not support a nested filter block"; err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("got %v, want an error starting %q", err, want)
	}
	f.settings = func(proto, _, _, name string) map[string]string {
		if proto == "imap" && name == "x.example" {
			return map[string]string{"login_greeting": "nested"}
		}
		return nil
	}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if g := snap.Settings("imap", netip.Addr{}, netip.Addr{}, "x.example").LoginGreeting; g != "nested" {
		t.Errorf("greeting %q", g)
	}
}

// When the -x dump does not parse, the dump is the raw one. A value it holds as written,
// from the environment, a file or another setting, or a relative file path that
// doveconf -x makes absolute, can't be compared, and in a nested block it refuses the
// load. In a block that is not nested no merge loses it, and a value the run's process
// does not read is not compared. A value the raw dump holds as -x prints it still is.
// The -x dump prints mail_plugins from a file that ends in two newlines as the image
// does, which the loader's parse refuses, and each run gives the image's value.
func TestFilterValuesRawDump(t *testing.T) {
	head := "dovecot_config_version = 2.4.5\ndovecot_storage_version = 2.4.5\n"
	const held = ": dovproxy cannot check %s in a nested filter block, because doveconf -x does not print this config exactly and the value is held as written"
	nested := func(set string) string {
		return "local_name x.example {\n  protocol imap {\n" + set + "  }\n}\n"
	}
	for _, c := range []struct {
		name, raw, x string
		values       map[string]string
		refused      string
	}{
		{"a value from the environment in a nested block", nested("    login_greeting = $ENV:N\n"), nested("    login_greeting = from-env\n"),
			map[string]string{"login_greeting": "from-env"}, "local_name x.example { protocol imap { } }" + fmt.Sprintf(held, "login_greeting")},
		{"a value from a file in a nested block", nested("    login_greeting = <greeting.txt\n"), nested("    login_greeting = from-file\n"),
			map[string]string{"login_greeting": "from-file"}, "local_name x.example { protocol imap { } }" + fmt.Sprintf(held, "login_greeting")},
		{"a value of another setting in a nested block", nested("    login_greeting = $SET:hostname\n"), nested("    login_greeting = mail.example.com\n"),
			map[string]string{"login_greeting": "mail.example.com"}, "local_name x.example { protocol imap { } }" + fmt.Sprintf(held, "login_greeting")},
		{"a relative file in a nested block", nested("    ssl_server {\n      cert_file = certs/x.crt\n    }\n"),
			nested("    ssl_server {\n      cert_file = /etc/dovecot/certs/x.crt\n    }\n"), map[string]string{"ssl_server_cert_file": "/etc/dovecot/certs/x.crt"},
			"local_name x.example { protocol imap { } }" + fmt.Sprintf(held, "ssl_server_cert_file")},
		{"a value from the environment", "local_name x.example {\n  login_greeting = $ENV:N\n}\n",
			"local_name x.example {\n  login_greeting = from-env\n}\n", map[string]string{"login_greeting": "from-env"}, ""},
		{"a relative file", "local_name x.example {\n  ssl_server {\n    cert_file = certs/x.crt\n  }\n}\n",
			"local_name x.example {\n  ssl_server {\n    cert_file = /etc/dovecot/certs/x.crt\n  }\n}\n", map[string]string{"ssl_server_cert_file": "/etc/dovecot/certs/x.crt"}, ""},
		{"a value the process does not read", "local_name x.example {\n  protocol pop3 {\n    imap_literal_minus = $ENV:L\n  }\n}\n",
			"local_name x.example {\n  protocol pop3 {\n    imap_literal_minus = yes\n  }\n}\n", nil, ""},
		{"a value as written", "local_name *.example {\n  local_name x.example {\n    protocol imap {\n      login_greeting = nested\n    }\n  }\n}\n",
			"local_name *.example {\n  local_name x.example {\n    protocol imap {\n      login_greeting = nested\n    }\n  }\n}\n",
			map[string]string{"login_greeting": "Dovecot ready."},
			"local_name *.example { local_name x.example { protocol imap { } } }: dovproxy does not support a nested filter block"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &rawLMTPConf{lmtpConf: &lmtpConf{protocols: "imap pop3", login: func(_, _, name string) map[string]string {
				if name == "x.example" {
					return c.values
				}
				return nil
			}}, out: map[string]string{
				"[raw] -P -n": head + "mail_plugins = <plug.txt\nprotocols = imap pop3\nssl = no\n" + c.raw,
				"-P -n":       head + "mail_plugins = quota\n\n\nprotocols = imap pop3\nssl = no\n" + c.x,
			}}
			_, err := (&Loader{Runner: f}).Load(context.Background())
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

// lmtp applies no local or remote block to login_greeting, and no local block and only
// a remote block of one address to its TLS settings, as the image shows. A setting
// doveconf -f merges away from a block lmtp does not apply loads: every run here prints
// the values without the nested block. One merged away from a remote block of one
// address is refused, where lmtp presents the block's certificate, and loads where
// doveconf -f prints it.
func TestFilterValuesLMTPRuns(t *testing.T) {
	cert := func(f string) string {
		return "  protocol lmtp {\n    ssl_server {\n      cert_file = " + f + "\n    }\n  }\n}\n"
	}
	for _, c := range []struct {
		name, dump string
		remote     map[string]string
		refused    string
	}{
		{"a greeting in a local block", "local 192.0.2.0/24 {\n  protocol lmtp {\n    login_greeting = from-local\n  }\n}\n", nil, ""},
		{"a certificate in a local block", "local 192.0.2.0/24 {\n" + cert("/l.crt"), nil, ""},
		{"a certificate in a remote network block", "remote 198.51.100.0/24 {\n" + cert("/r.crt"), nil, ""},
		{"a certificate in a remote block of one address", "remote 198.51.100.7 {\n" + cert("/r.crt"), nil,
			"remote 198.51.100.7 { protocol lmtp { } }: dovproxy does not support a nested filter block with the filter of a block nearer the top where it holds ssl_server_cert_file: doveconf -f merges it into that block, where lmtp applies it on its own"},
		{"a certificate doveconf -f prints", "remote 198.51.100.7 {\n" + cert("/r.crt"), map[string]string{"ssl_server_cert_file": "/r.crt"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &lmtpConf{dump: c.dump, remote: func(proto, _ string) map[string]string {
				if proto == "lmtp" {
					return c.remote
				}
				return nil
			}}
			snap, err := (&Loader{Runner: f}).Load(context.Background())
			if c.refused != "" {
				if err == nil || err.Error() != c.refused {
					t.Fatalf("got %v, want %q", err, c.refused)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if g := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "").LoginGreeting; g != "base" {
				t.Errorf("greeting %q", g)
			}
		})
	}
}

// Under collapse the named runs of the first protocol stand for every protocol's
// contexts, and each is compared with every one's read set. managesieve-login reads
// managesieve_implementation_string, and behind an empty top-level local_name y.example
// block, which doveconf -n does not print, doveconf -f prints the default for y.example
// in 192.0.2.0/24, with protocol=imap and with protocol=sieve. managesieve-login greets
// a PROXY connection with that authority with the nested block's value in the image.
func TestFilterValuesCollapse(t *testing.T) {
	f := &scriptConf{protos: "imap pop3 sieve", dump: "local 192.0.2.0/24 {\n  local_name y.example {\n    managesieve_implementation_string = X\n  }\n}\n",
		settings: func(_, _, _, _ string) map[string]string {
			return map[string]string{"managesieve_implementation_string": "Dovecot Pigeonhole"}
		}}
	_, err := (&Loader{Runner: f}).Load(context.Background())
	want := "local 192.0.2.0/24 { local_name y.example { } }: dovproxy does not support a nested filter block with the filter of a block nearer the top where it holds managesieve_implementation_string: doveconf -f merges it into that block, where the login process applies it on its own"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}

// Under collapse lmtp's named contexts take the first protocol's named runs, which lmtp
// reads with its own read set: a remote network block sets the certificate for
// x.example, which imap-login applies to 198.51.100.7 and lmtp does not, since a block
// of one address names that address.
func TestFilterValuesLMTPCollapse(t *testing.T) {
	f := &lmtpConf{dump: "remote 198.51.100.7 {\n  login_greeting = one\n}\nlocal_name x.example {\n  remote 198.51.100.0/24 {\n" +
		"    ssl_server {\n      cert_file = /n.crt\n    }\n  }\n}\n",
		run: func(_, _, remote, name string) map[string]string {
			m := map[string]string{}
			if remote == "198.51.100.7" {
				m["login_greeting"] = "one"
			}
			if inNet(remote, "198.51.100.0/24") && name == "x.example" {
				m["ssl_server_cert_file"] = "/n.crt"
			}
			return m
		}}
	_, err := (&Loader{Runner: f}).Load(context.Background())
	want := "local_name x.example { remote 198.51.100.0/24 { } }: dovproxy does not support ssl_server_cert_file in a network block that covers the address of a block of one address: doveconf -f applies it to that address, where lmtp applies only the block of one address to its TLS settings"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}
