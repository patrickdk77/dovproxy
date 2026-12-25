package doveconf

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Dovecot's lmtp reads its TLS settings with the addresses as strings, so only a block
// of one address applies, a local one after XCLIENT, and an IPv4-mapped client address
// is not the IPv4 one. Each run prints the certificate of the last block that matches
// its filters, as doveconf -f does.
func TestLMTPTLSSettingsBlocks(t *testing.T) {
	cert := func(f string) string { return "  ssl_server {\n    cert_file = " + f + "\n  }\n}\n" }
	f := &lmtpConf{dump: "local 192.0.2.0/24 {\n" + cert("/ln.crt") + "local 192.0.2.7 {\n" + cert("/l1.crt") +
		"remote 203.0.113.0/24 {\n" + cert("/rn.crt") + "remote 198.51.100.7 {\n" + cert("/r1.crt"),
		run: func(_, local, remote, _ string) map[string]string {
			m := map[string]string{}
			if inNet(local, "192.0.2.0/24") {
				m["ssl_server_cert_file"] = "/ln.crt"
			}
			if local == "192.0.2.7" {
				m["ssl_server_cert_file"] = "/l1.crt"
			}
			if inNet(remote, "203.0.113.0/24") {
				m["ssl_server_cert_file"] = "/rn.crt"
			}
			if remote == "198.51.100.7" {
				m["ssl_server_cert_file"] = "/r1.crt"
			}
			return m
		}}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ local, remote, want string }{
		{"", "198.51.100.7", "/r1.crt"},
		{"", "203.0.113.9", "/base.crt"},
		{"", "::ffff:198.51.100.7", "/base.crt"},
		{"192.0.2.7", "203.0.113.9", "/l1.crt"},
		{"192.0.2.8", "203.0.113.9", "/base.crt"},
		{"192.0.2.7", "198.51.100.7", "/r1.crt"},
	} {
		var local netip.Addr
		if c.local != "" {
			local = ip(c.local)
		}
		st := snap.LMTPTLSSettings(local, ip(c.remote), "")
		if st == nil || st.CertFile != c.want {
			t.Errorf("local %q, remote %s: %+v, want %s", c.local, c.remote, st, c.want)
		}
	}
	if st := snap.Settings("lmtp", ip("192.0.2.8"), ip("203.0.113.9"), ""); st.CertFile != "/rn.crt" {
		t.Errorf("the run for 192.0.2.8 and 203.0.113.9 has %s", st.CertFile)
	}
}

// An lmtp session takes for TLS only the contexts of the runs that name no address or
// the address of a block of one address.
func TestLMTPTLSContexts(t *testing.T) {
	cert := func(f string) string { return "  ssl_server {\n    cert_file = " + f + "\n  }\n}\n" }
	f := &lmtpConf{dump: "local 192.0.2.0/24 {\n" + cert("/ln.crt") + "local 192.0.2.7 {\n" + cert("/l1.crt") +
		"remote 203.0.113.0/24 {\n" + cert("/rn.crt") + "remote 198.51.100.7 {\n" + cert("/r1.crt"),
		run: func(_, local, remote, _ string) map[string]string {
			m := map[string]string{"ssl_server_cert_file": "/base.crt"}
			switch {
			case remote == "198.51.100.7":
				m["ssl_server_cert_file"] = "/r1.crt"
			case inNet(remote, "203.0.113.0/24"):
				m["ssl_server_cert_file"] = "/rn.crt"
			case local == "192.0.2.7":
				m["ssl_server_cert_file"] = "/l1.crt"
			case inNet(local, "192.0.2.0/24"):
				m["ssl_server_cert_file"] = "/ln.crt"
			}
			return m
		}}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctxs := snap.LMTPTLSContexts()
	got := make([]string, 0, len(ctxs))
	for _, st := range ctxs {
		got = append(got, st.CertFile)
	}
	slices.Sort(got)
	if want := []string{"/base.crt", "/l1.crt", "/r1.crt"}; !slices.Equal(slices.Compact(got), want) {
		t.Errorf("certificates of the contexts %v, want %v", got, want)
	}
	if n := len(snap.SettingsOf("lmtp")); n <= len(got) {
		t.Errorf("lmtp has %d contexts, the TLS ones %d", n, len(got))
	}
}

// lmtp's event holds an IPv4-mapped PROXY or XCLIENT address as net_ip2addr prints it,
// which a block named by that mapped address matches, and doveconf -f compares the address as
// IPv4 and prints no value of the block. A TLS setting there is refused where lmtp
// applies the block, and only when dovproxy serves LMTP.
func TestLMTPMappedBlocks(t *testing.T) {
	const refused = ": dovproxy does not support TLS settings in a block named by an IPv4-mapped address: lmtp applies them to a PROXY or XCLIENT client from that address, and doveconf -f does not print them"
	cert := "ssl_server {\n  cert_file = /m.crt\n}\n"
	in := func(head, body string) string {
		var b strings.Builder
		b.WriteString(head + " {\n")
		for _, l := range strings.SplitAfter(strings.TrimSuffix(body, "\n"), "\n") {
			b.WriteString("  " + strings.TrimSuffix(l, "\n") + "\n")
		}
		return b.String() + "}\n"
	}
	for _, c := range []struct {
		name, dump string
		noInet     bool
		want       string
	}{
		{"a remote block", in("remote ::ffff:198.51.100.7", cert), false, "remote ::ffff:198.51.100.7 { }" + refused},
		{"a local block", in("local ::ffff:192.0.2.7", cert), false, "local ::ffff:192.0.2.7 { }" + refused},
		{"a protocol lmtp block inside", in("remote ::ffff:198.51.100.7", in("protocol lmtp", cert)), false,
			"remote ::ffff:198.51.100.7 { protocol lmtp { } }" + refused},
		{"ssl in a remote block", in("remote ::ffff:198.51.100.7", "ssl = no\n"), false, "remote ::ffff:198.51.100.7 { }" + refused},
		{"a protocol imap block inside", in("remote ::ffff:198.51.100.7", in("protocol imap", cert)), false, ""},
		{"inside a local network block", in("local 192.0.2.0/24", in("remote ::ffff:198.51.100.7", cert)), false, ""},
		{"a mapped network", in("remote ::ffff:198.51.100.0/120", cert), false, ""},
		{"a greeting", in("remote ::ffff:198.51.100.7", "login_greeting = m\n"), false, ""},
		{"no lmtp inet listener", in("remote ::ffff:198.51.100.7", cert), true, ""},
		{"a block named by the IPv4 address", in("remote 198.51.100.7", cert), false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			run := func(_, _, remote, _ string) map[string]string {
				if remote == "198.51.100.7" {
					return map[string]string{"ssl_server_cert_file": "/m.crt"}
				}
				return nil
			}
			_, err := (&Loader{Runner: &lmtpConf{dump: c.dump, noInet: c.noInet, run: run}}).Load(context.Background())
			if got := fmt.Sprint(err); c.want == "" && err != nil || c.want != "" && got != c.want {
				t.Errorf("got %v, want %q", err, c.want)
			}
		})
	}
}
