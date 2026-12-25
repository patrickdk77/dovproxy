package doveconf

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Doveconf -x prints a file value that ends in a newline quoted, over two lines.
func TestParseMultiLineQuoted(t *testing.T) {
	root, err := Parse([]byte("login_greeting = \"From a file\n\"\nprotocols = imap\nimap_id_send {\n  name = \"a \\\"b\\\"\n\"\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := root.Get("login_greeting"); v != "From a file\n" {
		t.Errorf("login_greeting %q", v)
	}
	if v, _ := root.Get("protocols"); v != "imap" {
		t.Errorf("the next setting %q", v)
	}
	if v, _ := root.Child("imap_id_send", "").Get("name"); v != "a \"b\"\n" {
		t.Errorf("escaped quotes %q", v)
	}
	// An unquoted value that only starts with a quote stays one line.
	root, err = Parse([]byte("login_greeting = \"abc\nprotocols = imap\n"))
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := root.Get("login_greeting"); v != `"abc` {
		t.Errorf("unquoted value %q", v)
	}
}

// Every doveconf run expands values.
func TestExecRunnerExpands(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "doveconf")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$@\"\n"), 0o755); err != nil { // #nosec G306 -- the code under test runs this script
		t.Fatal(err)
	}
	out, err := ExecRunner{Path: script, Config: "/etc/dovecot/dovecot.conf"}.Run(context.Background(), "-P", "-n")
	if err != nil || strings.TrimSpace(string(out)) != "-x -c /etc/dovecot/dovecot.conf -P -n" {
		t.Errorf("%q %v", out, err)
	}
}

// A value that starts with "<<" with no closing marker is no heredoc.
func TestDoubleAngleValue(t *testing.T) {
	root, err := Parse([]byte("login_greeting = <<hello\nprotocols = imap\n"))
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := root.Get("login_greeting"); v != "<<hello" {
		t.Errorf("login_greeting %q", v)
	}
	root, err = Parse([]byte("login_greeting = <<EOT\nline\nEOT\nprotocols = imap\n"))
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := root.Get("login_greeting"); v != "line\n" {
		t.Errorf("heredoc %q", v)
	}
}

// A block named by an IPv4-mapped network applies to nothing, as
// net_is_in_network compares a mapped client as IPv4 and the network as written.
func TestMappedBlockNamesApplyToNothing(t *testing.T) {
	f := &scriptConf{protos: "pop3", dump: "remote ::ffff:192.0.2.0/120 {\n  login_greeting = MAPPED\n  login_trusted_networks = 192.0.2.0/24\n}\n",
		settings: func(_, _, remote, _ string) map[string]string {
			if remote != "" && strings.HasPrefix(remote, "::ffff:") {
				return map[string]string{"login_greeting": "MAPPED"}
			}
			return nil
		}}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, rip := range []string{"192.0.2.7", "::ffff:192.0.2.7"} {
		st := snap.Settings("pop3", netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr(rip), "")
		if st.LoginGreeting == "MAPPED" || len(st.LoginTrustedNetworks) != 0 {
			t.Errorf("client %s: greeting %q, trusted %v", rip, st.LoginGreeting, st.LoginTrustedNetworks)
		}
	}
}

// A quoted empty element, printed as nothing between separators, stops the list.
func TestEmptyListElementStops(t *testing.T) {
	root, err := Parse([]byte("login_trusted_networks =  192.0.2.0/24\n"))
	if err != nil {
		t.Fatal(err)
	}
	lv, err := levelOf(root, "login_trusted_networks")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(lv.elems, []string{"", "192.0.2.0/24"}) {
		t.Fatalf("elements %q", lv.elems)
	}
	nets, bad, ok := TrustedNetworks(lv.elems)
	if ok || bad != "" || len(nets) != 0 {
		t.Errorf("%v %q %v", nets, bad, ok)
	}
	root, _ = Parse([]byte("login_trusted_networks = 192.0.2.0/24  198.51.100.0/24\n"))
	lv, _ = levelOf(root, "login_trusted_networks")
	if nets, _, ok := TrustedNetworks(lv.elems); ok || fmt.Sprint(nets) != "[192.0.2.0/24]" {
		t.Errorf("empty middle element: %v %v", nets, ok)
	}
}

// Zoned entries load as the image takes them, and a scope on a network must
// match the client's.
func TestZonedNetworks(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("no lo interface")
	}
	idx := strconv.Itoa(lo.Index)
	for in, want := range map[string]string{"fe80::%lo/64": "fe80::%" + idx + "/64", "2001:db8::%1/32": "2001:db8::%1/32", "fe80::/10": "fe80::/10"} {
		n, ok := ParseNetRange(in)
		if !ok || n.String() != want {
			t.Errorf("%s: %v %v, want %s", in, n, ok, want)
		}
	}
	client := ScopeZone(netip.MustParseAddr("fe80::2%lo"))
	if client.Zone() != idx {
		t.Fatalf("client zone %q", client.Zone())
	}
	nets, _, _ := TrustedNetworks([]string{"fe80::%lo/64"})
	if !ContainsIP(nets, client) || ContainsIP(nets, client.WithZone("999")) {
		t.Error("scoped network")
	}
	nets, _, _ = TrustedNetworks([]string{"fe80::/10"})
	if !ContainsIP(nets, client) {
		t.Error("a network without a scope does not take a zoned client")
	}
	if IPString(client) != "fe80::2%lo" || IPString(netip.MustParseAddr("2001:db8::1%3")) != "2001:db8::1%3" {
		t.Errorf("IPString %s", IPString(client))
	}
}

// Listen takes musl's numeric forms before names.
func TestResolveListenShortForms(t *testing.T) {
	for in, want := range map[string]string{"192.513": "192.0.2.1", "192.0.2.010": "192.0.2.8", "0xc0000201": "192.0.2.1", "[2001:db8::1]": "2001:db8::1"} {
		ips, err := ResolveListen(in)
		if err != nil || len(ips) != 1 || ips[0].String() != want {
			t.Errorf("%s: %v %v, want %s", in, ips, err, want)
		}
	}
	if _, err := ResolveListen("[192.0.2.3]"); err == nil {
		t.Error("an IPv4 address in brackets resolved")
	}
}
