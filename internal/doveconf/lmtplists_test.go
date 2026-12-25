package doveconf

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
)

// When the -x dump falls back to the raw one, lmtp_client_workarounds and mail_plugins
// get what doveconf -x -h prints for each level, as the -x dump shows them: a list on
// one line with a quoted element, the entries of a list block with $ENV: in a value or
// a key, and a <file. The fixture is dovproxy config -record in the image with $ENV:G
// holding a newline.
func TestLMTPListsFromRawDump(t *testing.T) {
	fx, err := ReadFixture(readFile(t, "testdata/lmtp-lists-raw-dump.txt"))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := (&Loader{Runner: fx}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, workarounds, plugins string }{
		{"", "[whitespace-before-path]", "[zlib a#b acl]"},
		{"x.example", "[whitespace-before-path]", "[fts]"},
		{"y.example", "[whitespace-before-path]", "[notify fts]"},
	} {
		x := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, c.name).LMTP
		if got := fmt.Sprint(x.Workarounds); got != c.workarounds {
			t.Errorf("%q: lmtp_client_workarounds %s, want %s", c.name, got, c.workarounds)
		}
		if got := fmt.Sprint(x.MailPlugins); got != c.plugins {
			t.Errorf("%q: mail_plugins %s, want %s", c.name, got, c.plugins)
		}
	}
}

// rawLMTPConf answers the runs in out, a run without -x with "[raw] " before it, and
// the others as lmtpConf does, with or without -x.
type rawLMTPConf struct {
	*lmtpConf
	out map[string]string
}

func (f *rawLMTPConf) RunOpts(ctx context.Context, o RunOpts, args ...string) ([]byte, error) {
	k := strings.Join(args, " ")
	if o.Raw {
		k = "[raw] " + k
	}
	if v, ok := f.out[k]; ok {
		return []byte(v), nil
	}
	return f.Run(ctx, args...)
}

// A level doveconf -h cannot reach alone fails the load: doveconf -f merges the nested
// protocol lmtp block into the top-level one and prints that block's list. The dumps
// and the -h output are the image's.
func TestLMTPListUnreachable(t *testing.T) {
	head := "dovecot_config_version = 2.4.5\ndovecot_storage_version = 2.4.5\n"
	tail := "protocols = imap lmtp\nssl = no\nprotocol lmtp {\n  mail_plugins {\n    quota = yes\n  }\n}\n" +
		"local_name x.example {\n  protocol lmtp {\n    mail_plugins = %s\n  }\n}\n"
	f := &rawLMTPConf{lmtpConf: &lmtpConf{}, out: map[string]string{
		"[raw] -P -n": head + "login_greeting = $ENV:G\n" + fmt.Sprintf(tail, "$ENV:MP"),
		"-P -n":       head + "login_greeting = a\nb = c\n" + fmt.Sprintf(tail, `"a#b" acl`),
		"[raw] -h -P -f local_name=x.example -f protocol=lmtp mail_plugins": "quota = yes\n",
		"-h -P -f local_name=x.example -f protocol=lmtp mail_plugins":       "quota = yes\n",
	}}
	_, err := (&Loader{Runner: f}).Load(context.Background())
	want := "local_name x.example / protocol lmtp / mail_plugins: dovproxy cannot read the value exactly: doveconf -h -P -f local_name=x.example -f protocol=lmtp mail_plugins does not reach it"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}

// A load whose -x dump reads exactly takes the lists from it as they are, even where a
// value from the environment starts with "<", and asks doveconf -h nothing. The dumps
// are the image's with $ENV:MP set to "<x".
func TestLMTPListsFromExactDump(t *testing.T) {
	head := "dovecot_config_version = 2.4.5\ndovecot_storage_version = 2.4.5\n"
	f := &rawLMTPConf{lmtpConf: &lmtpConf{}, out: map[string]string{
		"[raw] -P -n": head + "mail_plugins = $ENV:MP\nprotocols = imap lmtp\nssl = no\n",
		"-P -n":       head + "mail_plugins = <x\nprotocols = imap lmtp\nssl = no\n",
	}}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "").LMTP.MailPlugins); got != "[<x]" {
		t.Errorf("mail_plugins %s, want [<x]", got)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "-h ") {
			t.Errorf("asked doveconf %s", c)
		}
	}
}

// A protocol !p level that only protocol=lmtp reaches alone: pop3 and sieve match the
// later protocol !lmtp block too. The fixture is dovproxy config -record in the image,
// with $ENV:G holding a newline and $ENV:A set to quota.
func TestLMTPListNegatedProtocol(t *testing.T) {
	fx, err := ReadFixture(readFile(t, "testdata/negated-protocol-lists.txt"))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := (&Loader{Runner: fx}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "").LMTP.MailPlugins); got != "[quota]" {
		t.Errorf("mail_plugins %s, want [quota]", got)
	}
}

// A list from a <file that ends in a newline keeps the newline in its last element, as
// settings_parse_boollist_string splits only at spaces and commas: lmtp looks for the
// plugin quota and a newline, and the login processes and lmtp stop at the network
// with a newline. The fixture is dovproxy config -record in the image, where plug.txt
// holds quota and trusted.txt 192.0.2.0/24, each with a newline. The -x dump prints each
// list and then an empty line, which the load reads as the list's final newline, so it
// reads that dump and asks doveconf -h for nothing.
func TestListFromFileWithNewline(t *testing.T) {
	fx, err := ReadFixture(readFile(t, "testdata/list-file-newline.txt"))
	if err != nil {
		t.Fatal(err)
	}
	rl := &runLog{inner: fx}
	snap, err := (&Loader{Runner: rl}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(rl.runs, func(r string) bool { return strings.Contains(r, " -h ") }); i >= 0 {
		t.Errorf("the load ran %s", rl.runs[i])
	}
	lmtp := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "")
	if got := lmtp.LMTP.MailPlugins; len(got) != 1 || got[0] != "quota\n" {
		t.Errorf("mail_plugins %q, want [\"quota\\n\"]", got)
	}
	if e := lmtp.LMTP.TrustedNetworksError; e != "login_trusted_networks: Invalid network '192.0.2.0/24\n'" {
		t.Errorf("lmtp's error %q", e)
	}
	imap := snap.Settings("imap", netip.Addr{}, netip.Addr{}, "")
	if len(imap.LoginTrustedNetworks) != 0 || len(imap.LoginTrustedNetworksRaw) != 1 || imap.LoginTrustedNetworksRaw[0] != "192.0.2.0/24\n" {
		t.Errorf("login_trusted_networks %v %q", imap.LoginTrustedNetworks, imap.LoginTrustedNetworksRaw)
	}
	if w := "login_trusted_networks: Invalid network '192.0.2.0/24\n'; it and the entries after it are not used"; len(snap.Warnings) != 1 || snap.Warnings[0] != w {
		t.Errorf("warnings %q", snap.Warnings)
	}
}

// A list from a <file that ends in a newline and a tab: the -x dump prints a line that
// holds the tab after the list, which is no final newline, so the load reads the raw
// dump and takes the list from doveconf -x -h, the tab included. The fixture is
// dovproxy config -record in the image, where tabplug.txt holds quota, a newline and a
// tab.
func TestListFromFileWithTab(t *testing.T) {
	fx, err := ReadFixture(readFile(t, "testdata/list-file-tab.txt"))
	if err != nil {
		t.Fatal(err)
	}
	rl := &runLog{inner: fx}
	snap, err := (&Loader{Runner: rl}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rl.runs, func(r string) bool { return strings.HasPrefix(r, "-h ") }) {
		t.Errorf("the load read the -x dump: %q", rl.runs)
	}
	if got := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "").LMTP.MailPlugins; len(got) != 1 || got[0] != "quota\n\t" {
		t.Errorf("mail_plugins %q, want [\"quota\\n\\t\"]", got)
	}
}

// runLog records the runs it passes on to inner.
type runLog struct {
	inner OptsRunner
	mu    sync.Mutex
	runs  []string
}

func (r *runLog) Run(ctx context.Context, args ...string) ([]byte, error) {
	return r.RunOpts(ctx, RunOpts{}, args...)
}

func (r *runLog) RunOpts(ctx context.Context, o RunOpts, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.runs = append(r.runs, optsKey(o)+strings.Join(args, " "))
	r.mu.Unlock()
	return r.inner.RunOpts(ctx, o, args...)
}

// valid_chroot_dirs from a file that ends in a newline, which dovproxy does not read,
// leaves the load as it is without it: the same runs, and the nested greeting from the
// environment, which the load checks in an exact dump only. Each fixture is dovproxy
// config -record in the image, with dirs.txt holding /srv/mail and a newline.
func TestChrootDirsFromFile(t *testing.T) {
	var runs [2][]string
	for i, name := range []string{"chroot-dirs-file", "chroot-dirs-none"} {
		fx, err := ReadFixture(readFile(t, "testdata/"+name+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		rl := &runLog{inner: fx}
		snap, err := (&Loader{Runner: rl}).Load(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if g := snap.Settings("imap", netip.Addr{}, netip.Addr{}, "x.example").LoginGreeting; g != "from-env" {
			t.Errorf("%s: greeting %q", name, g)
		}
		runs[i] = slices.Sorted(slices.Values(rl.runs))
	}
	if !slices.Equal(runs[0], runs[1]) {
		t.Errorf("runs with valid_chroot_dirs from a file:\n%s\nwithout:\n%s", strings.Join(runs[0], "\n"), strings.Join(runs[1], "\n"))
	}
}
