package doveconf

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
)

// optsConf is a fake doveconf that runs with and without -x.
// out maps "[raw] " or "" plus the arguments to the output; a missing
// named query gets every setting dovproxy asks for.
type optsConf struct {
	out   map[string]string
	mu    sync.Mutex
	calls []string
}

func (f *optsConf) Run(ctx context.Context, args ...string) ([]byte, error) {
	return f.RunOpts(ctx, RunOpts{}, args...)
}

func (f *optsConf) RunOpts(_ context.Context, o RunOpts, args ...string) ([]byte, error) {
	k := strings.Join(args, " ")
	if o.Raw {
		k = "[raw] " + k
	}
	f.mu.Lock()
	f.calls = append(f.calls, k)
	f.mu.Unlock()
	if v, ok := f.out[k]; ok {
		return []byte(v), nil
	}
	switch {
	case strings.Contains(k, "-d -P"):
		return []byte(fakeDefaults), nil
	case strings.Contains(k, "-P -f protocol=master listen protocols"):
		return []byte("listen = *\nprotocols = imap\n" +
			"service imap-login {\n  inet_listener imap {\n    port = 143\n  }\n}\n" +
			"service pop3-login {\n}\nservice managesieve-login {\n}\n"), nil
	case strings.Contains(k, "-P -f protocol="):
		var sb strings.Builder
		for _, n := range settingNames {
			v := map[string]string{"ssl": "no", "ssl_server_request_client_cert": "no", "ssl_server_require_crl": "no",
				"auth_ssl_require_client_cert": "no", "auth_ssl_username_from_cert": "no", "auth_allow_cleartext": "yes",
				"imap_literal_minus": "no", "imap_id_retain": "no", "imap4rev2_enable": "no", "haproxy_timeout": "3 secs",
				"login_greeting": "Dovecot ready."}[n]
			sb.WriteString(n + " = " + v + "\n")
		}
		return []byte(sb.String()), nil
	}
	return nil, errors.New("no output for " + k)
}

func (f *optsConf) called(k string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.calls, k)
}

// A file value printed raw over several lines must not make up a setting.
// The -x dump's shape differs from the raw one, so dovproxy takes the raw dump and
// reads each value it uses that -x changes with doveconf -x -h.
func TestMultiLineValueAddsNoSetting(t *testing.T) {
	f := &optsConf{out: map[string]string{
		"-P -n":                              "login_greeting = line one\nlogin_trusted_networks = 127.0.0.0/8\nprotocols = imap\nlogin_trusted_networks = 127.0.0.1\nssl \"=\" no\n",
		"[raw] -P -n":                        "login_greeting = </t/g1.txt\nprotocols = imap\nlogin_trusted_networks = $ENV:T\n",
		"[raw] -h -P login_trusted_networks": "$ENV:T\n",
		"-h -P login_trusted_networks":       "127.0.0.1\nssl \"=\" no\n",
	}}
	snap, err := (&Loader{Runner: f, Parallel: 1}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st := snap.Settings("imap", ip("192.0.2.1"), ip("127.0.0.1"), "")
	if len(st.LoginTrustedNetworks) != 0 || !slices.Equal(st.LoginTrustedNetworksRaw, []string{"127.0.0.1\nssl", "=", "no"}) {
		t.Errorf("trusted networks %v %q", st.LoginTrustedNetworks, st.LoginTrustedNetworksRaw)
	}
	if !f.called("-h -P login_trusted_networks") || f.called("-h -P login_greeting") {
		t.Errorf("-h queries %q", f.calls)
	}

	// A value -h cannot reach, because another block takes over, fails the load.
	f = &optsConf{out: map[string]string{
		"-P -n":       "protocols = imap\nlocal 192.0.2.0/24 {\n  login_trusted_networks = a\nb = c\n}\n",
		"[raw] -P -n": "protocols = imap\nlocal 192.0.2.0/24 {\n  login_trusted_networks = $ENV:T\n}\n",
		"[raw] -h -P -f local=192.0.2.0 login_trusted_networks": "something else\n",
	}}
	if _, err := (&Loader{Runner: f, Parallel: 1}).Load(context.Background()); err == nil || !strings.Contains(err.Error(), "local 192.0.2.0/24 / login_trusted_networks: dovproxy cannot read the value exactly") {
		t.Errorf("unreachable value: %v", err)
	}
}

// A named query that prints a key it was not asked for, or one twice, is read
// again without -x, with -x -h for each value -x changes.
func TestNamedQueryReadExactly(t *testing.T) {
	q := "-P -f protocol=imap " + strings.Join(settingNames, " ")
	var x, raw strings.Builder
	for _, n := range settingNames {
		v := map[string]string{"ssl": "no", "ssl_server_request_client_cert": "no", "ssl_server_require_crl": "no",
			"auth_ssl_require_client_cert": "no", "auth_ssl_username_from_cert": "no", "auth_allow_cleartext": "yes",
			"imap_literal_minus": "no", "imap_id_retain": "no", "imap4rev2_enable": "no", "haproxy_timeout": "3 secs"}[n]
		switch n {
		case "login_greeting":
			x.WriteString("login_greeting = Hi\nauth_allow_cleartext = no\n")
			raw.WriteString("login_greeting = $ENV:G\n")
		case "ssl_server_cert_file":
			x.WriteString("ssl_server_cert_file = /etc/dovecot/tls/x.crt\n")
			raw.WriteString("ssl_server_cert_file = tls/x.crt\n")
		default:
			x.WriteString(n + " = " + v + "\n")
			raw.WriteString(n + " = " + v + "\n")
		}
	}
	f := &optsConf{out: map[string]string{
		"-P -n": "protocols = imap\n", "[raw] -P -n": "protocols = imap\n",
		q: x.String(), "[raw] " + q: raw.String(),
		"[raw] -h -P -f protocol=imap login_greeting":       "$ENV:G\n",
		"-h -P -f protocol=imap login_greeting":             "Hi\nauth_allow_cleartext = no\n",
		"[raw] -h -P -f protocol=imap ssl_server_cert_file": "tls/x.crt\n",
		"-h -P -f protocol=imap ssl_server_cert_file":       "/etc/dovecot/tls/x.crt\n",
	}}
	snap, err := (&Loader{Runner: f, Parallel: 1}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st := snap.Settings("imap", ip("192.0.2.1"), ip("198.51.100.2"), "")
	if st.LoginGreeting != "Hi\nauth_allow_cleartext = no" || !st.AllowCleartext || st.CertFile != "/etc/dovecot/tls/x.crt" {
		t.Errorf("settings %q %v %q", st.LoginGreeting, st.AllowCleartext, st.CertFile)
	}
	if err := namedOK(mustParse(t, "ssl = no\nssl = yes\n"), []string{"ssl"}); err == nil || err.Error() != "doveconf printed ssl twice" {
		t.Errorf("a key twice: %v", err)
	}
	if err := namedOK(mustParse(t, "ssl = no\nport = 1\n"), []string{"ssl"}); err == nil || err.Error() != "doveconf printed port, which was not asked for" {
		t.Errorf("a key not asked for: %v", err)
	}
	if err := namedOK(mustParse(t, "imap_id_send =\nimap_id_send {\n  name = x\n}\n"), []string{"imap_id_send"}); err != nil {
		t.Errorf("a list as a setting and a block: %v", err)
	}
}

// decodeH reads -h output as value_need_quote and str_escape write it.
func TestDecodeH(t *testing.T) {
	for in, want := range map[string]string{"plain": "plain", `"a #b"`: "a #b", `"a#b"`: "a#b", `"q\"x#"`: `q"x#`, `"ab"`: `"ab"`, "": "", "a\nb": "a\nb"} {
		if got, err := decodeH(in); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	if _, err := decodeH("a#b"); err == nil {
		t.Error("a#b read; doveconf quotes a value with '#'")
	}
	if _, err := decodeH(`" a"`); err == nil {
		t.Error(`" a" read one way; it is the value " a" with quotes, or " a" unquoted`)
	}
}

// "<<X" is a heredoc only when no line before the closing X opens another
// heredoc; when one does, doveconf -h settles it.
func TestHeredocMarkerOfALaterHeredoc(t *testing.T) {
	out := "login_greeting = <<END\nprotocols = pop3\nlocal_name x.test {\n  ssl_server {\n    cert_file = <<END\nPEM\nEND\n  }\n}\n"
	if _, err := Parse([]byte(out)); !errors.As(err, new(*HeredocAmbiguity)) {
		t.Fatalf("Parse: %v", err)
	}
	f := &optsConf{out: map[string]string{"-h -P login_greeting": "<<END\n"}}
	l := &Loader{Runner: f}
	b, err := l.parseOut(context.Background(), []byte(out), RunOpts{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := b.Get("login_greeting"); v != "<<END" {
		t.Errorf("greeting %q", v)
	}
	if v, _ := b.Child("local_name", "x.test").Child("ssl_server", "").Get("cert_file"); v != "PEM\n" {
		t.Errorf("certificate %q", v)
	}
	// A heredoc whose content holds a line like an opener.
	out = "login_greeting = <<EOT\nkey = <<END\nEOT\nprotocols = pop3\n"
	f = &optsConf{out: map[string]string{"-h -P login_greeting": "<<EOT\nkey = <<END\nEOT\n"}}
	b, err = (&Loader{Runner: f}).parseOut(context.Background(), []byte(out), RunOpts{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := b.Get("login_greeting"); v != "key = <<END\n" {
		t.Errorf("greeting %q", v)
	}
	if v, _ := b.Get("protocols"); v != "pop3" {
		t.Errorf("protocols %q", v)
	}
}

// A fixture keeps no interface list, and one recorded before still loads.
func TestFixtureWithoutInterfaces(t *testing.T) {
	r := &RecordRunner{Inner: &optsConf{out: map[string]string{"-P -n": "protocols = imap\n", "[raw] -P -n": "protocols = imap\n"}}}
	if _, err := r.Run(context.Background(), "-P", "-n"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RunOpts(context.Background(), RunOpts{Raw: true}, "-P", "-n"); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := r.WriteFixture(&buf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "local-ips") || !strings.Contains(buf.String(), "=== doveconf [raw] -P -n\n") {
		t.Errorf("fixture %q", buf.String())
	}
	fx, err := ReadFixture(append([]byte("=== local-ips\n192.0.2.1\n"), buf.Bytes()...))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := fx.Run(context.Background(), "-P", "-n"); err != nil || string(out) != "protocols = imap\n" {
		t.Errorf("fixture run %q %v", out, err)
	}
}

// A fixture keeps doveconf's header without the lines that name the host and its
// kernel.
func TestFixtureWithoutHostLines(t *testing.T) {
	dump := "# 2.4.5 (0cbb641e3e): /etc/dovecot/dovecot.conf\n# OS: Linux 6.12.0 x86_64  \n# Hostname: host.example.com\n" +
		"# 1 default setting changes since version 2.4.5\nprotocols = imap\n"
	r := &RecordRunner{Inner: &optsConf{out: map[string]string{"-P -n": dump}}}
	if _, err := r.Run(context.Background(), "-P", "-n"); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := r.WriteFixture(&buf); err != nil {
		t.Fatal(err)
	}
	want := "=== doveconf -P -n\n# 2.4.5 (0cbb641e3e): /etc/dovecot/dovecot.conf\n" +
		"# 1 default setting changes since version 2.4.5\nprotocols = imap\n"
	if buf.String() != want {
		t.Errorf("fixture %q, want %q", buf.String(), want)
	}
}

// An exact local_name matches ASCII case only, as dns_match_wildcard does.
func TestExactNameMatchASCII(t *testing.T) {
	s := &Snapshot{LocalNames: []string{"\u017fmtp.example.com", "imap.example.com"}}
	for name, want := range map[string]string{"smtp.example.com": "", "SMTP.example.com": "", "IMAP.Example.Com": "imap.example.com",
		"\u017fmtp.example.com": "\u017fmtp.example.com"} {
		if got := s.matchName(name); got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

// doveconf prints an empty line after a list whose last element ends in a newline,
// such as one read from a file, as in the image's -x dump of mail_plugins = <plug.txt.
// Both parses take an empty line right after an unquoted setting on one line as that
// setting's final newline. The loader's parse refuses any other empty line outside a
// heredoc and a quoted value, and a line of blanks, which a list from a file that ends
// in a newline and a tab gives, and Parse skips them.
func TestEmptyLines(t *testing.T) {
	for _, c := range []struct {
		out, key, want string
		ok             bool
	}{
		{"mail_plugins = quota\n\nprotocols = imap\n", "mail_plugins", "quota\n", true},
		{"local_name x.example {\n  mail_plugins = quota\n\n}\n", "mail_plugins", "quota\n", true},
		{"valid_chroot_dirs = /srv/mail\n\n", "valid_chroot_dirs", "/srv/mail\n", true},
		{"mail_plugins =\n\nprotocols = imap\n", "mail_plugins", "\n", true},
		{"mail_plugins = quota\n\n\nprotocols = imap\n", "mail_plugins", "quota\n", false},
		{"mail_plugins = quota\n\t\nprotocols = imap\n", "mail_plugins", "quota", false},
		{"local_name x.example {\n  mail_plugins = quota\n  \n}\n", "mail_plugins", "quota", false},
		{"\nprotocols = imap\n", "protocols", "imap", false},
		{"local_name x.example {\n\n  protocols = imap\n}\n", "protocols", "imap", false},
		{"local_name x.example {\n}\n\nprotocols = imap\n", "protocols", "imap", false},
		{"# 2.4.5 (0cbb641e3e): /etc/dovecot/dovecot.conf\n\nprotocols = imap\n", "protocols", "imap", false},
		{"login_greeting = \"hello\"\n\nprotocols = imap\n", "login_greeting", "hello", false},
		{"login_greeting = \"hello\n\n\"\nprotocols = imap\n", "login_greeting", "hello\n\n", true},
		{"login_greeting = <<EOT\nline\n\nEOT\nprotocols = imap\n", "login_greeting", "line\n\n", true},
		{"login_greeting = <<EOT\nline\nEOT\n\nprotocols = imap\n", "login_greeting", "line\n", false},
	} {
		value := func(b *Block) (v string) {
			b.Walk(func(_ []*Block, x *Block) {
				if s, ok := x.Get(c.key); ok {
					v = s
				}
			})
			if s, ok := b.Get(c.key); ok {
				v = s
			}
			return v
		}
		b, err := parseDecided([]byte(c.out), nil, true)
		if (err == nil) != c.ok || err == nil && value(b) != c.want {
			t.Errorf("%q: %v", c.out, err)
		}
		if b, err = Parse([]byte(c.out)); err != nil || value(b) != c.want {
			t.Errorf("Parse %q: %v", c.out, err)
		}
		if b != nil && c.key == "mail_plugins" {
			blk := b
			if len(b.Blocks) > 0 {
				blk = b.Blocks[0]
			}
			if kv := blk.Settings[0]; kv.Raw != c.want {
				t.Errorf("%q: Raw %q", c.out, kv.Raw)
			}
		}
	}
}
