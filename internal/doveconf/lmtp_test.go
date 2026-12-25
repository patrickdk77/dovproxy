package doveconf

import (
	"context"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
)

// sample.conf lists lmtp and has no lmtp inet listener, so dovproxy has no lmtp client
// listener until one is added.
func TestLMTPFromSampleFixture(t *testing.T) {
	snap, _ := sampleSnapshot(t)
	if !snap.LMTP || !slices.Equal(snap.FrontProtocols(), []string{"imap", "pop3", "sieve"}) {
		t.Fatalf("lmtp %v, front protocols %v", snap.LMTP, snap.FrontProtocols())
	}
	withListener := *snap
	withListener.Listeners = append(slices.Clone(snap.Listeners), Listener{Protocol: "lmtp", Name: "lmtp", Port: 24})
	if got := withListener.FrontProtocols(); !slices.Equal(got, []string{"imap", "pop3", "sieve", "lmtp"}) {
		t.Errorf("front protocols with an lmtp listener %v", got)
	}
	// The master binds no ssl listener while the global ssl is no.
	withSSL := *snap
	withSSL.Listeners = append(slices.Clone(snap.Listeners), Listener{Protocol: "lmtp", Name: "lmtps", Port: 2424, SSL: true})
	for _, global := range []string{"yes", "no"} {
		withSSL.GlobalSSL = global
		if got := withSSL.FrontProtocols(); slices.Contains(got, "lmtp") != (global == "yes") {
			t.Errorf("front protocols with an ssl lmtp listener and ssl = %s: %v", global, got)
		}
	}
	st := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "")
	if st == nil || st.LMTP == nil {
		t.Fatal("no lmtp settings")
	}
	x := st.LMTP
	if x.RecipientDelimiter != "+" || x.Hostname != "" || x.QuotaMailSize != math.MaxUint64 || x.MailUTF8 || len(x.Workarounds) != 0 || len(x.MailPlugins) != 0 {
		t.Errorf("lmtp settings %+v", x)
	}
	if st.LoginGreeting != "Dovecot ready." || fmt.Sprint(st.LoginTrustedNetworks) != "[192.0.2.128/25 203.0.113.99/32]" {
		t.Errorf("greeting %q trusted %v", st.LoginGreeting, st.LoginTrustedNetworks)
	}
	if n := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "imap.example.com"); n == nil || n.LMTP == nil || n.CertFile != "/etc/dovecot/tls/imap.example.com.crt" {
		t.Errorf("named lmtp settings %+v", n)
	}
	if snap.Settings("imap", netip.Addr{}, netip.Addr{}, "").LMTP != nil {
		t.Error("imap contexts got lmtp settings")
	}
}

// lmtpConf is a doveconf for configs with protocol lmtp: dump is the -n dump after
// protocols, protocols that setting ("imap lmtp" when empty), svc the inside of service
// lmtp, and login, lmtp and extra give the settings of each context.
type lmtpConf struct {
	dump      string
	protocols string
	svc       string
	login     func(proto, local, name string) map[string]string
	lmtp      func(local, name string) map[string]string
	extra     func(local, name string) map[string]string
	// remote gives more settings of the runs with a remote filter, and run of every
	// run of the login settings, last.
	remote func(proto, remote string) map[string]string
	run    func(proto, local, remote, name string) map[string]string
	// noInet leaves service lmtp without the inet listener the fake adds where svc has
	// none.
	noInet bool
	// masterSSL is the global ssl, yes when empty.
	masterSSL string
	mu        sync.Mutex
	calls     []string
}

func (f *lmtpConf) Run(_ context.Context, args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	f.mu.Lock()
	f.calls = append(f.calls, line)
	f.mu.Unlock()
	protocols := "imap lmtp"
	if f.protocols != "" {
		protocols = f.protocols
	}
	switch {
	case line == "-P -n":
		return []byte("protocols = " + protocols + "\n" + f.dump), nil
	case line == "-d -P lmtp_client_workarounds mail_plugins":
		return []byte("lmtp_client_workarounds = \nmail_plugins = \n"), nil
	case strings.HasPrefix(line, "-d -P"):
		return []byte(fakeDefaults), nil
	case line == "-P -f protocol=master service/lmtp":
		svc := f.svc
		if !f.noInet && !strings.Contains(svc, "inet_listener") {
			svc += "  inet_listener lmtp {\n    port = 24\n  }\n"
		}
		return []byte("service lmtp {\n" + svc + "}\n"), nil
	case line == "-P -f protocol=master service/submission-login":
		return []byte("service submission-login {\n  inet_listener submission {\n    port = 587\n  }\n}\n"), nil
	case strings.HasPrefix(line, "-P -f protocol=submission hostname "):
		return []byte("hostname = \nsubmission_max_mail_size = 40 M\nsubmission_max_recipients = unlimited\n" +
			"submission_logout_format = in=%{input} out=%{output}\nsubmission_add_received_header = yes\nmail_utf8_extensions = no\n" +
			"submission_relay_host = 192.0.2.25\nsubmission_relay_port = 25\nsubmission_relay_trusted = no\nsubmission_relay_user = \n" +
			"submission_relay_master_user = \nsubmission_relay_password = \nsubmission_relay_ssl = no\nsubmission_relay_ssl_verify = yes\n" +
			"submission_relay_rawlog_dir = \nsubmission_relay_max_idle_time = 29 mins\nsubmission_relay_connect_timeout = 30 secs\n" +
			"submission_relay_command_timeout = 5 mins\nrawlog_dir = \n"), nil
	case strings.HasPrefix(line, "-P -f protocol=master listen protocols"):
		ssl := ""
		if f.masterSSL != "" {
			ssl = "ssl = " + f.masterSSL + "\n"
		}
		return []byte("listen = * ::\nprotocols = " + protocols + "\n" + ssl + "service imap-login {\n  inet_listener imap {\n    port = 143\n  }\n}\nservice pop3-login {\n}\nservice managesieve-login {\n}\n"), nil
	}
	filt := map[string]string{}
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-f" {
			k, v, _ := strings.Cut(args[i+1], "=")
			filt[k] = v
		}
	}
	var sb strings.Builder
	if strings.Contains(line, " base_dir lda_original_recipient_header ") {
		vals := map[string]string{"base_dir": "/run/dovecot", "lmtp_user_concurrency_limit": "10", "lmtp_hdr_delivery_address": "final",
			"mail_plugin_dir": "/usr/lib/dovecot"}
		if f.extra != nil {
			for k, v := range f.extra(filt["local"], filt["local_name"]) {
				vals[k] = v
			}
		}
		_, asked, _ := strings.Cut(line, " base_dir ")
		for _, n := range append([]string{"base_dir"}, strings.Fields(asked)...) {
			if n == "quota" {
				sb.WriteString(vals[n])
				continue
			}
			fmt.Fprintf(&sb, "%s = %s\n", n, vals[n])
		}
		return []byte(sb.String()), nil
	}
	if strings.HasSuffix(line, " lmtp_verbose_replies") {
		v := "no"
		if f.extra != nil {
			if x, ok := f.extra(filt["local"], filt["local_name"])["lmtp_verbose_replies"]; ok {
				v = x
			}
		}
		return []byte("lmtp_verbose_replies = " + v + "\n"), nil
	}
	if strings.HasSuffix(line, " mail_utf8_extensions") {
		vals := map[string]string{"recipient_delimiter": "+", "quota_mail_size": "unlimited", "mail_utf8_extensions": "no"}
		if f.extra != nil {
			for k, v := range f.extra(filt["local"], filt["local_name"]) {
				vals[k] = v
			}
		}
		for _, n := range lmtpSettingNames {
			fmt.Fprintf(&sb, "%s = %s\n", n, vals[n])
		}
		return []byte(sb.String()), nil
	}
	vals := map[string]string{"ssl": "yes", "ssl_server_cert_file": "/base.crt", "ssl_server_key_file": "/k", "ssl_server_request_client_cert": "no",
		"ssl_server_require_crl": "yes", "auth_ssl_require_client_cert": "no", "auth_ssl_username_from_cert": "no",
		"auth_allow_cleartext": "no", "haproxy_timeout": "3 secs", "login_greeting": "base", "ssl_min_protocol": "TLSv1.2",
		"imap_literal_minus": "no", "imap4rev2_enable": "no", "imap_id_retain": "no"}
	switch filt["local_name"] {
	case "a.example.com":
		vals["ssl_server_cert_file"] = "/a.crt"
	case "b.example.com":
		vals["ssl_server_cert_file"] = "/b.crt"
	}
	if filt["protocol"] != "lmtp" && f.login != nil {
		for k, v := range f.login(filt["protocol"], filt["local"], filt["local_name"]) {
			vals[k] = v
		}
	}
	if filt["protocol"] == "lmtp" && f.lmtp != nil {
		for k, v := range f.lmtp(filt["local"], filt["local_name"]) {
			vals[k] = v
		}
	}
	if filt["remote"] != "" && f.remote != nil {
		for k, v := range f.remote(filt["protocol"], filt["remote"]) {
			vals[k] = v
		}
	}
	if f.run != nil {
		for k, v := range f.run(filt["protocol"], filt["local"], filt["remote"], filt["local_name"]) {
			vals[k] = v
		}
	}
	for _, n := range settingNames {
		fmt.Fprintf(&sb, "%s = %s\n", n, vals[n])
	}
	return []byte(sb.String()), nil
}

func (f *lmtpConf) count(sub string) int {
	n := 0
	for _, c := range f.calls {
		if strings.Contains(c, sub) {
			n++
		}
	}
	return n
}

func TestLMTPListeners(t *testing.T) {
	f := &lmtpConf{svc: "  inet_listener lmtp {\n    port = 24\n  }\n  inet_listener lmtps {\n    port = 1024\n    ssl = yes\n  }\n" +
		"  inet_listener lmtp_haproxy {\n    haproxy = yes\n    listen = 192.0.2.5\n    port = 10024\n  }\n  inet_listener off {\n    port = 0\n  }\n"}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range snap.Listeners {
		if l.Protocol == "lmtp" {
			got = append(got, fmt.Sprintf("%s:%d ssl=%v haproxy=%v listen=%v", l.Name, l.Port, l.SSL, l.HAProxy, l.Listen))
		}
	}
	want := []string{"lmtp:24 ssl=false haproxy=false listen=[* ::]", "lmtps:1024 ssl=true haproxy=false listen=[* ::]",
		"lmtp_haproxy:10024 ssl=false haproxy=true listen=[192.0.2.5]"}
	if !slices.Equal(got, want) {
		t.Errorf("lmtp listeners %q", got)
	}
}

// Without lmtp in protocols the load makes none of the lmtp runs.
func TestNoLMTPRuns(t *testing.T) {
	f := &fakeConf{}
	if _, err := (&Loader{Runner: f}).Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	f2 := &scriptConf{protos: "imap pop3", settings: func(_, _, _, _ string) map[string]string { return nil }}
	snap, err := (&Loader{Runner: f2}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range f2.calls {
		if strings.Contains(c, "lmtp") {
			t.Errorf("run %q", c)
		}
	}
	if snap.LMTP || slices.Contains(snap.FrontProtocols(), "lmtp") {
		t.Error("lmtp without protocols lmtp")
	}
}

// dovproxy serves LMTP only where the master binds an inet listener of service lmtp,
// which Dovecot's default leaves out, and which it skips for an ssl listener while the
// global ssl is no. Without one, a config loads past every check made for lmtp. The
// unknown workaround is one doveconf lets through: lmtp_rawlog_dir holds a variable.
func TestLMTPChecksNeedListener(t *testing.T) {
	cert := func(f string) string { return "  ssl_server {\n    cert_file = " + f + "\n  }\n}\n" }
	const lmtps = "  inet_listener lmtps {\n    port = 2424\n    ssl = yes\n  }\n"
	layouts := []struct {
		name, svc, ssl string
		noInet, serve  bool
	}{
		{"with an lmtp inet listener", "", "", false, true},
		{"without an lmtp inet listener", "", "", true, false},
		{"with an ssl lmtp listener", lmtps, "", false, true},
		{"with an ssl lmtp listener while ssl = no", lmtps, "no", false, false},
	}
	for _, c := range []struct {
		name, dump, svc, want string
		run                   func(proto, local, remote, name string) map[string]string
	}{
		{name: "a nested block with a top-level twin", dump: "protocol lmtp {\n  lmtp_save_to_detail_mailbox = yes\n}\n" +
			"remote 198.51.100.7 {\n  protocol lmtp {\n  " + strings.ReplaceAll(cert("/r.crt"), "\n", "\n  ") + "}\n",
			want: "remote 198.51.100.7 { protocol lmtp { } }: dovproxy does not support a nested filter block with the filter of a top-level block"},
		{name: "a nested block before a wildcard block", dump: "local_name x.example {\n  protocol lmtp {\n    recipient_delimiter = -\n  }\n}\n" +
			"local_name *.example {\n  recipient_delimiter = +\n}\n",
			want: "local_name x.example { protocol lmtp { } }: dovproxy does not support a nested filter block that sets recipient_delimiter where local_name *.example { } sets it too"},
		{name: "a block named by an IPv4-mapped address", dump: "remote ::ffff:198.51.100.7 {\n" + cert("/m.crt"),
			want: "remote ::ffff:198.51.100.7 { }: dovproxy does not support TLS settings in a block named by an IPv4-mapped address"},
		{name: "a setting in service lmtp", dump: "service lmtp {\n  recipient_delimiter = -\n}\n", svc: "  recipient_delimiter = -\n",
			want: "service lmtp: recipient_delimiter is set in a service block"},
		{name: "a value doveconf -f merges away", dump: "remote 198.51.100.7 {\n  protocol lmtp {\n  " + strings.ReplaceAll(cert("/r.crt"), "\n", "\n  ") + "}\n",
			want: "remote 198.51.100.7 { protocol lmtp { } }: dovproxy does not support a nested filter block with the filter of a block nearer the top where it holds ssl_server_cert_file"},
		{name: "a network block over a block of one address", dump: "local 192.0.2.10 {\n" + cert("/a.crt") + "local 192.0.2.0/24 {\n" + cert("/b.crt"),
			run: func(_, local, _, _ string) map[string]string {
				if inNet(local, "192.0.2.0/24") {
					return map[string]string{"ssl_server_cert_file": "/b.crt"}
				}
				return nil
			},
			want: "local 192.0.2.0/24 { }: dovproxy does not support ssl_server_cert_file in a network block that covers the address of a block of one address"},
		{name: "an unknown workaround", dump: "protocol lmtp {\n  lmtp_rawlog_dir = /tmp/%{user}\n  lmtp_client_workarounds = bogus\n}\n",
			want: "protocol=lmtp: lmtp_client_workarounds: Unknown workaround: bogus"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, ly := range layouts {
				f := &lmtpConf{dump: c.dump, svc: c.svc + ly.svc, run: c.run, noInet: ly.noInet, masterSSL: ly.ssl}
				snap, err := (&Loader{Runner: f}).Load(context.Background())
				if !ly.serve {
					if err != nil {
						t.Errorf("%s: %v", ly.name, err)
					} else if !snap.LMTP || snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "").LMTP == nil || slices.Contains(snap.FrontProtocols(), "lmtp") {
						t.Errorf("%s: lmtp settings %v, front protocols %v", ly.name, snap.LMTP, snap.FrontProtocols())
					}
					continue
				}
				if err == nil || !strings.HasPrefix(err.Error(), c.want) {
					t.Errorf("%s: got %v, want an error starting %q", ly.name, err, c.want)
				}
			}
		})
	}
}

// The master resolves the listen names only of the listeners it binds, so the name of
// an ssl listener while the global ssl is no is never resolved, for a login process or
// for lmtp. [192.0.2.3] resolves nowhere.
func TestListenNamesOfBoundListeners(t *testing.T) {
	const imaps = "service imap-login {\n  inet_listener imaps {\n    listen = [192.0.2.3]\n    port = 993\n    ssl = yes\n  }\n}\n"
	const lmtps = "  inet_listener lmtps {\n    listen = [192.0.2.3]\n    port = 2424\n    ssl = yes\n  }\n"
	for _, global := range []string{"yes", "no"} {
		f := &scriptConf{protos: "imap", master: "ssl = " + global + "\n" + imaps, settings: func(_, _, _, _ string) map[string]string { return nil }}
		_, err := (&Loader{Runner: f}).Load(context.Background())
		if global == "no" && err != nil || global == "yes" && (err == nil || !strings.HasPrefix(err.Error(), "listen [192.0.2.3]: ")) {
			t.Errorf("imaps with ssl = %s: %v", global, err)
		}
		_, err = (&Loader{Runner: &lmtpConf{svc: lmtps, masterSSL: global}}).Load(context.Background())
		if global == "no" && err != nil || global == "yes" && (err == nil || !strings.HasPrefix(err.Error(), "listen [192.0.2.3]: ")) {
			t.Errorf("lmtps with ssl = %s: %v", global, err)
		}
	}
}

// local_name contexts of lmtp copy the first protocol's results unless a protocol lmtp
// block sets a setting dovproxy reads.
func TestLMTPNamedContexts(t *testing.T) {
	f := &lmtpConf{dump: "local_name a.example.com {\n  ssl_server {\n    cert_file = /a.crt\n  }\n}\n"}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n := f.count("protocol=lmtp -f local_name="); n != 0 {
		t.Errorf("%d lmtp local_name runs, want none", n)
	}
	if st := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "a.example.com"); st == nil || st.CertFile != "/a.crt" || st.LMTP == nil {
		t.Errorf("named lmtp %+v", st)
	}
	f = &lmtpConf{dump: "local_name a.example.com {\n  ssl_server {\n    cert_file = /a.crt\n  }\n}\nprotocol lmtp {\n  login_greeting = LMTP\n}\n",
		lmtp: func(_, _ string) map[string]string { return map[string]string{"login_greeting": "LMTP"} }}
	snap, err = (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n := f.count("protocol=lmtp -f local_name=a.example.com ssl"); n != 1 {
		t.Errorf("%d lmtp local_name runs, want 1", n)
	}
	if st := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "a.example.com"); st.LoginGreeting != "LMTP" || st.CertFile != "/a.crt" {
		t.Errorf("named lmtp %+v", st)
	}
	if st := snap.Settings("imap", netip.Addr{}, netip.Addr{}, "a.example.com"); st.LoginGreeting != "base" {
		t.Errorf("imap greeting %q", st.LoginGreeting)
	}
	// A later protocol lmtp block overrides the local_name block for lmtp alone, while
	// lmtp's base settings stay equal to imap's.
	f = &lmtpConf{dump: "local_name a.example.com {\n  ssl_server {\n    cert_file = /a.crt\n  }\n}\nprotocol lmtp {\n  ssl_server {\n    cert_file = /base.crt\n  }\n}\n",
		lmtp: func(_, _ string) map[string]string { return map[string]string{"ssl_server_cert_file": "/base.crt"} }}
	snap, err = (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "a.example.com"); st.CertFile != "/base.crt" {
		t.Errorf("named lmtp cert %q, want the protocol block's", st.CertFile)
	}
	if st := snap.Settings("imap", netip.Addr{}, netip.Addr{}, "a.example.com"); st.CertFile != "/a.crt" {
		t.Errorf("named imap cert %q", st.CertFile)
	}
}

// The lmtp settings run once with no local or remote filter, as Dovecot's lmtp reads
// them, and for each local_name too when a local_name block sets one of them.
func TestLMTPSettingsPerName(t *testing.T) {
	extra := func(local, name string) map[string]string {
		m := map[string]string{}
		if strings.HasPrefix(local, "192.0.2.") {
			m["recipient_delimiter"] = "_"
		}
		if name == "a.example.com" {
			m["recipient_delimiter"] = "-"
		}
		return m
	}
	f := &lmtpConf{dump: "local 192.0.2.0/24 {\n  recipient_delimiter = _\n}\nremote 198.51.100.0/24 {\n  recipient_delimiter = _\n}\n" +
		"local_name a.example.com {\n  ssl_server {\n    cert_file = /a.crt\n  }\n}\n", extra: extra}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n, all := f.count("-P -f protocol=lmtp hostname "), f.count(" mail_utf8_extensions"); n != 1 || all != 1 {
		t.Errorf("%d lmtp settings runs, %d without a filter, want 1", all, n)
	}
	for _, a := range []netip.Addr{{}, netip.MustParseAddr("192.0.2.9")} {
		for _, b := range []netip.Addr{{}, netip.MustParseAddr("198.51.100.9")} {
			if d := snap.Settings("lmtp", a, b, "").LMTP.RecipientDelimiter; d != "+" {
				t.Errorf("local %v remote %v: delimiter %q", a, b, d)
			}
		}
	}
	for _, dump := range []string{"local_name a.example.com {\n  recipient_delimiter = -\n}\n",
		"local_name a.example.com {\n  protocol lmtp {\n    recipient_delimiter = -\n  }\n}\n"} {
		f = &lmtpConf{dump: dump, extra: extra}
		snap, err = (&Loader{Runner: f}).Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if n := f.count("-P -f protocol=lmtp -f local_name=a.example.com hostname"); n != 1 {
			t.Errorf("%q: %d named lmtp settings runs, want 1", dump, n)
		}
		if d := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "a.example.com").LMTP.RecipientDelimiter; d != "-" {
			t.Errorf("%q: named delimiter %q", dump, d)
		}
	}
}

func TestLMTPSettingErrors(t *testing.T) {
	for _, c := range []struct {
		dump, svc, want string
		extra           map[string]string
	}{
		{svc: "  recipient_delimiter = -\n", dump: "service lmtp {\n  recipient_delimiter = -\n}\n", want: "service lmtp: recipient_delimiter is set in a service block"},
		{svc: "  ssl = no\n", dump: "service lmtp {\n  ssl = no\n}\n", want: "service lmtp: ssl is set in a service block"},
		{dump: "lmtp_client_workarounds = bogus\n", want: "lmtp_client_workarounds: Unknown workaround: bogus"},
		{extra: map[string]string{"quota_mail_size": "10Q"}, want: "quota_mail_size: Invalid size: 10Q"},
	} {
		f := &lmtpConf{dump: c.dump, svc: c.svc, extra: func(_, _ string) map[string]string { return c.extra }}
		_, err := (&Loader{Runner: f}).Load(context.Background())
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v", c.want, err)
		}
	}
}

// lmtp_settings_parse_workarounds compares the names with strcasecmp, and the session
// compares them as the loader stores them.
func TestLMTPWorkaroundCase(t *testing.T) {
	f := &lmtpConf{dump: "protocol lmtp {\n  lmtp_client_workarounds = Whitespace-Before-Path MAILBOX-for-path\n}\n"}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if w := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "").LMTP.Workarounds; !slices.Equal(w, []string{"whitespace-before-path", "mailbox-for-path"}) {
		t.Errorf("workarounds %q", w)
	}
}

// A value a connection expands carries the rank of the filter that set it. Dovecot
// applies the filter the config process created last first, and the top level last; a
// list's entries come from every level, a replaced list's too.
func TestLMTPRanks(t *testing.T) {
	type want struct {
		name    string
		values  map[string]int
		entries map[string][]RankedEntry
	}
	for _, c := range []struct {
		dump string
		want []want
	}{
		{dump: "lmtp_add_received_header = %{remote_ip}\nprotocol lmtp {\n  lmtp_rawlog_dir = /tmp/%{foo}\n}\n",
			want: []want{{values: map[string]int{"lmtp_add_received_header": 0, "lmtp_rawlog_dir": 1}}}},
		{dump: "local_name x.example {\n  protocol lmtp {\n    lmtp_rawlog_dir = /tmp/%{foo}\n  }\n}\nlocal_name *.example {\n  lmtp_add_received_header = %{bar}\n}\n",
			want: []want{{}, {name: "x.example", values: map[string]int{"lmtp_rawlog_dir": 2, "lmtp_add_received_header": 3}}}},
		{dump: "local_name *.example {\n  lmtp_add_received_header = %{bar}\n}\nlocal_name x.example {\n  protocol lmtp {\n    lmtp_rawlog_dir = /tmp/%{foo}\n  }\n}\n",
			want: []want{{name: "x.example", values: map[string]int{"lmtp_add_received_header": 1, "lmtp_rawlog_dir": 3}}}},
		{dump: "lmtp_proxy = %{remote_ip}\nprotocol lmtp {\n  lmtp_proxy = no\n}\n", want: []want{{}}},
		{dump: "mail_plugins {\n  %{foo} = yes\n}\nprotocol lmtp {\n  mail_plugins = quota %{bar}\n}\n",
			want: []want{{entries: map[string][]RankedEntry{"mail_plugins": {{"%{bar}", 2}, {"%{foo}", 0}}}}}},
	} {
		b, err := Parse([]byte(c.dump))
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range c.want {
			r := lmtpRanks(b, filterCtx{proto: "lmtp", name: w.name})
			if !maps.Equal(r.Values, w.values) || fmt.Sprint(r.Entries) != fmt.Sprint(w.entries) {
				t.Errorf("%q for %q: %v %v, want %v %v", c.dump, w.name, r.Values, r.Entries, w.values, w.entries)
			}
		}
	}
	f := &lmtpConf{dump: "local_name x.example {\n  login_greeting = %{event:local_name}\n}\nprotocol lmtp {\n  login_greeting = %{event:protocol}\n}\n",
		login: func(_, _, name string) map[string]string {
			if name == "x.example" {
				return map[string]string{"login_greeting": "%{event:local_name}"}
			}
			return nil
		},
		lmtp: func(_, _ string) map[string]string { return map[string]string{"login_greeting": "%{event:protocol}"} }}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for name, rank := range map[string]int{"": 2, "x.example": 2} {
		if r := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, name).LMTP.Ranks.Rank("login_greeting"); r != rank {
			t.Errorf("%q: rank %d, want %d", name, r, rank)
		}
	}
}

// Dovecot's lmtp applies the protocol and local_name blocks that match a connection in
// the order the config parser created them, the last one first, where doveconf -f
// applies nested blocks after the others and merges a nested block into a block with
// its filter. Each dump is the one the image printed for the config, and each run gives
// the image's doveconf -f values, which its lmtp applied too in each accepted layout. A
// refused layout is one where the two differ, or may differ when a block is opened
// again.
func TestLMTPFilterLayouts(t *testing.T) {
	const twin = "dovproxy does not support a nested filter block with the filter of a block nearer the top where it holds "
	const after = "dovproxy does not support a nested filter block that sets "
	nestedX := "local_name x.example {\n  protocol lmtp {\n    lda_original_recipient_header = X-%{bad}\n  }\n}\n"
	wildcard := "local_name *.example {\n  lda_original_recipient_header = X-Orig\n}\n"
	for _, c := range []struct {
		name, dump, refused, other string
		x, y                       string
		vals                       map[string]map[string]string
	}{
		{"top-level block first", "protocol lmtp {\n  lda_original_recipient_header = X-Orig\n}\n" +
			"local_name x.example {\n  protocol lmtp {\n    lda_original_recipient_header = X-%{bad}\n    recipient_delimiter = -\n  }\n}\n",
			"local_name x.example { protocol lmtp { } }: " + twin + "recipient_delimiter: doveconf -f merges it into that block, where lmtp applies it on its own",
			"", "+", "+", map[string]map[string]string{"": {"lda_original_recipient_header": "X-Orig"}, "x.example": {"lda_original_recipient_header": "X-Orig"}}},
		{"top-level block first, not setting it", "protocol lmtp {\n  lmtp_add_received_header = no\n}\n" +
			"local_name x.example {\n  lda_original_recipient_header = X-Orig\n  protocol lmtp {\n    lda_original_recipient_header = X-%{bad}\n  }\n}\n",
			"local_name x.example { protocol lmtp { } }: " + twin + "lda_original_recipient_header", "", "+", "+",
			map[string]map[string]string{"": {"lmtp_add_received_header": "no"}, "x.example": {"lmtp_add_received_header": "no", "lda_original_recipient_header": "X-Orig"}}},
		{"empty top-level block first", "local_name x.example {\n  protocol lmtp {\n    recipient_delimiter = -\n  }\n}\n",
			"local_name x.example { protocol lmtp { } }: " + twin + "recipient_delimiter", "", "+", "+", nil},
		{"empty top-level block first, verbose replies", "local_name x.example {\n  protocol lmtp {\n    lmtp_verbose_replies = yes\n  }\n}\n",
			"local_name x.example { protocol lmtp { } }: " + twin + "lmtp_verbose_replies", "", "+", "+", nil},
		{"empty top-level block first, greeting", "local_name x.example {\n  protocol lmtp {\n    login_greeting = nested\n  }\n}\n",
			"local_name x.example { protocol lmtp { } }: " + twin + "login_greeting", "", "+", "+", nil},
		{"top-level block last", nestedX + "protocol lmtp {\n  lda_original_recipient_header = X-Orig\n}\n",
			"local_name x.example { protocol lmtp { } }: " + after + "lda_original_recipient_header where protocol lmtp { } sets it too", "", "", "", nil},
		{"top-level block last, delimiter", "local_name x.example {\n  protocol lmtp {\n    recipient_delimiter = -\n  }\n}\n" +
			"protocol lmtp {\n  recipient_delimiter = _\n}\n",
			"local_name x.example { protocol lmtp { } }: " + after + "recipient_delimiter where protocol lmtp { } sets it too", "", "", "", nil},
		{"wildcard block last", "local_name x.example {\n  lmtp_add_received_header = no\n  protocol lmtp {\n    lda_original_recipient_header = X-%{bad}\n  }\n}\n" + wildcard,
			"local_name x.example { protocol lmtp { } }: " + after + "lda_original_recipient_header where local_name *.example { } sets it too", "", "", "", nil},
		{"wildcard block last, delimiter from the environment", "local_name x.example {\n  protocol lmtp {\n    recipient_delimiter = -\n  }\n}\n" +
			"local_name *.example {\n  recipient_delimiter = $ENV:DELIM\n}\n",
			"local_name x.example { protocol lmtp { } }: " + after + "recipient_delimiter where local_name *.example { } sets it too", "", "", "", nil},
		{"wildcard block last, trusted networks", "local_name x.example {\n  protocol lmtp {\n    lda_original_recipient_header = X-%{bad}\n" +
			"    login_trusted_networks = 198.51.100.0/24\n  }\n}\nlocal_name *.example {\n  lda_original_recipient_header = X-Orig\n" +
			"  login_trusted_networks = 192.0.2.0/24\n}\n",
			"local_name x.example { protocol lmtp { } }: " + after + "login_trusted_networks where local_name *.example { } sets it too: doveconf -f applies nested blocks after the others, where lmtp applies them in the order of the file", "", "", "", nil},
		{"wildcard block last, header", nestedX + wildcard,
			"local_name x.example { protocol lmtp { } }: " + after + "lda_original_recipient_header where local_name *.example { } sets it too: doveconf -f applies nested blocks after the others, where lmtp", "", "", "", nil},
		{"protocol block above a deeper one", "local_name *.example {\n  protocol lmtp {\n    lmtp_add_received_header = no\n  }\n" +
			"  local_name x.example {\n    protocol lmtp {\n      lda_original_recipient_header = X-%{bad}\n    }\n  }\n}\n",
			"local_name *.example { local_name x.example { protocol lmtp { } } }: " + twin + "lda_original_recipient_header", "", "+", "+",
			map[string]map[string]string{"*.example": {"lmtp_add_received_header": "no"}, "x.example": {"lmtp_add_received_header": "no"}}},
		{"empty protocol block above a deeper one", "local_name *.example {\n  local_name x.example {\n    protocol lmtp {\n      recipient_delimiter = -\n    }\n  }\n}\n",
			"local_name *.example { local_name x.example { protocol lmtp { } } }: " + twin + "recipient_delimiter", "", "+", "+", nil},
		{"block inside one with its filter", "local_name x.example {\n  local_name x.example {\n    lda_original_recipient_header = X-%{bad}\n  }\n}\n",
			"local_name x.example { local_name x.example { } }: " + twin + "lda_original_recipient_header", "", "+", "+", nil},
		{"top-level block with the filter of a deeper one", "local_name x.example {\n  lmtp_add_received_header = no\n}\n" +
			"local_name *.example {\n  local_name x.example {\n    protocol lmtp {\n      lda_original_recipient_header = X-%{bad}\n    }\n  }\n}\n",
			"local_name *.example { local_name x.example { protocol lmtp { } } }: " + twin + "lda_original_recipient_header", "", "+", "+",
			map[string]map[string]string{"x.example": {"lmtp_add_received_header": "no"}}},
		{"a block in a wildcard block before a top-level twin", "local_name *.example {\n  local_name x.example {\n    protocol lmtp {\n" +
			"      recipient_delimiter = -\n    }\n  }\n}\nlocal_name x.example {\n  lmtp_add_received_header = no\n}\n" +
			"protocol lmtp {\n  lmtp_verbose_replies = yes\n}\n", "", "", "-", "+",
			map[string]map[string]string{"": {"lmtp_verbose_replies": "yes"}}},
		{"wildcard block first", "local_name *.example {\n  recipient_delimiter = _\n}\n" +
			"local_name x.example {\n  protocol lmtp {\n    recipient_delimiter = -\n  }\n}\n", "", "", "-", "_", nil},
		{"top-level block last, not setting it", "local_name x.example {\n  protocol lmtp {\n    recipient_delimiter = -\n  }\n}\n" +
			"protocol lmtp {\n  lmtp_add_received_header = no\n}\n", "", "", "-", "+", nil},
		{"names that never meet", "local_name x.example {\n  protocol lmtp {\n    recipient_delimiter = -\n  }\n}\n" +
			"local_name y.example {\n  recipient_delimiter = _\n}\n", "", "", "-", "_", nil},
		{"blocks inside each other", "local_name *.example {\n  recipient_delimiter = _\n  local_name x.example {\n    protocol lmtp {\n" +
			"      recipient_delimiter = -\n    }\n  }\n}\n", "", "", "-", "_", nil},
		{"top-level blocks", "local_name *.example {\n  recipient_delimiter = _\n}\nlocal_name x.example {\n  recipient_delimiter = -\n}\n", "", "", "-", "_", nil},
		{"a block for another protocol", "local_name x.example {\n  protocol imap {\n    recipient_delimiter = -\n  }\n}\n" +
			"local_name *.example {\n  recipient_delimiter = _\n}\n", "", "", "_", "_", nil},
		{"local and remote blocks", "remote 192.0.2.0/24 {\n  recipient_delimiter = _\n}\nlocal 192.0.2.0/24 {\n  local_name x.example {\n" +
			"    recipient_delimiter = -\n  }\n}\nlocal_name x.example {\n  remote 192.0.2.0/24 {\n    recipient_delimiter = _\n  }\n}\n", "", "", "+", "+", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			extra := func(_, name string) map[string]string {
				m := map[string]string{"recipient_delimiter": c.y}
				if name == "x.example" {
					m["recipient_delimiter"] = c.x
				}
				for k, v := range c.vals[name] {
					m[k] = v
				}
				return m
			}
			greeting := func(_, _ string) map[string]string { return map[string]string{"login_greeting": "Dovecot ready."} }
			snap, err := (&Loader{Runner: &lmtpConf{dump: c.dump, extra: extra, lmtp: greeting}}).Load(context.Background())
			if c.refused != "" {
				if err == nil || !strings.HasPrefix(err.Error(), c.refused) {
					t.Fatalf("got %v, want an error starting %q", err, c.refused)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]string{"x.example": c.x, "y.example": c.y} {
				if got := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, name).LMTP.RecipientDelimiter; got != want {
					t.Errorf("%s: recipient_delimiter %q, want %q", name, got, want)
				}
			}
		})
	}
	// doveconf -f loses the nested block's list, which dovproxy reads from the dump.
	f := &lmtpConf{dump: "protocol lmtp {\n  lmtp_add_received_header = no\n}\n" +
		"local_name x.example {\n  protocol lmtp {\n    mail_plugins {\n      %{bad} = yes\n    }\n  }\n}\n"}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatalf("a list in a block doveconf -f merges away: %v", err)
	}
	if e := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "x.example").LMTP.Ranks.Entries["mail_plugins"]; len(e) != 1 || e[0].Entry != "%{bad}" {
		t.Errorf("a list in a block doveconf -f merges away: entries %v", e)
	}
	// Without lmtp in protocols no lmtp connection reads them.
	f = &lmtpConf{dump: nestedX + "protocol lmtp {\n  lda_original_recipient_header = X-Orig\n}\n", protocols: "imap"}
	if _, err := (&Loader{Runner: f}).Load(context.Background()); err != nil {
		t.Errorf("without lmtp: %v", err)
	}
}

// Each setting of the lda and lmtp settings that dovproxy reads or expands at a
// connection counts, in a nested block before a wildcard block that sets it too, and a
// setting lmtp doesn't read again after a TLS handshake doesn't.
func TestLMTPFilterSettings(t *testing.T) {
	for _, k := range []string{"hostname", "recipient_delimiter", "lda_original_recipient_header", "quota_full_tempfail",
		"lda_mailbox_autocreate", "lda_mailbox_autosubscribe", "lmtp_proxy", "lmtp_save_to_detail_mailbox",
		"lmtp_rcpt_check_quota", "lmtp_add_received_header", "lmtp_verbose_replies", "lmtp_user_concurrency_limit",
		"lmtp_hdr_delivery_address", "lmtp_rawlog_dir", "lmtp_proxy_rawlog_dir", "lmtp_client_workarounds", "login_greeting",
		"login_trusted_networks", "mail_plugins", "mail_plugin_dir", "mail_utf8_extensions", "quota_mail_size"} {
		dump := "local_name x.example {\n  protocol lmtp {\n    " + k + " = a\n  }\n}\nlocal_name *.example {\n  " + k + " = b\n}\n"
		// doveconf -f prints the wildcard block's value for the imap runs with a name.
		login := func(_, _, name string) map[string]string {
			if name != "" {
				return map[string]string{k: "b"}
			}
			return nil
		}
		_, err := (&Loader{Runner: &lmtpConf{dump: dump, login: login}}).Load(context.Background())
		refused := err != nil && strings.Contains(err.Error(), "dovproxy does not support a nested filter block that sets "+k+" where ")
		if refused != (k != "quota_mail_size") {
			t.Errorf("%s: %v", k, err)
		}
	}
}

func TestNamesMeet(t *testing.T) {
	for _, c := range []struct {
		names []string
		meet  bool
	}{
		{nil, true},
		{[]string{"x.example", "X.Example"}, true},
		{[]string{"x.example", "y.example"}, false},
		{[]string{"*.example", "x.example"}, true},
		{[]string{"x.example", "*.example", "*.example"}, true},
		{[]string{"*.example", "x.y.example"}, false},
		{[]string{"*.example", "*.Example"}, true},
		{[]string{"*.example", "*.x.example"}, false},
		{[]string{"*.example", "x.example", "y.example"}, false},
	} {
		if got := namesMeet(c.names); got != c.meet {
			t.Errorf("%v: %v, want %v", c.names, got, c.meet)
		}
	}
}

func TestLMTPLists(t *testing.T) {
	f := &lmtpConf{dump: "mail_plugins = quota\nprotocol lmtp {\n  lmtp_client_workarounds {\n    whitespace-before-path = yes\n  }\n  mail_plugins {\n    sieve = yes\n  }\n}\n",
		extra: func(_, _ string) map[string]string { return map[string]string{"quota_mail_size": "10M"} }}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	x := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "").LMTP
	if !slices.Equal(x.Workarounds, []string{"whitespace-before-path"}) || !slices.Equal(slices.Sorted(slices.Values(x.MailPlugins)), []string{"quota", "sieve"}) || x.QuotaMailSize != 10<<20 {
		t.Errorf("%+v", x)
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]uint64{"0": 0, "10": 10, "10B": 10, "1k": 1024, "1 KiB": 1024, "2M": 2 << 20, "1gb": 1 << 30, "1T": 1 << 40,
		"unlimited": math.MaxUint64, "infinite": math.MaxUint64} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("%q: %d %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "x", "10Q", "1kx", "99999999999999999999", "20000000T"} {
		if _, err := ParseSize(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// lmtp_verbose_replies comes from a run of its own, which a load makes only when the dump
// sets the setting, and once for each local_name when a local_name block sets it.
func TestLMTPVerboseRepliesRun(t *testing.T) {
	named := "local_name a.example.com {\n  ssl_server {\n    cert_file = /a.crt\n  }\n}\n"
	for _, c := range []struct {
		name      string
		dump      string
		extra     func(local, name string) map[string]string
		runs      int
		base, a   bool
		raw, utf8 string
		err       string
	}{
		{name: "not set", dump: named},
		{name: "protocol block", dump: named + "protocol lmtp {\n  lmtp_verbose_replies = yes\n}\n",
			extra: func(_, _ string) map[string]string { return map[string]string{"lmtp_verbose_replies": "yes"} }, runs: 1, base: true, a: true},
		{name: "local_name block", dump: "protocol lmtp {\n  lmtp_verbose_replies = yes\n}\nlocal_name a.example.com {\n  lmtp_verbose_replies = no\n}\n",
			extra: func(_, name string) map[string]string {
				if name == "a.example.com" {
					return map[string]string{"lmtp_verbose_replies": "no"}
				}
				return map[string]string{"lmtp_verbose_replies": "yes"}
			}, runs: 2, base: true},
		{name: "variables", dump: named + "lmtp_verbose_replies = %{protocol}\nmail_utf8_extensions = %{protocol}\n",
			extra: func(_, _ string) map[string]string {
				return map[string]string{"lmtp_verbose_replies": "%{protocol}", "mail_utf8_extensions": "%{protocol}"}
			}, runs: 1, raw: "%{protocol}", utf8: "%{protocol}"},
		{name: "bad value", dump: "lmtp_verbose_replies = maybe\n",
			extra: func(_, _ string) map[string]string { return map[string]string{"lmtp_verbose_replies": "maybe"} },
			err:   "lmtp_verbose_replies: Invalid boolean value: maybe (use yes or no)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &lmtpConf{dump: c.dump, extra: c.extra}
			snap, err := (&Loader{Runner: f}).Load(context.Background())
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("load error %v, want %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if n := f.count(" lmtp_verbose_replies"); n != c.runs {
				t.Errorf("%d lmtp_verbose_replies runs, want %d: %q", n, c.runs, f.calls)
			}
			if c.runs > 0 && f.count("-P -f protocol=lmtp lmtp_verbose_replies") != 1 {
				t.Errorf("no run without a filter: %q", f.calls)
			}
			base := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "").LMTP
			if base.VerboseReplies != c.base || base.VerboseRaw != c.raw || base.MailUTF8Raw != c.utf8 {
				t.Errorf("base %+v", base)
			}
			if a := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "a.example.com").LMTP; a.VerboseReplies != c.a {
				t.Errorf("a.example.com %+v", a)
			}
		})
	}
}

// The lda and lmtp settings dovproxy doesn't use come from a run of their own, which a
// load makes only when the dump sets one of them, or quota_mail_size, with a variable,
// and once more for each local_name whose block sets one of them. quota_mail_size with
// a variable loads, and a connection expands it.
func TestLMTPUnusedSettingsRun(t *testing.T) {
	named := "local_name b.example.com {\n  ssl_server {\n    cert_file = /b.crt\n  }\n}\n"
	vars := func(m map[string]map[string]string) func(_, name string) map[string]string {
		return func(_, name string) map[string]string { return m[name] }
	}
	every, everyDump, everyVals := make([][2]string, 0, len(LMTPUnusedSettings)), named+"protocol lmtp {\n", map[string]string{}
	for _, n := range LMTPUnusedSettings {
		every = append(every, [2]string{n, "%{" + n + "}"})
		everyDump += "  " + n + " = %{" + n + "}\n"
		everyVals[n] = "%{" + n + "}"
	}
	everyDump += "}\n"
	for _, c := range []struct {
		name   string
		dump   string
		extra  func(local, name string) map[string]string
		runs   []string
		unused map[string][][2]string
		quota  string
		raw    string
		lists  []string
		roots  []QuotaRoot
	}{
		{name: "not set", dump: named},
		{name: "every setting", dump: everyDump, extra: vars(map[string]map[string]string{"": everyVals, "b.example.com": everyVals}),
			runs: []string{""}, unused: map[string][][2]string{"": every, "b.example.com": every}},
		{name: "no variable", dump: named + "protocol lmtp {\n  lmtp_proxy = yes\n}\n"},
		{name: "protocol block", dump: named + "protocol lmtp {\n  lmtp_rawlog_dir = /tmp/%{foo}\n}\n",
			extra: vars(map[string]map[string]string{"": {"lmtp_rawlog_dir": "/tmp/%{foo}"}, "b.example.com": {"lmtp_rawlog_dir": "/tmp/%{foo}"}}),
			runs:  []string{""}, unused: map[string][][2]string{"": {{"lmtp_rawlog_dir", "/tmp/%{foo}"}}, "b.example.com": {{"lmtp_rawlog_dir", "/tmp/%{foo}"}}}},
		{name: "quota_mail_size", dump: named + "quota_mail_size = %{literal('1M')}\n",
			extra: vars(map[string]map[string]string{"": {"quota_mail_size": "%{literal('1M')}"}, "b.example.com": {"quota_mail_size": "%{literal('1M')}"}}),
			runs:  []string{""}, quota: "%{literal('1M')}"},
		{name: "local_name block", dump: named + "local_name a.example.com {\n  lmtp_proxy = %{remote_ip}\n}\n",
			extra: vars(map[string]map[string]string{"a.example.com": {"lmtp_proxy": "%{remote_ip}"}}),
			runs:  []string{"", "a.example.com"}, unused: map[string][][2]string{"a.example.com": {{"lmtp_proxy", "%{remote_ip}"}}}},
		{name: "raw user's setting", dump: named + "mail_home = /home/%{user}\n",
			extra: vars(map[string]map[string]string{"": {"mail_home": "/home/%{user}"}}), runs: []string{""}, raw: "/home/%{user}"},
		{name: "raw user's setting in protocol lmtp", dump: named + "protocol lmtp {\n  mail_path = %{home}/m\n}\n",
			extra: vars(map[string]map[string]string{"": {"mail_path": "%{home}/m"}}), runs: []string{""}},
		{name: "raw user's setting elsewhere", dump: named + "local_name a.example.com {\n  mail_home = /home/%{user}\n}\n" +
			"namespace inbox {\n  mail_path = %{home}/m\n}\nprotocol imap {\n  mail_temp_dir = %{home}\n}\n"},
		{name: "raw user's list entry", dump: named + "mail_cache_fields {\n  hdr.%{foo} = yes\n}\n",
			extra: vars(map[string]map[string]string{"": {"mail_cache_fields": "flags hdr.%{foo}"}}), runs: []string{""},
			lists: []string{"flags", "hdr.%{foo}"}},
		{name: "quota block", dump: named + "quota \"User quota\" {\n  storage_size = %{foo}\n}\n",
			extra: vars(map[string]map[string]string{"": {"quota": "quota \"User quota\" {\n  storage_size = %{foo}\n}\nquota B {\n  driver = count\n}\n"}}),
			runs:  []string{""}, roots: []QuotaRoot{{"User quota", map[string]string{"quota_storage_size": "%{foo}"}}, {"B", map[string]string{"quota_driver": "count"}}}},
		{name: "wildcard local_name block", dump: named + "local_name *.example.com {\n  lmtp_proxy = %{remote_ip}\n}\n",
			extra:  vars(map[string]map[string]string{"b.example.com": {"lmtp_proxy": "%{remote_ip}"}, "*.example.com": {"lmtp_proxy": "%{remote_ip}"}}),
			runs:   []string{"", "b.example.com", "*.example.com"},
			unused: map[string][][2]string{"b.example.com": {{"lmtp_proxy", "%{remote_ip}"}}, "*.example.com": {{"lmtp_proxy", "%{remote_ip}"}}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &lmtpConf{dump: c.dump, extra: c.extra}
			snap, err := (&Loader{Runner: f}).Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var runs []string
			for _, call := range f.calls {
				if !strings.Contains(call, " base_dir lda_original_recipient_header ") {
					continue
				}
				_, name, _ := strings.Cut(call, "local_name=")
				name, _, _ = strings.Cut(name, " ")
				asked := append([]string{"base_dir"}, LMTPUnusedSettings...)
				filters := "-P -f protocol=lmtp "
				if name != "" {
					filters += "-f local_name=" + name + " "
				} else {
					asked = append(asked, LMTPRawUserSettings...)
				}
				if call != filters+strings.Join(asked, " ") {
					t.Errorf("run %q", call)
				}
				runs = append(runs, name)
			}
			if !slices.Equal(runs, c.runs) {
				t.Errorf("runs for %q, want %q", runs, c.runs)
			}
			for _, n := range append([]string{""}, snap.LocalNames...) {
				x := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, n).LMTP
				var unused [][2]string
				for _, k := range LMTPUnusedSettings {
					if v := x.Run[k]; strings.Contains(v, "%") {
						unused = append(unused, [2]string{k, v})
					}
				}
				if !slices.Equal(unused, c.unused[n]) {
					t.Errorf("%q: unused %q, want %q", n, unused, c.unused[n])
				}
				if want := map[bool]string{true: "/run/dovecot"}[len(c.runs) > 0]; x.BaseDir != want {
					t.Errorf("%q: base_dir %q, want %q", n, x.BaseDir, want)
				}
				if x.QuotaMailSizeRaw != c.quota {
					t.Errorf("%q: quota_mail_size %q, want %q", n, x.QuotaMailSizeRaw, c.quota)
				}
				if n != "" {
					continue
				}
				if x.Run["mail_home"] != c.raw || !slices.Equal(x.RunLists["mail_cache_fields"], c.lists) || fmt.Sprint(x.QuotaRoots) != fmt.Sprint(c.roots) {
					t.Errorf("mail_home %q, mail_cache_fields %q, quota roots %v", x.Run["mail_home"], x.RunLists["mail_cache_fields"], x.QuotaRoots)
				}
			}
		})
	}
}

// An entry of login_trusted_networks that is no network gets Dovecot's error, which the
// session logs at each check.
func TestLMTPTrustedNetworksError(t *testing.T) {
	f := &lmtpConf{dump: "protocol lmtp {\n  login_trusted_networks = 192.0.2.0/24 foo 198.51.100.0/24\n}\n"}
	snap, err := (&Loader{Runner: f}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if x := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "").LMTP; x.TrustedNetworksError != "login_trusted_networks: Invalid network 'foo'" {
		t.Errorf("error %q", x.TrustedNetworksError)
	}
	if x := snap.Settings("imap", netip.Addr{}, netip.Addr{}, ""); x.LMTP != nil {
		t.Errorf("imap has lmtp settings")
	}
}

// With submission and lmtp as the only protocols, lmtp runs its own local_name
// contexts, since submission's named contexts come later: a local_name block applies to
// lmtp as it does when imap comes first.
func TestLMTPNamedContextsAfterSubmission(t *testing.T) {
	extra := func(_, name string) map[string]string {
		if name == "a.example.com" {
			return map[string]string{"recipient_delimiter": "-"}
		}
		return nil
	}
	for _, protocols := range []string{"imap lmtp", "submission lmtp"} {
		f := &lmtpConf{protocols: protocols, extra: extra,
			dump: "local_name a.example.com {\n  recipient_delimiter = -\n  ssl_server {\n    cert_file = /a.crt\n  }\n}\n"}
		snap, err := (&Loader{Runner: f}).Load(context.Background())
		if err != nil {
			t.Fatalf("protocols = %s: %v", protocols, err)
		}
		st := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "a.example.com")
		if st == nil || st.CertFile != "/a.crt" || st.LMTP == nil || st.LMTP.RecipientDelimiter != "-" {
			t.Errorf("protocols = %s: named lmtp %+v", protocols, st)
		}
		if st := snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, ""); st == nil || st.CertFile != "/base.crt" || st.LMTP == nil || st.LMTP.RecipientDelimiter != "+" {
			t.Errorf("protocols = %s: lmtp %+v", protocols, st)
		}
	}
}
