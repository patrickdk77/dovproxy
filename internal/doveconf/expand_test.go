package doveconf

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// funcConf answers each doveconf run with fn, keyed like optsConf.
type funcConf struct {
	fn func(k string) (string, bool)
}

func (f *funcConf) Run(ctx context.Context, args ...string) ([]byte, error) {
	return f.RunOpts(ctx, RunOpts{}, args...)
}

func (f *funcConf) RunOpts(_ context.Context, o RunOpts, args ...string) ([]byte, error) {
	k := strings.Join(args, " ")
	if o.Raw {
		k = "[raw] " + k
	}
	if v, ok := f.fn(k); ok {
		return []byte(v), nil
	}
	return (&optsConf{}).RunOpts(context.Background(), RunOpts{Raw: o.Raw}, args...)
}

// Listen and a listener's port, ssl and haproxy are expanded as the
// master's settings_get does.
func TestMasterSettingsExpanded(t *testing.T) {
	vals := map[string]string{"%{DPX_LADDR}": "127.0.0.2", "%{DPX_PORT}": "1110", "%{DPX_HP}": "yes"}
	expand := func(_, v string) (string, error) {
		for k, x := range vals {
			v = strings.ReplaceAll(v, k, x)
		}
		return v, nil
	}
	f := &funcConf{fn: func(k string) (string, bool) {
		switch {
		case k == "-P -n" || k == "[raw] -P -n":
			return "listen = %{DPX_LADDR}\nprotocols = pop3\n", true
		case strings.Contains(k, "-P -f protocol=master listen protocols"):
			return "listen = %{DPX_LADDR}\nprotocols = pop3\n" +
				"service imap-login {\n}\nservice pop3-login {\n  inet_listener pop3 {\n    port = %{DPX_PORT}\n    haproxy = %{DPX_HP}\n  }\n}\nservice managesieve-login {\n}\n", true
		}
		return "", false
	}}
	snap, err := (&Loader{Runner: f, Parallel: 1, Expand: expand}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(snap.Protocols, []string{"pop3"}) || !slices.Equal(snap.Listen, []string{"127.0.0.2"}) || len(snap.Listeners) != 1 ||
		snap.Listeners[0].Port != 1110 || !snap.Listeners[0].HAProxy || !slices.Equal(snap.Listeners[0].Listen, []string{"127.0.0.2"}) {
		t.Errorf("protocols %q listen %q listeners %+v", snap.Protocols, snap.Listen, snap.Listeners)
	}
}

// A value that reads two ways is settled from dovproxy's environment or the
// file, and a "protocol !p" block is tried with each other protocol.
func TestHValueSettledFromSource(t *testing.T) {
	dir := t.TempDir()
	gfile := filepath.Join(dir, "g.txt")
	if err := os.WriteFile(gfile, []byte(" pad "), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &funcConf{fn: func(k string) (string, bool) {
		switch k {
		case "[raw] -h -P -f protocol=imap managesieve_implementation_string":
			return "$ENV:IMPL\n", true
		case "-h -P -f protocol=imap managesieve_implementation_string":
			return "\"Lab \"\n", true
		case "[raw] -h -P -f protocol=imap login_greeting":
			return "<" + gfile + "\n", true
		case "-h -P -f protocol=imap login_greeting":
			return "\" pad \"\n", true
		case "[raw] -h -P -f protocol=imap -f protocol=pop3 login_trusted_networks":
			return "198.51.100.0/24\n", true
		case "[raw] -h -P -f protocol=imap -f protocol=sieve login_trusted_networks":
			return "$ENV:NETS\n", true
		case "-h -P -f protocol=imap -f protocol=sieve login_trusted_networks":
			return "203.0.113.0/24\n", true
		}
		return "", false
	}}
	l := &Loader{Runner: f}
	t.Setenv("IMPL", "Lab ")
	t.Setenv("NETS", "203.0.113.0/24")
	o := RunOpts{}
	filters := []string{"-f", "protocol=imap"}
	for _, c := range []struct {
		kv   KV
		path []PathElem
		want string
	}{
		{KV{Key: "managesieve_implementation_string", Value: "$ENV:IMPL", Raw: "$ENV:IMPL"}, nil, "Lab "},
		{KV{Key: "login_greeting", Value: "<" + gfile, Raw: "<" + gfile}, nil, " pad "},
		{KV{Key: "login_trusted_networks", Value: "$ENV:NETS", Raw: "$ENV:NETS"}, []PathElem{{"protocol", "!imap"}}, "203.0.113.0/24"},
	} {
		v, _, err := l.hValue(context.Background(), o, filters, c.path, &c.kv, nil)
		if err != nil || v != c.want {
			t.Errorf("%s: %q %v, want %q", c.kv.Key, v, err, c.want)
		}
	}
	t.Setenv("IMPL", "other")
	kv := KV{Key: "managesieve_implementation_string", Value: "$ENV:IMPL", Raw: "$ENV:IMPL"}
	if _, _, err := l.hValue(context.Background(), o, filters, nil, &kv, nil); err == nil || !strings.Contains(err.Error(), "reads two ways") {
		t.Errorf("a value neither reading matches: %v", err)
	}
}

// Haproxy_timeout with a variable is left for the expansion at load.
func TestHAProxyTimeoutRaw(t *testing.T) {
	var sb strings.Builder
	for _, n := range settingNames {
		v := map[string]string{"ssl": "no", "ssl_server_request_client_cert": "no", "ssl_server_require_crl": "no",
			"auth_ssl_require_client_cert": "no", "auth_ssl_username_from_cert": "no", "auth_allow_cleartext": "yes",
			"imap_literal_minus": "no", "imap_id_retain": "no", "imap4rev2_enable": "no", "haproxy_timeout": "%{env:HT}"}[n]
		sb.WriteString(n + " = " + v + "\n")
	}
	st, err := parseSettings(mustParse(t, sb.String()))
	if err != nil || st.HAProxyTimeoutRaw != "%{env:HT}" || st.HAProxyTimeout != 0 {
		t.Errorf("%+v %v", st, err)
	}
}

// Each protocol has its own settings, even where one doveconf run stands for several,
// because %{protocol} and the per-protocol login settings differ.
func TestSettingsPerProtocol(t *testing.T) {
	fx, err := ReadFixture(mustReadFile(t, "testdata/sample.txt"))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := (&Loader{Runner: fx}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[*Settings]string{}
	for _, p := range snap.Protocols {
		for _, st := range snap.SettingsOf(p) {
			if q, ok := seen[st]; ok {
				t.Fatalf("%s and %s share settings", q, p)
			}
			seen[st] = p
		}
	}
	st := snap.Settings("pop3", ip("192.0.2.130"), ip("203.0.113.2"), "imap.example.com")
	if st == snap.Settings("pop3", ip("192.0.2.130"), ip("203.0.113.2"), "") {
		t.Error("imap.example.com has no settings of its own")
	}
	if seen[st] != "pop3" {
		t.Errorf("a pop3 context with a name has %q's settings", seen[st])
	}
}

func mustReadFile(t *testing.T, p string) []byte {
	b, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
