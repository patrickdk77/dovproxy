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

// callLog records the runs a load makes.
type callLog struct {
	inner Runner
	mu    sync.Mutex
	calls []string
}

func (c *callLog) Run(ctx context.Context, args ...string) ([]byte, error) {
	c.mu.Lock()
	c.calls = append(c.calls, strings.Join(args, " "))
	c.mu.Unlock()
	return c.inner.Run(ctx, args...)
}

func doveadmFixture(t *testing.T) *FixtureRunner {
	t.Helper()
	fx, err := ReadFixture(readFile(t, "testdata/doveadm.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return fx
}

func TestLoadDoveadmFixture(t *testing.T) {
	snap, err := (&Loader{Runner: doveadmFixture(t), Doveadm: true}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	d := snap.Doveadm
	if d == nil {
		t.Fatal("no doveadm part")
	}
	var got []string
	for _, l := range d.Listeners {
		got = append(got, fmt.Sprintf("%s:%d http=%v haproxy=%v listen=%v", l.Name, l.Port, l.HTTP, l.HAProxy, l.Listen))
	}
	want := []string{
		"doveadm:24245 http=false haproxy=false listen=[*]",
		"http:8080 http=true haproxy=false listen=[*]",
		"doveadm-http:8081 http=true haproxy=false listen=[192.0.2.10]",
		"api:8082 http=true haproxy=false listen=[*]",
		"proxied:24246 http=false haproxy=true listen=[*]",
	}
	if !slices.Equal(got, want) {
		t.Errorf("listeners\n got %q\nwant %q", got, want)
	}
	a := netip.MustParseAddr
	for _, c := range []struct {
		local, remote netip.Addr
		want          DoveadmSecrets
	}{
		{a("192.0.2.5"), a("198.51.100.7"), DoveadmSecrets{"local-secret", "remote-key", []string{"mailbox list", "who"}}},
		{a("192.0.2.5"), a("203.0.113.9"), DoveadmSecrets{"local-secret", "global-key", []string{"mailbox list", "who"}}},
		{a("203.0.113.1"), a("198.51.100.7"), DoveadmSecrets{"global-secret", "remote-key", nil}},
		{a("203.0.113.1"), a("203.0.113.9"), DoveadmSecrets{"global-secret", "global-key", nil}},
		{netip.Addr{}, netip.Addr{}, DoveadmSecrets{"global-secret", "global-key", nil}},
	} {
		if got := d.Secrets(c.local, c.remote); got.Password != c.want.Password || got.APIKey != c.want.APIKey || !slices.Equal(got.Allowed, c.want.Allowed) {
			t.Errorf("secrets for local %v remote %v: %+v, want %+v", c.local, c.remote, got, c.want)
		}
	}
	if d.HAProxyTrustedNetworks != "203.0.113.0/24" || d.HAProxyTimeout != "3 secs" {
		t.Errorf("haproxy settings %q %q", d.HAProxyTrustedNetworks, d.HAProxyTimeout)
	}
	if snap.Runs != 14 {
		t.Errorf("runs %d, want 14", snap.Runs)
	}
}

// With the doveadm proxy off the load asks doveconf nothing for it.
func TestLoadDoveadmOff(t *testing.T) {
	cl := &callLog{inner: doveadmFixture(t)}
	snap, err := (&Loader{Runner: cl}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.Doveadm != nil {
		t.Error("doveadm part loaded with the proxy off")
	}
	for _, c := range cl.calls {
		if strings.Contains(c, "doveadm") {
			t.Errorf("run %q with the proxy off", c)
		}
	}
}

// doveadmConf answers the doveadm queries and leaves the rest to scriptConf.
type doveadmConf struct {
	*scriptConf
}

func (f doveadmConf) Run(ctx context.Context, args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	if strings.HasPrefix(line, "-P -f protocol=doveadm") {
		if strings.HasSuffix(line, "haproxy_trusted_networks haproxy_timeout") {
			return []byte("haproxy_trusted_networks = \nhaproxy_timeout = 3 secs\n"), nil
		}
		if strings.HasSuffix(line, " doveadm_allowed_commands") {
			return []byte("doveadm_allowed_commands = \n"), nil
		}
		return []byte("doveadm_password = p\ndoveadm_api_key = \n"), nil
	}
	return f.scriptConf.Run(ctx, args...)
}

// A doveadm listener with ssl fails a load for the doveadm proxy, and loads when only
// dovproxy's own doveadm client and the jobs read the settings. A secret set in a
// doveadm_server block fails the load.
func TestLoadDoveadmRefuses(t *testing.T) {
	none := func(_, _, _, _ string) map[string]string { return nil }
	for _, c := range []struct{ dump, want string }{
		{"service doveadm {\n  inet_listener doveadms {\n    port = 24246\n    ssl = yes\n  }\n}\n",
			"inet_listener doveadms has ssl = yes, which the doveadm proxy does not support"},
		{"doveadm_server {\n  doveadm_password = x\n}\n", "doveadm_password is set in a doveadm_server block"},
		{"doveadm_server {\n  doveadm_api_key = x\n}\n", "doveadm_api_key is set in a doveadm_server block"},
	} {
		f := doveadmConf{&scriptConf{protos: "imap", dump: c.dump, settings: none}}
		_, err := (&Loader{Runner: f, Doveadm: true}).Load(context.Background())
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: err %v, want %q", c.dump, err, c.want)
		}
		if strings.Contains(c.dump, "ssl = yes") {
			snap, err := (&Loader{Runner: f, Doveadm: true, DoveadmClientOnly: true}).Load(context.Background())
			if err != nil || snap.Doveadm == nil || len(snap.Doveadm.Listeners) != 1 || !snap.Doveadm.Listeners[0].SSL {
				t.Errorf("%q for the doveadm client alone: %v", c.dump, err)
			}
		}
		if _, err := (&Loader{Runner: f}).Load(context.Background()); err != nil {
			t.Errorf("%q with the proxy off: %v", c.dump, err)
		}
	}
	f := doveadmConf{&scriptConf{protos: "imap", dump: "ssl = no\nservice doveadm {\n  inet_listener doveadms {\n    port = 24246\n    ssl = yes\n  }\n}\n", settings: none,
		master: "ssl = no\n"}}
	if _, err := (&Loader{Runner: f, Doveadm: true}).Load(context.Background()); err != nil {
		t.Errorf("an ssl listener the master skips for ssl = no: %v", err)
	}
}

// doveadm_allowed_commands written as a block counts, at the top level and in a remote
// block, merged with the levels above it as Dovecot merges a boollist.
func TestDoveadmAllowedCommandsBlock(t *testing.T) {
	none := func(_, _, _, _ string) map[string]string { return nil }
	const listener = "service doveadm {\n  inet_listener doveadm {\n    port = 24245\n  }\n}\n"
	a := netip.MustParseAddr
	for _, c := range []struct {
		name, dump string
		remote     netip.Addr
		want       []string
	}{
		{"top-level block", "doveadm_allowed_commands {\n  kick = yes\n  who = yes\n}\n" + listener, netip.Addr{}, []string{"kick", "who"}},
		{"remote block, outside it", "doveadm_allowed_commands = who\nremote 198.51.100.0/24 {\n  doveadm_allowed_commands {\n    kick = yes\n  }\n}\n" + listener,
			a("203.0.113.9"), []string{"who"}},
		{"remote block, inside it", "doveadm_allowed_commands = who\nremote 198.51.100.0/24 {\n  doveadm_allowed_commands {\n    kick = yes\n  }\n}\n" + listener,
			a("198.51.100.7"), []string{"kick", "who"}},
		{"remote block with a no", "doveadm_allowed_commands {\n  kick = yes\n  who = yes\n}\nremote 198.51.100.0/24 {\n  doveadm_allowed_commands {\n    kick = no\n  }\n}\n" + listener,
			a("198.51.100.7"), []string{"who"}},
	} {
		f := doveadmConf{&scriptConf{protos: "imap", dump: c.dump, settings: none}}
		snap, err := (&Loader{Runner: f, Doveadm: true}).Load(context.Background())
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		got := slices.Sorted(slices.Values(snap.Doveadm.Secrets(netip.Addr{}, c.remote).Allowed))
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: allowed %q, want %q", c.name, got, c.want)
		}
	}
}
