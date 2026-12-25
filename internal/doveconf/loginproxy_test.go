package doveconf

import (
	"context"
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// login_proxy_max_reconnects comes from the -n dump, 3 when unset.
func TestLoginProxyMaxReconnects(t *testing.T) {
	for _, c := range []struct {
		dump       string
		imap, pop3 uint64
		err        string
	}{
		{"", 3, 3, ""},
		{"login_proxy_max_reconnects = 1\n", 1, 1, ""},
		{"login_proxy_max_reconnects = 0\n", 0, 0, ""},
		{"login_proxy_max_reconnects = unlimited\n", math.MaxUint32, math.MaxUint32, ""},
		{"login_proxy_max_reconnects = %{user}\n", 0, 0, "holds a variable"},
		{"service imap-login {\n  login_proxy_max_reconnects = 2\n}\n", 0, 0, "is set in a service block"},
	} {
		fx, err := ReadFixture(readFile(t, "testdata/sample.txt"))
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"doveconf -P -n", "doveconf [raw] -P -n"} {
			fx.Out[k] = append(fx.Out[k], []byte(c.dump)...)
		}
		snap, err := (&Loader{Runner: fx}).Load(context.Background())
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%q: err %v, want %q", c.dump, err, c.err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%q: %v", c.dump, err)
		}
		a := netip.MustParseAddr("192.0.2.1")
		if got := snap.Settings("imap", a, a, "").LoginProxyMaxReconnects; got != c.imap {
			t.Errorf("%q: imap %d, want %d", c.dump, got, c.imap)
		}
		if got := snap.Settings("pop3", a, a, "").LoginProxyMaxReconnects; got != c.pop3 {
			t.Errorf("%q: pop3 %d, want %d", c.dump, got, c.pop3)
		}
	}
}

// login_proxy_timeout comes from the -n dump as a time in milliseconds, 30 seconds when
// unset.
func TestLoginProxyTimeout(t *testing.T) {
	for _, c := range []struct {
		dump string
		want time.Duration
		err  string
	}{
		{"", 30 * time.Second, ""},
		{"login_proxy_timeout = 5s\n", 5 * time.Second, ""},
		{"login_proxy_timeout = 1500ms\n", 1500 * time.Millisecond, ""},
		{"login_proxy_timeout = 0\n", 0, ""},
		{"login_proxy_timeout = 2 mins\n", 2 * time.Minute, ""},
		{"login_proxy_timeout = 500 msec\n", 500 * time.Millisecond, ""},
		{"login_proxy_timeout = 500 millis\n", 500 * time.Millisecond, ""},
		{"login_proxy_timeout = 1500 mse\n", 1500 * time.Millisecond, ""},
		{"login_proxy_timeout = unlimited\n", time.Duration(^uint32(0)) * time.Millisecond, ""},
		{"login_proxy_timeout = 1500 msx\n", 0, "Invalid time interval"},
		{"login_proxy_timeout = 5\n", 0, "missing units"},
		{"login_proxy_timeout = %{user}\n", 0, "holds a variable"},
		{"service pop3-login {\n  login_proxy_timeout = 2s\n}\n", 0, "is set in a service block"},
	} {
		fx, err := ReadFixture(readFile(t, "testdata/sample.txt"))
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"doveconf -P -n", "doveconf [raw] -P -n"} {
			fx.Out[k] = append(fx.Out[k], []byte(c.dump)...)
		}
		snap, err := (&Loader{Runner: fx}).Load(context.Background())
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%q: err %v, want %q", c.dump, err, c.err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%q: %v", c.dump, err)
		}
		a := netip.MustParseAddr("192.0.2.1")
		for _, p := range []string{"imap", "pop3"} {
			if got := snap.Settings(p, a, a, "").LoginProxyTimeout; got != c.want {
				t.Errorf("%q: %s %v, want %v", c.dump, p, got, c.want)
			}
		}
	}
}
