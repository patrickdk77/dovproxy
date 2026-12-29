package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dovproxy/internal/admin"
	"dovproxy/internal/bans"
	"dovproxy/internal/config"
)

func newBansCtl(t *testing.T, on bool) func(args ...string) (int, string, string) {
	t.Helper()
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("ctl-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := bans.NewLocal()
	e := &bans.Engine{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Table: l, Good: l, Counts: bans.NewMemory()}
	if on {
		b := config.Defaults().Bans
		e.SetConfig(&b)
	}
	t.Cleanup(e.Stop)
	a := &admin.Server{TokenFile: func() string { return tok }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Bans: e}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	return func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := runCtl(append([]string{"-server", srv.URL, "-token-file", tok}, args...), strings.NewReader(""), &out, &errb)
		return code, out.String(), errb.String()
	}
}

// ban add, list and remove go through the admin API, for an address, a network and a
// user.
func TestCtlBanCommands(t *testing.T) {
	run := newBansCtl(t, true)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"ban", "add", "ip", "192.0.2.7", "1h"}, "banned ip 192.0.2.7/32 until "},
		{[]string{"ban", "add", "ip", "2001:db8::5", "30d"}, "banned ip 2001:db8::/64 until "},
		{[]string{"ban", "add", "ip", "198.51.100.0/24", "10m"}, "banned ip 198.51.100.0/24 until "},
		{[]string{"ban", "add", "user", "Alice@Example.com", "1d"}, "banned user alice@example.com until "},
	} {
		code, out, errOut := run(c.args...)
		if code != 0 || !strings.Contains(out, c.want) {
			t.Errorf("%v: %d %q %s", c.args, code, out, errOut)
		}
	}
	code, out, _ := run("ban", "list")
	flat := strings.Join(strings.Fields(out), " ")
	for _, w := range []string{"KIND TARGET START UNTIL COUNTS SOURCE", "ip 192.0.2.7/32", "ip 2001:db8::/64", "ip 198.51.100.0/24", "user alice@example.com"} {
		if code != 0 || !strings.Contains(flat, w) {
			t.Errorf("list lacks %q:\n%s", w, out)
		}
	}
	if !strings.Contains(flat, "- admin") {
		t.Errorf("list shows no counts or source:\n%s", out)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"ban", "remove", "ip", "198.51.100.0/24"}, "removed 1 bans of ip 198.51.100.0/24"},
		{[]string{"ban", "remove", "ip", "2001:db8::/64"}, "removed 1 bans of ip 2001:db8::/64"},
		{[]string{"ban", "remove", "user", "alice@example.com"}, "removed 1 bans of user alice@example.com"},
	} {
		if code, got, errOut := run(c.args...); code != 0 || !strings.Contains(got, c.want) {
			t.Errorf("%v: %d %q %s", c.args, code, got, errOut)
		}
	}
	_, out, _ = run("-json", "ban", "list")
	var l []admin.BanInfo
	if err := json.Unmarshal([]byte(out), &l); err != nil || len(l) != 1 || l[0].Target != "192.0.2.7/32" {
		t.Errorf("list after the removals: %+v %v\n%s", l, err, out)
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"ban", "remove", "ip", "203.0.113.1"}, 1, "no ban on ip 203.0.113.1/32 (404"},
		{[]string{"ban", "add", "ip", "not-an-ip", "1h"}, 1, "400"},
		{[]string{"ban", "add", "user", "bob@example.com", "never"}, 1, "400"},
		{[]string{"ban", "add", "host", "x", "1h"}, 2, ""},
		{[]string{"ban", "add", "ip", "192.0.2.1"}, 2, ""},
		{[]string{"ban"}, 2, ""},
	} {
		code, _, errOut := run(c.args...)
		if code != c.code || !strings.Contains(errOut, c.want) {
			t.Errorf("%v: %d %s", c.args, code, errOut)
		}
	}
}

// With bans off the commands say so.
func TestCtlBansOff(t *testing.T) {
	run := newBansCtl(t, false)
	if code, _, errOut := run("ban", "list"); code != 1 || !strings.Contains(errOut, "bans are off") || !strings.Contains(errOut, "404") {
		t.Errorf("list: %d %s", code, errOut)
	}
}
