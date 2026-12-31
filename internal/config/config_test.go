package config

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const full = `
dovecot:
  config: /etc/dovecot/dovecot.conf
  doveconf: /usr/bin/doveconf
  auth:
    client_socket: /run/dovecot-auth/auth-client
    userdb_socket: /run/dovecot-auth/auth-userdb
    timeout: 20s
backend:
  static:
    - id: mail1
      address: 192.0.2.11
    - id: mail2
      address: 192.0.2.12
  master:
    user: dovproxy
    password_file: /etc/dovproxy/master-password
  probe:
    interval: 3s
  timeout:
    connect: 4s
    login: 12s
  keepalive:
    idle: 31s
    interval: 11s
    count: 4
    user_timeout: 61s
  reuse:
    idle: 3s
    max_idle: 6
routing:
  file: /etc/dovproxy/routes.yaml
drain:
  delay: 6s
  grace: 40s
admin:
  listen: ":9090"
`

func TestParseFull(t *testing.T) {
	c, err := Parse([]byte(full))
	if err != nil {
		t.Fatal(err)
	}
	if c.Dovecot.Doveconf != "/usr/bin/doveconf" || c.Dovecot.Auth.Timeout != 20*time.Second {
		t.Errorf("dovecot: %+v", c.Dovecot)
	}
	if len(c.Backend.Static) != 2 || c.Backend.Static[1].ID != "mail2" || c.Backend.Static[1].Address != "192.0.2.12" {
		t.Errorf("static: %+v", c.Backend.Static)
	}
	if c.Backend.Master.User != "dovproxy" || c.Backend.Probe.Interval != 3*time.Second {
		t.Errorf("backend: %+v", c.Backend)
	}
	if c.Backend.Timeout.Connect != 4*time.Second || c.Backend.Timeout.Login != 12*time.Second {
		t.Errorf("timeout: %+v", c.Backend.Timeout)
	}
	k := c.Backend.Keepalive
	if k.Idle != 31*time.Second || k.Interval != 11*time.Second || k.Count != 4 || k.UserTimeout != 61*time.Second {
		t.Errorf("keepalive: %+v", k)
	}
	if r := c.Backend.Reuse; r.Idle != 3*time.Second || r.MaxIdle != 6 {
		t.Errorf("reuse: %+v", r)
	}
	if c.Routing.File != "/etc/dovproxy/routes.yaml" || c.Drain.Delay != 6*time.Second || c.Drain.Grace != 40*time.Second || c.Admin.Listen != ":9090" {
		t.Errorf("rest: %+v", c)
	}
}

const minimal = `
backend:
  static:
    - id: mail1
      address: 192.0.2.11
  master:
    user: dovproxy
    password_file: /etc/dovproxy/master-password
routing:
  file: /etc/dovproxy/routes.yaml
`

func TestDefaults(t *testing.T) {
	c, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	d := Defaults()
	if c.Dovecot != d.Dovecot || c.Backend.Timeout != d.Backend.Timeout || c.Backend.Keepalive != d.Backend.Keepalive || c.Drain != d.Drain || c.Admin != d.Admin {
		t.Errorf("defaults not applied: %+v", c)
	}
	if c.Backend.Reuse != (BackendReuse{Idle: 2 * time.Second, MaxIdle: 4}) {
		t.Errorf("backend.reuse defaults: %+v", c.Backend.Reuse)
	}
}

// backend.reuse.idle of 0 turns reuse off; a negative idle and a max_idle below 1
// fail the load.
func TestBackendReuse(t *testing.T) {
	with := func(keys string) (*Config, error) {
		return Parse([]byte(strings.Replace(minimal, "routing:", "  reuse:\n"+keys+"routing:", 1)))
	}
	if c, err := with("    idle: 0s\n"); err != nil || c.Backend.Reuse.Idle != 0 || c.Backend.Reuse.MaxIdle != 4 {
		t.Errorf("idle 0: %+v %v", c, err)
	}
	for keys, want := range map[string]string{"    idle: -1s\n": "backend.reuse.idle must not be negative", "    max_idle: 0\n": "backend.reuse.max_idle must be at least 1"} {
		if _, err := with(keys); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", keys, err)
		}
	}
}

func TestRejects(t *testing.T) {
	cases := map[string]string{
		"unknown top key":      minimal + "nosuch: 1\n",
		"unknown nested key":   strings.Replace(minimal, "routing:\n", "routing:\n  dns: x\n", 1),
		"flat prefixed key":    minimal + "backend_timeout_connect: 5s\n",
		"no backends":          strings.Replace(minimal, "    - id: mail1\n      address: 192.0.2.11\n", "    []\n", 1),
		"duplicate id":         strings.Replace(minimal, "      address: 192.0.2.11\n", "      address: 192.0.2.11\n    - id: mail1\n      address: 192.0.2.12\n", 1),
		"address with port":    strings.Replace(minimal, "192.0.2.11", "192.0.2.11:143", 1),
		"bracketed IPv6":       strings.Replace(minimal, "192.0.2.11", "'[2001:db8::1]'", 1),
		"no master user":       strings.Replace(minimal, "    user: dovproxy\n", "", 1),
		"no routing file":      strings.Replace(minimal, "routing:\n  file: /etc/dovproxy/routes.yaml\n", "", 1),
		"bad duration":         minimal + "drain:\n  delay: soon\n",
		"zero timeout":         strings.Replace(minimal, "routing:", "  timeout:\n    login: 0s\nrouting:", 1),
		"keepalive count zero": strings.Replace(minimal, "routing:", "  keepalive:\n    count: 0\nrouting:", 1),
		"two documents":        minimal + "---\nadmin:\n  listen: ':1'\n",
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReadSecret(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "s")
	if err := os.WriteFile(p, []byte(" lab secret \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := ReadSecret(p)
	if err != nil || s != " lab secret " {
		t.Fatalf("got %q %v", s, err)
	}
	if err := os.WriteFile(p, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecret(p); err == nil {
		t.Fatal("empty secret accepted")
	}
}

func TestIPv6BackendAddress(t *testing.T) {
	c, err := Parse([]byte(strings.Replace(minimal, "192.0.2.11", "'2001:db8::1'", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if a := c.Backend.Static[0].Address; net.JoinHostPort(a, "143") != "[2001:db8::1]:143" {
		t.Errorf("dial address for %q", a)
	}
}

// Keepalive values the kernel refuses fail the load.
func TestKeepaliveKernelLimits(t *testing.T) {
	for _, c := range []struct{ yaml, key string }{
		{"    idle: 10h\n", "backend.keepalive.idle"},
		{"    interval: 32768s\n", "backend.keepalive.interval"},
		{"    count: 128\n", "backend.keepalive.count"},
		{"    user_timeout: 600h\n", "backend.keepalive.user_timeout"},
	} {
		_, err := loadKeepalive(t, c.yaml)
		if err == nil || !strings.Contains(err.Error(), c.key) {
			t.Errorf("%q: %v", c.yaml, err)
		}
	}
	if _, err := loadKeepalive(t, "    idle: 32767s\n    count: 127\n"); err != nil {
		t.Errorf("the largest values: %v", err)
	}
}

func loadKeepalive(t *testing.T, keys string) (*Config, error) {
	return Parse([]byte(strings.Replace(minimal, "routing:", "  keepalive:\n"+keys+"routing:", 1)))
}
