package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"dovproxy/internal/config"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/frontend"
)

// dovproxy config refuses what the server's load refuses: a doveadm secret that does
// not expand, and a job whose command is not a mail command.
func TestCheckLoadMatchesTheServer(t *testing.T) {
	load := func(t *testing.T, secret string) *doveconf.Snapshot {
		data, err := os.ReadFile("internal/doveconf/testdata/doveadm.txt")
		if err != nil {
			t.Fatal(err)
		}
		fx, err := doveconf.ReadFixture(data)
		if err != nil {
			t.Fatal(err)
		}
		if secret != "" {
			k := "doveconf -P -f protocol=doveadm doveadm_password doveadm_api_key"
			fx.Out[k] = []byte(strings.Replace(string(fx.Out[k]), "global-secret", secret, 1))
		}
		snap, err := (&doveconf.Loader{Runner: fx, Expand: frontend.MasterExpand, Doveadm: true}).Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	base := "backend:\n  static:\n    - id: mail1\n      address: 192.0.2.11\n  master:\n    user: dovproxy\n    password_file: /etc/dovproxy/master-password\n"
	cluster := "cluster:\n  id: p1\n  raft:\n    peers:\n      - id: p1\n        address: 192.0.2.21:7000\n"
	parse := func(y string) *config.Config {
		c, err := config.Parse([]byte(y))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ok := parse(base + "doveadm:\n  proxy: true\n" + cluster + "jobs:\n  purge:\n    schedule: \"0 3 * * *\"\n    command: [purge]\n    users: \"*\"\n")
	if err := checkLoad(ok, load(t, ""), nil); err != nil {
		t.Fatalf("a good config: %v", err)
	}
	if err := checkLoad(ok, load(t, "%{env:HOME}"), nil); err == nil || !strings.Contains(err.Error(), "doveadm_password") {
		t.Errorf("a secret that does not expand: %v", err)
	}
	bad := parse(base + "doveadm:\n  proxy: true\n" + cluster + "jobs:\n  reload:\n    schedule: \"0 3 * * *\"\n    command: [reload]\n    users: \"*\"\n")
	if err := checkLoad(bad, load(t, ""), nil); err == nil || !strings.Contains(err.Error(), "not a mail command") {
		t.Errorf("a job that is not a mail command: %v", err)
	}
	extra := parse(base + cluster + "doveadm:\n  proxy: true\n  extra_mail_commands: [quota recalc]\njobs:\n  quota:\n    schedule: \"0 3 * * *\"\n    command: [quota, recalc]\n    users: \"*\"\n")
	if err := checkLoad(extra, load(t, ""), nil); err != nil {
		t.Errorf("a job with an extra mail command: %v", err)
	}
}
