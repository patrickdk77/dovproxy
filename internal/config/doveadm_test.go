package config

import (
	"strings"
	"testing"
)

func TestDoveadmProxyKey(t *testing.T) {
	c, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.Doveadm.Proxy {
		t.Error("doveadm.proxy defaults to true")
	}
	c, err = Parse([]byte(minimal + "doveadm:\n  proxy: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Doveadm.Proxy {
		t.Error("doveadm.proxy: true not read")
	}
	if _, err := Parse([]byte(minimal + "doveadm:\n  proxy: true\n  port: 24245\n")); err == nil || !strings.Contains(err.Error(), "port") {
		t.Errorf("unknown key under doveadm: %v", err)
	}
}

func TestExtraMailCommands(t *testing.T) {
	c, err := Parse([]byte(minimal + "doveadm:\n  extra_mail_commands: [quota get, quota recalc, fts-flatcurve stats]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Doveadm.ExtraMailCommands) != 3 || c.Doveadm.ExtraMailCommands[2] != "fts-flatcurve stats" {
		t.Fatalf("%+v", c.Doveadm)
	}
	for _, bad := range []string{"Quota get", "quota  get", " quota", "quota\tget", ""} {
		if _, err := Parse([]byte(minimal + "doveadm:\n  extra_mail_commands: [\"" + bad + "\"]\n")); err == nil || !strings.Contains(err.Error(), "extra_mail_commands[0]") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
