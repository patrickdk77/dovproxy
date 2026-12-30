package config

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const valkeyBlock = "valkey:\n  addresses: [\"192.0.2.31:6379\"]\n"

// Without a valkey block there is no Valkey; the block parses key for key, with or
// without a cluster block and with any store.
func TestValkeyBlock(t *testing.T) {
	c, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.ValkeySet || c.ValkeyOn() != nil {
		t.Fatal("a Valkey without a valkey block")
	}
	load := func(doc string) *Valkey {
		t.Helper()
		c, err := Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		if c.ValkeyOn() == nil {
			t.Fatal("no Valkey with a valkey block")
		}
		return c.ValkeyOn()
	}
	if v := load(minimal + valkeyBlock); v.Database != 0 || v.Timeout != (RaftValkeyTimeout{Connect: 5 * time.Second, Command: 5 * time.Second}) {
		t.Fatalf("defaults: %+v", v)
	}
	full := load(minimal + "valkey:\n  addresses: [\"192.0.2.31:6379\", \"192.0.2.32:6379\"]\n  user: dovproxy\n" +
		"  password_file: /etc/dovproxy/valkey-password\n  database: 2\n" +
		"  tls:\n    ca_file: /etc/dovproxy/valkey-ca.pem\n    cert_file: /etc/dovproxy/valkey.pem\n    key_file: /etc/dovproxy/valkey.key\n" +
		"  timeout:\n    connect: 2s\n    command: 3s\n")
	want := "{Addresses:[192.0.2.31:6379 192.0.2.32:6379] User:dovproxy PasswordFile:/etc/dovproxy/valkey-password Database:2 " +
		"Sentinel:{MasterSet: Addresses:[] User: PasswordFile:} TLS:{CAFile:/etc/dovproxy/valkey-ca.pem CertFile:/etc/dovproxy/valkey.pem KeyFile:/etc/dovproxy/valkey.key} Timeout:{Connect:2s Command:3s}}"
	if fmt.Sprintf("%+v", *full) != want {
		t.Fatalf("valkey block:\n%+v\nwant\n%+v", *full, want)
	}
	sn := load(minimal + "valkey:\n  password_file: /etc/dovproxy/valkey-password\n  sentinel:\n    master_set: mail\n" +
		"    addresses: [\"192.0.2.41:26379\", \"sentinel.example:26379\"]\n    user: watcher\n" +
		"    password_file: /etc/dovproxy/sentinel-password\n")
	want = "{Addresses:[] User: PasswordFile:/etc/dovproxy/valkey-password Database:0 " +
		"Sentinel:{MasterSet:mail Addresses:[192.0.2.41:26379 sentinel.example:26379] User:watcher PasswordFile:/etc/dovproxy/sentinel-password} " +
		"TLS:{CAFile: CertFile: KeyFile:} Timeout:{Connect:5s Command:5s}}"
	if fmt.Sprintf("%+v", *sn) != want {
		t.Fatalf("valkey block with sentinels:\n%+v\nwant\n%+v", *sn, want)
	}
	for _, store := range []string{"", "    store: dir\n", "    store: valkey\n"} {
		load(clusterBase + valkeyBlock + strings.Replace(oneRaftPeer, "  raft:\n", "  raft:\n"+store, 1))
	}
}

func TestValkeyBlockErrors(t *testing.T) {
	vk := valkeyBlock
	sn := "valkey:\n  sentinel:\n    master_set: mail\n"
	snAddr := "    addresses: [\"sentinel.example:26379\"]\n"
	noSet := "valkey.sentinel is set but valkey.sentinel.master_set is empty"
	cases := []struct{ name, block, want string }{
		{"empty block", "valkey:\n", "valkey.addresses is empty"},
		{"no addresses", "valkey:\n  user: dovproxy\n", "valkey.addresses is empty"},
		{"bad address", "valkey:\n  addresses: [\"valkey.example\"]\n", `valkey.addresses[0] "valkey.example" is not host:port`},
		{"negative database", vk + "  database: -1\n", "valkey.database must be at least 0"},
		{"cert without key", vk + "  tls:\n    ca_file: /etc/ca.pem\n    cert_file: /etc/c.pem\n", "valkey.tls needs cert_file and key_file together"},
		{"cert without ca", vk + "  tls:\n    cert_file: /etc/c.pem\n    key_file: /etc/c.key\n", "valkey.tls.cert_file needs ca_file"},
		{"zero connect timeout", vk + "  timeout:\n    connect: 0s\n", "valkey.timeout.connect must be greater than zero"},
		{"zero command timeout", vk + "  timeout:\n    command: 0s\n", "valkey.timeout.command must be greater than zero"},
		{"sentinel without addresses", sn, "valkey.sentinel.addresses is empty"},
		{"sentinel with a bad address", sn + "    addresses: [\"sentinel.example:26379\", \"sentinel.example\"]\n", `valkey.sentinel.addresses[1] "sentinel.example" is not host:port`},
		{"sentinel and addresses", sn + snAddr + "  addresses: [\"valkey.example:6379\"]\n", "valkey.addresses must be empty with valkey.sentinel.master_set"},
		{"sentinel addresses without master_set", vk + "  sentinel:\n" + snAddr, noSet},
		{"sentinel user without master_set", vk + "  sentinel:\n    user: watcher\n", noSet},
		{"sentinel password_file without master_set", vk + "  sentinel:\n    password_file: /etc/s\n", noSet},
		{"no addresses and no master_set", "valkey:\n  sentinel:\n" + snAddr, "valkey.addresses is empty"},
		{"wait in the valkey block", vk + "  wait:\n    replicas: 1\n", "field wait not found"},
		{"prefix in the valkey block", vk + "  prefix: \"mail:\"\n", "field prefix not found"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(minimal + c.block))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

// Each key that moved from cluster.raft.valkey to the valkey block fails the load with
// its new name; prefix and wait stay.
func TestValkeyKeysMovedFromRaft(t *testing.T) {
	for _, c := range []struct{ key, value string }{
		{"addresses", " [\"192.0.2.31:6379\"]\n"},
		{"user", " dovproxy\n"},
		{"password_file", " /etc/dovproxy/valkey-password\n"},
		{"database", " 0\n"},
		{"sentinel", "\n        master_set: mail\n"},
		{"tls", "\n        ca_file: /etc/ca.pem\n"},
		{"timeout", "\n        connect: 2s\n"},
	} {
		k := c.key
		raft := "    store: valkey\n    valkey:\n      prefix: \"mail:\"\n      " + k + ":" + c.value
		_, err := Parse([]byte(clusterBase + valkeyBlock + strings.Replace(oneRaftPeer, "  raft:\n", "  raft:\n"+raft, 1)))
		want := "cluster.raft.valkey." + k + " moved to the top-level valkey block as valkey." + k
		if err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %q", k, err, want)
		}
	}
	raft := "    store: valkey\n    valkey:\n      user: dovproxy\n      addresses: [\"192.0.2.31:6379\"]\n"
	_, err := Parse([]byte(clusterBase + strings.Replace(oneRaftPeer, "  raft:\n", "  raft:\n"+raft, 1)))
	if want := "cluster.raft.valkey.addresses moved to the top-level valkey block as valkey.addresses; " +
		"cluster.raft.valkey.user moved to the top-level valkey block as valkey.user"; err == nil || err.Error() != want {
		t.Errorf("two moved keys: %v, want %q", err, want)
	}
}
