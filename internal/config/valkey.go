package config

import (
	"bytes"
	"fmt"
	"time"

	"go.yaml.in/yaml/v3"
)

// Valkey is the valkey block: the Valkey that cluster.raft.store valkey and the bans
// use. Each proxy opens one client for it.
type Valkey struct {
	Addresses    []string           `yaml:"addresses"`
	User         string             `yaml:"user"`
	PasswordFile string             `yaml:"password_file"`
	Database     int                `yaml:"database"`
	Sentinel     RaftValkeySentinel `yaml:"sentinel"`
	TLS          RaftValkeyTLS      `yaml:"tls"`
	Timeout      RaftValkeyTimeout  `yaml:"timeout"`
}

func valkeyDefaults() Valkey {
	return Valkey{Timeout: RaftValkeyTimeout{Connect: 5 * time.Second, Command: 5 * time.Second}}
}

// valkeyKeys are the keys of the valkey block, which cluster.raft.valkey held before.
var valkeyKeys = []string{"addresses", "user", "password_file", "database", "sentinel", "tls", "timeout"}

// movedValkeyKeys names each key of the valkey block that the document sets under
// cluster.raft.valkey.
func movedValkeyKeys(data []byte) []string {
	var doc struct {
		Cluster struct {
			Raft struct {
				Valkey map[string]yaml.Node `yaml:"valkey"`
			} `yaml:"raft"`
		} `yaml:"cluster"`
	}
	if yaml.NewDecoder(bytes.NewReader(data)).Decode(&doc) != nil {
		return nil
	}
	var out []string
	for _, k := range valkeyKeys {
		if _, ok := doc.Cluster.Raft.Valkey[k]; ok {
			out = append(out, fmt.Sprintf("cluster.raft.valkey.%s moved to the top-level valkey block as valkey.%[1]s", k))
		}
	}
	return out
}

// ValkeyOn is the valkey block, or nil when dovproxy.yaml has none.
func (c *Config) ValkeyOn() *Valkey {
	if !c.ValkeySet {
		return nil
	}
	return &c.Valkey
}

func (c *Config) validateValkey(add func(string, ...any)) {
	if !c.ValkeySet {
		return
	}
	v := &c.Valkey
	sn := &v.Sentinel
	if sn.MasterSet == "" {
		if len(sn.Addresses) > 0 || sn.User != "" || sn.PasswordFile != "" {
			add("valkey.sentinel is set but valkey.sentinel.master_set is empty")
		}
		if len(v.Addresses) == 0 {
			add("valkey.addresses is empty")
		}
	} else {
		if len(v.Addresses) > 0 {
			add("valkey.addresses must be empty with valkey.sentinel.master_set; the sentinels name the primary")
		}
		if len(sn.Addresses) == 0 {
			add("valkey.sentinel.addresses is empty")
		}
	}
	for i, a := range v.Addresses {
		if !validHostPort(a, true) {
			add("valkey.addresses[%d] %q is not host:port", i, a)
		}
	}
	for i, a := range sn.Addresses {
		if !validHostPort(a, true) {
			add("valkey.sentinel.addresses[%d] %q is not host:port", i, a)
		}
	}
	if v.Database < 0 {
		add("valkey.database must be at least 0")
	}
	if (v.TLS.CertFile == "") != (v.TLS.KeyFile == "") {
		add("valkey.tls needs cert_file and key_file together")
	}
	if v.TLS.CertFile != "" && v.TLS.CAFile == "" {
		add("valkey.tls.cert_file needs ca_file")
	}
	if v.Timeout.Connect <= 0 {
		add("valkey.timeout.connect must be greater than zero")
	}
	if v.Timeout.Command <= 0 {
		add("valkey.timeout.command must be greater than zero")
	}
}
