package config

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"os"

	"go.yaml.in/yaml/v3"
)

const backendTLSCAFileKey = "backend.tls.ca_file"

// BackendTLS is backend.tls: the proxy starts TLS on every connection to a backend
// whose certificate chains to a CA in CAFile, except the backends Plaintext lists.
type BackendTLS struct {
	CAFile    string   `yaml:"ca_file"`
	Plaintext []string `yaml:"plaintext"`
	// Roots are the certificates in CAFile, read at the load.
	Roots *x509.CertPool `yaml:"-"`
}

// BackendDNS is one backend.dns entry: the backends are the SRV records
// _imap._tcp.<Name>, and each joins Group.
type BackendDNS struct {
	Name  string `yaml:"name"`
	Group string `yaml:"group"`
}

// BackendDNSList is backend.dns. It takes one name, a list of names, or a list of
// entries with name and group, and holds every form as entries.
type BackendDNSList []BackendDNS

func (l *BackendDNSList) UnmarshalYAML(n *yaml.Node) error {
	entry := func(n *yaml.Node) (BackendDNS, error) {
		switch n.Kind {
		case yaml.ScalarNode:
			return BackendDNS{Name: n.Value}, nil
		case yaml.MappingNode:
			var e BackendDNS
			dec := struct {
				Name  string `yaml:"name"`
				Group string `yaml:"group"`
			}{}
			if err := n.Decode(&dec); err != nil {
				return e, err
			}
			for i := 0; i < len(n.Content); i += 2 {
				if k := n.Content[i].Value; k != "name" && k != "group" {
					return e, fmt.Errorf("line %d: field %s not found in a backend.dns entry", n.Content[i].Line, k)
				}
			}
			return BackendDNS(dec), nil
		}
		return BackendDNS{}, fmt.Errorf("line %d: a backend.dns entry is a name or a map with name and group", n.Line)
	}
	*l = nil
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Tag == "!!null" {
			return nil
		}
		e, err := entry(n)
		if err != nil {
			return err
		}
		*l = BackendDNSList{e}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			e, err := entry(c)
			if err != nil {
				return err
			}
			*l = append(*l, e)
		}
	default:
		return fmt.Errorf("line %d: backend.dns is a name or a list", n.Line)
	}
	return nil
}

func (c *Config) validateBackendSources(add func(string, ...any)) {
	switch {
	case len(c.Backend.Static) == 0 && len(c.Backend.DNS) == 0:
		add("backend.static lists no backends")
	case len(c.Backend.Static) > 0 && len(c.Backend.DNS) > 0:
		add("backend.static and backend.dns are both set; use one")
	case len(c.Backend.DNS) > 0 && !c.ClusterSet:
		add("backend.dns needs a cluster block")
	}
	seen := map[string]bool{}
	for i, d := range c.Backend.DNS {
		if d.Name == "" {
			add("backend.dns[%d].name is empty", i)
		} else if seen[d.Name] {
			add("backend.dns[%d].name %q is listed twice", i, d.Name)
		}
		seen[d.Name] = true
	}
	if c.Backend.Probe.FailRounds < 1 {
		add("backend.probe.fail_rounds must be at least 1")
	}
}

// markBackendTLS gives c an empty backend.tls when the document has the key with no
// value, so the check refuses it for its missing ca_file.
func (c *Config) markBackendTLS(data []byte) {
	if c.Backend.TLS != nil {
		return
	}
	var doc struct {
		Backend struct {
			TLS yaml.Node `yaml:"tls"`
		} `yaml:"backend"`
	}
	if yaml.NewDecoder(bytes.NewReader(data)).Decode(&doc) == nil && doc.Backend.TLS.Kind != 0 {
		c.Backend.TLS = &BackendTLS{}
	}
}

func (c *Config) validateBackendTLS(add func(string, ...any)) {
	t := c.Backend.TLS
	if t == nil {
		return
	}
	t.Roots = nil
	if t.CAFile == "" {
		add(backendTLSCAFileKey + " is empty")
	} else if pem, err := os.ReadFile(t.CAFile); err != nil {
		add("%s: %v", backendTLSCAFileKey, err)
	} else if pool := x509.NewCertPool(); !pool.AppendCertsFromPEM(pem) {
		add("%s: no certificate in %s", backendTLSCAFileKey, t.CAFile)
	} else {
		t.Roots = pool
	}
	seen := map[string]bool{}
	for i, id := range t.Plaintext {
		if id == "" {
			add("backend.tls.plaintext[%d] is empty", i)
		} else if seen[id] {
			add("backend.tls.plaintext[%d] %q is listed twice", i, id)
		}
		seen[id] = true
	}
}
