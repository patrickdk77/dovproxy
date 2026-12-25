package doveconf

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
)

// DoveadmListener is an inet_listener of service doveadm. HTTP marks the doveadm HTTP
// API: master_service_connection_get_type gives the listener's type, or with none set
// the part of its name after the last "-", and the doveadm server serves HTTP on "http".
type DoveadmListener struct {
	Listener
	HTTP bool
}

// DoveadmSecrets are doveadm_password and doveadm_api_key as doveconf printed them,
// before variable expansion, and the doveadm_allowed_commands list. An empty list
// allows every command.
type DoveadmSecrets struct {
	Password string
	APIKey   string
	Allowed  []string
}

// Doveadm is what the doveadm proxy reads from doveconf.
type Doveadm struct {
	Listeners []DoveadmListener
	// HAProxyTrustedNetworks and HAProxyTimeout are service doveadm's, as the master
	// service reads them with only the protocol filter, before variable expansion.
	HAProxyTrustedNetworks string
	HAProxyTimeout         string

	secrets map[[2]string]DoveadmSecrets
	local   netGroups
	remote  netGroups
}

var doveadmSecretNames = []string{"doveadm_password", "doveadm_api_key"}

// Secrets are the secrets for a connection between local and remote, as settings_get
// evaluates the local and remote filters for the doveadm server's connection event. Zero
// addresses give the settings outside every local and remote block.
func (d *Doveadm) Secrets(local, remote netip.Addr) DoveadmSecrets {
	return d.secrets[[2]string{d.local.of(local), d.remote.of(remote)}]
}

// AllSecrets are the secrets of every local and remote group.
func (d *Doveadm) AllSecrets() []DoveadmSecrets {
	out := make([]DoveadmSecrets, 0, len(d.secrets))
	for _, s := range d.secrets {
		out = append(out, s)
	}
	return out
}

func doveadmType(b *Block, l *Loader) (string, error) {
	if v, ok := b.Get("type"); ok && v != "" {
		return l.masterValue("inet_listener_type", v)
	}
	name := b.Name
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	if i := strings.LastIndexByte(name, '-'); i >= 0 {
		name = name[i+1:]
	}
	return name, nil
}

// loadDoveadm reads service doveadm's listeners from the -n dump, which shows each one,
// because Dovecot gives the service none by default. It runs one query for the secrets
// and one for doveadm_allowed_commands for each pair of local and remote groups, and
// one for the service's haproxy settings.
func (l *Loader) loadDoveadm(ctx context.Context, snap *Snapshot, dump, defaults *Block) (*Doveadm, error) {
	d := &Doveadm{secrets: map[[2]string]DoveadmSecrets{}, local: snap.local, remote: snap.remote}
	for _, svc := range dump.Children(blockService) {
		if svc.Name != "doveadm" {
			continue
		}
		for _, b := range svc.Children("inet_listener") {
			ln, err := l.parseListener("doveadm", b, svc, dump, defaults)
			if err != nil {
				return nil, fmt.Errorf("service doveadm: %w", err)
			}
			if ln.Port == 0 {
				continue
			}
			typ, err := doveadmType(b, l)
			if err != nil {
				return nil, fmt.Errorf("service doveadm: inet_listener %s: %w", b.Name, err)
			}
			if ln.SSL && snap.GlobalSSL != "no" && !l.DoveadmClientOnly {
				return nil, fmt.Errorf("service doveadm: inet_listener %s has ssl = yes, which the doveadm proxy does not support", b.Name)
			}
			d.Listeners = append(d.Listeners, DoveadmListener{Listener: ln, HTTP: typ == "http"})
		}
	}
	var lns []Listener
	for _, ln := range d.Listeners {
		lns = append(lns, ln.Listener)
	}
	if err := l.listenIPs(snap, lns); err != nil {
		return nil, err
	}
	var bad string
	dump.Walk(func(_ []*Block, b *Block) {
		if b.Type != "doveadm_server" || bad != "" {
			return
		}
		for _, k := range doveadmSecretNames {
			if _, ok := b.Get(k); ok {
				bad = k
			}
		}
	})
	if bad != "" {
		return nil, fmt.Errorf("%s is set in a doveadm_server block, which doveconf cannot evaluate", bad)
	}
	for _, g := range snap.local.reps() {
		for _, r := range snap.remote.reps() {
			filters := []string{"-f", "protocol=doveadm"}
			if g != "" {
				filters = append(filters, "-f", "local="+g)
			}
			if r != "" {
				filters = append(filters, "-f", "remote="+r)
			}
			snap.Runs++
			blk, err := l.namedQuery(ctx, RunOpts{}, filters, doveadmSecretNames)
			if err != nil {
				return nil, err
			}
			var s DoveadmSecrets
			s.Password, _ = blk.Get("doveadm_password")
			s.APIKey, _ = blk.Get("doveadm_api_key")
			snap.Runs++
			blk, err = l.namedQuery(ctx, RunOpts{}, filters, []string{"doveadm_allowed_commands"})
			if err != nil {
				return nil, err
			}
			for _, kv := range blk.Settings {
				if kv.Key == "doveadm_allowed_commands" {
					if s.Allowed, err = parseBoollistString(kv.Raw); err != nil {
						return nil, fmt.Errorf("doveadm_allowed_commands: %w", err)
					}
				}
			}
			d.secrets[[2]string{g, r}] = s
		}
	}
	snap.Runs++
	blk, err := l.namedQuery(ctx, RunOpts{}, []string{"-f", "protocol=doveadm"}, []string{keyHAProxyTrustedNetworks, keyHAProxyTimeout})
	if err != nil {
		return nil, err
	}
	d.HAProxyTrustedNetworks, _ = blk.Get(keyHAProxyTrustedNetworks)
	d.HAProxyTimeout, _ = blk.Get(keyHAProxyTimeout)
	return d, nil
}
