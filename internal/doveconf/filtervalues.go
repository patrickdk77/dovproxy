package doveconf

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// filterRun is a doveconf -f run's output and the connection its filters stand for.
type filterRun struct {
	f   filterCtx
	out *Block
}

func (k ctxKey) filter() filterCtx {
	f := filterCtx{proto: k.proto, name: k.name}
	if k.group != "" {
		f.local, _ = netip.ParseAddr(k.group)
	}
	if k.remote != "" {
		f.remote, _ = netip.ParseAddr(k.remote)
	}
	return f
}

// valueCheck refuses a load where a doveconf -f run prints a value that the most
// specific filter block of the dump matching the run's filters does not set, for each
// setting the run's process reads, where that process applies the block. Once
// nestedFilterError and lmtpFilterError pass, such a block is the one the running
// process applies. config_parse_merge_filters merges a nested block into the block
// nearer the top with its filter and loses its values when it has applied that block
// already, also where that block holds nothing and doveconf -n does not print it.
// exact is false when dump is the raw one with only the settings the load reads from it
// made exact. A value such a dump holds as written can't be compared, and in a nested
// block it refuses the load. In a run lmtp's TLS settings come from, a TLS value whose
// most specific block is one lmtp does not apply, a network block, refuses the load
// too: doveconf -f gives no value without it.
type valueCheck struct {
	dump  *Block
	exact bool
}

// filterScope is the filter blocks a Dovecot process applies to a setting it reads,
// which the event it reads the setting through decides: a local or remote block
// matches only an event with a local_ip or remote_ip field, a local_name block only one
// with local_name.
type filterScope int

const (
	notRead filterScope = iota
	// clientScope is every block: a login process reads its settings through the
	// client's event, which has both addresses and the server name.
	clientScope
	// nameScope is the protocol and local_name blocks: lmtp reads its lda and lmtp
	// settings through the client's event, which has no address.
	nameScope
	// remoteScope adds the local and remote blocks of one address: lmtp reads its TLS
	// settings through the SMTP server connection's event, which has remote_ip as a
	// string, and local_ip as a string only after XCLIENT, so that only a block of one
	// address matches it.
	remoteScope
	// protocolScope is the protocol blocks: every process reads the master service
	// settings through an event with only the protocol.
	protocolScope
)

// loginOnly are the settings that one login process reads, and its protocol.
var loginOnly = map[string]string{keyIMAPLiteralMinus: protoIMAP, keyIMAP4rev2Enable: protoIMAP, keyIMAPIDRetain: protoIMAP,
	keyIMAPCapability: protoIMAP, keyIMAPIDSend: protoIMAP, "managesieve_implementation_string": protoSieve,
	keySieveCapability: protoSieve, keyNotifyCapability: protoSieve, keyExtlistsCapability: protoSieve}

// readScope is how the process of protocol proto reads key, a setting dovproxy reads:
// one of readSetting, or an lda or lmtp setting.
func readScope(proto, key string) filterScope {
	switch {
	case key == keyHAProxyTrustedNetworks || key == keyHAProxyTimeout:
		return protocolScope
	case proto == protoLMTP && readSetting[key] && (key == keySSL || strings.HasPrefix(key, "ssl_")):
		return remoteScope
	case proto == protoLMTP:
		if _, ok := lmtpTLSSettings[key]; ok {
			return nameScope
		}
	case readSetting[key] && (loginOnly[key] == "" || loginOnly[key] == proto):
		return clientScope
	}
	return notRead
}

// compared are the settings valueCheck compares: the login values (loginValues) and the
// lda and lmtp settings that are no list. dovproxy builds the lists from the dump.
func compared(key string) bool {
	list, ok := lmtpTLSSettings[key]
	return loginValues[key] || ok && !list
}

// readers are the processes of procs that apply block b at path to key, which b sets.
func readers(procs []string, path []*Block, b *Block, key string) []string {
	var out []string
	all := append(slices.Clone(path), b)
	for _, p := range procs {
		f := filterCtx{proto: p}
		if slices.ContainsFunc(all, func(a *Block) bool { return a.Type == blockProtocol && !f.matches(a) }) {
			continue
		}
		if s := readScope(p, key); s != notRead && s.applies(path, b) {
			out = append(out, p)
		}
	}
	return out
}

// oneAddress is the address a local or remote block of one address names, as an event
// filter compares it with an address held as a string: net_ip2addr's text.
func oneAddress(name string) (string, bool) {
	n, ok := ParseNetRange(name)
	if !ok || n.Prefix.Bits() != n.Prefix.Addr().BitLen() {
		return "", false
	}
	return IPString(n.Prefix.Addr().WithZone(n.Scope)), true
}

// applies is whether a process that reads a setting with scope s applies block b at
// path.
func (s filterScope) applies(path []*Block, b *Block) bool {
	for _, a := range slices.Concat(path, []*Block{b}) {
		switch a.Type {
		case blockLocalName:
			if s == protocolScope {
				return false
			}
		case blockLocal, blockRemote:
			if _, one := oneAddress(a.Name); s != clientScope && (s != remoteScope || !one) {
				return false
			}
		}
	}
	return true
}

func (vc valueCheck) check(runs []filterRun, who string) error {
	paths := map[*Block][]*Block{}
	named := map[string]bool{}
	vc.dump.Walk(func(p []*Block, b *Block) {
		paths[b] = slices.Clone(p)
		if a, ok := oneAddress(b.Name); ok && (b.Type == blockLocal || b.Type == blockRemote) {
			named[b.Type+" "+a] = true
		}
	})
	// lmtp's TLS settings come from a run whose filters name no address, or the address
	// of a block of one address (LMTPTLSSettings).
	tlsRun := func(f filterCtx) bool {
		return (!f.local.IsValid() || named["local "+IPString(f.local)]) && (!f.remote.IsValid() || named["remote "+IPString(f.remote)])
	}
	for _, r := range runs {
		levels := r.f.levels(vc.dump)
		for _, kv := range r.out.Settings {
			s := readScope(r.f.proto, kv.Key)
			if s == notRead || !compared(kv.Key) {
				continue
			}
			b, lv := levelKV(levels, kv.Key)
			if lv == nil {
				continue
			}
			if !s.applies(paths[b], b) {
				if s == remoteScope && tlsRun(r.f) {
					return fmt.Errorf("%s: dovproxy does not support %s in a network block that covers the address of a block of one address: doveconf -f applies it to that address, where lmtp applies only the block of one address to its TLS settings", blockName(paths[b], b), kv.Key)
				}
				continue
			}
			if !vc.exact && !lv.Heredoc && (expands(lv.Raw) || relativeFile(kv.Key, lv.Value)) {
				if len(paths[b]) == 0 {
					continue
				}
				return fmt.Errorf("%s: dovproxy cannot check %s in a nested filter block, because doveconf -x does not print this config exactly and the value is held as written", blockName(paths[b], b), kv.Key)
			}
			if lv.Value == kv.Value {
				continue
			}
			return fmt.Errorf("%s: dovproxy does not support a nested filter block with the filter of a block nearer the top where it holds %s: doveconf -f merges it into that block, where %s applies it on its own", blockName(paths[b], b), kv.Key, who)
		}
	}
	return nil
}

// levelKV is the first of levels that sets key, and the setting, as levelString reads it.
func levelKV(levels []*Block, key string) (*Block, *KV) {
	for _, b := range levels {
		for i := range b.Settings {
			if b.Settings[i].Key == key {
				return b, &b.Settings[i]
			}
		}
		for _, c := range b.Blocks {
			if rest, ok := strings.CutPrefix(key, c.Type+"_"); ok && c.Name == "" && !filterTypes[c.Type] {
				for i := range c.Settings {
					if c.Settings[i].Key == rest {
						return b, &c.Settings[i]
					}
				}
			}
		}
	}
	return nil, nil
}

// relativeFile is a SET_FILE path that doveconf -x makes absolute.
func relativeFile(key, v string) bool {
	return fileSettings[key] && v != "" && !strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "inline:")
}
