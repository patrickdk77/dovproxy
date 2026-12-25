package doveconf

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
)

// LMTPTLSSettings are the settings Dovecot's lmtp reads its TLS settings from, through
// the SMTP server connection's event. That event holds the client address, the local
// address only after XCLIENT, and a server name only from the TLS handshake, the
// addresses as strings: a local or remote block applies only where it names that one
// address. local is invalid before XCLIENT.
func (s *Snapshot) LMTPTLSSettings(local, remote netip.Addr, name string) *Settings {
	return s.lookup(protoLMTP, s.local.exact(local), s.remote.exact(remote), name)
}

// LMTPTLSContexts are the distinct contexts LMTPTLSSettings can return, which include
// the ones without an address that an lmtp session reads its other settings from.
func (s *Snapshot) LMTPTLSContexts() []*Settings {
	locals, remotes := s.local.exacts(), s.remote.exacts()
	take := map[*Settings]bool{}
	for k, st := range s.contexts {
		if k.proto == protoLMTP && locals[k.group] && remotes[k.remote] {
			take[st] = true
		}
	}
	return slices.DeleteFunc(s.SettingsOf(protoLMTP), func(st *Settings) bool { return !take[st] })
}

// exact is the run of the block that names ip alone, and "" where no block does.
func (g netGroups) exact(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	want := IPString(ip)
	for _, n := range g.nets {
		a := n.Prefix.Addr().WithZone(n.Scope)
		if n.Prefix.Bits() == a.BitLen() && IPString(a) == want {
			return g.of(a)
		}
	}
	return ""
}

// exacts are the runs exact returns: "" and those of the blocks of one address.
func (g netGroups) exacts() map[string]bool {
	out := map[string]bool{"": true}
	for _, n := range g.nets {
		if a := n.Prefix.Addr().WithZone(n.Scope); n.Prefix.Bits() == a.BitLen() {
			out[g.of(a)] = true
		}
	}
	return out
}

// mappedTLSError refuses a TLS setting lmtp reads in a local or remote block named by
// an IPv4-mapped address, where lmtp applies the block, which it does for its TLS
// settings alone (readScope). lmtp's event holds the address as net_ip2addr's text,
// which an IPv4-mapped PROXY or XCLIENT address keeps, so the block applies to such a
// client. doveconf -f compares a mapped address as IPv4, so no run prints the block's
// values.
func mappedTLSError(dump *Block) error {
	var err error
	dump.Walk(func(p []*Block, b *Block) {
		if err != nil || !slices.ContainsFunc(append(slices.Clone(p), b), mappedBlock) {
			return
		}
		for _, k := range slices.Sorted(maps.Keys(readSettings(b, "", map[string]bool{}))) {
			if len(readers([]string{protoLMTP}, p, b, k)) > 0 {
				err = fmt.Errorf("%s: dovproxy does not support TLS settings in a block named by an IPv4-mapped address: lmtp applies them to a PROXY or XCLIENT client from that address, and doveconf -f does not print them", blockName(p, b))
				return
			}
		}
	})
	return err
}

// mappedBlock is a local or remote block named by an IPv4-mapped address or network.
// lmtp applies only the one of one address (remoteScope).
func mappedBlock(b *Block) bool {
	if b.Type != blockLocal && b.Type != blockRemote {
		return false
	}
	n, ok := ParseNetRange(b.Name)
	return ok && n.Prefix.Addr().Is4In6()
}
