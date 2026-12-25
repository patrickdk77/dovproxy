package doveconf

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// lmtpTLSSettings are the lda and lmtp settings Dovecot's lmtp reads again after a TLS
// handshake with a server name, which dovproxy reads or expands at each connection. A
// list (true) dovproxy builds from the dump's levels, a value it takes from doveconf -f.
var lmtpTLSSettings = map[string]bool{
	keyHostname: false, "recipient_delimiter": false, "lda_original_recipient_header": false,
	"quota_full_tempfail": false, "lda_mailbox_autocreate": false, "lda_mailbox_autosubscribe": false,
	"lmtp_proxy": false, "lmtp_save_to_detail_mailbox": false, "lmtp_rcpt_check_quota": false,
	"lmtp_add_received_header": false, keyLMTPVerboseReplies: false, "lmtp_user_concurrency_limit": false,
	"lmtp_hdr_delivery_address": false, "lmtp_rawlog_dir": false, "lmtp_proxy_rawlog_dir": false,
	keyLMTPClientWorkarounds: true, "login_greeting": false, keyLoginTrustedNetworks: true,
	keyMailPlugins: true, "mail_plugin_dir": false, keyMailUTF8Extensions: false,
}

// lmtpFilterError refuses, as nestedFilterError does for the settings the login
// processes read, a config where doveconf -f and Dovecot's lmtp may take one of
// lmtpTLSSettings from different filter blocks. lmtp applies the protocol and local_name
// blocks that match a connection, the one the config parser created last first, and no
// local or remote block. The dump shows that order for top-level blocks and for a block
// and the blocks inside it, but not for a nested block against a block outside it, since
// a block opened again keeps its first place. doveconf -f applies nested blocks after the
// others, the deeper ones later.
func lmtpFilterError(dump *Block) error {
	type level struct {
		path  []*Block
		b     *Block
		top   int
		names []string
		sets  map[string]bool
	}
	var lvs []level
	top := -1
	lmtp := filterCtx{proto: protoLMTP}
	dump.Walk(func(p []*Block, b *Block) {
		if len(p) == 0 {
			top++
		}
		all := append(slices.Clone(p), b)
		var names []string
		for _, a := range all {
			switch {
			case a.Type == blockLocalName:
				names = append(names, a.Name)
			case a.Type != blockProtocol || !lmtp.matches(a):
				return
			}
		}
		sets := map[string]bool{}
		for _, kv := range b.Settings {
			if _, ok := lmtpTLSSettings[kv.Key]; ok {
				sets[kv.Key] = true
			}
		}
		for _, c := range b.Blocks {
			if _, ok := lmtpTLSSettings[c.Type]; ok && c.Name == "" {
				sets[c.Type] = true
			}
		}
		lvs = append(lvs, level{all[:len(p)], b, top, names, sets})
	})
	name := func(l level) string { return blockName(l.path, l.b) }
	under := func(a, b level) bool { return slices.Contains(a.path, b.b) }
	meet := func(a, b level) bool { return namesMeet(append(slices.Clone(a.names), b.names...)) }
	for i, c := range lvs {
		if len(c.path) == 0 {
			continue
		}
		for _, k := range slices.Sorted(maps.Keys(c.sets)) {
			for j, o := range lvs {
				if j == i || !o.sets[k] || under(c, o) || under(o, c) || !meet(c, o) || len(o.path) == 0 && o.top < c.top {
					continue
				}
				return fmt.Errorf("%s: dovproxy does not support a nested filter block that sets %s where %s sets it too: doveconf -f applies nested blocks after the others, where lmtp applies them in the order of the file", name(c), k, name(o))
			}
		}
	}
	return nil
}

// namesMeet tells whether one server name matches every local_name in names, each an
// exact name or "*." and a suffix, as the load allows.
func namesMeet(names []string) bool {
	for _, n := range names {
		if !strings.HasPrefix(n, "*.") {
			for _, m := range names {
				if !dnsMatchWildcard(n, m) {
					return false
				}
			}
			return true
		}
	}
	for _, m := range names {
		if !strings.EqualFold(m, names[0]) {
			return false
		}
	}
	return true
}
