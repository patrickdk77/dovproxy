package frontend

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"dovproxy/internal/doveconf"
)

// lmtpHandshake bounds a TLS handshake on an LMTP connection: CLIENT_IDLE_TIMEOUT_MSECS
// of lmtp-client.c.
const lmtpHandshake = 5 * time.Minute

// LMTPConn is an LMTP client connection past its PROXY header, as the LMTP handler sees
// it.
type LMTPConn struct{ s *Session }

func (c *LMTPConn) Conn() net.Conn {
	c.s.wmu.Lock()
	defer c.s.wmu.Unlock()
	return c.s.conn
}

func (c *LMTPConn) Reader() *bufio.Reader      { return c.s.r }
func (c *LMTPConn) Client() netip.AddrPort     { return c.s.client }
func (c *LMTPConn) Local() netip.AddrPort      { return c.s.local }
func (c *LMTPConn) RealClient() netip.AddrPort { return c.s.realClient }
func (c *LMTPConn) TLS() bool                  { return c.s.tls != nil }
func (c *LMTPConn) HAProxyTLS() bool           { return c.s.proxyTLS }
func (c *LMTPConn) SessionID() string          { return c.s.id }
func (c *LMTPConn) Log() *slog.Logger          { return c.s.log }
func (c *LMTPConn) BackendPort() int           { return c.s.cfg.BackendPorts["lmtp"] }

// HAProxyName is the PROXY header's authority.
func (c *LMTPConn) HAProxyName() string { return c.s.haproxyName }

// Settings are the lmtp settings for the local_name name, which "" leaves out. Dovecot's
// lmtp reads them with no local or remote address, and expands their variables. The
// read at the start, with no name, also expands what the raw mail user reads, whose
// host name is hostDomain when the hostname setting is empty.
func (c *LMTPConn) Settings(name, hostDomain string) (*doveconf.Settings, error) {
	st := c.s.cfg.Snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, name)
	if st == nil || st.LMTP == nil {
		return st, nil
	}
	var raw *rawUser
	if name == "" {
		raw = &rawUser{hostDomain: hostDomain}
	}
	return lmtpExpand(st, lmtpVars(c.s.client, c.s.local, name), raw)
}

// TLSSettings are the lda and lmtp settings client_connection_tls_sni_callback reads
// after a TLS handshake, for the TLS server name or, with "", for none.
func (c *LMTPConn) TLSSettings(name string) (*doveconf.Settings, error) {
	st := c.s.cfg.Snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, name)
	if st == nil || st.LMTP == nil {
		return st, nil
	}
	return lmtpExpand(st, lmtpTLSVars(name), nil)
}

// lmtpTLSVars is what client_connection_tls_sni_callback reads with: the client's event
// alone, which has no table, only the protocol and the TLS server name.
func lmtpTLSVars(name string) map[string]string {
	vars := map[string]string{vxOwnHome: "", varEventProtocol: protoLMTP}
	if name != "" {
		vars["event:local_name"] = name
	}
	return vars
}

// lmtpVars is the table mail_storage_service_get_var_expand_params builds for the lmtp
// client in client_read_settings, whose user is empty, with its userdb provider, and the
// protocol settings_get adds to the client's event. With a name it is lmtpTLSVars.
func lmtpVars(remote, local netip.AddrPort, name string) map[string]string {
	if name != "" {
		return lmtpTLSVars(name)
	}
	port := func(p uint16) string {
		if p == 0 {
			return ""
		}
		return strconv.Itoa(int(p))
	}
	vars := map[string]string{vxUserdb: "", vxOwnHome: "",
		varUser: "", varService: serviceLMTP, varLocalIP: doveconf.IPString(local.Addr()), varRemoteIP: doveconf.IPString(remote.Addr()),
		varSession: "", varAuthUser: "", varHostname: hostname, varLocalName: "", varProtocol: protoLMTP, varMasterUser: "",
		varLocalPort: port(local.Port()), varRemotePort: port(remote.Port()), varEventProtocol: protoLMTP,
	}
	return vars
}

// rawUserName is the user raw_storage_create_from_set gives the raw mail user that
// client_read_settings makes at each connection.
const rawUserName = "raw-mail-user"

// rawUser is the raw mail user of a connection.
type rawUser struct{ hostDomain string }

// serviceVars is the table get_var_expand_table builds for the raw mail user's
// mail_user settings: no addresses, ports or session.
func (rawUser) serviceVars() map[string]string {
	return map[string]string{vxUserdb: "", vxOwnHome: "",
		varUser: rawUserName, varService: serviceLMTP, varLocalIP: "", varRemoteIP: "", varSession: "", varAuthUser: rawUserName,
		varHostname: hostname, varLocalName: "", varProtocol: protoLMTP, varMasterUser: "", varLocalPort: "", varRemotePort: "",
		varEventProtocol: protoLMTP,
	}
}

// userVars is the table mail_user_var_expand_params builds for the raw mail user, which
// the settings read through it use, such as the quota plugin's: its own session, the
// host name from its mail_user settings, and the home the raw storage sets.
func (u rawUser) userVars(host, baseDir string) map[string]string {
	if host == "" {
		host = u.hostDomain
	}
	session := newRawSession()
	home := baseDir + "/empty"
	return map[string]string{vxUserdb: "", vxOwnHome: "",
		varUser: rawUserName, varService: serviceLMTP, varLocalIP: "", varRemoteIP: "", varLocalPort: "", varRemotePort: "",
		varSession: session, varAuthUser: rawUserName, varHostname: host, varLocalName: "", varProtocol: protoLMTP,
		"owner_user": rawUserName, varMasterUser: "", varHome: home, "owner_home": home,
		"event:user": rawUserName, "event:session": session, "event:service": serviceLMTP, varEventProtocol: protoLMTP,
	}
}

func newRawSession() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawStdEncoding.EncodeToString(b)
}

type lmtpType int

const (
	lmtpStr lmtpType = iota
	lmtpBool
	lmtpUint
	lmtpSize
	lmtpTime
	lmtpEnum
	lmtpList
)

// lmtpDef is a setting of a settings struct Dovecot's lmtp reads at a connection. enum
// holds an enum's values, ':' between them. any is a string dovproxy has no use for:
// a process or env variable and a filter dovproxy does not port can give it any value.
type lmtpDef struct {
	key  string
	typ  lmtpType
	enum string
	any  bool
}

// The settings structs a connection reads, each in define order, without the settings
// that take no variables and those raw_storage_create_from_set overrides.
var (
	lmtpMailUserDefs = []lmtpDef{{key: "base_dir"}, {key: "auth_socket_path", any: true},
		{key: "mail_temp_dir", any: true}, {key: "mail_debug", typ: lmtpBool}, {key: "mail_uid", any: true},
		{key: "mail_gid", any: true}, {key: "mail_home", any: true}, {key: "mail_chroot", any: true},
		{key: "mail_access_groups", typ: lmtpList, any: true}, {key: "mail_privileged_group", any: true},
		{key: "valid_chroot_dirs", typ: lmtpList, any: true}, {key: "first_valid_uid", typ: lmtpUint},
		{key: "last_valid_uid", typ: lmtpUint}, {key: "first_valid_gid", typ: lmtpUint}, {key: "last_valid_gid", typ: lmtpUint},
		{key: setMailPlugins, typ: lmtpList}, {key: "mail_plugin_dir", any: true}, {key: "mail_log_prefix", any: true},
		{key: setHostname}, {key: "postmaster_address", any: true}}
	lmtpQuotaDefs = []lmtpDef{{key: "quota_mailbox_count", typ: lmtpUint}, {key: "quota_mailbox_message_count", typ: lmtpUint},
		{key: "quota_mail_size", typ: lmtpSize}, {key: "quota_exceeded_message", any: true}}
	lmtpQuotaRootDefs = []lmtpDef{{key: "quota_driver"}, {key: "quota_ignore", typ: lmtpBool},
		{key: "quota_ignore_unlimited", typ: lmtpBool}, {key: "quota_enforce", typ: lmtpBool}, {key: "quota_hidden", typ: lmtpBool},
		{key: "quota_storage_size", typ: lmtpSize}, {key: "quota_storage_percentage", typ: lmtpUint},
		{key: "quota_storage_extra", typ: lmtpSize}, {key: "quota_storage_grace", typ: lmtpSize},
		{key: "quota_message_count", typ: lmtpUint}, {key: "quota_message_percentage", typ: lmtpUint},
		{key: "quota_warning_name", any: true}, {key: "quota_warning_resource", typ: lmtpEnum, enum: "storage:message"},
		{key: "quota_warning_threshold", typ: lmtpEnum, enum: "over:under"}, {key: "quota_over_status_lazy_check", typ: lmtpBool},
		{key: "quota_over_status_current", any: true}, {key: "quota_over_status_mask", any: true}}
	lmtpMailStorageDefs = []lmtpDef{{key: "mail_ext_attachment_path", any: true},
		{key: "mail_ext_attachment_min_size", typ: lmtpSize}, {key: "mail_attachment_detection_options", typ: lmtpList},
		{key: "mail_prefetch_count", typ: lmtpUint}, {key: "mail_cache_fields", typ: lmtpList},
		{key: "mail_always_cache_fields", typ: lmtpList}, {key: "mail_never_cache_fields", typ: lmtpList},
		{key: "mail_server_comment", any: true}, {key: "mail_server_admin", any: true},
		{key: "mail_cache_unaccessed_field_drop", typ: lmtpTime}, {key: "mail_cache_record_max_size", typ: lmtpSize},
		{key: "mail_cache_max_header_name_length", typ: lmtpUint}, {key: "mail_cache_max_headers_count", typ: lmtpUint},
		{key: "mail_cache_max_size", typ: lmtpSize}, {key: "mail_cache_min_mail_count", typ: lmtpUint},
		{key: "mail_cache_purge_min_size", typ: lmtpSize}, {key: "mail_cache_purge_delete_percentage", typ: lmtpUint},
		{key: "mail_cache_purge_continued_percentage", typ: lmtpUint},
		{key: "mail_cache_purge_header_continue_count", typ: lmtpUint},
		{key: "mail_index_rewrite_min_log_bytes", typ: lmtpSize}, {key: "mail_index_rewrite_max_log_bytes", typ: lmtpSize},
		{key: "mail_index_log_rotate_min_size", typ: lmtpSize}, {key: "mail_index_log_rotate_max_size", typ: lmtpSize},
		{key: "mail_index_log_rotate_min_age", typ: lmtpTime}, {key: "mail_index_log2_max_age", typ: lmtpTime},
		{key: "mailbox_idle_check_interval", typ: lmtpTime}, {key: "mail_max_keyword_length", typ: lmtpUint},
		{key: "mail_max_lock_timeout", typ: lmtpTime}, {key: "mail_temp_scan_interval", typ: lmtpTime},
		{key: "mail_vsize_bg_after_count", typ: lmtpUint}, {key: "mail_sort_max_read_count", typ: lmtpUint},
		{key: "mail_save_crlf", typ: lmtpBool}, {key: "mail_fsync", typ: lmtpEnum, enum: "optimized:never:always"},
		{key: "mmap_disable", typ: lmtpBool}, {key: "dotlock_use_excl", typ: lmtpBool}, {key: "mail_nfs_storage", typ: lmtpBool},
		{key: "mail_nfs_index", typ: lmtpBool}, {key: "mailbox_list_index", typ: lmtpBool},
		{key: "mailbox_list_index_very_dirty_syncs", typ: lmtpBool}, {key: "mailbox_list_index_include_inbox", typ: lmtpBool},
		{key: "mailbox_list_index_prefix"}, {key: "mailbox_list_iter_from_index_dir", typ: lmtpBool},
		{key: "mailbox_list_drop_noselect", typ: lmtpBool}, {key: "mailbox_list_validate_fs_names", typ: lmtpBool},
		{key: "mailbox_list_utf8", typ: lmtpBool}, {key: "mailbox_list_normalize_names_to_nfc", typ: lmtpBool},
		{key: "mailbox_list_visible_escape_char"}, {key: "mailbox_list_storage_escape_char"},
		{key: "mailbox_list_lost_mailbox_prefix", any: true}, {key: "mailbox_directory_name", any: true},
		{key: "mailbox_directory_name_legacy", typ: lmtpBool}, {key: "mailbox_root_directory_name"},
		{key: "mailbox_subscriptions_filename", any: true}, {key: "mail_path", any: true}, {key: "mail_inbox_path", any: true},
		{key: "mail_index_path"}, {key: "mail_index_private_path", any: true}, {key: "mail_cache_path", any: true},
		{key: "mail_control_path", any: true}, {key: "mail_volatile_path", any: true}, {key: "mail_alt_path", any: true},
		{key: "mail_alt_check", typ: lmtpBool}, {key: "maildir_stat_dirs", typ: lmtpBool},
		{key: "mail_shared_explicit_inbox", typ: lmtpBool}, {key: "lock_method", typ: lmtpEnum, enum: "fcntl:flock:dotlock"},
		{key: setRecipientDelimiter}}
	lmtpLDADefs = []lmtpDef{{key: setHostname}, {key: setRecipientDelimiter}, {key: "lda_original_recipient_header", any: true},
		{key: "quota_full_tempfail", typ: lmtpBool}, {key: "lda_mailbox_autocreate", typ: lmtpBool},
		{key: "lda_mailbox_autosubscribe", typ: lmtpBool}}
	lmtpLMTPDefs = []lmtpDef{{key: "lmtp_proxy", typ: lmtpBool}, {key: "lmtp_save_to_detail_mailbox", typ: lmtpBool},
		{key: "lmtp_rcpt_check_quota", typ: lmtpBool}, {key: "lmtp_add_received_header", typ: lmtpBool},
		{key: "lmtp_verbose_replies", typ: lmtpBool}, {key: "lmtp_user_concurrency_limit", typ: lmtpUint},
		{key: "lmtp_hdr_delivery_address", typ: lmtpEnum, enum: "final:none:original"},
		{key: "lmtp_rawlog_dir", any: true}, {key: "lmtp_proxy_rawlog_dir", any: true}, {key: "login_greeting"},
		{key: "login_trusted_networks", typ: lmtpList}, {key: setMailPlugins, typ: lmtpList},
		{key: "mail_plugin_dir", any: true}, {key: "mail_utf8_extensions", typ: lmtpBool}}
)

// lmtpItem is a value with a variable: a setting's or one list entry's, and the rank of
// the filter that set it.
type lmtpItem struct {
	def  lmtpDef
	raw  string
	rank int
}

// lmtpItems are the values with a variable of defs. src gives the values, and rank a
// setting's filter's rank. A list's entries come from ranks, then any other entry of
// the list src gives, as a default.
func lmtpItems(defs []lmtpDef, ranks doveconf.LMTPRanks, src lmtpSource, rank func(string) int) []lmtpItem {
	var items []lmtpItem
	for _, d := range defs {
		if d.typ != lmtpList {
			if v := src.value(d.key); strings.Contains(v, "%") {
				items = append(items, lmtpItem{d, v, rank(d.key)})
			}
			continue
		}
		ranked := ranks.Entries[d.key]
		for _, e := range ranked {
			items = append(items, lmtpItem{d, e.Entry, e.Rank})
		}
		for _, e := range src.list(d.key) {
			if strings.Contains(e, "%") && !slices.ContainsFunc(ranked, func(r doveconf.RankedEntry) bool { return r.Entry == e }) {
				items = append(items, lmtpItem{d, e, -1})
			}
		}
	}
	return items
}

// lmtpParser expands the values of one settings_get call; err is the first failure,
// with the call's prefix.
type lmtpParser struct {
	vars, anyVars map[string]string
	prefix        string
	err           error
	vals          map[string]string
	entries       map[string]map[string]string
}

func newLMTPParser(vars map[string]string, prefix string) *lmtpParser {
	anyVars := maps.Clone(vars)
	anyVars[vxAny] = ""
	return &lmtpParser{vars: vars, anyVars: anyVars, prefix: prefix, vals: map[string]string{}, entries: map[string]map[string]string{}}
}

// run expands and parses items as settings_mmap_apply does: the filter applied first,
// the one with the highest rank, then the next, each filter's values in define order.
func (p *lmtpParser) run(items []lmtpItem) {
	slices.SortStableFunc(items, func(a, b lmtpItem) int { return cmp.Compare(b.rank, a.rank) })
	for _, it := range items {
		if p.err != nil {
			return
		}
		vars, kind := p.vars, "setting"
		if it.def.any {
			vars = p.anyVars
		}
		if it.def.typ == lmtpList {
			kind = "list key"
		}
		v, err := varExpand(it.raw, vars)
		if err != nil {
			p.err = fmt.Errorf("%sFailed to parse configuration: Failed to expand %s %s variables: %w", p.prefix, it.def.key, kind, err)
			return
		}
		if it.def.typ == lmtpList {
			if p.entries[it.def.key] == nil {
				p.entries[it.def.key] = map[string]string{}
			}
			p.entries[it.def.key][it.raw] = v
			continue
		}
		if err := parseSetting(it.def, v); err != nil {
			before := ""
			if v != it.raw {
				before = " (before expansion: " + it.raw + ")"
			}
			p.err = fmt.Errorf("%sFailed to parse configuration: Invalid setting %s=%s%s: %w", p.prefix, it.def.key, v, before, err)
			return
		}
		p.vals[it.def.key] = v
	}
}

// list is the list l with the entries p expanded.
func (p *lmtpParser) list(key string, l []string) []string {
	out := slices.Clone(l)
	for i, e := range out {
		if v, ok := p.entries[key][e]; ok {
			out[i] = v
		}
	}
	return out
}

// check fails a settings check function.
func (p *lmtpParser) check(failed bool, msg string) {
	if p.err == nil && failed {
		p.err = fmt.Errorf("%sInvalid settings: %s", p.prefix, msg)
	}
}

// parseSetting parses a value as its type in Dovecot.
func parseSetting(d lmtpDef, v string) error {
	var err error
	switch d.typ {
	case lmtpBool:
		_, err = doveconf.ParseBool(v)
	case lmtpUint:
		_, err = settingUint(v)
	case lmtpSize:
		_, err = doveconf.ParseSize(v)
	case lmtpTime:
		_, err = doveconf.ParseDuration(v)
	case lmtpEnum:
		if !slices.Contains(strings.Split(d.enum, ":"), v) {
			err = errors.New("Invalid value: " + v)
		}
	}
	return err
}

// settingUint is the SET_UINT parser: "unlimited" and "infinite", or str_to_uint with
// str_num_error's text.
func settingUint(v string) (uint64, error) {
	if v == "unlimited" || v == "infinite" {
		return math.MaxUint32, nil
	}
	if n, err := strconv.ParseUint(v, 10, 32); err == nil {
		return n, nil
	}
	digits := strings.TrimPrefix(v, "-")
	why := "Not a valid number"
	if digits != "" && strings.Trim(digits, "0123456789") == "" {
		why = "Number too large"
		if digits != v {
			why = "Number too small"
		}
	}
	return 0, textError(fmt.Sprintf("Invalid number %s: %s", v, why))
}

// lmtpSource gives a context's settings: value a setting and list a list.
type lmtpSource struct {
	value func(string) string
	list  func(string) []string
}

// lmtpSources gives the settings of st: those dovproxy reads in their own fields, and
// the rest from the run of doveconf.LMTPRawUserSettings.
func lmtpSources(st *doveconf.Settings) lmtpSource {
	x := st.LMTP
	list := func(k string) []string {
		switch k {
		case setMailPlugins:
			return x.MailPlugins
		case "login_trusted_networks":
			return st.LoginTrustedNetworksRaw
		}
		return x.RunLists[k]
	}
	return lmtpSource{list: list, value: func(k string) string {
		switch k {
		case setHostname:
			return x.Hostname
		case setRecipientDelimiter:
			return x.RecipientDelimiter
		case "lmtp_verbose_replies":
			return x.VerboseRaw
		case "mail_utf8_extensions":
			return x.MailUTF8Raw
		case "quota_mail_size":
			return x.QuotaMailSizeRaw
		case "login_greeting":
			return st.LoginGreeting
		}
		return x.Run[k]
	}}
}

// quotaRootSource gives a quota root's settings: its block's, and the rest from src.
func quotaRootSource(root doveconf.QuotaRoot, src lmtpSource) lmtpSource {
	return lmtpSource{list: src.list, value: func(k string) string {
		if v, ok := root.Set[k]; ok {
			return v
		}
		return src.value(k)
	}}
}

// quotaRootFilter is the filter text settings_get_filter gives a quota root.
func quotaRootFilter(name string) string {
	r := strings.NewReplacer("\\", "\\\\", "=", "\\e", "/", "\\s", " ", "\\_", ",", "\\+")
	return "quota/" + r.Replace(name)
}

// quotaDrivers are the quota backends Dovecot 2.4.5 registers, with fs quota.
var quotaDrivers = []string{"fs", "count", "imapc", "maildir"}

// lmtpExpand expands the settings Dovecot's lmtp reads for a connection in the order
// client_read_settings reads them, each failure with Dovecot's text. With raw it reads
// the raw mail user's first: its mail_user settings, the quota plugin's settings, which
// give the connection its message size limit, the quota roots' and the raw storage's
// mail_storage settings. Then come the lda settings and the lmtp settings, and the lmtp
// settings check.
func lmtpExpand(st *doveconf.Settings, vars map[string]string, raw *rawUser) (*doveconf.Settings, error) {
	x := st.LMTP
	pct := func(v string) bool { return strings.Contains(v, "%") }
	if !pct(x.Hostname) && !pct(x.RecipientDelimiter) && !pct(st.LoginGreeting) && x.MailUTF8Raw == "" && x.VerboseRaw == "" &&
		x.QuotaMailSizeRaw == "" && x.Run == nil && len(x.Ranks.Entries) == 0 &&
		!slices.ContainsFunc(st.LoginTrustedNetworksRaw, pct) && !slices.ContainsFunc(x.MailPlugins, pct) {
		return st, nil
	}
	out, lx := *st, *x
	out.LMTP = &lx
	src := lmtpSources(st)
	items := func(defs []lmtpDef) []lmtpItem { return lmtpItems(defs, x.Ranks, src, x.Ranks.Rank) }
	if raw != nil {
		mu := newLMTPParser(raw.serviceVars(), "Raw user initialization failed: mail_user settings: ")
		mu.run(items(lmtpMailUserDefs))
		if mu.err != nil {
			return nil, mu.err
		}
		plugins := mu.list("mail_plugins", x.MailPlugins)
		host := x.Hostname
		if v, ok := mu.vals["hostname"]; ok {
			host = v
		}
		uv := raw.userVars(host, x.BaseDir)
		if slices.Contains(plugins, "quota") {
			q := newLMTPParser(uv, "Raw user initialization failed: Failed to initialize quota: quota settings: ")
			q.run(items(lmtpQuotaDefs))
			if v, ok := q.vals["quota_mail_size"]; ok {
				lx.QuotaMailSize, _ = doveconf.ParseSize(v)
				q.check(lx.QuotaMailSize == 0, `quota_mail_size must not be 0. (Did you mean "unlimited"?)`)
			}
			if q.err != nil {
				return nil, q.err
			}
			for _, root := range x.QuotaRoots {
				rv := maps.Clone(uv)
				rv["event:quota"] = root.Name
				r := newLMTPParser(rv, "Raw user initialization failed: Failed to initialize quota: Quota root "+root.Name+
					": quota_root settings (filter="+quotaRootFilter(root.Name)+"): ")
				rootRank := func(k string) int {
					if _, ok := root.Set[k]; ok {
						return math.MaxInt
					}
					return x.Ranks.Rank(k)
				}
				r.run(lmtpItems(lmtpQuotaRootDefs, doveconf.LMTPRanks{}, quotaRootSource(root, src), rootRank))
				if v, ok := r.vals["quota_driver"]; ok {
					r.check(!slices.Contains(quotaDrivers, v), "Unknown quota_driver: "+v)
				}
				for _, k := range []string{"quota_storage_percentage", "quota_message_percentage"} {
					if v, ok := r.vals[k]; ok {
						n, _ := settingUint(v)
						r.check(n == 0, k+" must not be 0")
					}
				}
				if r.err != nil {
					return nil, r.err
				}
			}
		}
		ms := newLMTPParser(uv, "Couldn't create internal raw storage: mail_storage settings: ")
		ms.run(items(lmtpMailStorageDefs))
		mailStorageCheck(ms, x)
		if ms.err != nil {
			return nil, ms.err
		}
	}
	zero := false
	lda := newLMTPParser(vars, "lda settings: ")
	lda.run(items(lmtpLDADefs))
	if lda.err != nil {
		return nil, lda.err
	}
	if v, ok := lda.vals["hostname"]; ok {
		lx.Hostname = v
	}
	if v, ok := lda.vals["recipient_delimiter"]; ok {
		lx.RecipientDelimiter = v
	}
	lm := newLMTPParser(vars, "lmtp settings: ")
	lm.run(items(lmtpLMTPDefs))
	if lm.err != nil {
		return nil, lm.err
	}
	if v, ok := lm.vals["lmtp_verbose_replies"]; ok {
		lx.VerboseReplies, _ = doveconf.ParseBool(v)
	}
	if v, ok := lm.vals["lmtp_user_concurrency_limit"]; ok {
		n, _ := settingUint(v)
		zero = n == 0
	}
	if v, ok := lm.vals["login_greeting"]; ok {
		out.LoginGreeting = v
	}
	if slices.ContainsFunc(st.LoginTrustedNetworksRaw, pct) {
		entries := lm.list("login_trusted_networks", st.LoginTrustedNetworksRaw)
		var bad string
		var ok bool
		lx.TrustedNetworksError = ""
		if out.LoginTrustedNetworks, bad, ok = doveconf.TrustedNetworks(entries); !ok {
			lx.TrustedNetworksError = fmt.Sprintf("login_trusted_networks: Invalid network '%s'", bad)
		}
	}
	lx.MailPlugins = lm.list("mail_plugins", x.MailPlugins)
	if v, ok := lm.vals["mail_utf8_extensions"]; ok {
		lx.MailUTF8, _ = doveconf.ParseBool(v)
	}
	lm.check(zero, `lmtp_user_concurrency_limit must not be 0 (did you mean "unlimited"?)`)
	if lm.err != nil {
		return nil, lm.err
	}
	return &out, nil
}

// LMTPVarCheck checks the values with a variable that a connection's read of st
// expands: a filter or variable dovproxy does not port fails the load, except in a string
// dovproxy has no use for.
func LMTPVarCheck(st *doveconf.Settings) error {
	x := st.LMTP
	src := lmtpSources(st)
	var items []lmtpItem
	for _, defs := range [][]lmtpDef{lmtpMailUserDefs, lmtpMailStorageDefs, lmtpLDADefs, lmtpLMTPDefs} {
		items = append(items, lmtpItems(defs, x.Ranks, src, x.Ranks.Rank)...)
	}
	if slices.ContainsFunc(x.MailPlugins, func(p string) bool { return p == "quota" || strings.Contains(p, "%") }) {
		items = append(items, lmtpItems(lmtpQuotaDefs, x.Ranks, src, x.Ranks.Rank)...)
		for _, root := range x.QuotaRoots {
			items = append(items, lmtpItems(lmtpQuotaRootDefs, doveconf.LMTPRanks{}, quotaRootSource(root, src), x.Ranks.Rank)...)
		}
	}
	for _, it := range items {
		check := LMTPVarExpandCheck
		if it.def.any {
			check = LMTPAnyVarExpandCheck
		}
		if err := check(it.def.key, it.raw); err != nil {
			return err
		}
	}
	return nil
}

// mailStorageCheck is the part of mail_storage_settings_ext_check a value with a
// variable can fail, for the checks whose settings p expanded.
func mailStorageCheck(p *lmtpParser, x *doveconf.LMTPSettings) {
	val := func(k string) string {
		if v, ok := p.vals[k]; ok {
			return v
		}
		return x.Run[k]
	}
	changed := func(keys ...string) bool {
		for _, k := range keys {
			if _, ok := p.vals[k]; ok {
				return true
			}
			if _, ok := p.entries[k]; ok {
				return true
			}
		}
		return false
	}
	uint0 := func(k string) bool {
		n, err := settingUint(val(k))
		return changed(k) && err == nil && n == 0
	}
	idle, err := doveconf.ParseDuration(val("mailbox_idle_check_interval"))
	p.check(changed("mailbox_idle_check_interval") && err == nil && idle == 0, "mailbox_idle_check_interval must not be 0")
	for _, k := range []string{"mail_sort_max_read_count", "mail_vsize_bg_after_count", "mail_cache_max_header_name_length",
		"mail_cache_max_headers_count"} {
		p.check(uint0(k), k+" must not be 0")
	}
	if changed("mail_nfs_index", "mmap_disable", "mail_fsync") {
		nfs, _ := doveconf.ParseBool(val("mail_nfs_index"))
		mmapOff, _ := doveconf.ParseBool(val("mmap_disable"))
		p.check(nfs && !mmapOff, "mail_nfs_index=yes requires mmap_disable=yes")
		p.check(nfs && val("mail_fsync") != "always", "mail_nfs_index=yes requires mail_fsync=always")
	}
	if size, err := doveconf.ParseSize(val("mail_cache_max_size")); changed("mail_cache_max_size") && err == nil {
		p.check(size > 1<<30, "mail_cache_max_size can't be over 1 GB")
	}
	if n, err := settingUint(val("mail_cache_purge_delete_percentage")); changed("mail_cache_purge_delete_percentage") && err == nil {
		p.check(n > 100, "mail_cache_purge_delete_percentage can't be over 100")
	}
	for _, k := range []string{"mail_cache_fields", "mail_always_cache_fields", "mail_never_cache_fields"} {
		if !changed(k) {
			continue
		}
		fields := p.list(k, x.RunLists[k])
		for _, f := range fields {
			if len(f) >= 4 && strings.EqualFold(f[:4], "hdr.") && !headerNameValid(f[4:]) {
				p.check(true, fmt.Sprintf("Invalid %s: %s is not a valid header name", k, f[4:]))
			}
		}
		p.check(slices.Contains(fields, "*") && len(fields) > 1, fmt.Sprintf(`Invalid %s: has multiple values while having "*" set`, k))
	}
	if changed("mailbox_list_index_prefix", "mail_index_path") {
		prefix := val("mailbox_list_index_prefix")
		if i := strings.LastIndexByte(prefix, '/'); i >= 0 {
			p.check(!strings.HasPrefix(prefix[:i], "/") && val("mail_index_path") == "",
				"mailbox_list_index_prefix directory is relative, but mail_index_path is empty")
		}
	}
	p.check(changed("mailbox_root_directory_name") && strings.Contains(val("mailbox_root_directory_name"), "/"),
		"mailbox_root_directory_name must not contain '/'")
	for _, k := range []string{"mailbox_list_visible_escape_char", "mailbox_list_storage_escape_char"} {
		p.check(changed(k) && len(val(k)) > 1, k+" value must be a single character")
	}
}

// headerNameValid follows message_header_name_is_valid: printable US-ASCII without ':'.
func headerNameValid(name string) bool {
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < 33 || c > 126 || c == ':' {
			return false
		}
	}
	return true
}

// SNIName is the server name the client's TLS handshake sent.
func (c *LMTPConn) SNIName() string {
	if c.s.tls == nil {
		return ""
	}
	return cleanName(c.s.tls.ServerName)
}

// StartTLSAvailable follows lmtp's client_create: STARTTLS when the connection has no
// TLS, not even at the load balancer, and the lmtp service has a TLS context.
func (c *LMTPConn) StartTLSAvailable() bool {
	s := c.s
	if s.tls != nil || s.haproxied && s.proxyTLS {
		return false
	}
	base := s.cfg.Snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "")
	if base == nil || base.SSL == "no" {
		return false
	}
	b := s.cfg.TLS[base]
	return b != nil && b.Err == nil
}

// SetBye makes a drain end the session with f.
func (c *LMTPConn) SetBye(f func()) {
	c.s.mu.Lock()
	c.s.lmtpBye = f
	c.s.mu.Unlock()
}

// Hold makes a drain wait for the session until the time until; the zero time ends it.
func (c *LMTPConn) Hold(until time.Time) {
	var n int64
	if !until.IsZero() {
		n = until.UnixNano()
	}
	c.s.lmtpHeld.Store(n)
}

// HeldUntil is the time until which a drain waits for an LMTP session that has the
// client's data and owes its replies; the zero time when there is none.
func (s *Session) HeldUntil() time.Time {
	if n := s.lmtpHeld.Load(); n != 0 {
		return time.Unix(0, n)
	}
	return time.Time{}
}

func (c *LMTPConn) StartTLS(ctx context.Context, remote netip.AddrPort, xclient bool) error {
	return c.s.lmtpStartTLS(ctx, remote, xclient)
}

// lmtpConnName is the name of the SMTP server connection of a client at a, as
// connection_update_property_label gives it.
func lmtpConnName(a netip.AddrPort) string {
	if a.Addr().Is6() {
		return fmt.Sprintf("[%s]:%d", doveconf.IPString(a.Addr()), a.Port())
	}
	return fmt.Sprintf("%s:%d", a.Addr(), a.Port())
}

// lmtpStartTLS reads the TLS settings through lmtp's event as STARTTLS finds it: after
// XCLIENT it holds the local address and the client address XCLIENT gave.
func (s *Session) lmtpStartTLS(ctx context.Context, remote netip.AddrPort, xclient bool) error {
	s.lmtpLocal, s.lmtpRemote = netip.Addr{}, remote.Addr()
	if xclient {
		s.lmtpLocal = s.local.Addr()
	}
	s.st = s.settingsFor("")
	b := s.tlsBuilt()
	if b == nil || b.Err != nil {
		s.log.Error("Couldn't initialize SSL server for " + lmtpConnName(remote) + ": " + tlsErr(b))
		return errors.New("SSL Initialization failed")
	}
	s.deadline = time.Now().Add(lmtpHandshake)
	return s.startTLS(ctx, b)
}

// ImplicitTLS runs the TLS handshake of an ssl listener, which Dovecot's lmtp starts
// after it reads the settings, whatever their ssl.
func (c *LMTPConn) ImplicitTLS(ctx context.Context) bool {
	s := c.s
	if !s.ln.SSL {
		return true
	}
	b := s.tlsBuilt()
	if b == nil || b.Err != nil {
		s.log.Error("Couldn't initialize SSL server for " + lmtpConnName(s.client) + ": " + tlsErr(b))
		return false
	}
	s.deadline = time.Now().Add(lmtpHandshake)
	if err := s.startTLS(ctx, b); err != nil {
		s.log.Info("TLS handshake failed", "err", err)
		return false
	}
	return true
}

// serveLMTP runs an LMTP connection in the LMTP handler, which runs the TLS handshake
// of an ssl listener with ImplicitTLS.
func (s *Session) serveLMTP(ctx context.Context) {
	if s.d.LMTP == nil {
		s.log.Error("no LMTP handler")
		return
	}
	s.d.LMTP(ctx, &LMTPConn{s: s})
}
