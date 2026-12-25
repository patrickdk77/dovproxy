package doveconf

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
)

// LMTPSettings are the lmtp, lda and quota settings dovproxy reads for one context of
// protocol lmtp.
type LMTPSettings struct {
	Hostname           string
	RecipientDelimiter string
	Workarounds        []string
	MailPlugins        []string
	// QuotaMailSize is quota_mail_size in bytes, math.MaxUint64 for unlimited.
	QuotaMailSize uint64
	MailUTF8      bool
	// VerboseReplies is lmtp_verbose_replies.
	VerboseReplies bool
	// MailUTF8Raw, VerboseRaw and QuotaMailSizeRaw are the values with variables in
	// them, which a connection expands.
	MailUTF8Raw      string
	VerboseRaw       string
	QuotaMailSizeRaw string
	// Run holds the values of LMTPUnusedSettings, and for the context without a
	// local_name those of LMTPRawUserSettings too, RunLists their list settings and
	// QuotaRoots the quota blocks, in order. BaseDir is base_dir, which the raw mail
	// user's home is in. All of them come from a run a load makes only when the dump
	// sets one of these settings, or quota_mail_size, with a variable.
	Run        map[string]string
	RunLists   map[string][]string
	QuotaRoots []QuotaRoot
	BaseDir    string
	// Ranks are the filters that set the values a connection expands.
	Ranks LMTPRanks
	// TrustedNetworksError is Dovecot's error for the first login_trusted_networks
	// entry that is no network, or "".
	TrustedNetworksError string
}

// QuotaRoot is a quota block: its name and the settings it sets.
type QuotaRoot struct {
	Name string
	Set  map[string]string
}

// LMTPRanks tell for each value with a variable which filter level of the dump set it.
// A level's rank is its position in the dump, 0 for the top level: Dovecot's settings
// lookup applies the filter that comes later first, as the config process sorts
// filters by the order it creates them. A value no level sets is a default, -1.
type LMTPRanks struct {
	Values map[string]int
	// Entries are the list entries with a variable of every level that applies.
	// Dovecot expands each level's entries, even of a list a later level replaces.
	Entries map[string][]RankedEntry
}

// RankedEntry is a list entry and the rank of its level.
type RankedEntry struct {
	Entry string
	Rank  int
}

// Rank is the rank of the value of key, -1 for a default.
func (r LMTPRanks) Rank(key string) int {
	if n, ok := r.Values[key]; ok {
		return n
	}
	return -1
}

// LMTPUnusedSettings are the lda and lmtp settings dovproxy has no use for that
// Dovecot's lmtp expands at each connection, in define order.
var LMTPUnusedSettings = []string{
	"lda_original_recipient_header",
	"quota_full_tempfail",
	"lda_mailbox_autocreate",
	"lda_mailbox_autosubscribe",
	"lmtp_proxy",
	"lmtp_save_to_detail_mailbox",
	"lmtp_rcpt_check_quota",
	"lmtp_add_received_header",
	"lmtp_user_concurrency_limit",
	"lmtp_hdr_delivery_address",
	"lmtp_rawlog_dir",
	"lmtp_proxy_rawlog_dir",
	"mail_plugin_dir",
}

// LMTPRawUserSettings are the settings Dovecot's lmtp reads for the raw mail user it
// makes at each connection, beside those other runs read: the raw user's mail_user
// settings, the quota plugin's, the quota roots' and the raw storage's mail_storage
// settings. The storage's mail_driver, mailbox_list_layout and
// mail_full_filesystem_access are left out, as raw_storage_create_from_set overrides
// them.
var LMTPRawUserSettings = []string{
	"auth_socket_path", "mail_temp_dir", "mail_debug", "mail_uid", "mail_gid", "mail_home", "mail_chroot",
	"mail_access_groups", "mail_privileged_group", "valid_chroot_dirs", "first_valid_uid", "last_valid_uid",
	"first_valid_gid", "last_valid_gid", "mail_log_prefix", "postmaster_address",
	"quota_mailbox_count", "quota_mailbox_message_count", "quota_exceeded_message", "quota",
	"quota_driver", "quota_ignore", "quota_ignore_unlimited", "quota_enforce", "quota_hidden", "quota_storage_size",
	"quota_storage_percentage", "quota_storage_extra", "quota_storage_grace", "quota_message_count",
	"quota_message_percentage", "quota_warning_name", "quota_warning_resource", "quota_warning_threshold",
	"quota_over_status_lazy_check", "quota_over_status_current", "quota_over_status_mask",
	"mail_ext_attachment_path", "mail_ext_attachment_min_size", "mail_attachment_detection_options",
	"mail_prefetch_count", "mail_cache_fields", "mail_always_cache_fields", "mail_never_cache_fields",
	"mail_server_comment", "mail_server_admin", "mail_cache_unaccessed_field_drop", "mail_cache_record_max_size",
	"mail_cache_max_header_name_length", "mail_cache_max_headers_count", "mail_cache_max_size",
	"mail_cache_min_mail_count", "mail_cache_purge_min_size", "mail_cache_purge_delete_percentage",
	"mail_cache_purge_continued_percentage", "mail_cache_purge_header_continue_count",
	"mail_index_rewrite_min_log_bytes", "mail_index_rewrite_max_log_bytes", "mail_index_log_rotate_min_size",
	"mail_index_log_rotate_max_size", "mail_index_log_rotate_min_age", "mail_index_log2_max_age",
	"mailbox_idle_check_interval", "mail_max_keyword_length", "mail_max_lock_timeout", "mail_temp_scan_interval",
	"mail_vsize_bg_after_count", "mail_sort_max_read_count", "mail_save_crlf", "mail_fsync", "mmap_disable",
	"dotlock_use_excl", "mail_nfs_storage", "mail_nfs_index", "mailbox_list_index",
	"mailbox_list_index_very_dirty_syncs", "mailbox_list_index_include_inbox", "mailbox_list_index_prefix",
	"mailbox_list_iter_from_index_dir", "mailbox_list_drop_noselect", "mailbox_list_validate_fs_names",
	"mailbox_list_utf8", "mailbox_list_normalize_names_to_nfc", "mailbox_list_visible_escape_char",
	"mailbox_list_storage_escape_char", "mailbox_list_lost_mailbox_prefix", "mailbox_directory_name",
	"mailbox_directory_name_legacy", "mailbox_root_directory_name", "mailbox_subscriptions_filename", "mail_path",
	"mail_inbox_path", "mail_index_path", "mail_index_private_path", "mail_cache_path", "mail_control_path",
	"mail_volatile_path", "mail_alt_path", "mail_alt_check", "maildir_stat_dirs", "mail_shared_explicit_inbox",
	"lock_method",
}

// LMTPListSettings are the list settings among the ones a connection expands.
var LMTPListSettings = []string{"mail_access_groups", "valid_chroot_dirs", keyMailPlugins,
	"mail_attachment_detection_options", "mail_cache_fields", "mail_always_cache_fields", "mail_never_cache_fields",
	keyLoginTrustedNetworks}

var lmtpSettingNames = []string{
	keyHostname,
	"recipient_delimiter",
	keyLMTPClientWorkarounds,
	keyMailPlugins,
	"quota_mail_size",
	keyMailUTF8Extensions,
}

var lmtpListSettings = []string{keyLMTPClientWorkarounds, keyMailPlugins}

// FrontProtocols are the protocols dovproxy has client listeners for: the login
// protocols, and lmtp where the master binds an inet listener of service lmtp.
func (s *Snapshot) FrontProtocols() []string {
	if !s.LMTP || !slices.ContainsFunc(s.Listeners, func(ln Listener) bool { return ln.Protocol == protoLMTP && s.Binds(ln) }) {
		return s.Protocols
	}
	return append(slices.Clone(s.Protocols), protoLMTP)
}

type lmtpLoad struct {
	snap          *Snapshot
	dump          *Block
	defaults      *Block
	groups        []string
	remotes       []string
	names         []string
	rep           map[string]string
	nested        bool
	protoSetsRead bool
	results       map[ctxKey]*Settings
	named         map[ctxKey]*Settings
	lists         listBuilder
	exact         func(o RunOpts, args ...string) (*Block, *Block, error)
	run           func(o RunOpts, args ...string) (*Block, error)
	// fellBack: dump is the raw one, with only the login settings made exact.
	fellBack bool
	values   valueCheck
	// runs are the doveconf -f runs of the lmtp settings, in order.
	runs *[]filterRun
	// nameRuns are the runs of named, which the lmtp contexts take under collapse.
	nameRuns []filterRun
}

// loadLMTP reads service lmtp's listeners and the settings of every protocol lmtp
// context. It runs only when protocols lists lmtp, and checks the config for lmtp only
// when the master binds an inet listener of service lmtp, where dovproxy serves LMTP.
func (l *Loader) loadLMTP(ctx context.Context, ld lmtpLoad) error {
	snap := ld.snap
	snap.LMTP = true
	base, _, err := ld.exact(RunOpts{}, "-P", "-f", "protocol=master", "service/lmtp")
	if err != nil {
		return err
	}
	svc := base.Child(blockService, protoLMTP)
	if svc == nil {
		return fmt.Errorf("doveconf printed no service lmtp")
	}
	var lns []Listener
	for _, lb := range svc.Children("inet_listener") {
		ln, lerr := l.parseListener(protoLMTP, lb, svc, ld.dump, ld.defaults)
		if lerr != nil {
			return fmt.Errorf("service lmtp: %w", lerr)
		}
		if ln.Port > 0 {
			lns = append(lns, ln)
		}
	}
	if err = l.listenIPs(snap, lns); err != nil {
		return err
	}
	serve := slices.ContainsFunc(lns, snap.Binds)
	if serve {
		if err = nestedFilterError(ld.dump, []string{protoLMTP}, protoLMTP); err != nil {
			return err
		}
		if err = lmtpFilterError(ld.dump); err != nil {
			return err
		}
		if err = mappedTLSError(ld.dump); err != nil {
			return err
		}
	}
	if ld.fellBack {
		if err = l.exactLMTPLists(ctx, ld.dump); err != nil {
			return err
		}
	}
	var svcErr error
	ld.dump.Walk(func(_ []*Block, b *Block) {
		if !serve || b.Type != blockService || b.Name != protoLMTP || svcErr != nil {
			return
		}
		if key := serviceRead(b, ""); key != "" {
			svcErr = fmt.Errorf("service lmtp: %s is set in a service block, which dovproxy does not read", key)
		}
		for _, kv := range b.Settings {
			if slices.Contains(lmtpSettingNames, kv.Key) {
				svcErr = fmt.Errorf("service lmtp: %s is set in a service block, which dovproxy does not read", kv.Key)
			}
		}
	})
	if svcErr != nil {
		return svcErr
	}
	snap.Listeners = append(snap.Listeners, lns...)

	var jobs []job
	for _, g := range ld.groups {
		for _, r := range ld.remotes {
			jobs = append(jobs, newJob(protoLMTP, g, r, ""))
		}
	}
	res, runs, err := l.runJobs(ctx, jobs, ld.lists, RunOpts{})
	snap.Runs += len(jobs)
	if err != nil {
		return err
	}
	ld.runs = &runs
	lmtpRead := false
	ld.dump.Walk(func(_ []*Block, b *Block) {
		if b.Type == blockProtocol && b.Name == protoLMTP && setsRead(b, "") {
			lmtpRead = true
		}
	})
	collapse := !ld.nested && !ld.protoSetsRead && !lmtpRead
	for _, g := range ld.groups {
		for _, r := range ld.remotes {
			if !sameSettings(res[ctxKey{protoLMTP, g, r, ""}], ld.results[ctxKey{snap.Protocols[0], g, r, ""}]) {
				collapse = false
			}
		}
	}
	collapse = collapse && slices.Contains(ProtocolOrder, snap.Protocols[0])
	var reps []string
	for _, n := range ld.names {
		if ld.rep[n] == n {
			reps = append(reps, n)
		}
	}
	named := map[ctxKey]*Settings{}
	if collapse {
		for _, g := range ld.groups {
			for _, r := range ld.remotes {
				for _, n := range reps {
					named[ctxKey{protoLMTP, g, r, n}] = ld.named[ctxKey{snap.Protocols[0], g, r, n}]
				}
			}
		}
		for _, r := range ld.nameRuns {
			if r.f.proto == snap.Protocols[0] {
				r.f.proto = protoLMTP
				runs = append(runs, r)
			}
		}
	} else {
		var nameJobs []job
		for _, g := range ld.groups {
			for _, r := range ld.remotes {
				for _, n := range reps {
					nameJobs = append(nameJobs, newJob(protoLMTP, g, r, n))
				}
			}
		}
		var nameRuns []filterRun
		named, nameRuns, err = l.runJobs(ctx, nameJobs, ld.lists, RunOpts{})
		snap.Runs += len(nameJobs)
		if err != nil {
			return err
		}
		runs = append(runs, nameRuns...)
	}

	defaults, err := ld.run(RunOpts{}, append([]string{"-d", "-P"}, lmtpListSettings...)...)
	if err != nil {
		return err
	}
	// Dovecot's lmtp reads its settings through an event with no address fields, so the
	// lmtp settings come from one run without a local or remote filter, for every
	// context. A local_name block that sets one of them makes the named contexts run too.
	perName := false
	ld.dump.Walk(func(p []*Block, b *Block) {
		if b.Type != blockLocalName && !slices.ContainsFunc(p, func(a *Block) bool { return a.Type == blockLocalName }) {
			return
		}
		for _, kv := range b.Settings {
			if slices.Contains(lmtpSettingNames, kv.Key) {
				perName = true
			}
		}
		for _, c := range b.Blocks {
			if c.Name == "" && slices.Contains(lmtpSettingNames, c.Type) {
				perName = true
			}
		}
	})
	extraFor := func(name string) (*LMTPSettings, error) {
		filters := []string{"-f", filterProtocolLMTP}
		if name != "" {
			filters = append(filters, "-f", "local_name="+name)
		}
		blk, qerr := l.namedQuery(ctx, RunOpts{}, filters, lmtpSettingNames)
		snap.Runs++
		if qerr != nil {
			return nil, qerr
		}
		f := filterCtx{proto: protoLMTP, name: name}
		runs = append(runs, filterRun{f, blk})
		return parseLMTPSettings(blk, ld.dump, defaults, f, serve)
	}
	lx, err := extraFor("")
	if err != nil {
		return fmt.Errorf("protocol=lmtp: %w", err)
	}
	extras := map[string]*LMTPSettings{"": lx}
	for _, n := range reps {
		if !perName {
			extras[n] = lx
			continue
		}
		if extras[n], err = extraFor(n); err != nil {
			return fmt.Errorf("protocol=lmtp local_name=%s: %w", n, err)
		}
	}
	if err := l.lmtpVerbose(ctx, ld, reps, extras); err != nil {
		return err
	}
	if err := l.lmtpUnused(ctx, ld, reps, extras); err != nil {
		return err
	}
	if serve {
		if err := ld.values.check(runs, protoLMTP); err != nil {
			return err
		}
	}
	for _, n := range append([]string{""}, reps...) {
		if r := lmtpRanks(ld.dump, filterCtx{proto: protoLMTP, name: n}); r.Values != nil || r.Entries != nil {
			c := *extras[n]
			c.Ranks = r
			extras[n] = &c
		}
	}
	lx = extras[""]
	for _, g := range ld.groups {
		for _, r := range ld.remotes {
			k := ctxKey{protoLMTP, g, r, ""}
			ld.results[k] = withLMTP(res[k], lx)
			for _, n := range ld.names {
				ld.results[ctxKey{protoLMTP, g, r, n}] = withLMTP(named[ctxKey{protoLMTP, g, r, ld.rep[n]}], extras[ld.rep[n]])
			}
		}
	}
	return nil
}

// exactLMTPLists gives lmtp_client_workarounds and mail_plugins in the levels of dump
// that apply to lmtp what doveconf -x -h prints for them, as the -x dump shows them: a
// list on one line, or the entries of a list block.
func (l *Loader) exactLMTPLists(ctx context.Context, dump *Block) error {
	lmtp := filterCtx{proto: protoLMTP}
	var walk func(b *Block, path []PathElem) error
	walk = func(b *Block, path []PathElem) error {
		for _, key := range lmtpListSettings {
			for i := range b.Settings {
				kv := &b.Settings[i]
				if kv.Key != key || kv.Heredoc || !expands(kv.Raw) {
					continue
				}
				v, r, err := l.hValue(ctx, RunOpts{}, nil, path, kv, nil)
				if err != nil {
					return err
				}
				kv.Value, kv.Raw = v, r
			}
			for _, c := range b.Blocks {
				if c.Type != key || c.Name != "" || !slices.ContainsFunc(c.Settings, func(e KV) bool { return expands(e.Key) || expands(e.Raw) }) {
					continue
				}
				var lines []string
				for _, e := range c.Settings {
					lines = append(lines, e.Key+" = "+e.Raw)
				}
				kv := KV{Key: key, Raw: strings.Join(lines, "\n")}
				_, r, err := l.hValue(ctx, RunOpts{}, nil, path, &kv, nil)
				if err != nil {
					return err
				}
				entries, err := Parse([]byte(r))
				if err != nil {
					return fmt.Errorf("%s: doveconf -x -h printed a list dovproxy cannot read: %w", key, err)
				}
				c.Settings = entries.Settings
			}
		}
		for _, c := range b.Blocks {
			if c.Type == blockLocalName || c.Type == blockProtocol && lmtp.matches(c) {
				if err := walk(c, append(slices.Clone(path), PathElem{c.Type, c.Name})); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(dump, nil)
}

// lmtpUnused reads LMTPUnusedSettings and base_dir into extras with a run of their own,
// with LMTPRawUserSettings for the context without a local_name. A load makes the run
// only when the dump sets one of LMTPUnusedSettings or quota_mail_size with a variable,
// or one of LMTPRawUserSettings where the raw mail user reads it, and once more for each
// local_name whose block sets one of LMTPUnusedSettings.
func (l *Loader) lmtpUnused(ctx context.Context, ld lmtpLoad, reps []string, extras map[string]*LMTPSettings) error {
	names := append([]string{"base_dir"}, LMTPUnusedSettings...)
	need := false
	setBy := map[string]bool{}
	visit := func(p []*Block, b *Block) {
		owner := ""
		if b.Type == blockLocalName {
			owner = b.Name
		}
		for i := len(p) - 1; owner == "" && i >= 0; i-- {
			if p[i].Type == blockLocalName {
				owner = p[i].Name
			}
		}
		for _, kv := range b.Settings {
			if !slices.Contains(names, kv.Key) {
				if kv.Key == "quota_mail_size" && strings.Contains(kv.Value, "%") {
					need = true
				}
				continue
			}
			if strings.Contains(kv.Value, "%") {
				need = true
			}
			if owner != "" {
				setBy[owner] = true
			}
		}
	}
	visit(nil, ld.dump)
	ld.dump.Walk(visit)
	for _, b := range append(filterCtx{proto: protoLMTP}.levels(ld.dump), ld.dump) {
		if rawUserVariable(b) {
			need = true
		}
	}
	if !need {
		return nil
	}
	wide := append(slices.Clone(names), LMTPRawUserSettings...)
	read := func(name string) (*LMTPSettings, error) {
		filters := []string{"-f", filterProtocolLMTP}
		asked := names
		if name != "" {
			filters = append(filters, "-f", "local_name="+name)
		} else {
			asked = wide
		}
		blk, err := l.namedQuery(ctx, RunOpts{}, filters, asked)
		ld.snap.Runs++
		if err != nil {
			return nil, err
		}
		*ld.runs = append(*ld.runs, filterRun{filterCtx{proto: protoLMTP, name: name}, blk})
		x := *extras[name]
		x.BaseDir, _ = blk.Get("base_dir")
		x.Run, x.RunLists, x.QuotaRoots = map[string]string{}, map[string][]string{}, nil
		for _, kv := range blk.Settings {
			if !slices.Contains(LMTPListSettings, kv.Key) {
				x.Run[kv.Key] = kv.Value
			}
		}
		for _, k := range LMTPListSettings {
			if !slices.Contains(asked, k) {
				continue
			}
			var l boollist
			lv, err := levelOf(blk, k)
			if err != nil {
				return nil, err
			}
			l.apply(lv)
			x.RunLists[k] = l.items
		}
		for _, c := range blk.Children("quota") {
			if c.Name == "" {
				continue
			}
			q := QuotaRoot{Name: c.Name, Set: map[string]string{}}
			for _, kv := range c.Settings {
				q.Set["quota_"+kv.Key] = kv.Value
			}
			x.QuotaRoots = append(x.QuotaRoots, q)
		}
		return &x, nil
	}
	base, err := read("")
	if err != nil {
		return fmt.Errorf("protocol=lmtp: %w", err)
	}
	extras[""] = base
	setsOne := func(n string) bool {
		for owner := range setBy {
			if dnsMatchWildcard(n, owner) {
				return true
			}
		}
		return false
	}
	for _, n := range reps {
		if setsOne(n) {
			if extras[n], err = read(n); err != nil {
				return fmt.Errorf("protocol=lmtp local_name=%s: %w", n, err)
			}
			continue
		}
		c := *extras[n]
		c.BaseDir, c.Run, c.RunLists, c.QuotaRoots = base.BaseDir, base.Run, base.RunLists, base.QuotaRoots
		extras[n] = &c
	}
	return nil
}

// rawUserVariable is a level of the dump that sets one of LMTPRawUserSettings, an entry
// of one of its lists or a setting of a quota block with a variable.
func rawUserVariable(b *Block) bool {
	for _, kv := range b.Settings {
		if slices.Contains(LMTPRawUserSettings, kv.Key) && strings.Contains(kv.Value, "%") {
			return true
		}
	}
	for _, c := range b.Blocks {
		switch {
		case c.Type == "quota" && c.Name != "":
		case c.Name == "" && slices.Contains(LMTPRawUserSettings, c.Type) && slices.Contains(LMTPListSettings, c.Type):
		default:
			continue
		}
		for _, kv := range c.Settings {
			if strings.Contains(kv.Key, "%") || strings.Contains(kv.Value, "%") {
				return true
			}
		}
	}
	return false
}

// lmtpRanks are the ranks of the values with a variable of the levels of dump that
// apply to f.
func lmtpRanks(dump *Block, f filterCtx) LMTPRanks {
	type lv struct {
		b    *Block
		rank int
	}
	levels := []lv{}
	n := 0
	var walk func(b *Block)
	walk = func(b *Block) {
		for _, c := range b.Blocks {
			n++
			if !filterTypes[c.Type] || !f.matches(c) {
				continue
			}
			levels = append(levels, lv{c, n})
			walk(c)
		}
	}
	walk(dump)
	slices.SortStableFunc(levels, func(a, b lv) int { return b.rank - a.rank })
	levels = append(levels, lv{dump, 0})
	r := LMTPRanks{}
	seen := map[string]bool{}
	for _, l := range levels {
		for _, kv := range l.b.Settings {
			if slices.Contains(LMTPListSettings, kv.Key) || seen[kv.Key] {
				continue
			}
			seen[kv.Key] = true
			if strings.Contains(kv.Value, "%") {
				if r.Values == nil {
					r.Values = map[string]int{}
				}
				r.Values[kv.Key] = l.rank
			}
		}
		for _, k := range LMTPListSettings {
			ll, _ := levelOf(l.b, k)
			if ll == nil {
				continue
			}
			keys := ll.elems
			for _, e := range ll.entries {
				keys = append(keys, e.key)
			}
			for _, e := range keys {
				if strings.Contains(e, "%") {
					if r.Entries == nil {
						r.Entries = map[string][]RankedEntry{}
					}
					r.Entries[k] = append(r.Entries[k], RankedEntry{e, l.rank})
				}
			}
		}
	}
	return r
}

// lmtpVerbose reads lmtp_verbose_replies into extras, with a run of its own that a load
// makes only when the dump sets it, and once more for each local_name when a local_name
// block sets it.
func (l *Loader) lmtpVerbose(ctx context.Context, ld lmtpLoad, reps []string, extras map[string]*LMTPSettings) error {
	_, set := ld.dump.Get(keyLMTPVerboseReplies)
	perName := false
	ld.dump.Walk(func(p []*Block, b *Block) {
		for _, kv := range b.Settings {
			if kv.Key != keyLMTPVerboseReplies {
				continue
			}
			set = true
			if b.Type == blockLocalName || slices.ContainsFunc(p, func(a *Block) bool { return a.Type == blockLocalName }) {
				perName = true
			}
		}
	})
	if !set {
		return nil
	}
	read := func(name string) (*LMTPSettings, error) {
		filters := []string{"-f", filterProtocolLMTP}
		if name != "" {
			filters = append(filters, "-f", "local_name="+name)
		}
		blk, err := l.namedQuery(ctx, RunOpts{}, filters, []string{keyLMTPVerboseReplies})
		ld.snap.Runs++
		if err != nil {
			return nil, err
		}
		*ld.runs = append(*ld.runs, filterRun{filterCtx{proto: protoLMTP, name: name}, blk})
		x := *extras[name]
		v, _ := blk.Get(keyLMTPVerboseReplies)
		if strings.Contains(v, "%") {
			x.VerboseRaw = v
		} else if x.VerboseReplies, err = ParseBool(v); err != nil {
			return nil, fmt.Errorf("lmtp_verbose_replies: %w", err)
		}
		return &x, nil
	}
	base, err := read("")
	if err != nil {
		return fmt.Errorf("protocol=lmtp: %w", err)
	}
	extras[""] = base
	for _, n := range reps {
		if perName {
			if extras[n], err = read(n); err != nil {
				return fmt.Errorf("protocol=lmtp local_name=%s: %w", n, err)
			}
			continue
		}
		c := *extras[n]
		c.VerboseReplies, c.VerboseRaw = base.VerboseReplies, base.VerboseRaw
		extras[n] = &c
	}
	return nil
}

func withLMTP(st *Settings, x *LMTPSettings) *Settings {
	c := *st
	lx := *x
	if _, bad, ok := TrustedNetworks(st.LoginTrustedNetworksRaw); !ok {
		lx.TrustedNetworksError = fmt.Sprintf("login_trusted_networks: Invalid network '%s'", bad)
	}
	c.LMTP = &lx
	return &c
}

// parseLMTPSettings refuses an unknown workaround only where dovproxy serves LMTP:
// lmtp_settings_check fails each lmtp connection on one, and doveconf skips that check
// in a filter where a setting of the lmtp module holds a variable.
func parseLMTPSettings(b, dump, defaults *Block, f filterCtx, serve bool) (*LMTPSettings, error) {
	for _, n := range lmtpSettingNames {
		if _, ok := b.Get(n); !ok && b.Child(n, "") == nil {
			return nil, fmt.Errorf("doveconf printed no %s; the setting name is unknown to this Dovecot", n)
		}
	}
	x := &LMTPSettings{}
	x.Hostname, _ = b.Get(keyHostname)
	x.RecipientDelimiter, _ = b.Get("recipient_delimiter")
	var err error
	if x.Workarounds, err = mergedList(dump, defaults, f, keyLMTPClientWorkarounds); err != nil {
		return nil, err
	}
	if x.MailPlugins, err = mergedList(dump, defaults, f, keyMailPlugins); err != nil {
		return nil, err
	}
	for i, w := range x.Workarounds {
		x.Workarounds[i] = ASCIILower(w)
		if serve && x.Workarounds[i] != "whitespace-before-path" && x.Workarounds[i] != "mailbox-for-path" {
			return nil, fmt.Errorf("lmtp_client_workarounds: Unknown workaround: %s", w)
		}
	}
	u, _ := b.Get(keyMailUTF8Extensions)
	if strings.Contains(u, "%") {
		x.MailUTF8Raw = u
	} else if x.MailUTF8, err = ParseBool(u); err != nil {
		return nil, fmt.Errorf("mail_utf8_extensions: %w", err)
	}
	q, _ := b.Get("quota_mail_size")
	if strings.Contains(q, "%") {
		x.QuotaMailSizeRaw = q
	} else if x.QuotaMailSize, err = ParseSize(q); err != nil {
		return nil, fmt.Errorf("quota_mail_size: %w", err)
	}
	return x, nil
}

// ParseSize follows the SET_SIZE parser: "unlimited" and "infinite" are the largest
// value, anything else goes to str_parse_get_size.
func ParseSize(v string) (uint64, error) {
	if v == valUnlimited || v == valInfinite {
		return math.MaxUint64, nil
	}
	num, p, ok := parseUintPrefix(v)
	if !ok {
		return 0, dovecotError(fmt.Sprintf("Invalid size: %s", v))
	}
	p = strings.TrimLeft(p, " ")
	mult := uint64(1)
	if p != "" {
		switch p[0] | 0x20 {
		case 'b':
			p = p[1:]
		case 'k':
			mult, p = 1<<10, p[1:]
		case 'm':
			mult, p = 1<<20, p[1:]
		case 'g':
			mult, p = 1<<30, p[1:]
		case 't':
			mult, p = 1<<40, p[1:]
		}
	}
	if mult > 1 {
		if p != "" && p[0]|0x20 == 'i' {
			p = p[1:]
		}
		if p != "" && p[0]|0x20 == 'b' {
			p = p[1:]
		}
	}
	if p != "" {
		return 0, dovecotError(fmt.Sprintf("Invalid size: %s", v))
	}
	if num > math.MaxUint64/mult {
		return 0, dovecotError(fmt.Sprintf("Size is too large: %s", v))
	}
	return num * mult, nil
}
