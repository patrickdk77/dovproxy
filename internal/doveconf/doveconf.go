package doveconf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

var LoginServices = map[string]string{
	"imap":  "imap-login",
	"pop3":  "pop3-login",
	"sieve": "managesieve-login",
}

var ProtocolOrder = []string{"imap", "pop3", "sieve"}

type Listener struct {
	Protocol    string
	Name        string
	NameSetting string
	Port        int
	SSL         bool
	HAProxy     bool
	Listen      []string
	ListenSet   bool
}

type Settings struct {
	SSL                   string
	CertFile              string
	KeyFile               string
	KeyPassword           string
	AltCertFile           string
	AltKeyFile            string
	DHFile                string
	CAFile                string
	RequestClientCert     string
	FingerprintHash       string
	RequireCRL            bool
	CertUsernameField     string
	MinProtocol           string
	CipherList            string
	CipherSuites          string
	CurveList             string
	PreferCiphers         string
	SSLOptions            string
	CryptoDevice          string
	ClientCAFile          string
	ClientCADir           string
	ClientCertFile        string
	ClientKeyFile         string
	ClientKeyPassword     string
	AuthRequireClientCert bool
	AuthUsernameFromCert  bool
	AllowCleartext        bool
	LoginTrustedNetworks  []Network
	// LoginTrustedNetworksRaw are the entries as written, for expansion per connection.
	LoginTrustedNetworksRaw []string
	HAProxyTrustedNetworks  []Network
	// HAProxyTrustedNetworksRaw and HAProxyTimeoutRaw are the values as written; with
	// variables in them the login process expands them at startup, and the parsed field
	// is not set.
	HAProxyTrustedNetworksRaw string
	HAProxyTimeout            time.Duration
	HAProxyTimeoutRaw         string
	LoginGreeting             string
	SieveCapability           string
	NotifyCapability          string
	ExtlistsCapability        string
	ImplementationString      string
	IMAPCapability            string
	// IMAPCapabilityOther is the list with the other imap_literal_minus, which applies
	// when the connection began with that value (imap_client_create's override).
	IMAPCapabilityOther string
	IMAPLiteralMinus    bool
	IMAPIDSend          [][2]string
	IMAPIDRetain        bool
	// Warnings are network list entries the login processes refuse and stop at.
	Warnings []string

	// RequireCRLRaw and ClientRequireValidCert hold a value with a variable as written;
	// the login process expands it before it parses it.
	RequireCRLRaw, ClientRequireValidCert string
	// LoginUnused are the login settings dovproxy has no use for whose values hold a
	// variable, as name and value, one entry for each element of a list. The login
	// process expands them at every lookup, and an error fails the lookup.
	LoginUnused [][2]string
}

var settingNames = []string{
	"ssl",
	"ssl_server_cert_file",
	"ssl_server_key_file",
	"ssl_server_key_password",
	"ssl_server_alt_cert_file",
	"ssl_server_alt_key_file",
	"ssl_server_dh_file",
	"ssl_server_ca_file",
	"ssl_server_request_client_cert",
	"ssl_peer_certificate_fingerprint_hash",
	"ssl_server_require_crl",
	"ssl_server_cert_username_field",
	"ssl_min_protocol",
	"ssl_cipher_list",
	"ssl_cipher_suites",
	"ssl_curve_list",
	"ssl_server_prefer_ciphers",
	"ssl_options",
	"ssl_crypto_device",
	"ssl_client_ca_file",
	"ssl_client_ca_dir",
	"ssl_client_cert_file",
	"ssl_client_key_file",
	"ssl_client_key_password",
	"auth_ssl_require_client_cert",
	"auth_ssl_username_from_cert",
	"auth_allow_cleartext",
	"login_trusted_networks",
	"haproxy_trusted_networks",
	"haproxy_timeout",
	"login_greeting",
	"managesieve_sieve_capability",
	"managesieve_notify_capability",
	"managesieve_extlists_capability",
	"managesieve_implementation_string",
	"imap_capability",
	"imap_literal_minus",
	"imap4rev2_enable",
	"imap_id_send",
	"imap_id_retain",
}

// listSettings are built from the -n dump and the defaults, because a named query
// prints only the most specific level of a list and Dovecot merges the levels.
var listSettings = []string{
	"login_trusted_networks",
	"managesieve_sieve_capability",
	"managesieve_notify_capability",
	"managesieve_extlists_capability",
	"imap_id_send",
}

type Runner interface {
	Run(ctx context.Context, args ...string) ([]byte, error)
}

// RunOpts are the ways a run may differ from Run's: -x.
type RunOpts struct {
	// Raw leaves -x out, so <file and $ENV: values print as written, on one line.
	Raw bool
}

// OptsRunner can also run doveconf without -x.
type OptsRunner interface {
	Runner
	RunOpts(ctx context.Context, o RunOpts, args ...string) ([]byte, error)
}

type ExecRunner struct {
	Path    string
	Config  string
	Timeout time.Duration
}

func (r ExecRunner) Run(ctx context.Context, args ...string) ([]byte, error) {
	return r.RunOpts(ctx, RunOpts{}, args...)
}

func (r ExecRunner) RunOpts(ctx context.Context, o RunOpts, args ...string) ([]byte, error) {
	t := r.Timeout
	if t <= 0 {
		t = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	// -x expands $ENV:, $SET: and <file values and makes file paths absolute, as the
	// config process does for Dovecot itself, and fails on a file that is missing.
	full := append([]string{"-x", "-c", r.Config}, args...)
	if o.Raw {
		full = full[1:]
	}
	cmd := exec.CommandContext(ctx, r.Path, full...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("doveconf %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// FileRefs are the files the <file values of a raw `doveconf -n` dump name, as doveconf
// prints them without -x, in order and without repeats. fix_relative_path takes a
// relative path in the directory of the file that holds it, which the dump does not
// say. FileRefs takes it in dir, the directory of dovecot.conf, only where the file
// there holds what x, the -x dump, shows for that setting. The other relative paths
// come back in unwatched, as written.
func FileRefs(raw, x []byte, dir string) (refs, unwatched []string) {
	found, missed := map[string]bool{}, map[string]bool{}
	rb, err := Parse(raw)
	xb, xerr := Parse(x)
	if err == nil && xerr == nil && x != nil && sameShape(rb, xb) {
		var walk func(r, x *Block)
		walk = func(r, x *Block) {
			for i, kv := range r.Settings {
				p, ok := strings.CutPrefix(kv.Value, "<")
				if !ok || strings.HasPrefix(p, "<") || strings.HasPrefix(p, "/") {
					continue
				}
				if c, err := os.ReadFile(dir + "/" + p); err == nil && string(c) == x.Settings[i].Value {
					found[p] = true
				} else {
					missed[p] = true
				}
			}
			for i := range r.Blocks {
				walk(r.Blocks[i], x.Blocks[i])
			}
		}
		walk(rb, xb)
	}
	for _, l := range strings.Split(string(raw), "\n") {
		_, v, ok := strings.Cut(l, " = ")
		if !ok || !strings.HasPrefix(v, "<") || strings.HasPrefix(v, "<<") {
			continue
		}
		p := v[1:]
		switch {
		case strings.HasPrefix(p, "/"):
			refs = append(refs, p)
		case found[p]:
			refs = append(refs, dir+"/"+p)
		}
		if !strings.HasPrefix(p, "/") && (!found[p] || missed[p]) {
			unwatched = append(unwatched, p)
		}
	}
	slices.Sort(refs)
	slices.Sort(unwatched)
	return slices.Compact(refs), slices.Compact(unwatched)
}

type Loader struct {
	Runner   Runner
	Parallel int
	// Expand expands a setting the master reads as settings_get does. Without it
	// nothing is expanded.
	Expand func(setting, value string) (string, error)
	// ConfigFile is the config path doveconf runs with, which a relative <file value
	// is read from.
	ConfigFile string
}

type ctxKey struct {
	proto  string
	group  string
	remote string
	name   string
}

// netGroups maps an address to the run for the set of blocks containing it.
type netGroups struct {
	nets []Network
	rep  map[string]string
}

func (g netGroups) key(ip netip.Addr) string {
	var parts []string
	for _, n := range g.nets {
		if n.Contains(ip) {
			parts = append(parts, n.String())
		}
	}
	return strings.Join(parts, ",")
}

func (g netGroups) of(ip netip.Addr) string { return g.rep[g.key(ip)] }

type Snapshot struct {
	Protocols []string
	Listen    []string
	// GlobalSSL is ssl with no filter, which the master reads to decide whether to
	// bind ssl listeners at all.
	GlobalSSL  string
	Listeners  []Listener
	LocalNames []string
	Warnings   []string
	Runs       int
	local      netGroups
	remote     netGroups
	contexts   map[ctxKey]*Settings

	// HealthCheck are the inet listeners of service health-check. dovproxy binds none of
	// them; the backend probe uses them.
	HealthCheck []Listener
}

// For a PROXY connection local and remote come from the header, as in Dovecot.
func (s *Snapshot) Settings(proto string, local, remote netip.Addr, name string) *Settings {
	g, r := s.local.of(local), s.remote.of(remote)
	if name != "" {
		if m := s.matchName(name); m != "" {
			if st, ok := s.contexts[ctxKey{proto, g, r, m}]; ok {
				return st
			}
		}
	}
	return s.contexts[ctxKey{proto, g, r, ""}]
}

func (s *Snapshot) matchName(name string) string {
	for _, n := range s.LocalNames {
		if !strings.Contains(n, "*") && dnsMatchWildcard(name, n) {
			return n
		}
	}
	for _, n := range s.LocalNames {
		if strings.Contains(n, "*") && dnsMatchWildcard(name, n) {
			return n
		}
	}
	return ""
}

// dnsMatchWildcard follows dns_match_wildcard in Dovecot 2.4.5 dns-util.c.
func dnsMatchWildcard(name, mask string) bool {
	i, j := 0, 0
	for i < len(name) && j < len(mask) {
		switch mask[j] {
		case '*':
			k := strings.IndexByte(name[i:], '.')
			if k < 0 || j+1 >= len(mask) || mask[j+1] != '.' {
				return false
			}
			i += k
			j++
		case '?':
		default:
			if lowerASCII(name[i]) != lowerASCII(mask[j]) {
				return false
			}
		}
		i++
		j++
	}
	if j < len(mask) && mask[j] == '*' {
		j++
	}
	return i == len(name) && j == len(mask)
}

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

func (s *Snapshot) AllSettings() []*Settings { return s.SettingsOf("") }

// NamedGroup is the settings a local_name block selects, with the settings of every
// context of the same protocol, local group and remote group, named or not.
type NamedGroup struct {
	Named *Settings
	Group []*Settings
}

// NamedSettings are the settings each local_name block selects for proto, each with its
// group's.
func (s *Snapshot) NamedSettings(proto string) []NamedGroup {
	var keys []ctxKey
	for k := range s.contexts {
		if k.proto == proto && k.name != "" {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b ctxKey) int {
		return strings.Compare(a.group+"\x00"+a.remote+"\x00"+a.name, b.group+"\x00"+b.remote+"\x00"+b.name)
	})
	var out []NamedGroup
	for _, k := range keys {
		g := NamedGroup{Named: s.contexts[k]}
		for o, st := range s.contexts {
			if o.proto == k.proto && o.group == k.group && o.remote == k.remote {
				g.Group = append(g.Group, st)
			}
		}
		out = append(out, g)
	}
	return out
}

// SettingsOf are the distinct settings of proto's contexts, or of all with "".
func (s *Snapshot) SettingsOf(proto string) []*Settings {
	var out []*Settings
	seen := map[*Settings]bool{}
	keys := make([]ctxKey, 0, len(s.contexts))
	for k := range s.contexts {
		if proto == "" || k.proto == proto {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b ctxKey) int {
		return strings.Compare(a.proto+"\x00"+a.group+"\x00"+a.remote+"\x00"+a.name, b.proto+"\x00"+b.group+"\x00"+b.remote+"\x00"+b.name)
	})
	for _, k := range keys {
		if st := s.contexts[k]; !seen[st] {
			seen[st] = true
			out = append(out, st)
		}
	}
	return out
}

func (l *Loader) Load(ctx context.Context) (*Snapshot, error) {
	snap := &Snapshot{contexts: map[ctxKey]*Settings{}}
	run := func(o RunOpts, args ...string) (*Block, error) {
		snap.Runs++
		out, err := l.exec(ctx, o, args...)
		if err != nil {
			return nil, err
		}
		return l.parseOut(ctx, out, o, nil)
	}
	// exact runs args with -x and, when the runner can, without it too, and returns the
	// -x output read exactly and the raw one. -x output that does not parse had a value
	// over several lines too.
	exact := func(o RunOpts, args ...string) (*Block, *Block, error) {
		snap.Runs++
		out, err := l.exec(ctx, o, args...)
		if err != nil {
			return nil, nil, err
		}
		x, perr := l.parseOut(ctx, out, o, nil)
		if !l.canRaw() {
			return x, nil, perr
		}
		ro := o
		ro.Raw = true
		raw, err := run(ro, args...)
		if err != nil {
			return nil, nil, err
		}
		if perr != nil {
			x = nil
		}
		x, err = l.exactTree(ctx, x, raw, o)
		return x, raw, err
	}

	dump, rawDump, err := exact(RunOpts{}, "-P", "-n")
	if err != nil {
		return nil, err
	}
	redefined := map[string]bool{}
	if labels := builtinLabels(dump); len(labels) > 0 {
		groups, err := run(RunOpts{}, append([]string{"-P", "-n"}, labels...)...)
		if err != nil {
			return nil, err
		}
		for _, b := range groups.Blocks {
			if b.Type == "group" {
				redefined[b.Name] = true
			}
		}
	}
	if err := groupError(dump, redefined); err != nil {
		return nil, err
	}
	var localNets, remoteNets []Network
	var walkErr error
	nameShape := map[string]string{}
	sharedNames := true
	nested := false
	protoSetsRead := false
	filterSetsRead := false
	seenName := map[string]bool{}
	dump.Walk(func(p []*Block, b *Block) {
		switch b.Type {
		case "local_name":
			if !seenName[b.Name] {
				seenName[b.Name] = true
				snap.LocalNames = append(snap.LocalNames, b.Name)
			}
			if strings.ContainsAny(b.Name, "*?") {
				if !strings.HasPrefix(b.Name, "*.") || strings.ContainsAny(b.Name[2:], "*?") {
					walkErr = fmt.Errorf("local_name %s: dovproxy supports a wildcard only as a leading \"*.\"", b.Name)
				}
				sharedNames = false
			}
			if len(p) > 0 || hasFilter(b) {
				sharedNames = false
			}
			for _, a := range p {
				if a.Type == "protocol" {
					nested = true
				}
			}
			if rawDump == nil {
				nameShape[b.Name] += blockShape(b)
			}
		case "local", "remote":
			if setsRead(b, "") {
				filterSetsRead = true
			}
			pfx, ok := ParseNetRange(b.Name)
			switch {
			case !ok:
				walkErr = fmt.Errorf("%s %s: not an IP address or network", b.Type, b.Name)
			case pfx.Prefix.Addr().Is4In6():
				// net_is_in_network compares a mapped address as IPv4 and the network
				// as written, so a block named by a mapped network applies to nothing.
			case b.Type == "local":
				localNets = append(localNets, pfx)
			default:
				remoteNets = append(remoteNets, pfx)
			}
		case "protocol":
			for _, a := range p {
				if a.Type == "local_name" {
					nested = true
				}
			}
			if (slices.Contains(ProtocolOrder, b.Name) || strings.HasPrefix(b.Name, "!")) && setsRead(b, "") {
				protoSetsRead = true
			}
		}
	})
	if walkErr != nil {
		return nil, walkErr
	}
	if err := nestedFilterError(dump); err != nil {
		return nil, err
	}
	// The raw dump's values tell blocks apart in every environment.
	if rawDump != nil {
		rawDump.Walk(func(_ []*Block, b *Block) {
			if b.Type == "local_name" {
				nameShape[b.Name] += blockShape(b)
			}
		})
	}
	// Among blocks at one depth the later wins, so a filter block between two names can tell them apart.
	if protoSetsRead || filterSetsRead {
		sharedNames = false
	}

	defaults, err := run(RunOpts{}, append([]string{"-d", "-P", "listen", "protocols", "ssl", "service/imap-login"}, listSettings...)...)
	if err != nil {
		return nil, err
	}
	// The master reads its own settings as protocol "master", so a "protocol !p" block
	// applies to them. A named query prints only the most specific level of a list, so
	// listen comes from the -n dump's levels.
	master := filterCtx{proto: "master"}
	base, _, err := exact(RunOpts{}, "-P", "-f", "protocol=master", "listen", "protocols", "ssl",
		"service/imap-login", "service/pop3-login", "service/managesieve-login")
	if err != nil {
		return nil, err
	}
	var ok bool
	if snap.GlobalSSL, ok = base.Get("ssl"); !ok {
		snap.GlobalSSL, _ = defaults.Get("ssl")
	}
	if _, ok := base.Get("listen"); !ok && base.Child("listen", "") == nil {
		return nil, errors.New("doveconf printed no listen setting")
	}
	if _, ok := base.Get("protocols"); !ok && base.Child("protocols", "") == nil {
		return nil, errors.New("doveconf printed no protocols setting")
	}
	if snap.Listen, err = mergedList(dump, defaults, master, "listen"); err != nil {
		return nil, err
	}
	if snap.Listen, err = l.masterList("listen", snap.Listen); err != nil {
		return nil, err
	}
	enabled, err := mergedList(dump, defaults, master, "protocols")
	if err != nil {
		return nil, err
	}
	protos := strings.Join(enabled, " ")
	for _, p := range ProtocolOrder {
		if !slices.Contains(enabled, p) {
			continue
		}
		snap.Protocols = append(snap.Protocols, p)
		svc := base.Child("service", LoginServices[p])
		if svc == nil {
			return nil, fmt.Errorf("doveconf printed no service %s", LoginServices[p])
		}
		for _, lb := range svc.Children("inet_listener") {
			ln, err := l.parseListener(p, lb, svc, dump, defaults)
			if err != nil {
				return nil, err
			}
			if ln.Port > 0 {
				snap.Listeners = append(snap.Listeners, ln)
			}
		}
	}
	if len(snap.Protocols) == 0 {
		return nil, fmt.Errorf("protocols = %s enables none of imap, pop3 and sieve", protos)
	}
	if snap.HealthCheck, err = l.healthCheck(dump); err != nil {
		return nil, err
	}
	var svcErr error
	dump.Walk(func(_ []*Block, b *Block) {
		if b.Type != "service" || svcErr != nil {
			return
		}
		for _, p := range snap.Protocols {
			if name := LoginServices[p]; b.Name == name {
				if key := serviceRead(b, ""); key != "" {
					svcErr = fmt.Errorf("service %s: %s is set in a service block, which dovproxy does not read", name, key)
				}
			}
		}
	})
	if svcErr != nil {
		return nil, svcErr
	}

	if err := l.listenIPs(snap.Listeners); err != nil {
		return nil, err
	}
	snap.local = buildGroups(localNets)
	snap.remote = buildGroups(remoteNets)
	groups, remotes := snap.local.reps(), snap.remote.reps()

	baseJobs := []job{}
	for _, p := range snap.Protocols {
		for _, g := range groups {
			for _, r := range remotes {
				baseJobs = append(baseJobs, newJob(p, g, r, ""))
			}
		}
	}
	lists := listBuilder{dump: dump, defaults: defaults}
	results, err := l.runJobs(ctx, baseJobs, lists, RunOpts{})
	snap.Runs += len(baseJobs)
	if err != nil {
		return nil, err
	}
	// Dovecot lets a later protocol block override a local_name block.
	collapse := !nested && !protoSetsRead
	for _, g := range groups {
		for _, r := range remotes {
			first := results[ctxKey{snap.Protocols[0], g, r, ""}]
			for _, p := range snap.Protocols[1:] {
				if !sameSettings(first, results[ctxKey{p, g, r, ""}]) {
					collapse = false
				}
			}
		}
	}
	rep := map[string]string{}
	var reps []string
	byShape := map[string]string{}
	for _, n := range snap.LocalNames {
		r := n
		if sharedNames {
			if prev, ok := byShape[nameShape[n]]; ok {
				r = prev
			} else {
				byShape[nameShape[n]] = n
			}
		}
		rep[n] = r
		if r == n {
			reps = append(reps, n)
		}
	}
	nameProtos := snap.Protocols
	if collapse {
		nameProtos = snap.Protocols[:1]
	}
	var nameJobs []job
	for _, p := range nameProtos {
		for _, g := range groups {
			for _, r := range remotes {
				for _, n := range reps {
					nameJobs = append(nameJobs, newJob(p, g, r, n))
				}
			}
		}
	}
	named, err := l.runJobs(ctx, nameJobs, lists, RunOpts{})
	snap.Runs += len(nameJobs)
	if err != nil {
		return nil, err
	}
	for _, p := range snap.Protocols {
		for _, g := range groups {
			for _, r := range remotes {
				for _, n := range snap.LocalNames {
					src := p
					if collapse {
						src = snap.Protocols[0]
					}
					results[ctxKey{p, g, r, n}] = named[ctxKey{src, g, r, rep[n]}]
				}
			}
		}
	}
	uniq := map[string]*Settings{}
	for k, st := range results {
		raw, err := json.Marshal(st)
		if err != nil {
			return nil, err
		}
		// Each protocol has its own: what the login process makes of a setting depends on it.
		id := k.proto + "\x00" + string(raw)
		if u, ok := uniq[id]; ok {
			st = u
		} else {
			// One run can stand for several protocols; each gets its own copy.
			c := *st
			st = &c
			uniq[id] = st
			for _, w := range st.Warnings {
				if !slices.Contains(snap.Warnings, w) {
					snap.Warnings = append(snap.Warnings, w)
				}
			}
		}
		snap.contexts[k] = st
	}
	slices.Sort(snap.Warnings)
	return snap, nil
}

// Prefixes nest or are disjoint, so an address in none of a prefix's sub-prefixes stands
// for it. A network with a scope stands for the addresses with that scope.
func buildGroups(nets []Network) netGroups {
	nets = slices.Compact(slices.SortedFunc(slices.Values(nets), func(a, b Network) int {
		if c := a.Prefix.Addr().Compare(b.Prefix.Addr()); c != 0 {
			return c
		}
		if c := a.Prefix.Bits() - b.Prefix.Bits(); c != 0 {
			return c
		}
		return strings.Compare(a.Scope, b.Scope)
	}))
	g := netGroups{nets: nets, rep: map[string]string{"": ""}}
	for _, n := range nets {
		p := n.Prefix
		var inner []netip.Prefix
		for _, c := range nets {
			if c.Prefix.Bits() > p.Bits() && p.Contains(c.Prefix.Addr()) {
				inner = append(inner, c.Prefix)
			}
		}
		cands := []netip.Addr{p.Addr()}
		for _, c := range inner {
			if a := lastAddr(c).Next(); a.IsValid() && p.Contains(a) {
				cands = append(cands, a)
			}
		}
		for _, a := range cands {
			if !slices.ContainsFunc(inner, func(c netip.Prefix) bool { return c.Contains(a) }) {
				if n.Scope != "" {
					a = a.WithZone(n.Scope)
				}
				if k := g.key(a); g.rep[k] == "" {
					g.rep[k] = a.String()
				}
				break
			}
		}
	}
	return g
}

func (g netGroups) reps() []string {
	var out []string
	for _, r := range g.rep {
		out = append(out, r)
	}
	slices.Sort(out)
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// dumpSettings are read from the -n dump's levels for each context, for their
// variables alone.
var dumpSettings = []string{"login_source_ips", "login_proxy_notify_path", "login_plugin_dir", "login_plugins",
	"login_proxy_rawlog_dir", "login_socket_path", "ssl_client_require_valid_cert"}

var readSetting = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range append(slices.Clone(settingNames), dumpSettings...) {
		m[n] = true
	}
	return m
}()

// doveconf -n prints ssl_server_cert_file as cert_file in an ssl_server block.
func setsRead(b *Block, prefix string) bool {
	for _, kv := range b.Settings {
		if readSetting[prefix+kv.Key] {
			return true
		}
	}
	for _, c := range b.Blocks {
		if c.Name == "" && readSetting[prefix+c.Type] {
			return true
		}
		p := prefix
		if !filterTypes[c.Type] {
			p = prefix + c.Type + "_"
		}
		if setsRead(c, p) {
			return true
		}
	}
	return false
}

// readSettings adds the settings dovproxy reads that b sets itself, outside its filter
// blocks, to out.
func readSettings(b *Block, prefix string, out map[string]bool) map[string]bool {
	for _, kv := range b.Settings {
		if readSetting[prefix+kv.Key] {
			out[prefix+kv.Key] = true
		}
	}
	for _, c := range b.Blocks {
		switch {
		case filterTypes[c.Type]:
		case c.Name == "" && readSetting[prefix+c.Type]:
			out[prefix+c.Type] = true
		default:
			readSettings(c, prefix+c.Type+"_", out)
		}
	}
	return out
}

// nestedFilterError refuses a filter block nested in another filter block where
// doveconf -f and the login process may take a setting dovproxy reads from different
// blocks. The login process applies the matching blocks in the order of the file.
// config_parse_merge_filters applies the blocks that are not nested first, then the
// nested ones, and merges a nested block into a top-level block with the same filter.
func nestedFilterError(dump *Block) error {
	type filterBlock struct {
		path []*Block
		b    *Block
		top  int
		sets map[string]bool
	}
	var fbs []filterBlock
	top := -1
	dump.Walk(func(p []*Block, b *Block) {
		if len(p) == 0 {
			top++
		}
		if filterTypes[b.Type] && !slices.ContainsFunc(p, func(a *Block) bool { return !filterTypes[a.Type] }) {
			fbs = append(fbs, filterBlock{slices.Clone(p), b, top, readSettings(b, "", map[string]bool{})})
		}
	})
	name := func(f filterBlock) string { return blockName(f.path, f.b) }
	related := func(a, b filterBlock) bool { return slices.Contains(a.path, b.b) || slices.Contains(b.path, a.b) }
	for i, c := range fbs {
		if len(c.path) == 0 || !setsRead(c.b, "") {
			continue
		}
		for _, o := range fbs {
			if len(o.path) == 0 && o.b.Type == c.b.Type && o.b.Name == c.b.Name {
				return fmt.Errorf("%s: dovproxy does not support a nested filter block with the filter of a top-level block: doveconf -f merges it into %s, where the login process applies it on its own", name(c), name(o))
			}
		}
		for _, k := range slices.Sorted(maps.Keys(c.sets)) {
			for j, o := range fbs {
				if j == i || !o.sets[k] || related(c, o) || len(o.path) == 0 && o.top < c.top {
					continue
				}
				return fmt.Errorf("%s: dovproxy does not support a nested filter block that sets %s where %s sets it too: doveconf -f applies nested blocks after the others, where the login process applies them in the order of the file", name(c), k, name(o))
			}
		}
	}
	return nil
}

func blockName(path []*Block, b *Block) string {
	s := ""
	for _, a := range append(slices.Clone(path), b) {
		s += strings.TrimSpace(a.Type+" "+a.Name) + " { "
	}
	return s + strings.TrimSpace(strings.Repeat("} ", len(path)+1))
}

// builtinGroups are the groups Dovecot defines itself, in default-settings-import.h.
// They hold only metric blocks and namespace inbox with its inbox setting and mailbox
// blocks, and dovproxy reads neither. doveconf -n prints an include of one without the group.
var builtinGroups = map[string]bool{
	"@metric_defaults proxy":    true,
	"@metric_defaults backend":  true,
	"@mailbox_defaults english": true,
}

// builtinLabels are the labels of the built-in groups the dump includes. doveconf -P -n
// with the labels prints a group the config defines again under a built-in name, and
// Dovecot applies that group's settings where the group is included.
func builtinLabels(dump *Block) []string {
	var out []string
	add := func(kvs []KV) {
		for _, kv := range kvs {
			if builtinGroups[kv.Key+" "+kv.Value] && !slices.Contains(out, kv.Key) {
				out = append(out, kv.Key)
			}
		}
	}
	add(dump.Settings)
	dump.Walk(func(_ []*Block, b *Block) { add(b.Settings) })
	slices.Sort(out)
	return out
}

// groupError refuses an include group other than a built-in one the config does not
// define again. doveconf -n prints an include as a setting whose key starts with "@"
// and the group's settings only in its group block, and dovproxy reads settings by
// their own keys in the dump.
func groupError(dump *Block, redefined map[string]bool) error {
	refused := func(kv KV) bool {
		g := kv.Key + " " + kv.Value
		return strings.HasPrefix(kv.Key, "@") && (redefined[g] || !builtinGroups[g])
	}
	refuse := func(where string, kv KV) error {
		if redefined[kv.Key+" "+kv.Value] {
			return fmt.Errorf("%s: dovproxy does not support include groups: %s = %s includes group %s %s, which the config defines again; doveconf -P -n %s shows it", where, kv.Key, kv.Value, kv.Key, kv.Value, kv.Key)
		}
		return fmt.Errorf("%s: dovproxy does not support include groups: %s = %s includes group %s %s", where, kv.Key, kv.Value, kv.Key, kv.Value)
	}
	for _, kv := range dump.Settings {
		if refused(kv) {
			return refuse("top level", kv)
		}
	}
	var err error
	dump.Walk(func(p []*Block, b *Block) {
		for _, kv := range b.Settings {
			if err == nil && refused(kv) {
				err = refuse(blockName(p, b), kv)
			}
		}
	})
	return err
}

// serviceRead is the first setting dovproxy reads that a login service block sets,
// apart from imap_capability, which dovproxy reads at the service level.
func serviceRead(b *Block, prefix string) string {
	for _, kv := range b.Settings {
		if readSetting[prefix+kv.Key] && kv.Key != "imap_capability" {
			return prefix + kv.Key
		}
	}
	for _, c := range b.Blocks {
		if c.Type == "imap_capability" && prefix == "" {
			continue
		}
		if c.Name == "" && readSetting[prefix+c.Type] {
			return prefix + c.Type
		}
		p := prefix
		if !filterTypes[c.Type] {
			p = prefix + c.Type + "_"
		}
		if key := serviceRead(c, p); key != "" {
			return key
		}
	}
	return ""
}

type job struct {
	key     ctxKey
	filters []string
}

func newJob(p, g, r, n string) job {
	args := []string{"-f", "protocol=" + p}
	if g != "" {
		args = append(args, "-f", "local="+g)
	}
	if r != "" {
		args = append(args, "-f", "remote="+r)
	}
	if n != "" {
		args = append(args, "-f", "local_name="+n)
	}
	return job{ctxKey{p, g, r, n}, args}
}

type listBuilder struct{ dump, defaults *Block }

func (lb listBuilder) apply(st *Settings, k ctxKey) error {
	f := filterCtx{proto: k.proto, name: k.name}
	if k.group != "" {
		f.local, _ = netip.ParseAddr(k.group)
	}
	if k.remote != "" {
		f.remote, _ = netip.ParseAddr(k.remote)
	}
	nets, err := mergedList(lb.dump, lb.defaults, f, "login_trusted_networks")
	if err != nil {
		return err
	}
	var bad string
	var ok bool
	st.LoginTrustedNetworksRaw = nets
	if st.LoginTrustedNetworks, bad, ok = TrustedNetworks(nets); !ok {
		st.Warnings = append(st.Warnings, fmt.Sprintf("login_trusted_networks: Invalid network '%s'; it and the entries after it are not used", bad))
	}
	for _, c := range []struct {
		key string
		dst *string
	}{
		{"managesieve_sieve_capability", &st.SieveCapability},
		{"managesieve_notify_capability", &st.NotifyCapability},
		{"managesieve_extlists_capability", &st.ExtlistsCapability},
	} {
		v, err := mergedList(lb.dump, lb.defaults, f, c.key)
		if err != nil {
			return err
		}
		*c.dst = strings.Join(v, " ")
	}
	caps, err := imapCapability(lb.dump, lb.defaults, f, st.IMAPLiteralMinus)
	if err != nil {
		return err
	}
	st.IMAPCapability = strings.Join(caps, " ")
	alt, err := imapCapability(lb.dump, lb.defaults, f, !st.IMAPLiteralMinus)
	if err != nil {
		return err
	}
	st.IMAPCapabilityOther = strings.Join(alt, " ")
	st.IMAPIDSend = strList(lb.dump, lb.defaults, f, "imap_id_send")
	for _, key := range dumpSettings {
		var vals []string
		switch key {
		case "login_source_ips", "login_plugins":
			if vals, err = mergedList(lb.dump, lb.defaults, f, key); err != nil {
				return err
			}
		default:
			if v, ok := levelString(lb.dump, f, key); ok {
				vals = []string{v}
			}
		}
		for _, v := range vals {
			switch {
			case !strings.Contains(v, "%"):
			case key == "ssl_client_require_valid_cert":
				st.ClientRequireValidCert = v
			default:
				st.LoginUnused = append(st.LoginUnused, [2]string{key, v})
			}
		}
	}
	return nil
}

// levelString is a setting as the most specific level of dump for f sets it. doveconf -n
// prints ssl_client_* settings inside an ssl_client block.
func levelString(dump *Block, f filterCtx, key string) (string, bool) {
	for _, b := range append(f.levels(dump), dump) {
		if v, ok := b.Get(key); ok {
			return v, true
		}
		for _, c := range b.Blocks {
			if rest, ok := strings.CutPrefix(key, c.Type+"_"); ok && c.Name == "" && !filterTypes[c.Type] {
				if v, ok := c.Get(rest); ok {
					return v, true
				}
			}
		}
	}
	return "", false
}

func (l *Loader) runJobs(ctx context.Context, jobs []job, lists listBuilder, o RunOpts) (map[ctxKey]*Settings, error) {
	par := l.Parallel
	if par <= 0 {
		par = 4
	}
	var mu sync.Mutex
	var firstErr error
	results := map[ctxKey]*Settings{}
	sem := make(chan struct{}, par)
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(j job) {
			defer wg.Done()
			defer func() { <-sem }()
			blk, err := l.namedQuery(ctx, o, j.filters, settingNames)
			var st *Settings
			if err == nil {
				st, err = parseSettings(blk)
			}
			if err == nil {
				err = lists.apply(st, j.key)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("protocol=%s local=%s remote=%s local_name=%s: %w", j.key.proto, j.key.group, j.key.remote, j.key.name, err)
				}
				return
			}
			results[j.key] = st
		}(j)
	}
	wg.Wait()
	return results, firstErr
}

func sameSettings(a, b *Settings) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func hasFilter(b *Block) bool {
	for _, c := range b.Blocks {
		if filterTypes[c.Type] || hasFilter(c) {
			return true
		}
	}
	return false
}

var filterTypes = map[string]bool{"local": true, "remote": true, "local_name": true, "protocol": true}

// local_name blocks with the same shape share one doveconf run. A list block keeps
// its order, which config_dump_human keeps and the login processes use.
func blockShape(b *Block) string {
	var sb strings.Builder
	var walk func(b *Block, list bool)
	walk = func(b *Block, list bool) {
		kvs := slices.Clone(b.Settings)
		if !list {
			slices.SortFunc(kvs, func(x, y KV) int { return strings.Compare(x.Key+"\x00"+x.Value, y.Key+"\x00"+y.Value) })
		}
		for _, kv := range kvs {
			fmt.Fprintf(&sb, "%q=%q;", kv.Key, kv.Value)
		}
		subs := slices.Clone(b.Blocks)
		slices.SortFunc(subs, func(x, y *Block) int { return strings.Compare(x.Type+" "+x.Name, y.Type+" "+y.Name) })
		for _, c := range subs {
			fmt.Fprintf(&sb, "%q %q{", c.Type, c.Name)
			walk(c, c.Name == "" && !filterTypes[c.Type])
			sb.WriteString("}")
		}
	}
	walk(b, false)
	return sb.String()
}

// listenIPs checks that every listen name resolves, as the master does when it binds.
func (l *Loader) listenIPs(lns []Listener) error {
	for _, ln := range lns {
		for _, a := range ln.Listen {
			if a == "*" || a == "::" || a == "[::]" {
				continue
			}
			if _, err := ResolveListen(a); err != nil {
				return err
			}
		}
	}
	return nil
}

// ResolveListen follows resolve_ip and net_gethostbyname in the master: "[::]" is IPv6
// any, and an IPv6 address may be in brackets.
func ResolveListen(a string) ([]netip.Addr, error) {
	if strings.HasPrefix(a, "[") {
		if ip, ok := NetAddr2IP(a); ok {
			return []netip.Addr{ip.Unmap()}, nil
		}
	}
	// getaddrinfo takes the numeric forms before names.
	if ip, ok := numericHost(a); ok {
		return []netip.Addr{ip.Unmap()}, nil
	}
	ips, err := net.LookupIP(a)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %v", a, err)
	}
	var out []netip.Addr
	for _, ip := range ips {
		if na, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, na.Unmap())
		}
	}
	return out, nil
}

// A listener's listen merges with the global one unless it replaces it. As in
// master_service_get_inet_listeners, the login service's level sits between them.
func (l *Loader) parseListener(proto string, b, svc *Block, dump, defaults *Block) (Listener, error) {
	ln := Listener{Protocol: proto, Name: b.Name, NameSetting: b.Name}
	// Pigeonhole's built-in sieve listener has no name setting; a block in the config sets it.
	if proto == "sieve" && b.Name == "sieve" && !definesListener(dump, LoginServices[proto], b.Name) {
		ln.NameSetting = ""
	}
	err := l.listenerPort(b, &ln)
	if err != nil {
		return ln, err
	}
	var bl boollist
	for _, blk := range append(append([]*Block{b, svc}, filterCtx{proto: "master"}.levels(dump)...), dump, defaults) {
		lv, err := levelOf(blk, "listen")
		if err != nil {
			return ln, fmt.Errorf("inet_listener %s: %v", b.Name, err)
		}
		bl.apply(lv)
	}
	if ln.Listen, err = l.masterList("listen", bl.items); err != nil {
		return ln, fmt.Errorf("inet_listener %s: %v", b.Name, err)
	}
	return ln, nil
}

// listenerPort reads an inet_listener block's port, ssl and haproxy.
func (l *Loader) listenerPort(b *Block, ln *Listener) error {
	var err error
	if v, ok := b.Get("port"); ok {
		if ln.Port, err = serviceValue(l, "inet_listener_port", v, parsePort); err != nil {
			return fmt.Errorf("inet_listener %s: %v", b.Name, err)
		}
	}
	if v, ok := b.Get("ssl"); ok {
		if ln.SSL, err = serviceValue(l, "inet_listener_ssl", v, ParseBool); err != nil {
			return fmt.Errorf("inet_listener %s: ssl: %v", b.Name, err)
		}
	}
	if v, ok := b.Get("haproxy"); ok {
		if ln.HAProxy, err = serviceValue(l, "inet_listener_haproxy", v, ParseBool); err != nil {
			return fmt.Errorf("inet_listener %s: haproxy: %v", b.Name, err)
		}
	}
	return nil
}

// healthCheck reads the inet listeners of service health-check. Dovecot 2.4.5 gives the
// service none, so the -n dump shows each one a config adds.
func (l *Loader) healthCheck(dump *Block) ([]Listener, error) {
	var out []Listener
	for _, svc := range dump.Children("service") {
		if svc.Name != "health-check" {
			continue
		}
		for _, b := range svc.Children("inet_listener") {
			ln := Listener{Name: b.Name, NameSetting: b.Name}
			if err := l.listenerPort(b, &ln); err != nil {
				return nil, fmt.Errorf("service health-check: %w", err)
			}
			for _, blk := range []*Block{b, svc} {
				if lv, err := levelOf(blk, "listen"); err != nil || lv != nil {
					ln.ListenSet = true
				}
			}
			if ln.Port > 0 {
				out = append(out, ln)
			}
		}
	}
	return out, nil
}

func definesListener(dump *Block, service, name string) bool {
	for _, s := range dump.Children("service") {
		if s.Name == service && s.Child("inet_listener", name) != nil {
			return true
		}
	}
	return false
}

// fileSettings are SET_FILE: a heredoc or "inline:" value is the content itself, which
// Settings keeps as "inline:" and the content.
var fileSettings = map[string]bool{"ssl_server_cert_file": true, "ssl_server_key_file": true, "ssl_server_alt_cert_file": true,
	"ssl_server_alt_key_file": true, "ssl_server_dh_file": true, "ssl_server_ca_file": true,
	"ssl_client_ca_file": true, "ssl_client_cert_file": true, "ssl_client_key_file": true}

func parseSettings(b *Block) (*Settings, error) {
	m := map[string]string{}
	for _, kv := range b.Settings {
		m[kv.Key] = kv.Value
		if kv.Heredoc && fileSettings[kv.Key] {
			m[kv.Key] = "inline:" + kv.Value
		}
	}
	for _, n := range settingNames {
		if _, ok := m[n]; !ok && b.Child(n, "") == nil {
			return nil, fmt.Errorf("doveconf printed no %s; the setting name is unknown to this Dovecot", n)
		}
	}
	s := &Settings{
		SSL:                  m["ssl"],
		CertFile:             m["ssl_server_cert_file"],
		KeyFile:              m["ssl_server_key_file"],
		KeyPassword:          m["ssl_server_key_password"],
		AltCertFile:          m["ssl_server_alt_cert_file"],
		AltKeyFile:           m["ssl_server_alt_key_file"],
		DHFile:               m["ssl_server_dh_file"],
		RequestClientCert:    m["ssl_server_request_client_cert"],
		FingerprintHash:      m["ssl_peer_certificate_fingerprint_hash"],
		CAFile:               m["ssl_server_ca_file"],
		CertUsernameField:    m["ssl_server_cert_username_field"],
		MinProtocol:          m["ssl_min_protocol"],
		CipherList:           m["ssl_cipher_list"],
		CipherSuites:         m["ssl_cipher_suites"],
		CurveList:            m["ssl_curve_list"],
		PreferCiphers:        m["ssl_server_prefer_ciphers"],
		SSLOptions:           m["ssl_options"],
		CryptoDevice:         m["ssl_crypto_device"],
		ClientCAFile:         m["ssl_client_ca_file"],
		ClientCADir:          m["ssl_client_ca_dir"],
		ClientCertFile:       m["ssl_client_cert_file"],
		ClientKeyFile:        m["ssl_client_key_file"],
		ClientKeyPassword:    m["ssl_client_key_password"],
		LoginGreeting:        m["login_greeting"],
		ImplementationString: m["managesieve_implementation_string"],
	}
	// The settings parser compares enum values with strcmp.
	for _, e := range []struct{ name, v, allowed string }{
		{"ssl", s.SSL, "yes no required"},
		{"ssl_server_request_client_cert", s.RequestClientCert, "no yes any-cert"},
	} {
		if e.name != "ssl" && strings.Contains(e.v, "%") {
			continue
		}
		if !slices.Contains(strings.Fields(e.allowed), e.v) {
			return nil, fmt.Errorf("%s: unknown value %q", e.name, e.v)
		}
	}
	var err error
	bools := []struct {
		name string
		dst  *bool
	}{
		{"ssl_server_require_crl", &s.RequireCRL},
		{"auth_ssl_require_client_cert", &s.AuthRequireClientCert},
		{"auth_ssl_username_from_cert", &s.AuthUsernameFromCert},
		{"auth_allow_cleartext", &s.AllowCleartext},
		{"imap_literal_minus", &s.IMAPLiteralMinus},
		{"imap_id_retain", &s.IMAPIDRetain},
		{"imap4rev2_enable", new(bool)},
	}
	if v := m["ssl_server_require_crl"]; strings.Contains(v, "%") {
		s.RequireCRLRaw = v
		bools = bools[1:]
	}
	for _, bl := range bools {
		if *bl.dst, err = ParseBool(m[bl.name]); err != nil {
			return nil, fmt.Errorf("%s: %v", bl.name, err)
		}
	}
	s.HAProxyTrustedNetworksRaw = m["haproxy_trusted_networks"]
	if !strings.Contains(s.HAProxyTrustedNetworksRaw, "%") {
		var w string
		s.HAProxyTrustedNetworks, w = HAProxyNetworks(s.HAProxyTrustedNetworksRaw)
		if w != "" {
			s.Warnings = append(s.Warnings, w)
		}
	}
	s.HAProxyTimeoutRaw = m["haproxy_timeout"]
	if !strings.Contains(s.HAProxyTimeoutRaw, "%") {
		if s.HAProxyTimeout, err = ParseDuration(s.HAProxyTimeoutRaw); err != nil {
			return nil, fmt.Errorf("haproxy_timeout: %v", err)
		}
	}
	return s, nil
}

// HAProxyNetworks reads haproxy_trusted_networks as master_service_haproxy_conn_is_trusted
// does, split with t_strsplit_spaces(", "), and the warning for a bad entry.
func HAProxyNetworks(v string) ([]Network, string) {
	hp := strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == ',' })
	nets, bad, ok := TrustedNetworks(hp)
	if !ok {
		return nets, fmt.Sprintf("haproxy_trusted_networks: Invalid network '%s'; it and the entries after it are not used", bad)
	}
	return nets, ""
}
