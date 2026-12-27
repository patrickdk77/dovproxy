package doveconf

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func (l *Loader) exec(ctx context.Context, o RunOpts, args ...string) ([]byte, error) {
	if or, ok := l.Runner.(OptsRunner); ok {
		return or.RunOpts(ctx, o, args...)
	}
	return l.Runner.Run(ctx, args...)
}

func (l *Loader) canRaw() bool {
	_, ok := l.Runner.(OptsRunner)
	return ok
}

// parseOut parses a run's output and settles each HeredocAmbiguity with doveconf -h
// for that key, run with the same filters and options.
func (l *Loader) parseOut(ctx context.Context, out []byte, o RunOpts, filters []string) (*Block, error) {
	dec := map[int]bool{}
	nets := headerNets(out)
	for {
		b, err := parseDecided(out, dec, true)
		var amb *HeredocAmbiguity
		if !errors.As(err, &amb) {
			return b, err
		}
		args, err := hArgs(filters, amb.Path, amb.Key, nets, 0)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", amb.Error(), err)
		}
		h, err := l.exec(ctx, o, append([]string{"-h", "-P"}, args...)...)
		if err != nil {
			return nil, err
		}
		v := strings.TrimSuffix(string(h), "\n")
		m := "<<" + amb.Marker
		switch {
		case v == m:
			dec[amb.Line] = false
		case strings.HasPrefix(v, m+"\n") && strings.HasSuffix(v, "\n"+amb.Marker):
			dec[amb.Line] = true
		default:
			return nil, fmt.Errorf("%s, and doveconf -h %s does not settle it", amb.Error(), strings.Join(args, " "))
		}
	}
}

// headerNets are the local and remote block networks in doveconf output, by type.
func headerNets(out []byte) map[string][]Network {
	nets := map[string][]Network{}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) == 3 && (f[0] == blockLocal || f[0] == blockRemote) && f[2] == "{" {
			if n, ok := ParseNetRange(f[1]); ok {
				nets[f[0]] = append(nets[f[0]], n)
			}
		}
	}
	return nets
}

// hArgs are the -f filters and the setting path that make doveconf -h print the value
// of key in the block at path, when no other block takes over. Callers check that the
// raw value comes back. alt picks another protocol for a "protocol !p" block; it is an
// error when no such protocol is left.
func hArgs(filters []string, path []PathElem, key string, nets map[string][]Network, alt int) ([]string, error) {
	args := slices.Clone(filters)
	var setting []string
	for _, e := range path {
		switch e.Type {
		case blockLocal, blockRemote:
			n, ok := ParseNetRange(e.Name)
			if !ok {
				return nil, fmt.Errorf("%s %s is not a network", e.Type, e.Name)
			}
			a, ok := repAddr(nets[e.Type], n)
			if !ok {
				return nil, fmt.Errorf("no address reaches %s %s alone", e.Type, e.Name)
			}
			args = append(args, "-f", e.Type+"="+a)
		case blockLocalName:
			name := e.Name
			if rest, ok := strings.CutPrefix(name, "*."); ok {
				name = "dovproxy-h." + rest
			}
			args = append(args, "-f", "local_name="+name)
		case blockProtocol:
			p, neg := strings.CutPrefix(e.Name, "!")
			if neg {
				others := slices.DeleteFunc(append(slices.Clone(ProtocolOrder), protoLMTP), func(q string) bool { return q == p })
				if alt >= len(others) {
					return nil, errNoMoreProtocols
				}
				p = others[alt]
			}
			args = append(args, "-f", "protocol="+p)
		default:
			setting = append(setting, e.Type)
			if e.Name != "" {
				setting = append(setting, e.Name)
			}
		}
	}
	return append(args, strings.Join(append(setting, key), "/")), nil
}

// repAddr is an address in n and in no longer network of all inside n.
func repAddr(all []Network, n Network) (string, bool) {
	p := n.Prefix.Masked()
	var inner []netip.Prefix
	for _, c := range all {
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
			return a.String(), true
		}
	}
	return "", false
}

// sameShape is a block tree with the same blocks and the same keys in the same order.
func sameShape(a, b *Block) bool {
	if a.Type != b.Type || a.Name != b.Name || len(a.Settings) != len(b.Settings) || len(a.Blocks) != len(b.Blocks) {
		return false
	}
	for i := range a.Settings {
		if a.Settings[i].Key != b.Settings[i].Key {
			return false
		}
	}
	for i := range a.Blocks {
		if !sameShape(a.Blocks[i], b.Blocks[i]) {
			return false
		}
	}
	return true
}

func cloneBlock(b *Block) *Block {
	c := &Block{Type: b.Type, Name: b.Name, Settings: slices.Clone(b.Settings)}
	for _, s := range b.Blocks {
		c.Blocks = append(c.Blocks, cloneBlock(s))
	}
	return c
}

// expands is a value as doveconf prints it without -x that -x would change: a <file,
// a $ENV: or $SET: reference.
func expands(raw string) bool {
	return strings.HasPrefix(raw, "<") || strings.Contains(raw, "$ENV:") || strings.Contains(raw, "$SET:")
}

// treeKeys are the settings dovproxy reads from the -n dump and the listener query,
// apart from dumpSettings.
var treeKeys = map[string]bool{keySSL: true, keyListen: true, keyProtocols: true, "port": true, "haproxy": true,
	keyLoginTrustedNetworks: true,
	keySieveCapability:      true, keyNotifyCapability: true,
	keyExtlistsCapability: true, keyIMAPCapability: true, keyIMAPIDSend: true, keyDoveadmAllowedCommands: true}

// listKeys print as one-line lists, which levelOf reads from Raw.
var listKeys = map[string]bool{keyListen: true, keyProtocols: true, keyLoginTrustedNetworks: true,
	keySieveCapability: true, keyNotifyCapability: true,
	keyExtlistsCapability: true, keyIMAPCapability: true, keyLoginSourceIPs: true, keyLoginPlugins: true,
	keyLMTPClientWorkarounds: true, keyMailPlugins: true, keyDoveadmAllowedCommands: true}

func readsKey(path []PathElem, key string) bool {
	if n := len(path); n > 0 && path[n-1].Type == keyIMAPIDSend && path[n-1].Name == "" {
		return true
	}
	prefix := ""
	for _, e := range path {
		if !filterTypes[e.Type] {
			prefix += e.Type + "_"
		}
	}
	return treeKeys[key] || slices.Contains(dumpSettings, prefix+key)
}

// exactTree is x, a run with -x, when its block tree and key order match raw's, the
// same run without -x, where each value prints on one line. Otherwise a value printed
// over several lines made up settings, and the result is raw with each value dovproxy
// reads that -x changes replaced by what doveconf -x -h prints for it, and true.
func (l *Loader) exactTree(ctx context.Context, x, raw *Block, o RunOpts) (*Block, bool, error) {
	if raw == nil || x != nil && sameShape(x, raw) {
		return x, false, nil
	}
	nets := map[string][]Network{}
	raw.Walk(func(_ []*Block, b *Block) {
		if b.Type == blockLocal || b.Type == blockRemote {
			if n, ok := ParseNetRange(b.Name); ok {
				nets[b.Type] = append(nets[b.Type], n)
			}
		}
	})
	out := cloneBlock(raw)
	var walk func(b *Block, path []PathElem) error
	walk = func(b *Block, path []PathElem) error {
		for i := range b.Settings {
			kv := &b.Settings[i]
			if kv.Heredoc || !expands(kv.Raw) || !readsKey(path, kv.Key) {
				continue
			}
			v, r, err := l.hValue(ctx, o, nil, path, kv, nets)
			if err != nil {
				return err
			}
			kv.Value, kv.Raw = v, r
		}
		for _, c := range b.Blocks {
			if err := walk(c, append(slices.Clone(path), PathElem{c.Type, c.Name})); err != nil {
				return err
			}
		}
		return nil
	}
	return out, true, walk(out, nil)
}

// hValue reads kv's value exactly: doveconf -h without -x must print kv's raw value,
// which proves the filters reach that block, and then -x -h prints the value alone.
func (l *Loader) hValue(ctx context.Context, o RunOpts, filters []string, path []PathElem, kv *KV, nets map[string][]Network) (string, string, error) {
	where := make([]string, 0, len(path)+1)
	for _, e := range path {
		where = append(where, strings.TrimSpace(e.Type+" "+e.Name))
	}
	name := strings.Join(append(where, kv.Key), " / ")
	var args []string
	for alt := 0; ; alt++ {
		a, err := hArgs(filters, path, kv.Key, nets, alt)
		if errors.Is(err, errNoMoreProtocols) {
			return "", "", fmt.Errorf("%s: dovproxy cannot read the value exactly: doveconf %s does not reach it", name, strings.Join(args, " "))
		}
		if err != nil {
			return "", "", fmt.Errorf("%s: dovproxy cannot read the value exactly: %w", name, err)
		}
		args = append([]string{"-h", "-P"}, a...)
		ro := o
		ro.Raw = true
		r, err := l.exec(ctx, ro, args...)
		if err != nil {
			return "", "", err
		}
		if string(r) == kv.Raw+"\n" {
			break
		}
		if !slices.ContainsFunc(path, func(e PathElem) bool { return e.Type == blockProtocol && strings.HasPrefix(e.Name, "!") }) {
			return "", "", fmt.Errorf("%s: dovproxy cannot read the value exactly: doveconf %s does not reach it", name, strings.Join(args, " "))
		}
	}
	x, err := l.exec(ctx, o, args...)
	if err != nil {
		return "", "", err
	}
	printed := strings.TrimSuffix(string(x), "\n")
	if listKeys[kv.Key] && !readsKey(path, "") {
		return printed, printed, nil
	}
	v, err := decodeH(printed)
	if errors.Is(err, errTwoWays) {
		// The value -x makes of the raw one tells the two readings apart.
		if known, ok := l.knownValue(kv.Value); ok {
			if uq, qerr := unquote(printed); known == printed || qerr == nil && known == uq {
				v, err = known, nil
			}
		}
	}
	if err != nil {
		return "", "", fmt.Errorf("%s: dovproxy cannot read the value exactly: %w", name, err)
	}
	return v, printed, nil
}

var (
	errTwoWays         = errors.New("the printed value reads two ways")
	errNoMoreProtocols = errors.New("no other protocol")
)

// knownValue is what the config parser with -x makes of a raw value dovproxy can read
// itself: $ENV: words from the run's environment, or a whole <file. A relative file
// path is taken from the main config's directory, which is right for a line in it.
func (l *Loader) knownValue(raw string) (string, bool) {
	if p, ok := strings.CutPrefix(raw, "<"); ok {
		if !filepath.IsAbs(p) {
			cf := l.ConfigFile
			if cf == "" {
				cf = "/etc/dovecot/dovecot.conf"
			}
			p = filepath.Join(filepath.Dir(cf), p)
		}
		b, err := os.ReadFile(p) // #nosec G304 -- the operator's path, opened as written, as Dovecot does; filepath.Clean would open another file after a symlink
		return string(b), err == nil
	}
	if strings.Contains(raw, "$SET:") || !strings.Contains(raw, "$ENV:") {
		return "", false
	}
	env := os.Environ()
	words := strings.Split(raw, " ")
	for i, w := range words {
		if n, ok := strings.CutPrefix(w, "$ENV:"); ok {
			words[i] = ""
			for _, e := range env {
				if k, v, _ := strings.Cut(e, "="); k == n {
					words[i] = v
					break
				}
			}
		}
	}
	return strings.Join(words, " "), true
}

// decodeH reads a value doveconf printed: as it is, or in quotes with str_escape when
// value_need_quote holds. A value that reads both ways cannot be told apart.
func decodeH(v string) (string, error) {
	plain := !needQuote(v)
	var quoted string
	okQ := false
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		if uq, err := unquote(v); err == nil && needQuote(uq) && strEscape(uq) == v[1:len(v)-1] {
			quoted, okQ = uq, true
		}
	}
	switch {
	case plain && okQ:
		return "", errTwoWays
	case plain:
		return v, nil
	case okQ:
		return quoted, nil
	}
	return "", errors.New("doveconf printed a value in a form it never writes")
}

// needQuote is value_need_quote in doveconf.c.
func needQuote(v string) bool {
	if v == "" {
		return false
	}
	return strings.Contains(v, "#") || cSpace(v[0]) || cSpace(v[len(v)-1])
}

func cSpace(c byte) bool { return c == ' ' || c >= '\t' && c <= '\r' }

// strEscape is str_escape.
func strEscape(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '"' || s[i] == '\\' || s[i] == '\'' {
			sb.WriteByte('\\')
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

// namedOK is a named query's output with each key it asked for at most once as a
// setting and once as a block, and nothing else.
func namedOK(b *Block, asked []string) error {
	seen := map[string]bool{}
	note := func(k string) error {
		if !slices.Contains(asked, strings.TrimPrefix(k, "{")) {
			return fmt.Errorf("doveconf printed %s, which was not asked for", strings.TrimPrefix(k, "{"))
		}
		if seen[k] {
			return fmt.Errorf("doveconf printed %s twice", strings.TrimPrefix(k, "{"))
		}
		seen[k] = true
		return nil
	}
	for _, kv := range b.Settings {
		if err := note(kv.Key); err != nil {
			return err
		}
	}
	for _, c := range b.Blocks {
		if c.Name != "" {
			if slices.Contains(asked, c.Type) {
				continue
			}
			return fmt.Errorf("doveconf printed a %s %s block, which was not asked for", c.Type, c.Name)
		}
		if err := note("{" + c.Type); err != nil {
			return err
		}
	}
	return nil
}

// namedQuery runs a named query and reads it exactly: output that prints a key it was
// not asked for, or one twice, had a value over several lines. Then the same query
// without -x gives the keys, and doveconf -x -h each value -x changes.
func (l *Loader) namedQuery(ctx context.Context, o RunOpts, filters, asked []string) (*Block, error) {
	args := append(append([]string{"-P"}, filters...), asked...)
	out, err := l.exec(ctx, o, args...)
	if err != nil {
		return nil, err
	}
	b, perr := l.parseOut(ctx, out, o, filters)
	if perr == nil {
		perr = namedOK(b, asked)
	}
	if perr == nil || !l.canRaw() {
		return b, perr
	}
	ro := o
	ro.Raw = true
	rout, err := l.exec(ctx, ro, args...)
	if err != nil {
		return nil, err
	}
	rb, err := l.parseOut(ctx, rout, ro, filters)
	if err != nil {
		return nil, err
	}
	if err := namedOK(rb, asked); err != nil {
		return nil, err
	}
	for i := range rb.Settings {
		kv := &rb.Settings[i]
		if kv.Heredoc || !expands(kv.Raw) && !relativeFile(kv.Key, kv.Value) {
			continue
		}
		v, r, err := l.hValue(ctx, o, filters, nil, kv, nil)
		if err != nil {
			return nil, err
		}
		kv.Value, kv.Raw = v, r
	}
	return rb, nil
}
