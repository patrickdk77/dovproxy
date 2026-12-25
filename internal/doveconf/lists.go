package doveconf

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"
)

type dovecotError string

func (e dovecotError) Error() string { return string(e) }

// listLevel is one filter level's value of a list setting, as doveconf -n prints it.
type listLevel struct {
	replace bool
	elems   []string
	entries []listEntry
}

type listEntry struct {
	key string
	on  bool
}

func levelOf(b *Block, key string) (*listLevel, error) {
	for _, kv := range b.Settings {
		if kv.Key == key {
			var elems []string
			if kv.Heredoc {
				e, err := parseBoollistString(kv.Raw)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", key, err)
				}
				elems = e
			} else {
				// doveconf prints the parsed elements with one space between them, an
				// empty one as nothing, and quotes an element with a space, '"', '\',
				// '#' or '=' in it, with str_escape.
				for _, field := range printedFields(kv.Raw) {
					if strings.HasPrefix(field, `"`) {
						uq, err := unquote(field)
						if err != nil {
							return nil, fmt.Errorf("%s: %w", key, err)
						}
						field = uq
					}
					elems = append(elems, field)
				}
			}
			return &listLevel{replace: true, elems: elems}, nil
		}
	}
	for _, c := range b.Blocks {
		if c.Type != key || c.Name != "" {
			continue
		}
		lv := &listLevel{}
		for _, kv := range c.Settings {
			on, err := ParseBool(kv.Value)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", key, kv.Key, err)
			}
			lv.entries = append(lv.entries, listEntry{kv.Key, on})
		}
		return lv, nil
	}
	return nil, nil
}

// boollist follows settings_parse_boollist in Dovecot 2.4.5: levels apply most specific
// first, an element is set once, and a replacing level stops the list.
type boollist struct {
	items   []string
	removed map[string]bool
	stopped bool
}

func (l *boollist) has(k string) bool { return slices.Contains(l.items, k) || l.removed[k] }

func (l *boollist) add(k string) {
	if !l.stopped && !l.has(k) {
		l.items = append(l.items, k)
	}
}

func (l *boollist) remove(k string) {
	if l.stopped || l.has(k) {
		return
	}
	if l.removed == nil {
		l.removed = map[string]bool{}
	}
	l.removed[k] = true
}

func (l *boollist) apply(lv *listLevel) {
	if lv == nil || l.stopped {
		return
	}
	if lv.replace {
		for _, e := range lv.elems {
			l.add(e)
		}
		l.stopped = true
		return
	}
	// settings_mmap_apply_blob skips an element settings_parse_list_has_key finds,
	// present or removed, so an outer "no" cannot undo an inner "yes".
	for _, e := range lv.entries {
		if e.on {
			l.add(e.key)
		} else {
			l.remove(e.key)
		}
	}
}

// printedFields splits a one-line value at single spaces outside quotes. An empty
// value has no fields.
func printedFields(v string) []string {
	if v == "" {
		return nil
	}
	var out []string
	start, quoted := 0, false
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			if quoted {
				i++
			}
		case '"':
			quoted = !quoted
		case ' ':
			if !quoted {
				out = append(out, v[start:i])
				start = i + 1
			}
		}
	}
	return append(out, v[start:])
}

// parseBoollistString follows settings_parse_boollist_string.
func parseBoollistString(v string) ([]string, error) {
	var out []string
	var elem strings.Builder
	quoted, endQuote := false, false
	for i := 0; i < len(v); i++ {
		switch c := v[i]; c {
		case '"':
			switch {
			case !quoted:
				if elem.Len() != 0 {
					return nil, errors.New("'\"' in the middle of a string")
				}
				quoted = true
			case endQuote:
				return nil, dovecotError("Expected ',' or ' ' after '\"'")
			default:
				endQuote = true
			}
		case ' ', ',':
			if quoted && !endQuote {
				elem.WriteByte(c)
				continue
			}
			if quoted || elem.Len() > 0 {
				out = append(out, sectionUnescape(elem.String()))
				elem.Reset()
			}
			quoted, endQuote = false, false
		default:
			if c == '\\' && quoted {
				i++
				if i == len(v) {
					return nil, dovecotError("Value ends with '\\'")
				}
				c = v[i]
			}
			if endQuote {
				return nil, dovecotError("Expected ',' or ' ' after '\"'")
			}
			elem.WriteByte(c)
		}
	}
	if quoted && !endQuote {
		return nil, dovecotError("Missing ending '\"'")
	}
	if quoted || elem.Len() > 0 {
		out = append(out, sectionUnescape(elem.String()))
	}
	return out, nil
}

// sectionUnescape follows settings_section_unescape.
func sectionUnescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			sb.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'e':
			sb.WriteByte('=')
		case 's':
			sb.WriteByte('/')
		case '\\':
			sb.WriteByte('\\')
		case '_':
			sb.WriteByte(' ')
		case '+':
			sb.WriteByte(',')
		case '.':
		default:
			sb.WriteByte('\\')
			sb.WriteByte(s[i])
		}
	}
	return sb.String()
}

// filterCtx is the connection a list is built for.
type filterCtx struct {
	proto         string
	local, remote netip.Addr
	name          string
}

// matches follows config_filter_match: "protocol !p" is any protocol but p.
func (f filterCtx) matches(b *Block) bool {
	switch b.Type {
	case blockProtocol:
		if p, ok := strings.CutPrefix(b.Name, "!"); ok {
			return f.proto != p
		}
		return f.proto == b.Name
	case blockLocal, blockRemote:
		ip := f.local
		if b.Type == blockRemote {
			ip = f.remote
		}
		pfx, ok := ParseNetRange(b.Name)
		return ok && pfx.Contains(ip)
	case blockLocalName:
		return f.name != "" && dnsMatchWildcard(f.name, b.Name)
	}
	return false
}

// levels returns the filter blocks matching f, most specific first: deeper blocks
// first, and among blocks at one depth the later one first.
func (f filterCtx) levels(dump *Block) []*Block {
	type lv struct {
		b     *Block
		depth int
		order int
	}
	var out []lv
	n := 0
	var walk func(b *Block, depth int)
	walk = func(b *Block, depth int) {
		for _, c := range b.Blocks {
			n++
			if !filterTypes[c.Type] || !f.matches(c) {
				continue
			}
			out = append(out, lv{c, depth + 1, n})
			walk(c, depth+1)
		}
	}
	walk(dump, 0)
	slices.SortStableFunc(out, func(a, b lv) int {
		if a.depth != b.depth {
			return b.depth - a.depth
		}
		return b.order - a.order
	})
	blocks := make([]*Block, len(out))
	for i, l := range out {
		blocks[i] = l.b
	}
	return blocks
}

// mergedList builds a list setting the way a login process sees it.
func mergedList(dump, defaults *Block, f filterCtx, key string) ([]string, error) {
	var l boollist
	for _, b := range append(f.levels(dump), dump, defaults) {
		lv, err := levelOf(b, key)
		if err != nil {
			return nil, err
		}
		l.apply(lv)
	}
	return l.items, nil
}

// imapCapability follows imap_client_create and imap_write_capability in imap-login:
// the service imap-login level applies first, the code overrides for LITERAL+, LITERAL-
// and IMAP4rev2 apply as the base filter starts, and IMAP4* entries are written first.
func imapCapability(dump, defaults *Block, f filterCtx, literalMinus bool) ([]string, error) {
	var l boollist
	svcLevel := func(root *Block) error {
		if svc := root.Child(blockService, "imap-login"); svc != nil {
			lv, err := levelOf(svc, keyIMAPCapability)
			if err != nil {
				return err
			}
			l.apply(lv)
		}
		return nil
	}
	if err := svcLevel(dump); err != nil {
		return nil, err
	}
	for _, b := range f.levels(dump) {
		lv, err := levelOf(b, keyIMAPCapability)
		if err != nil {
			return nil, err
		}
		l.apply(lv)
	}
	if literalMinus {
		l.remove("LITERAL+")
	} else {
		l.remove("LITERAL-")
	}
	l.remove("IMAP4rev2")
	lv, err := levelOf(dump, keyIMAPCapability)
	if err != nil {
		return nil, err
	}
	l.apply(lv)
	if err := svcLevel(defaults); err != nil {
		return nil, err
	}
	var first, rest []string
	for _, c := range l.items {
		if strings.HasPrefix(c, "IMAP4") {
			first = append(first, c)
		} else {
			rest = append(rest, c)
		}
	}
	return append(first, rest...), nil
}

// strList follows SET_STRLIST: a key is set once, most specific level first, and a
// level with "key =", the clear form, adds its own entries and stops the list.
func strList(dump, defaults *Block, f filterCtx, key string) [][2]string {
	var out [][2]string
	seen := map[string]bool{}
	for _, b := range append(f.levels(dump), dump, defaults) {
		for _, c := range b.Blocks {
			if c.Type != key || c.Name != "" {
				continue
			}
			for _, kv := range c.Settings {
				if !seen[kv.Key] {
					seen[kv.Key] = true
					out = append(out, [2]string{kv.Key, kv.Value})
				}
			}
		}
		if _, cleared := b.Get(key); cleared {
			break
		}
	}
	return out
}

// ParseBool follows str_parse_get_bool.
func ParseBool(v string) (bool, error) {
	switch ASCIILower(v) {
	case "yes", "y", "1":
		return true, nil
	case "no":
		return false, nil
	}
	return false, dovecotError(fmt.Sprintf("Invalid boolean value: %s (use yes or no)", v))
}

// ASCIILower lowercases A to Z only, as musl's tolower does for strcasecmp.
func ASCIILower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// parseUintPrefix follows str_parse_uintmax: digits at the start, at least one.
func parseUintPrefix(s string) (uint64, string, bool) {
	i := 0
	var n uint64
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		d := uint64(s[i] - '0')
		if n > (^uint64(0)-d)/10 {
			return 0, s, false
		}
		n = n*10 + d
		i++
	}
	return n, s[i:], i > 0
}

func unitPrefix(unit, word string) bool {
	return len(unit) <= len(word) && strings.EqualFold(unit, word[:len(unit)])
}

// ParseDuration follows the SET_TIME parser: "unlimited" and "infinite" are
// SET_TIME_INFINITE, UINT_MAX seconds, and anything else goes to str_parse_get_interval_full.
func ParseDuration(v string) (time.Duration, error) {
	if v == valUnlimited || v == valInfinite {
		return time.Duration(^uint32(0)) * time.Second, nil
	}
	return ParseInterval(v)
}

// ParseInterval follows str_parse_get_interval.
func ParseInterval(v string) (time.Duration, error) {
	n, err := parseInterval(v, false)
	if err != nil {
		return 0, err
	}
	if n > math.MaxUint32 {
		return 0, dovecotError(fmt.Sprintf("Time interval is too large: %s", v))
	}
	return time.Duration(n) * time.Second, nil
}

// ParseIntervalMsecs follows str_parse_get_interval_msecs.
func ParseIntervalMsecs(v string) (time.Duration, error) {
	n, err := parseInterval(v, true)
	if err != nil {
		return 0, err
	}
	if n > math.MaxUint32 {
		return 0, dovecotError(fmt.Sprintf("Time interval is too large: %s", v))
	}
	return time.Duration(n) * time.Millisecond, nil
}

// parseInterval follows str_parse_get_interval_full: the interval in seconds, or in
// milliseconds with msecs.
func parseInterval(v string, msecs bool) (uint64, error) {
	num, p, ok := parseUintPrefix(v)
	if !ok {
		return 0, dovecotError(fmt.Sprintf("Invalid time interval: %s", v))
	}
	p = strings.TrimLeft(p, " ")
	if p == "" && num != 0 {
		return 0, dovecotError(fmt.Sprintf("Time interval '%s' is missing units (add e.g. 's' for seconds)", v))
	}
	mult := uint64(1)
	if msecs {
		mult = 1000
	}
	if p != "" {
		switch p[0] | 0x20 {
		case 's':
			if unitPrefix(p, "secs") || unitPrefix(p, "seconds") {
				p = ""
			}
		case 'm':
			mult *= 60
			switch {
			case unitPrefix(p, "mins") || unitPrefix(p, "minutes"):
				p = ""
			case unitPrefix(p, "msecs") || unitPrefix(p, "mseconds") || unitPrefix(p, "millisecs") || unitPrefix(p, "milliseconds"):
				if !msecs && num%1000 != 0 {
					return 0, dovecotError(fmt.Sprintf("Milliseconds not supported for this setting: %s", v))
				}
				if !msecs {
					num /= 1000
				}
				mult = 1
				p = ""
			}
		case 'h':
			mult *= 60 * 60
			if unitPrefix(p, "hours") {
				p = ""
			}
		case 'd':
			mult *= 60 * 60 * 24
			if unitPrefix(p, "days") {
				p = ""
			}
		case 'w':
			mult *= 60 * 60 * 24 * 7
			if unitPrefix(p, "weeks") {
				p = ""
			}
		}
	}
	if p != "" {
		return 0, dovecotError(fmt.Sprintf("Invalid time interval: %s", v))
	}
	if num > uint64(^uint32(0))/mult {
		return 0, dovecotError(fmt.Sprintf("Time interval is too large: %s", v))
	}
	return num * mult, nil
}

// parsePort follows the settings parser for an in_port_t value.
func parsePort(v string) (int, error) {
	n, rest, ok := parseUintPrefix(v)
	if !ok || rest != "" || n > 65535 {
		return 0, dovecotError(fmt.Sprintf("Invalid port number %s", v))
	}
	return int(n), nil
}
