package lmtp

import (
	"strings"
)

// Parse flags of enum smtp_address_parse_flags.
const (
	flagStrict           = 1 << 0
	flagAllowEmpty       = 1 << 1
	flagAllowLocalpart   = 1 << 2
	flagBracketsOptional = 1 << 3
	flagAllowBadLocal    = 1 << 4
	flagPreserveRaw      = 1 << 5
	flagIgnoreBroken     = 1 << 6
)

const msgBadLocalpart = "Invalid character in localpart"

// address is struct smtp_address. A nil localpart is the null address <>.
type address struct {
	localpart *string
	domain    string
	raw       string
}

func (a *address) isNull() bool { return a == nil || a.localpart == nil }

// broken follows smtp_address_is_broken.
func (a *address) broken() bool { return a != nil && a.isNull() && a.raw != "" }

type addrParser struct {
	p          parser
	addr       address
	addressEnd int
	haveEnd    bool
	path       bool
	parsedAny  bool
	broken     bool
}

// dotString follows smtp_parser_parse_dot_string, which allows dots anywhere.
func (p *parser) dotString(v *string) int {
	begin := p.cur
	if p.end() || !charIs(p.peek(), maskAtext) && p.peek() != '.' {
		return 0
	}
	p.cur++
	for !p.end() && (charIs(p.peek(), maskAtext) || p.peek() == '.') {
		p.cur++
	}
	if v != nil {
		*v = p.s[begin:p.cur]
	}
	return 1
}

func (p *parser) localpart(v *string) int {
	if r := p.quotedString(v); r != 0 {
		return r
	}
	return p.dotString(v)
}

// findEnd follows smtp_address_parser_find_end.
func (ap *addrParser) findEnd(flags int) int {
	if ap.haveEnd {
		return 0
	}
	raw, end, ok := parseAny(ap.p.s)
	if !ok {
		ap.p.err = "Invalid character"
		ap.broken = true
		return -1
	}
	if flags&flagPreserveRaw != 0 {
		ap.addr.raw = raw
	}
	ap.parsedAny = true
	ap.addressEnd, ap.haveEnd = end, true
	if ap.path {
		ap.addressEnd--
	}
	return 0
}

// mailbox follows smtp_parse_mailbox.
func (ap *addrParser) mailbox(flags int) int {
	p := &ap.p
	if flags&flagStrict != 0 || flags&flagAllowBadLocal == 0 || ap.path || !p.end() && p.peek() == '"' {
		var lp string
		if r := p.localpart(&lp); r <= 0 {
			return r
		}
		ap.addr.localpart = &lp
	} else {
		if ap.findEnd(flags) < 0 {
			return -1
		}
		dp := ap.addressEnd - 1
		if dp < p.cur {
			dp = p.cur
		}
		for dp > p.cur && p.s[dp] != '@' {
			dp--
		}
		if dp == p.cur {
			dp = ap.addressEnd
		}
		for i := p.cur; i < dp; i++ {
			if !charIs(p.s[i], maskQtext) && !charIs(p.s[i], maskQpair) {
				p.err = msgBadLocalpart
				return -1
			}
		}
		lp := p.s[p.cur:dp]
		ap.addr.localpart = &lp
		p.cur = dp
	}
	if (p.end() || p.peek() != '@') && flags&flagAllowLocalpart == 0 {
		if p.end() || ap.path && p.peek() == '>' {
			p.err = "Missing domain"
		} else {
			p.err = msgBadLocalpart
		}
		return -1
	}
	if p.end() || p.peek() != '@' {
		return 1
	}
	p.cur++
	var d string
	r := p.domain(&d)
	if r == 0 {
		r = p.addressLiteral(&d, true)
	}
	if r == 0 {
		if p.end() || ap.path && p.peek() == '>' {
			p.err = "Missing domain after '@'"
		} else {
			p.err = "Invalid domain"
		}
		return -1
	}
	if r > 0 {
		ap.addr.domain = d
	}
	return r
}

// sourceRoute follows smtp_parse_source_route.
func (p *parser) sourceRoute() int {
	if p.end() || p.peek() != '@' {
		return 0
	}
	p.cur++
	for {
		if p.domain(nil) <= 0 {
			p.err = "Missing domain after '@' in source route"
			return -1
		}
		if p.end() || p.peek() != ',' {
			break
		}
		p.cur++
		if p.end() || p.peek() != '@' {
			p.err = "Missing '@' after ',' in source route"
			return -1
		}
		p.cur++
	}
	if p.end() || p.peek() != ':' {
		p.err = "Missing ':' at end of source route"
		return -1
	}
	p.cur++
	return 1
}

// pathParse follows smtp_parse_path.
func (ap *addrParser) pathParse(flags int) int {
	p := &ap.p
	if !p.end() && p.peek() == '<' {
		ap.path = true
		p.cur++
	} else if flags&flagBracketsOptional == 0 {
		return 0
	}
	sret := 0
	if ap.path {
		if sret = p.sourceRoute(); sret < 0 {
			return -1
		}
	}
	r := ap.mailbox(flags)
	if r < 0 {
		return -1
	}
	if r == 0 {
		if !p.end() && p.peek() == '>' {
			if sret > 0 {
				p.err = "Path only consists of source route"
				return -1
			}
			if flags&flagAllowEmpty == 0 {
				p.err = "Null path not allowed"
				return -1
			}
		} else {
			p.err = msgBadLocalpart
			return -1
		}
	}
	if ap.path {
		if p.end() || p.peek() != '>' {
			p.err = "Missing '>' at end of path"
			return -1
		}
		p.cur++
	} else if !p.end() && p.peek() == '>' {
		p.err = "Unmatched '>' at end of path"
		return -1
	}
	return 1
}

// parsePathFull follows smtp_address_parse_path_full with endp_r set: it returns the
// address, the rest of s after the path, and the error when it failed. A broken
// address comes back with an error too, as in Dovecot.
func parsePathFull(s string, flags int) (*address, string, string) {
	if s == "" {
		if flags&flagAllowEmpty == 0 || flags&flagBracketsOptional == 0 {
			return nil, "", "Path is empty string"
		}
		return &address{}, s, ""
	}
	ap := &addrParser{p: parser{s: s}}
	var errMsg string
	ok := false
	if r := ap.pathParse(flags); r <= 0 {
		errMsg = "Missing '<' at beginning of path"
		if r < 0 {
			errMsg = ap.p.err
		}
	} else if ap.p.end() || ap.p.peek() == ' ' || flags&flagIgnoreBroken == 0 {
		ok = true
	} else {
		errMsg = "Invalid character in path"
	}
	if !ok {
		raw := ap.addr.raw
		ap.addr = address{raw: raw}
		if ap.broken || flags&flagIgnoreBroken == 0 {
			return nil, "", errMsg
		}
		if s[0] != '<' && flags&flagBracketsOptional == 0 {
			return nil, "", errMsg
		}
		if ap.parsedAny {
			return &ap.addr, s[ap.addressEnd:], errMsg
		}
		raw, end, ok := parseAny(s)
		if !ok {
			return nil, "", errMsg
		}
		if flags&flagPreserveRaw != 0 {
			ap.addr.raw = raw
		}
		return &ap.addr, s[end:], errMsg
	}
	if flags&flagPreserveRaw != 0 && ap.addr.localpart != nil {
		if ap.path && 1 < ap.p.cur {
			ap.addr.raw = s[1 : ap.p.cur-1]
		} else {
			ap.addr.raw = s[:ap.p.cur]
		}
	}
	return &ap.addr, s[ap.p.cur:], ""
}

// parseAny follows smtp_address_parse_any: the address text without the brackets and
// the offset just past it.
func parseAny(in string) (string, int, bool) {
	i, start := 0, 0
	path, quoted := false, false
	if i < len(in) && in[i] == '<' {
		path = true
		i++
		start = i
	}
	if i < len(in) && in[i] == '"' {
		quoted = true
		i++
	}
	for i < len(in) {
		if quoted && in[i] == '\\' {
			i++
			if i == len(in) || in[i] < 0x20 {
				return "", 0, false
			}
			i++
			if i == len(in) {
				break
			}
		}
		switch c := in[i]; {
		case c == '"':
			quoted = false
		case c == ' ':
			if !quoted {
				if path {
					return "", 0, false
				}
				return in[start:i], i, true
			}
		case c == '>':
			if !quoted {
				return in[start:i], i + 1, true
			}
		case c < 0x20:
			return "", 0, false
		}
		i++
	}
	if quoted || path {
		return "", 0, false
	}
	return in[start:i], i, true
}

// encode follows smtp_address_write without the brackets.
func (a *address) encode() string {
	if a.isNull() {
		return ""
	}
	lp := *a.localpart
	var sb strings.Builder
	quoted := false
	i, block := 0, 0
	for i < len(lp) {
		for i < len(lp) && charIs(lp[i], maskAtext) {
			i++
		}
		if !quoted && i < len(lp) && (lp[i] != '.' || i == block) {
			quoted = true
		}
		sb.WriteString(lp[block:i])
		if i >= len(lp) {
			break
		}
		if !quoted {
			sb.WriteByte('.')
		} else {
			if !charIs(lp[i], maskQtext) {
				sb.WriteByte('\\')
			}
			sb.WriteByte(lp[i])
		}
		i++
		block = i
	}
	if i == block && !quoted {
		quoted = true
	}
	out := sb.String()
	if quoted {
		out = `"` + out + `"`
	}
	if a.domain == "" {
		return out
	}
	return out + "@" + a.domain
}

// username follows smtp_address_detail_parse: the user name for the lookup.
func (a *address) username(delimiters string) string {
	lp := *a.localpart
	user := lp
	for i := range len(lp) {
		if strings.IndexByte(delimiters, lp[i]) >= 0 {
			user = lp[:i]
			break
		}
	}
	if a.domain == "" {
		return user
	}
	if !strings.Contains(user, "@") {
		return user + "@" + a.domain
	}
	return (&address{localpart: &user, domain: a.domain}).encode()
}
