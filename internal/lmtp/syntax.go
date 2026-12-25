package lmtp

import (
	"fmt"
	"strings"

	"dovproxy/internal/doveconf"
)

// Character classes of Dovecot 2.4.5 lib-smtp smtp-parser.c as the deployed image builds
// it, with EXPERIMENTAL_MAIL_UTF8: bytes 0x80 to 0xfd are atext, qtext, dcontent and
// textstr.
const (
	maskXtext      = 1 << 0
	maskAtext      = 1 << 1
	maskDcontent   = 1<<1 | 1<<2 | 1<<9
	maskQtext      = 1<<1 | 1<<2 | 1<<3 | 1<<4
	maskTextstr    = 1<<1 | 1<<2 | 1<<9 | 1<<3 | 1<<5
	maskEsmtpValue = 1<<0 | 1<<6
	maskQpair      = 1<<0 | 1<<3 | 1<<6 | 1<<7
)

var charLookup = [256]uint16{
	0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100,
	0x100, 0x120, 0x000, 0x100, 0x100, 0x000, 0x100, 0x100,
	0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100,
	0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100,
	0x108, 0x003, 0x201, 0x003, 0x003, 0x003, 0x003, 0x003,
	0x005, 0x005, 0x003, 0x042, 0x005, 0x003, 0x005, 0x003,
	0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003,
	0x003, 0x003, 0x005, 0x005, 0x005, 0x082, 0x005, 0x003,
	0x005, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003,
	0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003,
	0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003,
	0x003, 0x003, 0x003, 0x031, 0x021, 0x031, 0x003, 0x003,
	0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003,
	0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003,
	0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003,
	0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x003, 0x100,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e,
	0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x01e, 0x000, 0x000,
}

func charIs(c byte, mask uint16) bool { return charLookup[c]&mask != 0 }

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// parser is struct smtp_parser: cur moves through s, err holds the last error.
type parser struct {
	s   string
	cur int
	err string
}

func (p *parser) end() bool  { return p.cur >= len(p.s) }
func (p *parser) peek() byte { return p.s[p.cur] }

// ldhStr follows smtp_parser_parse_ldh_str.
func (p *parser) ldhStr(out *strings.Builder) int {
	begin, alnum := p.cur, -1
	for !p.end() {
		if isAlnum(p.peek()) {
			alnum = p.cur
		} else if p.peek() != '-' {
			break
		}
		p.cur++
	}
	if p.cur == begin || alnum < 0 {
		p.cur = begin
		return 0
	}
	p.cur = alnum + 1
	if out != nil {
		out.WriteString(p.s[begin:p.cur])
	}
	return 1
}

func domainChar(c byte) bool { return isAlnum(c) || c == '-' || c == '_' }

// domain follows smtp_parser_parse_domain, with its lenient sub-domain syntax.
func (p *parser) domain(v *string) int {
	if p.end() || !domainChar(p.peek()) {
		return 0
	}
	var sb strings.Builder
	for {
		if p.end() || p.peek() == '.' {
			p.err = "Empty sub-domain"
			return -1
		}
		if !domainChar(p.peek()) {
			p.err = "Invalid character in domain"
			return -1
		}
		sb.WriteByte(p.peek())
		p.cur++
		// The rest of a sub-domain may hold UTF-8 bytes too.
		for !p.end() && (domainChar(p.peek()) || p.peek() >= 0x80 && p.peek() < 0xfe) {
			sb.WriteByte(p.peek())
			p.cur++
		}
		if p.end() || p.peek() != '.' {
			break
		}
		sb.WriteByte('.')
		p.cur++
	}
	if v != nil {
		*v = sb.String()
	}
	return 1
}

// snum follows smtp_parser_parse_snum. Like Dovecot it reads past the end of the
// buffer only where the C string has its NUL.
func (p *parser) snum(out *strings.Builder) int {
	at := func(i int) byte {
		if i < len(p.s) {
			return p.s[i]
		}
		return 0
	}
	begin := p.cur
	if c := at(p.cur); c < '0' || c > '9' {
		return 0
	}
	var octet uint8
	for {
		c := at(p.cur)
		if octet >= 255/10 {
			if octet > 255/10 {
				return -1
			}
			if c-'0' > 255%10 {
				return -1
			}
		}
		octet = octet*10 + (c - '0')
		p.cur++
		if c := at(p.cur); c < '0' || c > '9' {
			break
		}
	}
	if out != nil {
		out.WriteString(p.s[begin:p.cur])
	}
	return 1
}

func (p *parser) ipv4(out *strings.Builder) int {
	if r := p.snum(out); r <= 0 {
		return r
	}
	for i := 0; i < 3 && !p.end(); i++ {
		if p.peek() != '.' {
			return -1
		}
		if out != nil {
			out.WriteByte('.')
		}
		p.cur++
		if p.snum(out) <= 0 {
			return -1
		}
	}
	return 1
}

// addressLiteral follows smtp_parser_parse_address_literal; want is value_r != NULL,
// which lets a general address literal through.
func (p *parser) addressLiteral(v *string, want bool) int {
	if p.end() || p.peek() != '[' {
		return 0
	}
	p.cur++
	var sb strings.Builder
	sb.WriteByte('[')
	if r := p.ipv4(&sb); r != 0 {
		if r < 0 {
			p.err = "Invalid IPv4 address literal"
			return -1
		}
	} else {
		tagStart := sb.Len()
		if p.ldhStr(&sb) <= 0 || p.end() || p.peek() != ':' {
			p.err = "Invalid address literal"
			return -1
		}
		tag := sb.String()[tagStart:]
		ipv6 := strings.EqualFold(tag, "IPv6")
		if !ipv6 && !want {
			p.err = fmt.Sprintf("Unsupported %s address literal", tag)
			return -1
		}
		p.cur++
		sb.WriteByte(':')
		block := p.cur
		for !p.end() && charIs(p.peek(), maskDcontent) {
			p.cur++
		}
		if p.cur == block {
			p.err = "Empty address literal"
			return -1
		}
		sb.WriteString(p.s[block:p.cur])
		if ipv6 {
			if _, ok := doveconf.NetAddr2IP(p.s[block:p.cur]); !ok {
				p.err = "Invalid IPv6 address literal"
				return -1
			}
		}
	}
	if p.end() {
		p.err = "Missing ']' at end of address literal"
		return -1
	} else if p.peek() != ']' {
		p.err = "Invalid character in address literal"
		return -1
	}
	p.cur++
	sb.WriteByte(']')
	if v != nil {
		*v = sb.String()
	}
	return 1
}

// quotedString follows smtp_parser_parse_quoted_string.
func (p *parser) quotedString(v *string) int {
	if p.end() || p.peek() != '"' {
		return 0
	}
	p.cur++
	var sb strings.Builder
	for !p.end() {
		begin := p.cur
		for !p.end() && charIs(p.peek(), maskQtext) {
			p.cur++
		}
		sb.WriteString(p.s[begin:p.cur])
		if p.end() || p.peek() != '\\' {
			break
		}
		p.cur++
		if p.end() || !charIs(p.peek(), maskQpair) {
			p.err = "Invalid character after '\\' in quoted string"
			return -1
		}
		sb.WriteByte(p.peek())
		p.cur++
	}
	if p.end() {
		p.err = "Premature end of quoted string"
		return -1
	}
	if p.peek() != '"' {
		p.err = "Invalid character in quoted string"
		return -1
	}
	p.cur++
	if v != nil {
		*v = sb.String()
	}
	return 1
}

func (p *parser) atom(v *string) int {
	begin := p.cur
	if p.end() || !charIs(p.peek(), maskAtext) {
		return 0
	}
	for !p.end() && charIs(p.peek(), maskAtext) {
		p.cur++
	}
	if v != nil {
		*v = p.s[begin:p.cur]
	}
	return 1
}

// xtext follows smtp_parser_parse_xtext; it decodes into out.
func (p *parser) xtext(out *strings.Builder) int {
	if p.end() || !charIs(p.peek(), maskXtext) && p.peek() != '+' {
		return 0
	}
	hex := func(c byte, v *byte) bool {
		switch {
		case c >= '0' && c <= '9':
			*v = *v<<4 + c - '0'
		case c >= 'A' && c <= 'F':
			*v = *v<<4 + c - 'A' + 10
		default:
			return false
		}
		return true
	}
	at := func(i int) byte {
		if i < len(p.s) {
			return p.s[i]
		}
		return 0
	}
	for !p.end() {
		begin := p.cur
		for !p.end() && charIs(p.peek(), maskXtext) {
			p.cur++
		}
		out.WriteString(p.s[begin:p.cur])
		if p.end() || p.peek() != '+' {
			break
		}
		p.cur++
		var v byte
		if hex(at(p.cur), &v) {
			p.cur++
			if hex(at(p.cur), &v) {
				p.cur++
				out.WriteByte(v)
				continue
			}
		}
		p.err = "Invalid hexchar after '+' in xtext"
		return -1
	}
	return 1
}

// xtextParse follows smtp_xtext_parse: an empty value is "", a NUL fails.
func xtextParse(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	p := &parser{s: s}
	var sb strings.Builder
	if p.xtext(&sb) < 0 {
		return "", fmt.Errorf("%s", p.err)
	}
	if !p.end() {
		return "", &paramError{msg: "Invalid character in xtext"}
	}
	if strings.IndexByte(sb.String(), 0) >= 0 {
		return "", &paramError{msg: "Encountered NUL character in xtext"}
	}
	return sb.String(), nil
}

// xtextEncode follows smtp_xtext_encode.
func xtextEncode(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if charIs(s[i], maskXtext) {
			sb.WriteByte(s[i])
		} else {
			fmt.Fprintf(&sb, "+%02X", s[i])
		}
	}
	return sb.String()
}

// stringParse follows smtp_string_parse: 0 for an empty string.
func stringParse(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	p := &parser{s: s}
	r := p.quotedString(nil)
	if r == 0 {
		r = p.atom(nil)
	}
	if r < 0 {
		return -1, fmt.Errorf("%s", p.err)
	}
	if !p.end() {
		return -1, &paramError{msg: "Invalid character in string"}
	}
	return 1, nil
}

// heloDomainParse follows smtp_helo_domain_parse.
func heloDomainParse(helo string, allowLiteral bool) (string, bool) {
	p := &parser{s: helo}
	var d string
	r := p.domain(&d)
	if r == 0 && allowLiteral {
		r = p.addressLiteral(&d, true)
	}
	if r <= 0 || !p.end() && p.peek() != ' ' {
		return d, false
	}
	return d, true
}
