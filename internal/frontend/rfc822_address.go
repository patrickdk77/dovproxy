package frontend

import "strings"

// rfc822Addr is one address message_address_parse returns, with the fields the ORCPT
// check reads; a nil field is one the parser left NULL.
type rfc822Addr struct {
	name, route, mailbox, domain *string
	invalid                      bool
}

// rfc822Parser ports lib-mail's rfc822-parser.c and message-address.c as
// message_address_parse runs them with no flags: dots in a local part not strict, no
// missing parts filled in. Its input holds only tab and printable ASCII, so the
// parser's NUL and line-folding cases never arise.
type rfc822Parser struct {
	s       string
	p       int
	comment strings.Builder
	str     []byte
	addr    rfc822Addr
	list    []rfc822Addr
}

// rfc822Atext is IS_ATEXT: any byte but controls, space, DEL and the specials.
func rfc822Atext(c byte) bool {
	switch {
	case c >= 0x80:
		return true
	case c <= ' ' || c == 0x7f:
		return false
	}
	return strings.IndexByte(`"(),.:;<>@[\]`, c) < 0
}

func strp(s string) *string { return &s }

// at is the byte at the parser's position, 0 at the end as for a C string.
func (r *rfc822Parser) at() byte {
	if r.p < len(r.s) {
		return r.s[r.p]
	}
	return 0
}

func (r *rfc822Parser) more() int {
	if r.p < len(r.s) {
		return 1
	}
	return 0
}

// skipComment is rfc822_skip_comment, which keeps the comment as last_comment.
func (r *rfc822Parser) skipComment() int {
	r.comment.Reset()
	r.p++
	start := r.p
	for level := 1; r.p < len(r.s); r.p++ {
		switch r.s[r.p] {
		case '(':
			level++
		case ')':
			if level--; level == 0 {
				r.comment.WriteString(r.s[start:r.p])
				r.p++
				return r.more()
			}
		case '\\':
			r.p++
			if r.p >= len(r.s) {
				return -1
			}
			r.comment.WriteString(r.s[start : r.p-1])
			start = r.p
		}
	}
	return -1
}

// skipLwsp is rfc822_skip_lwsp.
func (r *rfc822Parser) skipLwsp() int {
	for r.p < len(r.s) {
		c := r.s[r.p]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			r.p++
			continue
		}
		if c != '(' {
			break
		}
		if r.skipComment() < 0 {
			return -1
		}
	}
	return r.more()
}

// parseAtom is rfc822_parse_atom.
func (r *rfc822Parser) parseAtom(buf *[]byte) int {
	if r.p >= len(r.s) || !rfc822Atext(r.s[r.p]) {
		return -1
	}
	start := r.p
	for r.p++; r.p < len(r.s); r.p++ {
		if !rfc822Atext(r.s[r.p]) {
			*buf = append(*buf, r.s[start:r.p]...)
			return r.skipLwsp()
		}
	}
	*buf = append(*buf, r.s[start:r.p]...)
	return 0
}

// parseDotAtom is rfc822_parse_dot_atom, which allows white space around a dot.
func (r *rfc822Parser) parseDotAtom(buf *[]byte) int {
	if r.p >= len(r.s) || !rfc822Atext(r.s[r.p]) {
		return -1
	}
	start := r.p
	r.p++
	for r.p < len(r.s) {
		if rfc822Atext(r.s[r.p]) {
			r.p++
			continue
		}
		if start == r.p {
			return -1
		}
		*buf = append(*buf, r.s[start:r.p]...)
		if ret := r.skipLwsp(); ret <= 0 {
			return ret
		}
		if r.s[r.p] != '.' {
			return 1
		}
		r.p++
		*buf = append(*buf, '.')
		if r.skipLwsp() <= 0 {
			return -1
		}
		start = r.p
	}
	*buf = append(*buf, r.s[start:r.p]...)
	return 0
}

// parseQuotedString is rfc822_parse_quoted_string, from the opening quote.
func (r *rfc822Parser) parseQuotedString(buf *[]byte) int {
	r.p++
	start := r.p
	for ; r.p < len(r.s); r.p++ {
		switch r.s[r.p] {
		case '"':
			*buf = append(*buf, r.s[start:r.p]...)
			r.p++
			return r.skipLwsp()
		case '\\':
			r.p++
			if r.p >= len(r.s) {
				return -1
			}
			*buf = append(*buf, r.s[start:r.p-1]...)
			start = r.p
		}
	}
	return -1
}

// parseAtomOrDot is rfc822_parse_atom_or_dot.
func (r *rfc822Parser) parseAtomOrDot(buf *[]byte) int {
	start := r.p
	for ; r.p < len(r.s); r.p++ {
		if !rfc822Atext(r.s[r.p]) && r.s[r.p] != '.' {
			*buf = append(*buf, r.s[start:r.p]...)
			return r.skipLwsp()
		}
	}
	*buf = append(*buf, r.s[start:r.p]...)
	return 0
}

// parsePhrase is rfc822_parse_phrase.
func (r *rfc822Parser) parsePhrase(buf *[]byte) int {
	if r.p >= len(r.s) {
		return 0
	}
	if r.s[r.p] == '.' {
		return -1
	}
	for {
		var ret int
		if r.s[r.p] == '"' {
			ret = r.parseQuotedString(buf)
		} else {
			ret = r.parseAtomOrDot(buf)
		}
		if ret <= 0 {
			return ret
		}
		if c := r.s[r.p]; !rfc822Atext(c) && c != '"' && c != '.' {
			break
		}
		*buf = append(*buf, ' ')
	}
	return r.skipLwsp()
}

// parseDomainLiteral is rfc822_parse_domain_literal, from the '['.
func (r *rfc822Parser) parseDomainLiteral(buf *[]byte) int {
	start := r.p
	for r.p++; r.p < len(r.s); r.p++ {
		switch r.s[r.p] {
		case '[':
			return -1
		case ']':
			*buf = append(*buf, r.s[start:r.p+1]...)
			r.p++
			return r.skipLwsp()
		case '\\':
			r.p++
			if r.p >= len(r.s) {
				return -1
			}
		}
	}
	return -1
}

// parseDomain is rfc822_parse_domain, from the '@'.
func (r *rfc822Parser) parseDomain(buf *[]byte) int {
	r.p++
	if r.skipLwsp() <= 0 {
		return -1
	}
	if r.s[r.p] == '[' {
		return r.parseDomainLiteral(buf)
	}
	return r.parseDotAtom(buf)
}

// nonstrictDotAtom is parse_nonstrict_dot_atom.
func (r *rfc822Parser) nonstrictDotAtom(buf *[]byte) int {
	ret := -1
	for {
		for r.at() == '.' {
			*buf = append(*buf, '.')
			r.p++
			if r.p == len(r.s) {
				return 0
			}
			ret = 1
		}
		if r.at() == '@' {
			break
		}
		ret = r.parseAtom(buf)
		if ret <= 0 || r.at() != '.' {
			break
		}
	}
	return ret
}

// parseLocalPart is message-address.c's parse_local_part.
func (r *rfc822Parser) parseLocalPart() int {
	r.str = r.str[:0]
	var ret int
	if r.s[r.p] == '"' {
		ret = r.parseQuotedString(&r.str)
	} else {
		ret = r.nonstrictDotAtom(&r.str)
	}
	if ret < 0 {
		return -1
	}
	r.addr.mailbox = strp(string(r.str))
	return ret
}

// parseDomainPart is message-address.c's parse_domain.
func (r *rfc822Parser) parseDomainPart() int {
	r.str = r.str[:0]
	ret := r.parseDomain(&r.str)
	if ret < 0 {
		return -1
	}
	r.addr.domain = strp(string(r.str))
	return ret
}

// parseDomainList is parse_domain_list, a source route.
func (r *rfc822Parser) parseDomainList() int {
	r.str = r.str[:0]
	for {
		if r.p >= len(r.s) {
			return 0
		}
		if r.s[r.p] != '@' {
			break
		}
		if len(r.str) > 0 {
			r.str = append(r.str, ',')
		}
		r.str = append(r.str, '@')
		if ret := r.parseDomain(&r.str); ret <= 0 {
			return ret
		}
		for r.skipLwsp() > 0 && r.s[r.p] == ',' {
			r.p++
		}
	}
	r.addr.route = strp(string(r.str))
	return 1
}

// parseAngleAddr is parse_angle_addr outside a path, from the '<'.
func (r *rfc822Parser) parseAngleAddr() int {
	r.p++
	if r.skipLwsp() <= 0 {
		return -1
	}
	if r.s[r.p] == '@' {
		if r.parseDomainList() > 0 && r.at() == ':' {
			r.p++
		} else if r.p >= len(r.s) {
			return -1
		}
		if r.skipLwsp() <= 0 {
			return -1
		}
	}
	if r.s[r.p] != '>' {
		if r.parseLocalPart() <= 0 {
			return -1
		}
		if r.at() == '@' && r.parseDomainPart() <= 0 {
			return -1
		}
	}
	if r.at() != '>' {
		return -1
	}
	r.p++
	return r.skipLwsp()
}

// parseNameAddr is parse_name_addr.
func (r *rfc822Parser) parseNameAddr() int {
	r.str = r.str[:0]
	if r.parsePhrase(&r.str) <= 0 || r.at() != '<' {
		return -1
	}
	r.addr.name = nil
	if len(r.str) > 0 {
		r.addr.name = strp(string(r.str))
	}
	if r.parseAngleAddr() < 0 {
		r.addr.invalid = true
	}
	return r.more()
}

// parseAddrSpec is parse_addr_spec.
func (r *rfc822Parser) parseAddrSpec() int {
	r.comment.Reset()
	quoted := r.s[r.p] == '"'
	ret := r.parseLocalPart()
	if ret <= 0 {
		r.addr.invalid = true
	}
	ret2 := -2
	if ret != 0 && r.p < len(r.s) && r.s[r.p] == '@' {
		if ret2 = r.parseDomainPart(); ret2 <= 0 {
			ret = ret2
		}
	}
	if r.comment.Len() > 0 {
		r.addr.name = strp(r.comment.String())
	} else if ret2 == -2 {
		r.str = append(r.str, ' ')
		orig := len(r.str)
		r.parsePhrase(&r.str)
		if len(r.str) != orig {
			r.addr.mailbox = nil
			r.addr.name = strp(string(r.str))
		} else if !quoted {
			r.addr.domain = strp("")
		}
		r.addr.invalid = true
		ret = -1
	}
	return ret
}

func (r *rfc822Parser) addAddress() {
	r.list = append(r.list, r.addr)
	r.addr = rfc822Addr{}
}

// addFixedAddress is add_fixed_address without fill_missing.
func (r *rfc822Parser) addFixedAddress() {
	if r.addr.mailbox == nil {
		r.addr.mailbox, r.addr.invalid = strp(""), true
	}
	if r.addr.domain == nil || *r.addr.domain == "" {
		r.addr.domain, r.addr.invalid = strp(""), true
	}
	r.addAddress()
}

// parseMailbox is parse_mailbox.
func (r *rfc822Parser) parseMailbox() int {
	start := r.p
	ret := r.parseNameAddr()
	if ret < 0 {
		r.p = start
		ret = r.parseAddrSpec()
		if r.addr.invalid && r.addr.name == nil && r.addr.mailbox != nil && r.addr.domain == nil {
			r.addr.name, r.addr.mailbox = r.addr.mailbox, nil
		}
	}
	if ret < 0 {
		r.addr.invalid = true
	}
	r.addFixedAddress()
	return ret
}

// parseGroup is parse_group.
func (r *rfc822Parser) parseGroup() int {
	r.str = r.str[:0]
	if r.parsePhrase(&r.str) <= 0 || r.at() != ':' {
		return -1
	}
	r.p++
	ret := r.skipLwsp()
	if ret <= 0 {
		r.addr.invalid = true
	}
	r.addr.mailbox = strp(string(r.str))
	r.addAddress()
	if ret > 0 && r.s[r.p] != ';' {
		for {
			r.parseMailbox()
			if r.p >= len(r.s) || r.s[r.p] != ',' {
				break
			}
			r.p++
			if r.skipLwsp() <= 0 {
				ret = -1
				break
			}
		}
	}
	if ret >= 0 {
		if r.p >= len(r.s) || r.s[r.p] != ';' {
			ret = -1
		} else {
			r.p++
			ret = r.skipLwsp()
		}
	}
	if ret < 0 {
		r.addr.invalid = true
	}
	r.addAddress()
	if ret == 0 {
		return 0
	}
	return 1
}

// parseAddress is parse_address.
func (r *rfc822Parser) parseAddress() int {
	start := r.p
	ret := r.parseGroup()
	if ret < 0 {
		r.p = start
		ret = r.parseMailbox()
	}
	return ret
}

// parseAddressList is parse_address_list.
func (r *rfc822Parser) parseAddressList(max int) int {
	ret := 0
	for max > 0 {
		max--
		if ret = r.parseAddress(); ret == 0 {
			break
		}
		if r.p >= len(r.s) || r.s[r.p] != ',' {
			ret = -1
			break
		}
		r.p++
		if ret = r.skipLwsp(); ret <= 0 {
			if ret < 0 {
				r.addFixedAddress()
			}
			break
		}
	}
	return ret
}

// messageAddressParse is message_address_parse with no flags.
func messageAddressParse(v string, max int) []rfc822Addr {
	r := &rfc822Parser{s: v}
	if r.skipLwsp() > 0 {
		r.parseAddressList(max)
	}
	return r.list
}

// orcptRFC822 is smtp_params_rcpt_parse_orcpt_rfc822 without
// SMTP_PARAM_RCPT_FLAG_ORCPT_ALLOW_LOCALPART, with smtp_address_init_from_msg's check:
// one valid address, whose local part is printable ASCII.
func orcptRFC822(v string) bool {
	l := messageAddressParse(v, 2)
	if len(l) != 1 || l[0].invalid {
		return false
	}
	if m := l[0].mailbox; m != nil {
		for i := 0; i < len(*m); i++ {
			if (*m)[i] < ' ' || (*m)[i] > '~' {
				return false
			}
		}
	}
	return true
}
