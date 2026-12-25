package frontend

import (
	"strings"

	"dovproxy/internal/doveconf"
)

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// isAtext is smtp_char_is_atext.
func isAtext(c byte) bool {
	return isAlnum(c) || strings.IndexByte("!#$%&'*+-/=?^_`{|}~", c) >= 0
}

// isQtext is smtp_char_is_qtext: printable ASCII and space but '"' and '\'.
func isQtext(c byte) bool { return c >= ' ' && c <= '~' && c != '"' && c != '\\' }

func isDcontent(c byte) bool { return c >= '!' && c <= '~' && c != '[' && c != '\\' && c != ']' }

// smtpParam follows smtp_param_parse: an esmtp-keyword, then "=" and an esmtp-value.
// bad is the parser's error text.
func smtpParam(a string) (key, value string, hasValue bool, bad string) {
	if a == "" {
		return "", "", false, "Parameter is empty"
	}
	if !isAlnum(a[0]) {
		return "", "", false, "Unexpected character in parameter keyword"
	}
	i := 1
	for i < len(a) && (isAlnum(a[i]) || a[i] == '-') {
		i++
	}
	if i == len(a) {
		return a, "", false, ""
	}
	if a[i] != '=' {
		return "", "", false, "Unexpected character in parameter keyword"
	}
	v := a[i+1:]
	for j := 0; j < len(v); j++ {
		if v[j] < '!' || v[j] > '~' || v[j] == '=' {
			return "", "", false, "Unexpected character in parameter value"
		}
	}
	return a[:i], v, true, ""
}

// smtpAddressLiteral follows smtp_parser_parse_address_literal on v, which starts with
// '[': an IPv4 address of four snums, or a tag, ':' and dcontent, where the tag IPv6
// needs an address net_addr2ip takes. It returns the length of the literal.
func smtpAddressLiteral(v string) (int, bool) {
	n, bad := smtpLiteral(v)
	return n, bad == ""
}

// smtpLiteral is smtpAddressLiteral with the parser's error text.
func smtpLiteral(v string) (int, string) {
	i := 1
	if i < len(v) && isDigit(v[i]) {
		const bad = "Invalid IPv4 address literal"
		for k := 0; k < 4; k++ {
			if k > 0 {
				if i >= len(v) {
					break
				}
				if v[i] != '.' {
					return 0, bad
				}
				i++
			}
			if i >= len(v) || !isDigit(v[i]) {
				return 0, bad
			}
			n := 0
			for i < len(v) && isDigit(v[i]) {
				if n = n*10 + int(v[i]-'0'); n > 255 {
					return 0, bad
				}
				i++
			}
		}
	} else {
		start, alnum := i, -1
		for i < len(v) && (isAlnum(v[i]) || v[i] == '-') {
			if isAlnum(v[i]) {
				alnum = i
			}
			i++
		}
		if alnum < 0 {
			return 0, "Invalid address literal"
		}
		i = alnum + 1
		if i >= len(v) || v[i] != ':' {
			return 0, "Invalid address literal"
		}
		tag := v[start:i]
		i++
		c := i
		for i < len(v) && isDcontent(v[i]) {
			i++
		}
		if i == c {
			return 0, "Empty address literal"
		}
		if asciiUpper(tag) == "IPV6" {
			if _, ok := doveconf.NetAddr2IP(v[c:i]); !ok {
				return 0, "Invalid IPv6 address literal"
			}
		}
	}
	switch {
	case i >= len(v):
		return 0, "Missing ']' at end of address literal"
	case v[i] != ']':
		return 0, "Invalid character in address literal"
	}
	return i + 1, ""
}

// smtpDomain follows smtp_parser_parse_domain: n is 0 with no error when v does not
// start with a domain.
func smtpDomain(v string) (n int, bad string) {
	dom := func(c byte) bool { return isAlnum(c) || c == '-' || c == '_' }
	if v == "" || !dom(v[0]) {
		return 0, ""
	}
	i := 0
	for {
		if i >= len(v) || v[i] == '.' {
			return 0, "Empty sub-domain"
		}
		if !dom(v[i]) {
			return 0, "Invalid character in domain"
		}
		for i < len(v) && dom(v[i]) {
			i++
		}
		if i >= len(v) || v[i] != '.' {
			return i, ""
		}
		i++
	}
}

// smtpParseMailbox follows smtp_address_parse_mailbox with ALLOW_LOCALPART and returns
// the parser's error.
func smtpParseMailbox(v string) string {
	if v == "" {
		return "Mailbox is empty string"
	}
	i := 0
	switch {
	case v[0] == '"':
		_, n, bad := smtpQuoted(v)
		if bad != "" {
			return bad
		}
		i = n
	case isAtext(v[0]) || v[0] == '.':
		for i < len(v) && (isAtext(v[i]) || v[i] == '.') {
			i++
		}
	default:
		return badLocalpartChar
	}
	if i < len(v) && v[i] == '@' {
		i++
		n, bad := smtpDomain(v[i:])
		if n == 0 && bad == "" && i < len(v) && v[i] == '[' {
			n, bad = smtpLiteral(v[i:])
		}
		switch {
		case bad != "":
			return bad
		case n == 0 && i >= len(v):
			return "Missing domain after '@'"
		case n == 0:
			return "Invalid domain"
		}
		i += n
	}
	if i != len(v) {
		return "Invalid character in mailbox"
	}
	return ""
}

// smtpPathAddr is a path's address: localpart is empty for the null path.
type smtpPathAddr struct {
	localpart, domain string
}

// smtpParsePath follows smtp_address_parse_path_full on what follows FROM: or TO:, with
// the flags smtp-server's MAIL (allowEmpty) and RCPT (allowLocalpart) pass. It returns
// the length of the path, its address and the parser's error.
func smtpParsePath(v string, allowEmpty, allowLocalpart bool) (int, smtpPathAddr, string) {
	var a smtpPathAddr
	if v == "" {
		return 0, a, "Path is empty string"
	}
	if v[0] != '<' {
		return 0, a, "Missing '<' at beginning of path"
	}
	i := 1
	route := false
	if i < len(v) && v[i] == '@' {
		route = true
		i++
		for {
			n, _ := smtpDomain(v[i:])
			if n == 0 {
				return 0, a, "Missing domain after '@' in source route"
			}
			i += n
			if i >= len(v) || v[i] != ',' {
				break
			}
			i++
			if i >= len(v) || v[i] != '@' {
				return 0, a, "Missing '@' after ',' in source route"
			}
			i++
		}
		if i >= len(v) || v[i] != ':' {
			return 0, a, "Missing ':' at end of source route"
		}
		i++
	}
	switch {
	case i < len(v) && v[i] == '"':
		local, n, bad := smtpQuoted(v[i:])
		if bad != "" {
			return 0, a, bad
		}
		a.localpart, i = local, i+n
	case i < len(v) && (isAtext(v[i]) || v[i] == '.'):
		j := i
		for i < len(v) && (isAtext(v[i]) || v[i] == '.') {
			i++
		}
		a.localpart = v[j:i]
	case i < len(v) && v[i] == '>':
		if route {
			return 0, a, "Path only consists of source route"
		}
		if !allowEmpty {
			return 0, a, "Null path not allowed"
		}
		return i + 1, a, ""
	default:
		return 0, a, badLocalpartChar
	}
	if i >= len(v) || v[i] != '@' {
		switch {
		case allowLocalpart:
		case i >= len(v) || v[i] == '>':
			return 0, a, "Missing domain"
		default:
			return 0, a, badLocalpartChar
		}
	} else {
		i++
		n, bad := smtpDomain(v[i:])
		if n == 0 && bad == "" && i < len(v) && v[i] == '[' {
			n, bad = smtpLiteral(v[i:])
		}
		switch {
		case bad != "":
			return 0, a, bad
		case n == 0 && (i >= len(v) || v[i] == '>'):
			return 0, a, "Missing domain after '@'"
		case n == 0:
			return 0, a, "Invalid domain"
		}
		a.domain, i = v[i:i+n], i+n
	}
	if i >= len(v) || v[i] != '>' {
		return 0, a, "Missing '>' at end of path"
	}
	return i + 1, a, ""
}

// smtpQuoted follows smtp_parser_parse_quoted_string on v, which starts with '"'. It
// returns the content and the length of the quoted string, or the parser's error.
func smtpQuoted(v string) (string, int, string) {
	var sb strings.Builder
	i := 1
	for i < len(v) {
		if isQtext(v[i]) {
			sb.WriteByte(v[i])
			i++
			continue
		}
		if v[i] != '\\' {
			break
		}
		i++
		if i >= len(v) || v[i] < ' ' || v[i] > '~' {
			return "", 0, "Invalid character after '\\' in quoted string"
		}
		sb.WriteByte(v[i])
		i++
	}
	if i >= len(v) {
		return "", 0, "Premature end of quoted string"
	}
	if v[i] != '"' {
		return "", 0, "Invalid character in quoted string"
	}
	return sb.String(), i + 1, ""
}

// smtpString follows smtp_string_parse: empty, an Atom or a Quoted-string. ok false
// with bad empty is the empty string.
func smtpString(v string) (val string, ok bool, bad string) {
	if v == "" {
		return "", false, ""
	}
	n := 0
	if v[0] == '"' {
		var b string
		if val, n, b = smtpQuoted(v); b != "" {
			return "", false, b
		}
	} else {
		for n < len(v) && isAtext(v[n]) {
			n++
		}
		val = v[:n]
	}
	if n < len(v) {
		return "", false, "Invalid character in string"
	}
	return val, true, ""
}

// smtpStringWrite is smtp_string_write: an Atom, or a Quoted-string when the value
// holds anything but atext.
func smtpStringWrite(v string) string {
	if strings.IndexFunc(v, func(r rune) bool { return r < 0 || r > 0x7f || !isAtext(byte(r)) }) < 0 {
		return v
	}
	var sb strings.Builder
	sb.WriteByte('"')
	for i := 0; i < len(v); i++ {
		if !isAtext(v[i]) && !isQtext(v[i]) {
			sb.WriteByte('\\')
		}
		sb.WriteByte(v[i])
	}
	sb.WriteByte('"')
	return sb.String()
}

// smtpUserAddress follows smtp_address_parse_username and smtp_address_write: the user
// name as an SMTP address, which relay_cmd_mail_parameter_auth puts in AUTH=. ok is
// false for a user name that is no address.
func smtpUserAddress(user string) (string, bool) {
	if user == "" {
		return "", false
	}
	local, rest := user, ""
	if user[0] == '"' {
		l, n, bad := smtpQuoted(user)
		if bad != "" {
			return "", false
		}
		local, rest = l, user[n:]
	} else {
		if at := strings.LastIndexByte(user, '@'); at > 0 {
			local, rest = user[:at], user[at:]
		}
		for i := 0; i < len(local); i++ {
			if local[i] < ' ' || local[i] > '~' {
				return "", false
			}
		}
	}
	domain := ""
	if rest != "" {
		if rest[0] != '@' {
			return "", false
		}
		domain = rest[1:]
		if d, ok := smtpHelo(domain, true); !ok || d != domain {
			return "", false
		}
	}
	var sb strings.Builder
	quoted := false
	block := 0
	i := 0
	for {
		for i < len(local) && isAtext(local[i]) {
			i++
		}
		if !quoted && i < len(local) && (local[i] != '.' || i == block) {
			quoted = true
		}
		sb.WriteString(local[block:i])
		if i >= len(local) {
			break
		}
		if !quoted {
			sb.WriteByte('.')
		} else {
			if !isQtext(local[i]) {
				sb.WriteByte('\\')
			}
			sb.WriteByte(local[i])
		}
		i++
		block = i
	}
	if i == block && !quoted {
		quoted = true
	}
	addr := sb.String()
	if quoted {
		addr = `"` + addr + `"`
	}
	if domain != "" {
		addr += "@" + domain
	}
	return addr, true
}
