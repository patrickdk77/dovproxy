package doveadm

import "strings"

// credentials is http_auth_parse_credentials (src/lib-http/http-auth.c): the scheme is
// the leading token, and data the token68 after one or more spaces. A scheme with no
// space after it, or with auth-params after the spaces, parses with no data. ok is false
// when the header does not parse.
func credentials(h string) (scheme, data string, ok bool) {
	p := &httpParser{s: h}
	if scheme = p.token(); scheme == "" {
		return "", "", false
	}
	if p.i >= len(h) || h[p.i] != ' ' {
		return scheme, "", true
	}
	for p.i < len(h) && h[p.i] == ' ' {
		p.i++
	}
	switch p.authParams() {
	case -1:
		return scheme, "", false
	case 0:
		data = p.token68()
	}
	if p.i != len(h) {
		return scheme, "", false
	}
	return scheme, data, true
}

// httpParser is the part of lib-http's http-parser.c that credentials needs, with the
// character classes of its _http_char_lookup table.
type httpParser struct {
	s string
	i int
}

func httpAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// httpTokenChar is http_char_is_token: tchar.
func httpTokenChar(c byte) bool { return httpAlnum(c) || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0 }

// httpToken68Char is http_char_is_token68.
func httpToken68Char(c byte) bool { return httpAlnum(c) || strings.IndexByte("-._~+/", c) >= 0 }

// httpQdtext is http_char_is_qdtext: HTAB, SP, %x21, %x23-5B, %x5D-7E and obs-text.
func httpQdtext(c byte) bool {
	return c == '\t' || c == ' ' || c == 0x21 || c >= 0x23 && c <= 0x5b || c >= 0x5d && c <= 0x7e || c >= 0x80
}

// httpText is http_char_is_text: HTAB, SP, VCHAR and obs-text.
func httpText(c byte) bool { return c == '\t' || c >= 0x20 && c != 0x7f }

func (p *httpParser) more() bool { return p.i < len(p.s) }

// token is http_parse_token, "" for none.
func (p *httpParser) token() string {
	start := p.i
	for p.more() && httpTokenChar(p.s[p.i]) {
		p.i++
	}
	return p.s[start:p.i]
}

// ows is http_parse_ows.
func (p *httpParser) ows() {
	for p.more() && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

// quoted is http_parse_quoted_string: 1 for a quoted string, 0 for none, and -1 for a
// broken one.
func (p *httpParser) quoted() int {
	if !p.more() || p.s[p.i] != '"' {
		return 0
	}
	p.i++
	for {
		for p.more() && httpQdtext(p.s[p.i]) {
			p.i++
		}
		if !p.more() {
			return -1
		}
		switch p.s[p.i] {
		case '"':
			p.i++
			return 1
		case '\\':
			p.i++
			if !p.more() || !httpText(p.s[p.i]) {
				return -1
			}
			p.i++
		default:
			return -1
		}
	}
}

// tokenOrQuoted is http_parse_token_or_qstring.
func (p *httpParser) tokenOrQuoted() int {
	switch {
	case !p.more():
		return 0
	case p.s[p.i] == '"':
		return p.quoted()
	case p.token() == "":
		return 0
	}
	return 1
}

// authParam is http_parse_auth_param: token BWS "=" BWS ( token / quoted-string ).
func (p *httpParser) authParam() int {
	first := p.i
	if p.token() == "" {
		return 0
	}
	p.ows()
	if !p.more() || p.s[p.i] != '=' {
		p.i = first
		return 0
	}
	p.i++
	p.ows()
	if ret := p.tokenOrQuoted(); ret <= 0 {
		p.i = first
		return ret
	}
	return 1
}

// authParams is http_parse_auth_params: 1 when it read any, 0 for none, and -1 for a
// broken one. It stops after the last one it read, and takes empty list elements.
func (p *httpParser) authParams() int {
	last, count, ret := p.i, 0, 0
	for {
		if ret = p.authParam(); ret <= 0 {
			break
		}
		count++
		last = p.i
		for {
			p.ows()
			if !p.more() || p.s[p.i] != ',' {
				break
			}
			p.i++
		}
	}
	p.i = last
	switch {
	case ret < 0:
		return -1
	case count > 0:
		return 1
	}
	return 0
}

// token68 is http_parse_token68, "" for none.
func (p *httpParser) token68() string {
	start := p.i
	for p.more() && httpToken68Char(p.s[p.i]) {
		p.i++
	}
	if p.i == start {
		return ""
	}
	for p.more() && p.s[p.i] == '=' {
		p.i++
	}
	return p.s[start:p.i]
}
