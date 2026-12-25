package frontend

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"

	"dovproxy/internal/doveconf"
)

// The redirect targets the login processes take are parsed by Dovecot's own URI
// parser, lib/uri-util.c, for IMAP by lib-imap/imap-url.c, and for ManageSieve by
// Pigeonhole's lib-managesieve/managesieve-url.c. This is a port of the parts they
// use. net/url takes other hosts and stops elsewhere, and no module in go.mod parses
// RFC 5092 URLs.

const (
	uriUnreserved = 1 << 0
	uriSubDelims  = 1 << 1
	uriPchar      = 1<<0 | 1<<1 | 1<<3
	uriUchar      = 1<<0 | 1<<1 | 1<<4
	uriQchar      = 1<<0 | 1<<1 | 1<<3 | 1<<5 | 1<<6
)

// uriCharLookup is _uri_char_lookup.
var uriCharLookup = [128]byte{
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 2, 0, 4, 2, 0, 2, 2, 2, 2, 2, 2, 2, 1, 1, 36,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 28, 2, 0, 2, 0, 68,
	12, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 0, 4, 0, 1,
	0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 0,
}

func uriClass(c byte, mask byte) bool { return c < 0x80 && uriCharLookup[c]&mask != 0 }

// uriParser is a struct uri_parser over s, which ends at its first NUL as a C string
// does. prefix is parse_prefix.
type uriParser struct {
	s      string
	cur    int
	prefix bool
}

func newURIParser(s string, prefix bool) *uriParser {
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	return &uriParser{s: s, prefix: prefix}
}

func (p *uriParser) end() bool { return p.cur >= len(p.s) }

// peek is *parser->cur, NUL at the end.
func (p *uriParser) peek() byte {
	if p.end() {
		return 0
	}
	return p.s[p.cur]
}

// pctAt is uri_parse_pct_encoded_data at s[*i] up to end: 0 when there is no '%', -1
// for a bad or NUL encoding.
func pctAt(s string, i *int, end int) (byte, int) {
	if *i >= end || s[*i] != '%' {
		return 0, 0
	}
	if *i+2 >= end {
		return 0, -1
	}
	var b [1]byte
	if _, err := hex.Decode(b[:], []byte(s[*i+1:*i+3])); err != nil || b[0] == 0 {
		return 0, -1
	}
	*i += 3
	return b[0], 1
}

func (p *uriParser) pct() (byte, int) { return pctAt(p.s, &p.cur, len(p.s)) }

// uriDataDecode is uri_data_decode.
func uriDataDecode(s string) (string, bool) {
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	var sb strings.Builder
	for i := 0; i < len(s); {
		ch, r := pctAt(s, &i, len(s))
		switch {
		case r < 0:
			return "", false
		case r > 0:
			sb.WriteByte(ch)
		default:
			sb.WriteByte(s[i])
			i++
		}
	}
	return sb.String(), true
}

// scheme is uri_parse_scheme.
func (p *uriParser) scheme() (string, int) {
	first := p.cur
	if p.end() || !isAlpha(p.s[p.cur]) {
		return "", 0
	}
	p.cur++
	for n := 1; n < 64 && !p.end(); n++ {
		if c := p.s[p.cur]; !isAlnum(c) && c != '+' && c != '-' && c != '.' {
			break
		}
		p.cur++
	}
	if p.end() || p.s[p.cur] != ':' {
		return "", -1
	}
	p.cur++
	return p.s[first : p.cur-1], 1
}

func isAlpha(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// decOctet is uri_parse_dec_octet.
func (p *uriParser) decOctet() (uint32, int) {
	var octet uint32
	n := 0
	for !p.end() && isDigit(p.s[p.cur]) {
		if octet = octet*10 + uint32(p.s[p.cur]-'0'); octet > 255 {
			return 0, -1
		}
		p.cur++
		n++
	}
	if n == 0 {
		return 0, 0
	}
	return octet, 1
}

// ipv4 is uri_parse_ipv4address: up to four octets, each shifted in, so fewer at the
// end of the input give a smaller address.
func (p *uriParser) ipv4() (uint32, int) {
	ip, r := p.decOctet()
	if r <= 0 {
		return 0, r
	}
	for i := 0; i < 3 && !p.end(); i++ {
		if p.s[p.cur] != '.' {
			return 0, -1
		}
		p.cur++
		o, r := p.decOctet()
		if r <= 0 {
			return 0, -1
		}
		ip = ip<<8 + o
	}
	return ip, 1
}

// hostName is uri_do_parse_host_name: labels of letters and digits with inner '-',
// percent encoding allowed, joined by '.'; a trailing '.' is dropped from the name.
func (p *uriParser) hostName() (string, int) {
	var name strings.Builder
	first, part := p.cur, p.cur
	for {
		offset := p.cur
		ch := p.peek()
		pch := ch
		if p.end() {
			break
		}
		c, r := p.pct()
		switch {
		case r < 0:
			return "", -1
		case r > 0:
			if !isAlnum(c) {
				return "", -1
			}
			ch = c
			name.WriteByte(c)
			part = p.cur
		default:
			if !isAlnum(p.s[p.cur]) {
				goto done
			}
			p.cur++
		}
		if !p.end() {
		chars:
			for {
				offset = p.cur
				c, r := p.pct()
				switch {
				case r < 0:
					return "", -1
				case r > 0:
					if !isAlnum(c) && c != '-' {
						return "", -1
					}
					if offset > part {
						name.WriteString(p.s[part:offset])
					}
					name.WriteByte(c)
					part = p.cur
					ch = c
				default:
					ch = p.s[p.cur]
					if !isAlnum(ch) && ch != '-' {
						break chars
					}
					p.cur++
				}
				pch = ch
				if p.end() {
					break
				}
			}
			if !isAlnum(pch) {
				return "", -1
			}
		}
		if p.cur > part {
			name.WriteString(p.s[part:p.cur])
		}
		if p.end() || ch != '.' {
			break
		}
		name.WriteByte('.')
		if p.cur == offset {
			p.cur++
		}
		part = p.cur
	}
done:
	if p.cur == first {
		return "", 0
	}
	return strings.TrimSuffix(name.String(), "."), 1
}

// uriHost is a struct uri_host: name as parsed, and ip when it is an IP address.
type uriHost struct {
	name string
	ip   netip.Addr
}

// host is uri_do_parse_host with host_name: an IP literal in brackets, an IPv4
// address, or a host name. r is 1 for an IP address and 0 for a host name.
func (p *uriParser) host() (h uriHost, r int) {
	if p.peek() == '[' && !p.end() {
		i := strings.IndexByte(p.s[p.cur+1:], ']')
		if p.cur+1 >= len(p.s) || i < 0 {
			return h, -1
		}
		lit := p.s[p.cur : p.cur+1+i+1]
		addr := lit[1 : len(lit)-1]
		p.cur += len(lit)
		if addr == "" || addr[0] == 'v' {
			return h, -1
		}
		ip, ok := doveconf.NetAddr2IP(addr)
		if !ok {
			return h, -1
		}
		return uriHost{name: lit, ip: ip}, 1
	}
	keep := p.cur
	if ip, r4 := p.ipv4(); r4 > 0 {
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], ip)
		return uriHost{name: p.s[keep:p.cur], ip: netip.AddrFrom4(a)}, 1
	}
	p.cur = keep
	name, r := p.hostName()
	if r < 0 {
		return h, -1
	}
	return uriHost{name: name}, 0
}

// port is uri_parse_port: digits that net_str2port takes, 1 to 65535.
func (p *uriParser) port() (uint16, int) {
	first := p.cur
	for !p.end() && isDigit(p.s[p.cur]) {
		p.cur++
	}
	if p.cur == first {
		return 0, 0
	}
	n, err := strconv.ParseUint(p.s[first:p.cur], 10, 64)
	if err != nil || n == 0 || n > 65535 {
		return 0, -1
	}
	return uint16(n), 1
}

// uriAuthority is a struct uri_authority. userinfo is enc_userinfo, still encoded;
// hasUser is false where Dovecot leaves it NULL.
type uriAuthority struct {
	userinfo string
	hasUser  bool
	host     uriHost
	port     uint16
}

// hostAuthority is uri_parse_host_authority.
func (p *uriParser) hostAuthority() (a uriAuthority, r int) {
	i := p.cur
	for i < len(p.s) && (p.s[i] == '%' || uriClass(p.s[i], uriUchar)) {
		i++
	}
	if i < len(p.s) && p.s[i] == '@' {
		a.userinfo, a.hasUser = p.s[p.cur:i], true
		p.cur = i + 1
	}
	if a.host, r = p.host(); r < 0 {
		return a, -1
	}
	if p.end() {
		return a, 1
	}
	switch p.s[p.cur] {
	case ':', '/', '?', '#':
	default:
		if !p.prefix {
			return a, -1
		}
	}
	if p.s[p.cur] == ':' {
		p.cur++
		if a.port, r = p.port(); r < 0 {
			return a, -1
		}
		if p.end() {
			return a, 1
		}
		switch p.s[p.cur] {
		case '/', '?', '#':
		default:
			if !p.prefix {
				return a, -1
			}
		}
	}
	return a, 1
}

// slashslashHostAuthority is uri_parse_slashslash_host_authority.
func (p *uriParser) slashslashHostAuthority() (uriAuthority, int) {
	if len(p.s)-p.cur <= 2 || p.s[p.cur] != '/' || p.s[p.cur+1] != '/' {
		return uriAuthority{}, 0
	}
	p.cur += 2
	return p.hostAuthority()
}

// scan moves past the bytes of class mask and valid percent encodings.
func (p *uriParser) scan(mask byte) bool {
	for !p.end() {
		if p.s[p.cur] == '%' {
			if _, r := p.pct(); r < 0 {
				return false
			}
			continue
		}
		if !uriClass(p.s[p.cur], mask) {
			break
		}
		p.cur++
	}
	return true
}

// pathSegment is uri_parse_path_segment.
func (p *uriParser) pathSegment() (string, int) {
	first := p.cur
	if !p.scan(uriPchar) {
		return "", -1
	}
	if !p.prefix && !p.end() && !strings.ContainsRune("/?#", rune(p.s[p.cur])) {
		return "", -1
	}
	if first == p.cur {
		return "", 0
	}
	return p.s[first:p.cur], 1
}

// path is uri_parse_path: the segments with dot segments resolved, and relative, which
// is 0 for a path starting with '/'.
func (p *uriParser) path() (relative int, segs []string, r int) {
	begin := p.cur
	relative = 1
	if !p.end() && p.s[p.cur] == '/' {
		p.cur++
		relative = 0
	}
	seg, r := p.pathSegment()
	if r < 0 {
		return 0, nil, -1
	}
	dot := false
	for {
		dot = false
		if r > 0 {
			switch seg {
			case "..":
				dot = true
				if len(segs) > 0 {
					segs = segs[:len(segs)-1]
				} else if relative > 0 {
					relative++
				}
			case ".":
				dot = true
			}
		} else {
			seg = ""
		}
		if !dot {
			segs = append(segs, seg)
		}
		if p.end() || p.s[p.cur] != '/' {
			break
		}
		p.cur++
		if seg, r = p.pathSegment(); r < 0 {
			return 0, nil, -1
		}
	}
	if p.cur == begin {
		return relative, nil, 0
	}
	if dot {
		segs = append(segs, "")
	}
	if !p.prefix && !p.end() && p.s[p.cur] != '?' && p.s[p.cur] != '#' {
		return 0, nil, -1
	}
	return relative, segs, 1
}

// query is uri_parse_query.
func (p *uriParser) query() (string, int) {
	if p.end() || p.s[p.cur] != '?' {
		return "", 0
	}
	p.cur++
	first := p.cur
	if !p.scan(uriQchar) {
		return "", -1
	}
	if !p.prefix && !p.end() && p.s[p.cur] != '#' {
		return "", -1
	}
	return p.s[first:p.cur], 1
}

// fragment is uri_parse_fragment.
func (p *uriParser) fragment() int {
	if p.end() || p.s[p.cur] != '#' {
		return 0
	}
	p.cur++
	if !p.scan(uriQchar) {
		return -1
	}
	if !p.prefix && !p.end() {
		return -1
	}
	return 1
}

// redirectHost is the host of a redirect as the login processes pass it on: the
// address of an IP, without brackets, or the host name.
func redirectHost(h uriHost) string {
	if h.ip.IsValid() {
		return doveconf.IPString(h.ip)
	}
	return h.name
}

func portString(n uint16) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(int(n))
}

// imapReferral is auth_resp_code_parse_referral after "REFERRAL ": the URL that
// imap_url_parse_prefix takes at the start of v, with no base URL and no flags, which
// a ']' must end.
func imapReferral(v string) (host, port string, ok bool) {
	p := newURIParser(v, true)
	h, n, ok := p.imapURL()
	if !ok || p.peek() != ']' || p.end() {
		return "", "", false
	}
	if strings.HasPrefix(h.name, "[") {
		return redirectHost(h), portString(n), true
	}
	return h.name, portString(n), true
}

// imapURL is imap_url_do_parse without a base URL or flags.
func (p *uriParser) imapURL() (uriHost, uint16, bool) {
	haveScheme := false
	if s, r := p.scheme(); r <= 0 {
		p.cur = 0
	} else if asciiUpper(s) != "IMAP" {
		return uriHost{}, 0, false
	} else {
		haveScheme = true
	}
	a, sret := p.imapServer()
	if sret < 0 || haveScheme && sret == 0 {
		return uriHost{}, 0, false
	}
	_, segs, r := p.path()
	if r < 0 || sret == 0 {
		return uriHost{}, 0, false
	}
	messageList := false
	if r > 0 {
		var ok bool
		if messageList, ok = imapURLPath(segs); !ok {
			return uriHost{}, 0, false
		}
	}
	if q, r := p.query(); r != 0 {
		if r < 0 || !messageList || q == "" {
			return uriHost{}, 0, false
		}
		if _, ok := uriDataDecode(q); !ok {
			return uriHost{}, 0, false
		}
	}
	if p.fragment() != 0 {
		return uriHost{}, 0, false
	}
	return a.host, a.port, true
}

// imapServer is imap_url_parse_iserver.
func (p *uriParser) imapServer() (uriAuthority, int) {
	a, r := p.slashslashHostAuthority()
	if r <= 0 {
		return a, r
	}
	if a.host.name == "" {
		return a, -1
	}
	if !a.hasUser {
		return a, 1
	}
	u := a.userinfo
	uend := strings.IndexAny(u, ";:")
	if uend >= 0 && u[uend] == ':' {
		return a, -1
	}
	if uend < 0 {
		uend = len(u)
	}
	auth := ""
	if uend < len(u) {
		if !hasPrefixFold(u[uend:], ";AUTH=") {
			return a, -1
		}
		auth = u[uend+6:]
		if strings.ContainsAny(auth, ";:") {
			return a, -1
		}
	}
	if uend > 0 {
		if _, ok := uriDataDecode(u[:uend]); !ok {
			return a, -1
		}
	}
	if uend < len(u) {
		if auth == "" {
			return a, -1
		}
		if _, ok := uriDataDecode(auth); !ok {
			return a, -1
		}
	}
	return a, 1
}

// imapURLNumber is imap_url_parse_number.
func imapURLNumber(v string) (uint32, bool) {
	if v == "" || !isDigit(v[0]) {
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, 32)
	return uint32(n), err == nil
}

// imapURLOffset is imap_url_parse_offset.
func imapURLOffset(v string) (uint64, bool) {
	if v == "" || !isDigit(v[0]) {
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, 64)
	return n, err == nil
}

// imapURLPath is imap_url_parse_path without a base URL and without URLAUTH, which
// needs a flag: a mailbox with an optional UIDVALIDITY, then a UID with an optional
// SECTION and PARTIAL. messageList is a path without a UID.
func imapURLPath(segs []string) (messageList, ok bool) {
	at := func(i int) (string, bool) {
		if i < len(segs) {
			return segs[i], true
		}
		return "", false
	}
	i := 0
	semi := -1
	for ; i < len(segs); i++ {
		if semi = strings.IndexByte(segs[i], ';'); semi >= 0 {
			break
		}
		if _, ok := uriDataDecode(segs[i]); !ok {
			return false, false
		}
	}
	if semi >= 0 {
		seg := segs[i]
		if hasPrefixFold(seg[semi:], ";UIDVALIDITY=") {
			if _, ok := uriDataDecode(seg[:semi]); !ok {
				return false, false
			}
			v := seg[semi+len(";UIDVALIDITY="):]
			if strings.IndexByte(v, ';') >= 0 || v == "" {
				return false, false
			}
			if n, ok := imapURLNumber(v); !ok || n == 0 {
				return false, false
			}
			i++
		} else if semi != 0 {
			return false, false
		}
	}
	urlext := false
	var uid uint32
	if seg, ok := at(i); ok && hasPrefixFold(seg, ";UID=") {
		v := seg[len(";UID="):]
		if j := strings.IndexByte(v, ';'); j >= 0 {
			if i+1 < len(segs) {
				return false, false
			}
			urlext, v = true, v[:j]
		}
		if v == "" {
			return false, false
		}
		var ok bool
		if uid, ok = imapURLNumber(v); !ok || uid == 0 {
			return false, false
		}
		i++
	}
	if seg, ok := at(i); ok && uid > 0 {
		if hasPrefixFold(seg, ";SECTION=") {
			section := false
			v := seg[len(";SECTION="):]
			j := strings.IndexByte(v, ';')
			for j < 0 {
				if v != "" {
					if _, ok := uriDataDecode(v); !ok {
						return false, false
					}
					section = true
				}
				i++
				if i >= len(segs) {
					break
				}
				v = segs[i]
				j = strings.IndexByte(v, ';')
			}
			if j > 0 {
				if i+1 < len(segs) {
					return false, false
				}
				if _, ok := uriDataDecode(v[:j]); !ok {
					return false, false
				}
				urlext, section = true, true
				i++
			}
			if !section {
				return false, false
			}
		}
		if seg, ok := at(i); ok && hasPrefixFold(seg, ";PARTIAL=") {
			v := seg[len(";PARTIAL="):]
			if j := strings.IndexByte(v, ';'); j >= 0 {
				urlext, v = true, v[:j]
			}
			if v == "" {
				return false, false
			}
			if j := strings.IndexByte(v, '.'); j >= 0 {
				if j+1 == len(v) {
					return false, false
				}
				if n, ok := imapURLOffset(v[j+1:]); !ok || n == 0 {
					return false, false
				}
				if v = v[:j]; v == "" {
					return false, false
				}
			}
			if _, ok := imapURLOffset(v); !ok {
				return false, false
			}
			i++
		}
	}
	if seg, ok := at(i); ok && (urlext || seg != "" || i+1 < len(segs)) {
		return false, false
	}
	if urlext {
		return false, false
	}
	return uid == 0, true
}

// pop3Referral is pop3_proxy_parse_referral after "[REFERRAL/": a host authority that
// a ']' ends. 2.4.5 decodes a missing user part as a NULL pointer and dies; this takes
// it as no user.
func pop3Referral(v string) (host, port string, ok bool) {
	p := newURIParser(v, true)
	a, r := p.hostAuthority()
	if r < 0 {
		return "", "", false
	}
	if _, ok := uriDataDecode(a.userinfo); a.hasUser && !ok {
		return "", "", false
	}
	if p.end() || p.s[p.cur] != ']' {
		return "", "", false
	}
	return redirectHost(a.host), portString(a.port), true
}

// smtpRedirect is smtp_proxy_redirect_parse: the host and port of a 550 5.2.900's
// text, after a path in angle brackets, which a space or the end must follow. A missing
// user part is taken as none, where 2.4.5 dies.
func smtpRedirect(resp string) (host, port string, ok bool) {
	if i := strings.IndexByte(resp, 0); i >= 0 {
		resp = resp[:i]
	}
	if strings.HasPrefix(resp, "<") {
		sp := strings.IndexByte(resp, ' ')
		if sp < 0 || resp[sp-1] != '>' {
			return "", "", false
		}
		resp = resp[sp+1:]
	}
	p := newURIParser(resp, true)
	a, r := p.hostAuthority()
	if r < 0 {
		return "", "", false
	}
	if _, ok := uriDataDecode(a.userinfo); a.hasUser && !ok {
		return "", "", false
	}
	if !p.end() && p.s[p.cur] != ' ' {
		return "", "", false
	}
	return redirectHost(a.host), portString(a.port), true
}

// sieveURLCharLookup is managesieve_url_char_lookup of Pigeonhole 2.4.5's
// lib-managesieve/managesieve-url.c. It marks the space and not '!', and no digits.
var sieveURLCharLookup = [128]byte{
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	2, 0, 0, 0, 2, 0, 0, 2, 2, 2, 2, 2, 2, 1, 1, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0,
	4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1,
	0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 0,
}

// sieveURLOchar is managesieve_url_ochar_mask.
const sieveURLOchar = 1<<0 | 1<<1 | 1<<2

// sievePathSegment is managesieve_url_parse_path_segment.
func (p *uriParser) sievePathSegment() int {
	first := p.cur
	for !p.end() {
		if p.s[p.cur] == '%' {
			if _, r := p.pct(); r < 0 {
				return -1
			}
			continue
		}
		if c := p.s[p.cur]; c >= 0x80 || sieveURLCharLookup[c]&sieveURLOchar == 0 {
			break
		}
		p.cur++
	}
	if !p.end() && !strings.ContainsRune("/?#", rune(p.s[p.cur])) {
		return -1
	}
	if p.cur == first {
		return 0
	}
	return 1
}

// sievePath is managesieve_url_parse_path: nothing, or '/' and a script name, which
// may be empty, or '/', an owner, '/' and a script name. A third segment fails there;
// here sieveReferral's check that the URL ends refuses it.
func (p *uriParser) sievePath() int {
	if p.end() || p.s[p.cur] != '/' {
		return 0
	}
	p.cur++
	switch p.sievePathSegment() {
	case -1:
		return -1
	case 0:
		return 1
	}
	if p.end() || p.s[p.cur] != '/' {
		return 1
	}
	p.cur++
	if p.sievePathSegment() <= 0 {
		return -1
	}
	return 1
}

// sieveReferral is auth_resp_code_parse_referral: managesieve_url_parse with
// MANAGESIEVE_URL_ALLOW_USERINFO_PART over the detail of a REFERRAL code, and the host
// as managesieve-login passes it on: the name as the URL writes it, as imapReferral
// has it. After an empty owner the URL does not end where managesieve_url_do_parse
// asserts it does, and managesieve-login dies; this takes it as no redirect.
func sieveReferral(v string) (host, port string, ok bool) {
	p := newURIParser(v, false)
	if s, r := p.scheme(); r <= 0 || asciiUpper(s) != "SIEVE" {
		return "", "", false
	}
	if len(p.s)-p.cur < 2 || p.s[p.cur] != '/' || p.s[p.cur+1] != '/' {
		return "", "", false
	}
	p.cur += 2
	a, r := p.hostAuthority()
	if r < 0 || a.host.name == "" {
		return "", "", false
	}
	user, pass, _ := strings.Cut(a.userinfo, ":")
	if _, ok := uriDataDecode(user); !ok {
		return "", "", false
	}
	if _, ok := uriDataDecode(pass); !ok {
		return "", "", false
	}
	if p.sievePath() < 0 || !p.end() {
		return "", "", false
	}
	if strings.HasPrefix(a.host.name, "[") {
		return redirectHost(a.host), portString(a.port), true
	}
	return a.host.name, portString(a.port), true
}
