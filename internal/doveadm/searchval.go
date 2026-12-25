package doveadm

import (
	"encoding/base64"
	"encoding/binary"
	"math"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// The value parsers the doveadm server's command inits use, as Dovecot 2.4.5 writes
// them in src/lib, src/lib-imap and src/lib-storage.

// parseUintmax is str_parse_uintmax: at least one decimal digit, no more than fit in 64
// bits. It returns the number and the rest of s.
func parseUintmax(s string) (uint64, string, bool) {
	if s == "" || s[0] < '0' || s[0] > '9' {
		return 0, s, false
	}
	var n uint64
	i := 0
	for ; i < len(s) && s[i] >= '0' && s[i] <= '9'; i++ {
		d := uint64(s[i] - '0')
		if n > (math.MaxUint64-d)/10 {
			return 0, s, false
		}
		n = n*10 + d
	}
	return n, s[i:], true
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// at is s[i], or 0 past its end, as a C string reads its NUL.
func at(s string, i int) byte {
	if i < len(s) {
		return s[i]
	}
	return 0
}

// hasPrefixFold is whether word begins with p, ignoring ASCII case:
// str_begins_icase_with(word, p).
func hasPrefixFold(word, p string) bool {
	return len(p) <= len(word) && strings.EqualFold(word[:len(p)], p)
}

// parseInterval is str_parse_get_interval: whether s is a time interval.
func parseInterval(s string) (uint64, bool) {
	num, p, ok := parseUintmax(s)
	if !ok {
		return 0, false
	}
	multiply := uint64(1)
	p = strings.TrimLeft(p, " ")
	if p == "" && num != 0 {
		return 0, false
	}
	switch at(p, 0) {
	case 'S', 's':
		if hasPrefixFold("secs", p) || hasPrefixFold("seconds", p) {
			p = ""
		}
	case 'M', 'm':
		multiply = 60
		if hasPrefixFold("mins", p) || hasPrefixFold("minutes", p) {
			p = ""
		} else if hasPrefixFold("msecs", p) || hasPrefixFold("mseconds", p) ||
			hasPrefixFold("millisecs", p) || hasPrefixFold("milliseconds", p) {
			if num%1000 != 0 {
				return 0, false
			}
			num /= 1000
			multiply, p = 1, ""
		}
	case 'H', 'h':
		multiply = 60 * 60
		if hasPrefixFold("hours", p) {
			p = ""
		}
	case 'D', 'd':
		multiply = 60 * 60 * 24
		if hasPrefixFold("days", p) {
			p = ""
		}
	case 'W', 'w':
		multiply = 60 * 60 * 24 * 7
		if hasPrefixFold("weeks", p) {
			p = ""
		}
	}
	if p != "" || num > math.MaxUint32/multiply {
		return 0, false
	}
	return num * multiply, true
}

// parseSize is str_parse_get_size, with its error text.
func parseSize(s string) (uint64, string) {
	num, p, ok := parseUintmax(s)
	if !ok {
		return 0, "Invalid size: " + s
	}
	multiply := uint64(1)
	p = strings.TrimLeft(p, " ")
	switch at(p, 0) {
	case 'B', 'b':
		p = p[1:]
	case 'K', 'k':
		multiply, p = 1<<10, p[1:]
	case 'M', 'm':
		multiply, p = 1<<20, p[1:]
	case 'G', 'g':
		multiply, p = 1<<30, p[1:]
	case 'T', 't':
		multiply, p = 1<<40, p[1:]
	}
	if multiply > 1 {
		if c := at(p, 0); c == 'I' || c == 'i' {
			p = p[1:]
		}
		if c := at(p, 0); c == 'B' || c == 'b' {
			p = p[1:]
		}
	}
	if p != "" {
		return 0, "Invalid size: " + s
	}
	if num > math.MaxUint64/multiply {
		return 0, "Size is too large: " + s
	}
	return num * multiply, ""
}

// tm is the fields of a struct tm that the date parsers set; year counts from 1900 and
// mon from 0.
type tm struct{ year, mon, mday, hour, min, sec int }

// utcMktime is utc_mktime: the time tm names in UTC, or -1 when timegm would have to
// normalize it. A leap second 60 counts as 59.
func utcMktime(t tm) int64 {
	if t.sec == 60 {
		t.sec = 59
	}
	d := time.Date(t.year+1900, time.Month(t.mon+1), t.mday, t.hour, t.min, t.sec, 0, time.UTC)
	if d.Year()-1900 != t.year || int(d.Month())-1 != t.mon || d.Day() != t.mday ||
		d.Hour() != t.hour || d.Minute() != t.min || d.Second() != t.sec {
		return -1
	}
	return d.Unix()
}

var monthNames = [12]string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}

// imapDateStart is imap_parse_date_internal: the date at the start of s, "dd-mon-yyyy",
// and the rest of s.
func imapDateStart(s string) (tm, string, bool) {
	var t tm
	if s == "" {
		return t, "", false
	}
	if s[0] == ' ' {
		s = s[1:]
	}
	if !isDigit(at(s, 0)) || (at(s, 1) != '-' && (!isDigit(at(s, 1)) || at(s, 2) != '-')) {
		return t, "", false
	}
	t.mday = int(s[0] - '0')
	if s[1] == '-' {
		s = s[2:]
	} else {
		t.mday = t.mday*10 + int(s[1]-'0')
		s = s[3:]
	}
	i := 0
	for ; i < 12; i++ {
		if len(s) >= 3 && strings.EqualFold(monthNames[i], s[:3]) {
			t.mon = i
			break
		}
	}
	if i == 12 || at(s, 3) != '-' {
		return t, "", false
	}
	s = s[4:]
	if !isDigit(at(s, 0)) || !isDigit(at(s, 1)) || !isDigit(at(s, 2)) || !isDigit(at(s, 3)) {
		return t, "", false
	}
	t.year = int(s[0]-'0')*1000 + int(s[1]-'0')*100 + int(s[2]-'0')*10 + int(s[3]-'0') - 1900
	return t, s[4:], true
}

// imapMktime is imap_mktime: 1 and the time for a time utc_mktime takes, 0 and the
// oldest time for one before 2001 it does not, and -1 otherwise. A 64-bit time_t holds
// every later year, so none is too large.
func imapMktime(t tm) (int, int64) {
	switch u := utcMktime(t); {
	case u != -1:
		return 1, u
	case t.year <= 100:
		return 0, math.MinInt32
	}
	return -1, 0
}

// imapParseDate is imap_parse_date.
func imapParseDate(s string) (int64, bool) {
	t, rest, ok := imapDateStart(s)
	if !ok || rest != "" {
		return 0, false
	}
	ret, ts := imapMktime(t)
	return ts, ret >= 0
}

// imapParseDatetime is imap_parse_datetime: "dd-mon-yyyy hh:mi:ss zone", where a zone
// that does not parse counts as +0000 and what follows the zone is not checked.
func imapParseDatetime(s string) (int64, bool) {
	t, s, ok := imapDateStart(s)
	if !ok || at(s, 0) != ' ' {
		return 0, false
	}
	s = s[1:]
	for i, f := range []*int{&t.hour, &t.min, &t.sec} {
		sep := byte(':')
		if i == 2 {
			sep = ' '
		}
		if !isDigit(at(s, 0)) || !isDigit(at(s, 1)) || at(s, 2) != sep {
			return 0, false
		}
		*f = int(s[0]-'0')*10 + int(s[1]-'0')
		s = s[3:]
	}
	zone := 0
	if (at(s, 0) == '+' || at(s, 0) == '-') && isDigit(at(s, 1)) && isDigit(at(s, 2)) && isDigit(at(s, 3)) && isDigit(at(s, 4)) {
		zone = int(s[1]-'0')*600 + int(s[2]-'0')*60 + int(s[3]-'0')*10 + int(s[4]-'0')
		if s[0] == '-' {
			zone = -zone
		}
	}
	ret, ts := imapMktime(t)
	if ret > 0 {
		ts -= int64(zone) * 60
	}
	return ts, ret >= 0
}

// humanTimestamp is mail_parse_human_timestamp: whether s is a date it takes, and the
// time it gives, which is -1 for a "yyyy-mm-dd" that names no day.
func humanTimestamp(s string) (int64, bool) {
	if len(s) == 10 && isDigit(s[0]) && isDigit(s[1]) && isDigit(s[2]) && isDigit(s[3]) && s[4] == '-' &&
		isDigit(s[5]) && isDigit(s[6]) && s[7] == '-' && isDigit(s[8]) && isDigit(s[9]) {
		return utcMktime(tm{
			year: int(s[0]-'0')*1000 + int(s[1]-'0')*100 + int(s[2]-'0')*10 + int(s[3]-'0') - 1900,
			mon:  int(s[5]-'0')*10 + int(s[6]-'0') - 1,
			mday: int(s[8]-'0')*10 + int(s[9]-'0'),
		}), true
	}
	if t, ok := imapParseDate(s); ok {
		return t, true
	}
	if t, ok := imapParseDatetime(s); ok {
		return t, true
	}
	if n, ok := strToInt64(s); ok {
		return n, true
	}
	if secs, ok := parseInterval(s); ok && secs <= math.MaxUint32 {
		return time.Now().Unix() - int64(secs), true
	}
	return 0, false
}

// seqSetParse is imap_seq_set_parse.
func seqSetParse(s string) bool {
	number := func() bool {
		n, rest, ok := parseUintmax(s)
		if !ok || n > math.MaxUint32 || n == 0 {
			return false
		}
		s = rest
		return true
	}
	for {
		if at(s, 0) == '*' {
			s = s[1:]
		} else if !number() {
			return false
		}
		if at(s, 0) == ':' {
			s = s[1:]
			if at(s, 0) == '*' {
				s = s[1:]
			} else if !number() {
				return false
			}
		}
		if at(s, 0) == ',' {
			s = s[1:]
		}
		if s == "" {
			return true
		}
	}
}

// isAtomSpecial is IS_ATOM_SPECIAL.
func isAtomSpecial(c byte) bool {
	return c <= 0x20 || c >= 0x7f || strings.IndexByte(`(){%*"\]`, c) >= 0
}

// isAtom is imap_str_is_atom.
func isAtom(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if isAtomSpecial(s[i]) {
			return false
		}
	}
	return true
}

// systemFlag is whether s is one of IMAP's system flags, as imap_parse_system_flag
// finds them, and whether it is \Recent.
func systemFlag(s string) (ok, recent bool) {
	for _, f := range []string{`\Answered`, `\Flagged`, `\Deleted`, `\Seen`, `\Draft`, `\Recent`} {
		if asciiEqualFold(s, f) {
			return true, f == `\Recent`
		}
	}
	return false, false
}

// threadType is mail_thread_type_parse.
func threadType(s string) bool {
	for _, t := range []string{"REFERENCES", "REFS", "ORDEREDSUBJECT"} {
		if asciiEqualFold(s, t) {
			return true
		}
	}
	return false
}

// imapB64 is imap-utf7.c's base64: ',' for '/', and no padding.
var imapB64 = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,").WithPadding(base64.NoPadding)

// mbase64Decode is mbase64_decode_to_utf8 on s after its '&': the base64 up to the '-'
// that ends it is UTF-16 in big-endian order, with no NUL, no printable ASCII character
// and no lonely surrogate, and the '-' is not followed by an '&' that does not start
// "&-". rest is s after the '-'.
func mbase64Decode(s string) (rest string, ok bool) {
	run, rest, found := strings.Cut(s, "-")
	if !found || strings.ContainsAny(run, "\r\n") {
		return "", false
	}
	b, err := imapB64.DecodeString(run)
	if err != nil || len(b)%2 != 0 {
		return "", false
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.BigEndian.Uint16(b[2*i:])
	}
	for i := 0; i < len(u); i++ {
		r := rune(u[i])
		switch {
		case utf16.IsSurrogate(r):
			if i+1 == len(u) || utf16.DecodeRune(r, rune(u[i+1])) == utf8.RuneError {
				return "", false
			}
			i++
		case r == 0 || (r >= 0x20 && r < 0x7f):
			return "", false
		}
	}
	if at(rest, 0) == '&' && at(rest, 1) != '-' {
		return "", false
	}
	return rest, true
}

// mutf7Valid is whether imap_utf7_to_utf8 takes s. It refuses a control or 8-bit
// character only before the first '&'; after it, such a character outside the base64
// is escaped and taken.
func mutf7Valid(s string) bool {
	first := strings.IndexByte(s, '&')
	if first < 0 {
		first = len(s)
	}
	for i := 0; i < first; i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	for s = s[first:]; s != ""; {
		switch {
		case s[0] != '&':
			s = s[1:]
		case at(s, 1) == '-':
			s = s[2:]
		default:
			rest, ok := mbase64Decode(s[1:])
			if !ok {
				return false
			}
			s = rest
		}
	}
	return true
}

// utf8Valid is uni_utf8_str_is_valid.
func utf8Valid(s string) bool { return utf8.ValidString(s) }
