package doveadm

import (
	"fmt"
	"unicode/utf8"
)

// jsonScan finds the first error the doveadm server's JSON parser
// (src/lib-json/json-parser.c in Dovecot 2.4.5, with JSON_PARSER_FLAG_NUMBERS_AS_STRING
// and the default limits) reports for a request body, with its text and the offset
// it stops at. encoding/json reads the request; this only names its errors as Dovecot
// does, and finds the ones encoding/json lets through: invalid UTF-8, escaped NUL
// characters, lonely surrogates, leading zeros and the parser's limits.
type jsonScan struct {
	b []byte
	i int
	// pos is the offset of the first error, len(b)+1 for none.
	pos int
	msg string
	// begun is whether the parser would have started a string stream for the string
	// being scanned: after its first character, or the character after a leading
	// backslash, has been read. stream is begun at the first error, which a stream
	// parameter reports through its stream.
	begun, stream bool
	// readErr is whether the first error comes as the parser reads the character at
	// pos, before it looks at it: invalid UTF-8, or a number past the size limit. A
	// number that ends at pos needs that character read, so it never arrives.
	readErr bool
	// numberEnd is a body that ends right after a number, where the parser reports no
	// error, so the request ends with the commands before it.
	numberEnd bool
	// endInside is "array" or "object", the innermost list open at numberEnd.
	endInside string
}

// The limits of the doveadm server's JSON parser: JSON_DEFAULT_MAX_NESTING, _NAME_SIZE,
// _STRING_SIZE and _LIST_ITEMS.
const (
	maxJSONNesting = 32
	maxJSONName    = 1024
	maxJSONString  = 32 * 1024
	maxJSONItems   = 1024
)

func scanJSON(b []byte) *jsonScan {
	s := &jsonScan{b: b, pos: len(b) + 1}
	s.text()
	return s
}

func (s *jsonScan) fail(msg string) bool {
	if s.msg == "" {
		s.pos, s.msg, s.stream = s.i, msg, s.begun
	}
	return false
}

func (s *jsonScan) failf(format string, a ...any) bool { return s.fail(fmt.Sprintf(format, a...)) }

// failRead fails at a character the parser cannot read.
func (s *jsonScan) failRead(msg string) bool {
	if s.msg == "" {
		s.readErr = true
	}
	return s.fail(msg)
}

// The results of char.
const (
	chOK = iota
	chEOF
	chErr
)

// char decodes the character at s.i as uni_utf8_get_char_buf does, and fails for one
// that is not valid UTF-8.
func (s *jsonScan) char() (rune, int, int) {
	b := s.b[s.i:]
	if len(b) == 0 {
		return 0, 0, chEOF
	}
	if b[0] < 0x80 {
		return rune(b[0]), 1, chOK
	}
	n := 1
	switch {
	case b[0] < 0xc2:
	case b[0] < 0xe0:
		n = 2
	case b[0] < 0xf0:
		n = 3
	case b[0] < 0xf8:
		n = 4
	case b[0] < 0xfc:
		n = 5
	case b[0] < 0xfe:
		n = 6
	}
	if n == 1 {
		s.failRead("Invalid UTF-8 character")
		return 0, 0, chErr
	}
	r := rune(b[0]) & (0x7f >> n)
	have := min(n, len(b))
	for k := 1; k < have; k++ {
		if b[k]&0xc0 != 0x80 {
			s.failRead("Invalid UTF-8 character")
			return 0, 0, chErr
		}
		r = r<<6 | rune(b[k]&0x3f)
	}
	lowest := [...]rune{0, 0, 0x80, 0x800, 0x10000, 0x200000, 0x4000000}[n]
	if have < n {
		lowest = 0
	}
	if r > 0x10ffff || (r >= 0xd800 && r <= 0xdfff) || r < lowest {
		s.failRead("Invalid UTF-8 character")
		return 0, 0, chErr
	}
	if have < n {
		s.failRead("Incomplete UTF-8 character at end of input")
		return 0, 0, chErr
	}
	return r, n, chOK
}

// charName is json_parser_curchar_str.
func charName(r rune) string {
	switch {
	case r >= 0x20 && r < 0x7f:
		return "'" + string(r) + "'"
	case r == 0:
		return "<NUL>"
	case r == '\r':
		return "<CR>"
	case r == '\n':
		return "<LF>"
	case r == '\t':
		return "<TAB>"
	case r <= 0xffff:
		return fmt.Sprintf("U+%04X", r)
	}
	return fmt.Sprintf("U+%06X", r)
}

// ws skips white space; ok is false for an error, and eof whether the body ended.
func (s *jsonScan) ws() (r rune, eof, ok bool) {
	for {
		r, n, st := s.char()
		switch {
		case st == chErr:
			return 0, false, false
		case st == chEOF:
			return 0, true, true
		case r != ' ' && r != '\t' && r != '\n' && r != '\r':
			return r, false, true
		}
		s.i += n
	}
}

// deep fails at a json_parser_call that would pass the nesting limit: level counts the
// parser's calls, one for the text, one for each value and one for each string, number
// or literal inside it.
func (s *jsonScan) deep(level int) bool {
	if level > maxJSONNesting+1 {
		return s.failf("Data is nested too deep (max %d levels)", maxJSONNesting)
	}
	return true
}

func (s *jsonScan) text() {
	r, eof, ok := s.ws()
	if r == 0xfeff && s.i == 0 {
		s.fail("Encountered byte order mark at the beginning of input, which is not allowed")
		return
	}
	if !ok {
		return
	}
	if eof {
		s.fail("JSON text has no value")
		return
	}
	if !s.value(2) {
		return
	}
	if _, eof, ok := s.ws(); ok && !eof {
		s.fail("Spurious data at end of JSON text")
	}
}

// value scans a value whose json_parser_call is at level, and the white space after it.
func (s *jsonScan) value(level int) bool {
	if !s.deep(level) {
		return false
	}
	r, _, _ := s.char()
	switch {
	case r == '[':
		return s.list(level, false)
	case r == '{':
		return s.list(level, true)
	case r == '-' || (r >= '0' && r <= '9'):
		return s.deep(level+1) && s.number()
	case r == '"':
		return s.deep(level+1) && s.str(maxJSONString, "Excessive string size (> 32768)")
	case r == 'f':
		return s.deep(level+1) && s.literal("false")
	case r == 'n':
		return s.deep(level+1) && s.literal("null")
	case r == 't':
		return s.deep(level+1) && s.literal("true")
	}
	return s.fail("Expected value, but encountered " + charName(r))
}

// list scans an array or an object at level.
func (s *jsonScan) list(level int, object bool) bool {
	kind, end, many := "array", ']', "Too many items in array"
	if object {
		kind, end, many = "object", '}', "Too many fields in object"
	}
	eofInside := func() bool { return s.fail("Encountered end of input inside " + kind) }
	s.i++
	r, eof, ok := s.ws()
	switch {
	case !ok:
		return false
	case eof:
		return eofInside()
	case r == end:
		s.i++
		return true
	}
	for count := 1; ; count++ {
		if object {
			if !s.deep(level+1) || !s.str(maxJSONName, "Excessive object member name size") {
				return false
			}
			r, eof, ok := s.ws()
			switch {
			case !ok:
				return false
			case eof:
				return eofInside()
			case r != ':':
				return s.fail("Expected ':', but encountered " + charName(r))
			}
			s.i++
			if _, eof, ok := s.ws(); !ok || eof {
				return ok && eofInside()
			}
		}
		if !s.value(level + 1) {
			if s.numberEnd && s.endInside == "" {
				s.endInside = kind
			}
			return false
		}
		r, eof, ok := s.ws()
		switch {
		case !ok:
			return false
		case eof:
			return eofInside()
		case r == end:
			s.i++
			return true
		case r != ',':
			return s.failf("Expected ',' or '%c', but encountered %s", end, charName(r))
		case count+1 > maxJSONItems:
			return s.fail(many)
		}
		s.i++
		if _, eof, ok := s.ws(); !ok || eof {
			return ok && eofInside()
		}
	}
}

// str scans a string of at most limit bytes once decoded, with tooLong the error past
// that.
func (s *jsonScan) str(limit int, tooLong string) bool {
	r, _, _ := s.char()
	if r != '"' {
		return s.fail("Expected string, but encountered " + charName(r))
	}
	s.i++
	s.begun = false
	size := 0
	add := func(n int) bool {
		if size+n > limit {
			return s.fail(tooLong)
		}
		size += n
		return true
	}
	full := func() bool { return size >= limit }
	var high rune
	lonelyHigh := func() bool { return s.failf("String contains lonely Unicode high surrogate '\\u%04X'", high) }
	for {
		r, n, st := s.char()
		switch {
		case st == chErr:
			return false
		case st == chEOF:
			return s.fail("Encountered end of input inside string")
		case r == '\\':
			s.i += n
			if full() {
				return s.fail(tooLong)
			}
			if !s.escape(&high, add, lonelyHigh) {
				return false
			}
			continue
		case high != 0:
			return lonelyHigh()
		case r == '"':
			s.i += n
			s.begun = false
			return true
		case r < 0x20:
			return s.fail("String contains invalid character " + charName(r))
		}
		s.begun = true
		if !add(n) {
			return false
		}
		s.i += n
	}
}

// escape scans an escape after its backslash.
func (s *jsonScan) escape(high *rune, add func(int) bool, lonelyHigh func() bool) bool {
	r, n, st := s.char()
	switch st {
	case chErr:
		return false
	case chEOF:
		return s.fail("Encountered end of input inside string")
	}
	s.begun = true
	switch r {
	case 'u':
		s.i += n
		if s.i == len(s.b) {
			return s.fail("Encountered end of input inside string")
		}
	default:
		switch r {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
		default:
			return s.fail("Invalid escape sequence '\\' + " + charName(r))
		}
		if !add(1) {
			return false
		}
		if *high != 0 {
			return lonelyHigh()
		}
		s.i += n
		return true
	}
	if len(s.b)-s.i < 4 {
		s.i = len(s.b)
		return s.fail("Premature end of input")
	}
	var e rune
	for k := 0; k < 4; k++ {
		r, n, st := s.char()
		if st == chErr {
			return false
		}
		switch {
		case r >= '0' && r <= '9':
			e = e<<4 + r - '0'
		case r >= 'a' && r <= 'f':
			e = e<<4 + r - 'a' + 10
		case r >= 'A' && r <= 'F':
			e = e<<4 + r - 'A' + 10
		default:
			return s.fail("Invalid digit " + charName(r) + " in Unicode escape sequence")
		}
		s.i += n
	}
	switch {
	case e == 0:
		return s.fail("String contains escaped NUL character")
	case *high != 0:
		if e&0xfffc00 != 0xdc00 {
			return lonelyHigh()
		}
		*high = 0
		return add(4)
	case e&0xfffc00 == 0xd800:
		*high = e
		return true
	case e&0xfffc00 == 0xdc00:
		return s.failf("String contains lonely Unicode low surrogate '\\u%04X'", e)
	}
	return add(utf8.RuneLen(e))
}

// number scans a number. A body that ends right after one of its digits ends the scan
// with no error, as the doveadm server's parser reports none there. The parser counts
// each character it reads, the one after the number included, against the string size
// limit, so any character at maxJSONString from the start overflows it.
func (s *jsonScan) number() bool {
	start := s.i
	peek := func() (rune, int) {
		r, _, st := s.char()
		if st == chOK && s.i-start >= maxJSONString {
			s.failRead("Excessive number string size")
			return r, chErr
		}
		return r, st
	}
	digit := func(r rune) bool { return r >= '0' && r <= '9' }
	digits := func() bool {
		for {
			r, st := peek()
			if st == chErr {
				return false
			}
			if st == chEOF || !digit(r) {
				return true
			}
			s.i++
		}
	}
	expect := func(what string) bool {
		r, st := peek()
		switch {
		case st == chErr:
			return false
		case st == chEOF:
			return s.fail("Encountered end of input inside number")
		case !digit(r):
			return s.fail(what + ", but encountered " + charName(r))
		}
		return digits()
	}
	if r, _ := peek(); r == '-' {
		s.i++
	}
	r, st := peek()
	switch {
	case st == chErr:
		return false
	case r == '0' && st == chOK:
		s.i++
		r, st := peek()
		if st == chErr {
			return false
		}
		if st == chOK && digit(r) {
			return s.fail("Numbers cannot have leading zeros")
		}
	case !expect("Expected digit"):
		return false
	}
	if r, st := peek(); st == chErr {
		return false
	} else if st == chOK && r == '.' {
		s.i++
		if !expect("Expected digit in number fraction") {
			return false
		}
	}
	if r, st := peek(); st == chErr {
		return false
	} else if st == chOK && (r == 'e' || r == 'E') {
		s.i++
		if r, st := peek(); st == chOK && (r == '+' || r == '-') {
			s.i++
		}
		if !expect("Expected digit in number exponent") {
			return false
		}
	}
	if s.i == len(s.b) {
		s.numberEnd = true
		return false
	}
	return true
}

// literal scans false, null or true.
func (s *jsonScan) literal(word string) bool {
	s.i++
	for k := 1; k < len(word); k++ {
		r, n, st := s.char()
		switch {
		case st == chErr:
			return false
		case st == chEOF:
			return s.fail("Premature end of input")
		case r != rune(word[k]):
			return s.fail("Expected value '" + word + "', but encountered '" + word[:k] + "' + " + charName(r))
		}
		s.i += n
	}
	return true
}
