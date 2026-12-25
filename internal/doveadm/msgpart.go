package doveadm

import (
	"strconv"
	"strings"
)

// msgpartValid is whether imap_msgpart_parse takes section, a fetch field's text after
// "body." or "binary." (src/lib-imap-storage/imap-msgpart.c).
func msgpartValid(section string) bool {
	i := 0
	nextDigit := true
digits:
	for ; i < len(section); i++ {
		switch c := section[i]; {
		case isDigit(c):
			nextDigit = false
		case !nextDigit && c == '.':
			nextDigit = true
		default:
			break digits
		}
	}
	number := ""
	switch {
	case i == 0:
	case i == len(section):
		if section[i-1] == '.' {
			return false
		}
		number, section = section, ""
	default:
		if section[i-1] != '.' {
			return false
		}
		number, section = section[:i-1], section[i:]
	}
	if section == "" {
		return true
	}
	section = asciiUpper(section)
	switch {
	case section == "MIME":
		return number != ""
	case section == sectionText:
		return true
	case section == sectionHeader:
		return true
	case strings.HasPrefix(section, "HEADER.FIELDS.NOT"):
		return headerFieldList(section[len("HEADER.FIELDS.NOT"):])
	case strings.HasPrefix(section, "HEADER.FIELDS"):
		return headerFieldList(section[len("HEADER.FIELDS"):])
	}
	return false
}

// imapArg is an argument as the IMAP parser reads it.
type imapArg struct {
	list  bool
	nil   bool
	items []imapArg
}

// headerFieldList is imap_msgpart_parse_header_fields: one space at most, then a list of
// header names that imap_parser_finish_line reads as the only argument of the line,
// each an atom or a string, and at least one.
func headerFieldList(s string) bool {
	s = strings.TrimPrefix(s, " ")
	args, ok := imapLine(s)
	if !ok || len(args) != 1 || !args[0].list || len(args[0].items) == 0 {
		return false
	}
	for _, it := range args[0].items {
		if it.list || it.nil {
			return false
		}
	}
	return true
}

// imapLine reads s as one line of IMAP arguments, as imap_parser_finish_line reads its
// input with no flags (src/lib-imap/imap-parser.c): atoms, quoted strings, literals and
// lists, up to the end of s or of the line. A literal's size may be empty and may have a
// "+" after it, and a quoted string's escaped character may not be CR or LF.
func imapLine(s string) ([]imapArg, bool) {
	var stack [][]imapArg
	var cur []imapArg
	for {
		s = strings.TrimLeft(s, " ")
		if s == "" || s[0] == '\n' || strings.HasPrefix(s, "\r\n") {
			if len(stack) > 0 {
				return nil, false
			}
			return cur, true
		}
		switch c := s[0]; {
		case c == '\r':
			return nil, false
		case c == '"':
			end := -1
			for i := 1; i < len(s); i++ {
				if s[i] == 0 || s[i] == '\r' || s[i] == '\n' {
					return nil, false
				}
				if s[i] == '\\' {
					i++
					if i < len(s) && (s[i] == '\r' || s[i] == '\n') {
						return nil, false
					}
					continue
				}
				if s[i] == '"' {
					end = i
					break
				}
			}
			if end < 0 {
				return nil, false
			}
			cur = append(cur, imapArg{})
			s = s[end+1:]
		case c == '{':
			digits := strings.TrimLeft(s[1:], "0123456789")
			size := s[1 : len(s)-len(digits)]
			rest, ok := strings.CutPrefix(strings.TrimPrefix(digits, "+"), "}")
			if !ok {
				return nil, false
			}
			var n uint64
			if size != "" {
				var err error
				if n, err = strconv.ParseUint(size, 10, 64); err != nil {
					return nil, false
				}
			}
			switch {
			case strings.HasPrefix(rest, "\r\n"):
				rest = rest[2:]
			case strings.HasPrefix(rest, "\n"):
				rest = rest[1:]
			default:
				return nil, false
			}
			if uint64(len(rest)) < n {
				return nil, false
			}
			cur = append(cur, imapArg{})
			s = rest[n:]
		case c == '~' && strings.HasPrefix(s, "~{"):
			return nil, false
		case c == '(':
			stack = append(stack, cur)
			cur = nil
			s = s[1:]
		case c == ')':
			if len(stack) == 0 {
				return nil, false
			}
			l := imapArg{list: true, items: cur}
			stack[len(stack)-1] = append(stack[len(stack)-1], l)
			cur = stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			s = s[1:]
		default:
			i := 0
			for ; i < len(s); i++ {
				b := s[i]
				if b == ' ' || b == '\r' || b == '\n' {
					break
				}
				if b == ')' {
					if len(stack) == 0 {
						return nil, false
					}
					break
				}
				if b == '(' || b == '{' || b == '"' || b <= 32 || b >= 0x7f {
					return nil, false
				}
			}
			cur = append(cur, imapArg{nil: strings.EqualFold(s[:i], "NIL")})
			s = s[i:]
		}
	}
}
