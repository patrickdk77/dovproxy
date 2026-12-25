package frontend

import (
	"bufio"
	"math"
	"strings"
	"unicode/utf8"
)

// A port of the parts of Pigeonhole 2.4.5 lib-managesieve/managesieve-parser.c that
// managesieve-login uses.

func sieveAtomSpecial(c byte) bool {
	return c == '(' || c == ')' || c == '{' || c <= 32 || c == 0x7f || c == '"' || c == '\\'
}

func sieveAtomError(c byte) string {
	switch {
	case sieveAtomSpecial(c):
		return "Invalid characters in atom"
	case c&0x80 != 0:
		return "8bit data in atom"
	}
	return ""
}

type sieveParser struct {
	in       input
	lineSize int
	args     []arg
	curType  parseType
	curPos   int
	escape   bool
	literal  uint64
	nonsync  bool
	skipCRLF bool
	eol      bool
	err      string
	fatal    bool
	// stream is set when STRING_STREAM stopped at the start of a string or literal.
	stream     bool
	streamLit  bool
	streamSize uint64
}

func (p *sieveParser) fail(msg string) bool {
	p.err = msg
	return false
}

func (p *sieveParser) skipToNext(d []byte) []byte {
	i := p.curPos
	for i < len(d) && d[i] == ' ' {
		i++
	}
	p.lineSize += i
	p.in.skip(i)
	p.curPos = 0
	return d[i:]
}

func (p *sieveParser) save(a arg) {
	p.args = append(p.args, a)
	p.curType = pNone
}

func (p *sieveParser) readAtom(d []byte) bool {
	i := p.curPos
	for ; i < len(d); i++ {
		if c := d[i]; c == ' ' || c == ')' || c == '\r' || c == '\n' {
			p.save(arg{kind: argAtom, s: string(d[:i])})
			break
		} else if msg := sieveAtomError(c); msg != "" {
			return p.fail(msg)
		}
	}
	p.curPos = i
	return p.curType == pNone
}

func (p *sieveParser) readString(d []byte) bool {
	i := p.curPos
	for ; i < len(d); i++ {
		c := d[i]
		if c == '"' {
			if !utf8.Valid(d[1:i]) {
				return p.fail("Invalid UTF-8 character in quoted string.")
			}
			s := string(d[1:i])
			if p.escape {
				s = strUnescape(s)
			}
			p.save(arg{kind: argString, s: s})
			i++
			break
		}
		if c == 0 {
			return p.fail("NULs not allowed in strings")
		}
		if c == '\\' {
			if i+1 == len(d) {
				break
			}
			p.escape = true
			i++
			if d[i] != '"' && d[i] != '\\' {
				return p.fail("Escaped quoted string character is not a QUOTED-SPECIAL.")
			}
			continue
		}
		if c&0x80 == 0 && (c == '\r' || c == '\n' || c == 0) {
			return p.fail("String contains invalid character.")
		}
	}
	p.curPos = i
	return p.curType == pNone
}

func (p *sieveParser) readLiteral(d []byte, stream bool) bool {
	for i := p.curPos; i < len(d); i++ {
		if d[i] == '}' {
			p.lineSize += i + 1
			p.in.skip(i + 1)
			if !stream && (p.lineSize >= sieveMaxLine || p.literal > uint64(sieveMaxLine-p.lineSize)) {
				p.fatal = true
				return p.fail("Literal size too large")
			}
			p.curType = pLiteralData
			p.skipCRLF = true
			p.curPos = 0
			return true
		}
		if p.nonsync {
			return p.fail("Expecting '}' after '+'")
		}
		if d[i] == '+' {
			p.nonsync = true
			continue
		}
		if d[i] < '0' || d[i] > '9' {
			return p.fail("Invalid literal size")
		}
		// managesieve_parser_read_literal stops only on a real uoff_t overflow.
		if p.literal >= math.MaxUint64/10 && (p.literal > math.MaxUint64/10 || uint64(d[i]-'0') > math.MaxUint64%10) {
			return p.fail("Literal size too large")
		}
		p.literal = p.literal*10 + uint64(d[i]-'0')
	}
	p.curPos = len(d)
	return false
}

func (p *sieveParser) readLiteralData(d []byte, stream bool) bool {
	if p.skipCRLF {
		if len(d) == 0 {
			return false
		}
		if d[0] == '\r' {
			p.lineSize++
			d = d[1:]
			p.in.skip(1)
			if len(d) == 0 {
				return false
			}
		}
		if d[0] != '\n' {
			return p.fail("Missing LF after literal size")
		}
		p.lineSize++
		d = d[1:]
		p.in.skip(1)
		p.skipCRLF = false
	}
	if stream {
		p.eol = true
		p.stream, p.streamLit, p.streamSize = true, true, p.literal
		p.save(arg{kind: argString})
		return true
	}
	if uint64(len(d)) < p.literal {
		return false
	}
	lit := d[:p.literal]
	if !utf8.Valid(lit) {
		return p.fail("Invalid UTF-8 character in literal string.")
	}
	p.save(arg{kind: argString, s: string(lit)})
	p.curPos = len(lit)
	return true
}

func (p *sieveParser) readArg(stream bool) bool {
	d := p.in.data()
	if len(d) == 0 {
		return false
	}
	for p.curType == pNone {
		if d = p.skipToNext(d); len(d) == 0 {
			return false
		}
		switch d[0] {
		case '\r':
			if len(d) == 1 {
				return false
			}
			if d[1] != '\n' {
				return p.fail("CR sent without LF")
			}
			fallthrough
		case '\n':
			p.eol = true
			return false
		case '"':
			p.curType = pString
			p.escape = false
		case '{':
			p.curType = pLiteral
			p.literal = 0
			p.nonsync = false
		default:
			if msg := sieveAtomError(d[0]); msg != "" {
				return p.fail(msg)
			}
			p.curType = pAtom
		}
		p.curPos++
	}
	switch p.curType {
	case pAtom:
		return p.readAtom(d)
	case pString:
		if stream {
			p.eol = true
			p.lineSize += p.curPos
			p.in.skip(p.curPos)
			p.curPos = 0
			p.stream = true
			p.save(arg{kind: argString})
			return true
		}
		return p.readString(d)
	case pLiteral:
		if !p.readLiteral(d, stream) {
			return false
		}
		d = p.in.data()
		fallthrough
	case pLiteralData:
		return p.readLiteralData(d, stream)
	}
	return true
}

// readArgs follows managesieve_parser_read_args; missing arguments up to count are
// filled with argNil, which stands for MANAGESIEVE_ARG_NONE here.
func (p *sieveParser) readArgs(count int, stream bool) ([]arg, bool) {
	for !p.eol && (count == 0 || p.curType != pNone || len(p.args) < count) {
		if !p.readArg(stream) {
			break
		}
		if p.lineSize > sieveMaxLine {
			p.err = "MANAGESIEVE command line too large"
			break
		}
	}
	if p.err != "" {
		p.lineSize += p.curPos
		p.in.skip(p.curPos)
		p.curPos = 0
		return nil, true
	}
	if p.curType == pNone && count > 0 && len(p.args) >= count || p.eol {
		p.lineSize += p.curPos
		p.in.skip(p.curPos)
		p.curPos = 0
		out := p.args
		for len(out) < count {
			out = append(out, arg{kind: argNil})
		}
		return out, true
	}
	return nil, false
}

// sieveFinishLine is managesieve_parser_finish_line on s alone, with no line end after
// it: the arguments read before an error or the end of s, and an atom that the end of s
// cuts off.
func sieveFinishLine(s string) []arg {
	r := bufio.NewReaderSize(strings.NewReader(s), len(s)+16)
	if _, err := r.Peek(len(s)); err != nil {
		return nil
	}
	p := &sieveParser{in: input{r}}
	if _, done := p.readArgs(0, false); !done && p.curType == pAtom {
		p.save(arg{kind: argAtom, s: string(p.in.data())})
	}
	return p.args
}

func (p *sieveParser) read(count int, stream bool) ([]arg, error) {
	for {
		args, done := p.readArgs(count, stream)
		if done {
			return args, nil
		}
		if err := p.in.more(); err != nil {
			return nil, err
		}
	}
}

// readStringStream reads the string the parser stopped at, as quoted_string_istream or
// the literal's limit stream do, with LOGIN_MAX_AUTH_BUF_SIZE as the bound.
func (p *sieveParser) readStringStream() (string, string, error) {
	if p.streamLit {
		if p.streamSize > loginAuthBufSize {
			return "", "", errAuthTooLarge
		}
		var sb strings.Builder
		size := int(p.streamSize)
		for sb.Len() < size {
			d := p.in.data()
			n := min(len(d), size-sb.Len())
			sb.Write(d[:n])
			p.in.skip(n)
			if sb.Len() < size {
				if err := p.in.more(); err != nil {
					return "", "", err
				}
			}
		}
		return sb.String(), "", nil
	}
	var sb strings.Builder
	for {
		d := p.in.data()
		i := 0
		for ; i < len(d); i++ {
			c := d[i]
			if c == '"' {
				p.in.skip(i + 1)
				return sb.String(), "", nil
			}
			switch c {
			case '\\':
				if i+1 == len(d) {
					goto more
				}
				i++
				if d[i] != '"' && d[i] != '\\' {
					return "", "Escaped quoted string character is not a QUOTED-SPECIAL", nil
				}
				sb.WriteByte(d[i])
			case 0:
				return "", "NULs not allowed in quoted string", nil
			case '\r', '\n':
				return "", "Quoted string contains an invalid character", nil
			default:
				sb.WriteByte(c)
			}
			if sb.Len() > loginAuthBufSize {
				return "", "", errAuthTooLarge
			}
		}
	more:
		p.in.skip(i)
		if err := p.in.more(); err != nil {
			return "", "", err
		}
	}
}
