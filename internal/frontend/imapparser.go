package frontend

import (
	"math"
	"strings"
)

// A port of the parts of Dovecot 2.4.5 lib-imap/imap-parser.c that imap-login uses:
// imap_parser_read_args with no flags, or with STOP_AT_LIST and INSIDE_LIST for ID.

type argKind int

const (
	argAtom argKind = iota
	argString
	argList
	argNil
)

type arg struct {
	kind argKind
	s    string
	list []arg
}

func (a arg) str() (string, bool) {
	switch a.kind {
	case argAtom, argString:
		return a.s, true
	}
	return "", false
}

// astr follows imap_arg_get_astring, which takes NIL as written.
func (a arg) astr() (string, bool) {
	if a.kind == argNil {
		return a.s, true
	}
	return a.str()
}

type parseErrKind int

const (
	parseBadSyntax parseErrKind = iota + 1
	parseLineTooLong
	parseLiteralTooBig
)

type parseError struct {
	kind parseErrKind
	msg  string
}

const (
	flagStopAtList = 1 << iota
	flagInsideList
)

type parseType int

const (
	pNone parseType = iota
	pAtom
	pString
	pLiteral
	pLiteralData
)

type imapParser struct {
	in           input
	maxLine      int
	listLimit    int
	literalMinus bool
	cont         func() error

	flags      int
	lineSize   int
	root       []arg
	stack      [][]arg
	listCount  int
	curType    parseType
	curPos     int
	escape     bool
	literal    uint64
	nonsync    bool
	skipCRLF   bool
	eol        bool
	err        *parseError
	contErr    error
	extraEOL   bool
	openedList bool
}

func newIMAPParser(in input, literalMinus bool, cont func() error) *imapParser {
	return &imapParser{in: in, maxLine: imapMaxLine, listLimit: maxLists, literalMinus: literalMinus, cont: cont}
}

func (p *imapParser) reset() {
	*p = imapParser{in: p.in, maxLine: p.maxLine, listLimit: p.listLimit, literalMinus: p.literalMinus, cont: p.cont}
}

func (p *imapParser) fail(kind parseErrKind, msg string) bool {
	p.err = &parseError{kind, msg}
	return false
}

func (p *imapParser) cur() *[]arg {
	if len(p.stack) == 0 {
		return &p.root
	}
	return &p.stack[len(p.stack)-1]
}

func (p *imapParser) save(a arg) {
	l := p.cur()
	*l = append(*l, a)
	p.curType = pNone
}

func (p *imapParser) skipToNext(d []byte) []byte {
	i := p.curPos
	for i < len(d) && d[i] == ' ' {
		i++
	}
	p.lineSize += i
	p.in.skip(i)
	p.curPos = 0
	return d[i:]
}

func (p *imapParser) openList() bool {
	if p.listCount >= p.listLimit {
		return p.fail(parseBadSyntax, "Too many '('")
	}
	p.listCount++
	p.stack = append(p.stack, nil)
	p.curType = pNone
	p.openedList = true
	return true
}

func (p *imapParser) closeList() bool {
	if len(p.stack) == 0 {
		if p.flags&flagInsideList != 0 {
			p.eol = true
			p.curType = pNone
			return true
		}
		return p.fail(parseBadSyntax, "Unexpected ')'")
	}
	l := p.stack[len(p.stack)-1]
	p.stack = p.stack[:len(p.stack)-1]
	p.save(arg{kind: argList, list: l})
	return true
}

func atomError(c byte) string {
	switch {
	case c == '(' || c == ')' || c == '{' || c == '"' || c <= 32 || c == 0x7f:
		return "Invalid characters in atom"
	case c&0x80 != 0:
		return "8bit data in atom"
	}
	return ""
}

func (p *imapParser) readAtom(d []byte) bool {
	i := p.curPos
	for ; i < len(d); i++ {
		c := d[i]
		if c == ' ' || c == '\r' || c == '\n' {
			p.saveAtom(d[:i])
			break
		} else if c == ')' {
			if len(p.stack) > 0 || p.flags&flagInsideList != 0 {
				p.saveAtom(d[:i])
				break
			}
			return p.fail(parseBadSyntax, "Unexpected ')'")
		} else if msg := atomError(c); msg != "" {
			return p.fail(parseBadSyntax, msg)
		}
	}
	p.curPos = i
	return p.curType == pNone
}

func (p *imapParser) saveAtom(b []byte) {
	if strings.EqualFold(string(b), "NIL") {
		p.save(arg{kind: argNil, s: string(b)})
		return
	}
	p.save(arg{kind: argAtom, s: string(b)})
}

func (p *imapParser) readString(d []byte) bool {
	i := p.curPos
	for ; i < len(d); i++ {
		if d[i] == '"' {
			s := string(d[1:i])
			if p.escape {
				s = strUnescape(s)
			}
			p.save(arg{kind: argString, s: s})
			i++
			break
		}
		if d[i] == 0 {
			return p.fail(parseBadSyntax, "NULs not allowed in strings")
		}
		if d[i] == '\\' {
			if i+1 == len(d) {
				break
			}
			p.escape = true
			i++
		}
		if d[i] == '\r' || d[i] == '\n' {
			return p.fail(parseBadSyntax, "Missing '\"'")
		}
	}
	p.curPos = i
	return p.curType == pNone
}

// strUnescape follows str_unescape: a backslash takes the next character as it is.
func strUnescape(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func (p *imapParser) literalEnd() bool {
	if p.literalMinus && p.nonsync && p.literal > 4096 {
		return p.fail(parseLiteralTooBig, "Non-synchronizing literal size too large")
	}
	if p.lineSize >= p.maxLine || p.literal > uint64(p.maxLine-p.lineSize) {
		return p.fail(parseLiteralTooBig, "Literal size too large")
	}
	if !p.nonsync && p.cont != nil {
		if err := p.cont(); err != nil {
			p.contErr = err
			return false
		}
	}
	p.curType = pLiteralData
	p.skipCRLF = true
	p.curPos = 0
	return true
}

func (p *imapParser) readLiteral(d []byte) bool {
	for i := p.curPos; i < len(d); i++ {
		if d[i] == '}' {
			p.lineSize += i + 1
			p.in.skip(i + 1)
			return p.literalEnd()
		}
		if p.nonsync {
			return p.fail(parseBadSyntax, "Expecting '}' after '+'")
		}
		if d[i] == '+' {
			p.nonsync = true
			continue
		}
		if d[i] < '0' || d[i] > '9' {
			return p.fail(parseBadSyntax, "Invalid literal size")
		}
		// imap_parser_read_literal stops only on a real uoff_t overflow.
		if p.literal >= math.MaxUint64/10 && (p.literal > math.MaxUint64/10 || uint64(d[i]-'0') > math.MaxUint64%10) {
			return p.fail(parseLiteralTooBig, "Literal size too large")
		}
		p.literal = p.literal*10 + uint64(d[i]-'0')
	}
	p.curPos = len(d)
	return false
}

func (p *imapParser) readLiteralData(d []byte) bool {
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
			return p.fail(parseBadSyntax, "Missing LF after literal size")
		}
		p.lineSize++
		d = d[1:]
		p.in.skip(1)
		p.skipCRLF = false
	}
	if uint64(len(d)) < p.literal {
		return false
	}
	p.save(arg{kind: argString, s: string(d[:p.literal])})
	p.curPos = int(p.literal)
	return true
}

// readArg follows imap_parser_read_arg.
func (p *imapParser) readArg() bool {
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
				return p.fail(parseBadSyntax, "CR sent without LF")
			}
			fallthrough
		case '\n':
			if p.flags&flagInsideList != 0 {
				return p.fail(parseBadSyntax, "Missing ')'")
			}
			p.eol = true
			return false
		case '"':
			p.curType = pString
			p.escape = false
		case '~':
			if len(d) == 1 {
				return false
			}
			if d[1] != '{' {
				p.curType = pAtom
				break
			}
			return p.fail(parseBadSyntax, "literal8 not allowed here")
		case '{':
			p.curType = pLiteral
			p.literal = 0
			p.nonsync = false
		case '(':
			if !p.openList() {
				return false
			}
			if p.flags&flagStopAtList != 0 {
				p.in.skip(1)
				return false
			}
		case ')':
			if !p.closeList() {
				return false
			}
			if len(p.stack) == 0 {
				p.curPos++
				return true
			}
		default:
			if msg := atomError(d[0]); msg != "" {
				return p.fail(parseBadSyntax, msg)
			}
			p.curType = pAtom
		}
		p.curPos++
	}
	switch p.curType {
	case pAtom:
		if !p.readAtom(d) {
			return false
		}
	case pString:
		if !p.readString(d) {
			return false
		}
	case pLiteral:
		if !p.readLiteral(d) {
			return false
		}
		d = p.in.data()
		fallthrough
	case pLiteralData:
		if !p.readLiteralData(d) {
			return false
		}
	}
	return true
}

func (p *imapParser) unfinished() bool {
	return p.curType != pNone || len(p.stack) > 0 && p.flags&flagStopAtList == 0
}

// readArgs follows imap_parser_read_args: the arguments, or a parser error, or
// done == false when more input is needed.
func (p *imapParser) readArgs(count, flags int) (args []arg, done bool) {
	p.flags = flags
	p.openedList = false
	for !p.eol && (count == 0 || p.unfinished() || len(p.root) < count) {
		if !p.readArg() {
			break
		}
		if p.lineSize > p.maxLine {
			p.err = &parseError{parseLineTooLong, "IMAP command line too large"}
			break
		}
		if p.openedList && p.flags&flagStopAtList != 0 {
			break
		}
	}
	if p.err != nil || p.contErr != nil {
		p.lineSize += p.curPos
		p.in.skip(p.curPos)
		p.curPos = 0
		return nil, true
	}
	if !p.unfinished() && count > 0 && len(p.root) >= count || p.eol || p.openedList && p.flags&flagStopAtList != 0 {
		p.lineSize += p.curPos
		p.in.skip(p.curPos)
		p.curPos = 0
		if len(p.stack) > 0 && p.flags&flagStopAtList == 0 {
			p.err = &parseError{parseBadSyntax, "Missing ')'"}
			return nil, true
		}
		out := p.root
		// An open list with STOP_AT_LIST counts as one argument.
		for i := len(p.stack) - 1; i >= 0; i-- {
			out = append(out, arg{kind: argList, list: p.stack[i]})
		}
		return out, true
	}
	return nil, false
}

// read waits for input until readArgs decides.
func (p *imapParser) read(count, flags int) ([]arg, error) {
	for {
		args, done := p.readArgs(count, flags)
		if done {
			if p.contErr != nil {
				return nil, p.contErr
			}
			return args, nil
		}
		if err := p.in.more(); err != nil {
			return nil, err
		}
	}
}
