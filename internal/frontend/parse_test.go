package frontend

import (
	"bufio"
	"errors"
	"strings"
	"testing"
)

func newInput(in string) input {
	return input{bufio.NewReaderSize(strings.NewReader(in), loginInbufSize)}
}

// imapCmd reads one command the way the IMAP loop does.
func imapCmd(in string, literalMinus bool) (args []string, conts int, pe *parseError, err error) {
	inp := newInput(in)
	p := newIMAPParser(inp, literalMinus, func() error { conts++; return nil })
	tag, ret, err := readAtom(inp, true, &p.lineSize)
	if err != nil || ret < 0 {
		return nil, 0, nil, errors.New("bad tag")
	}
	name, ret, err := readAtom(inp, false, &p.lineSize)
	if err != nil || ret < 0 {
		return nil, 0, nil, errors.New("bad name")
	}
	a, err := p.read(0, 0)
	if err != nil {
		return nil, conts, nil, err
	}
	return append([]string{tag, name}, strs(a)...), conts, p.err, nil
}

func strs(args []arg) []string {
	var out []string
	for _, a := range args {
		switch a.kind {
		case argList:
			out = append(out, "("+strings.Join(strs(a.list), " ")+")")
		case argNil:
			out = append(out, "NIL")
		default:
			out = append(out, a.s)
		}
	}
	return out
}

func TestIMAPParserForms(t *testing.T) {
	cases := []struct {
		in    string
		conts int
		want  []string
	}{
		{"a LOGIN alice@example.com lab-alice-pass\r\n", 0, []string{"a", "LOGIN", "alice@example.com", "lab-alice-pass"}},
		{"a LOGIN \"alice@example.com\" \"pa ss\\\"wo\\\\rd\"\r\n", 0, []string{"a", "LOGIN", "alice@example.com", "pa ss\"wo\\rd"}},
		// str_unescape takes a backslash before any character.
		{"a LOGIN \"a\\bc\" x\r\n", 0, []string{"a", "LOGIN", "abc", "x"}},
		{"a LOGIN {17}\r\nalice@example.com {6}\r\nse\r\nct\r\n", 2, []string{"a", "LOGIN", "alice@example.com", "se\r\nct"}},
		{"a LOGIN {17+}\r\nalice@example.com {4+}\r\n\"{}\"\r\n", 0, []string{"a", "LOGIN", "alice@example.com", "\"{}\""}},
		{"a LOGIN alice@example.com {0}\r\n\r\n", 1, []string{"a", "LOGIN", "alice@example.com", ""}},
		{"a LOGIN alice {}\r\n\r\n", 1, []string{"a", "LOGIN", "alice", ""}},
		{"c NOOP (\"name\" \"Thunderbird\" \"version\" NIL)\r\n", 0, []string{"c", "NOOP", "(name Thunderbird version NIL)"}},
		{"e capability\n", 0, []string{"e", "capability"}},
		{"f FOO x~y\r\n", 0, []string{"f", "FOO", "x~y"}},
	}
	for _, c := range cases {
		got, conts, pe, err := imapCmd(c.in, false)
		if err != nil || pe != nil {
			t.Errorf("%q: %v %v", c.in, err, pe)
			continue
		}
		if conts != c.conts || strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%q:\n got %q (%d continuations)\nwant %q (%d)", c.in, got, conts, c.want, c.conts)
		}
	}
}

// The texts and kinds are imap-parser.c's.
func TestIMAPParserErrors(t *testing.T) {
	many := "a FOO" + strings.Repeat(" \""+strings.Repeat("x", 1000)+"\"", 10) + "\r\n"
	cases := []struct {
		in           string
		literalMinus bool
		kind         parseErrKind
		msg          string
	}{
		{"a LOGIN \"unterminated\r\n", false, parseBadSyntax, "Missing '\"'"},
		{"b LOGIN x\"y z\r\n", false, parseBadSyntax, "Invalid characters in atom"},
		{"a NOOP ((x))\r\n", false, parseBadSyntax, "Too many '('"},
		{"a NOOP x)\r\n", false, parseBadSyntax, "Unexpected ')'"},
		{"a NOOP (x\r\n", false, parseBadSyntax, "Missing ')'"},
		{"a NOOP {x}\r\n", false, parseBadSyntax, "Invalid literal size"},
		{"a NOOP {5+x}\r\n", false, parseBadSyntax, "Expecting '}' after '+'"},
		{"a NOOP \x80\r\n", false, parseBadSyntax, "8bit data in atom"},
		{"a NOOP x\x80\r\n", false, parseBadSyntax, "8bit data in atom"},
		{"a NOOP \"a\x00\"\r\n", false, parseBadSyntax, "NULs not allowed in strings"},
		{"a NOOP ~{3}\r\nabc\r\n", false, parseBadSyntax, "literal8 not allowed here"},
		{"a NOOP x\ry\r\n", false, parseBadSyntax, "CR sent without LF"},
		{"a NOOP {3}x\r\n", false, parseBadSyntax, "Missing LF after literal size"},
		{"a NOOP {9000}\r\n", false, parseLiteralTooBig, "Literal size too large"},
		{"a NOOP {5000+}\r\n", true, parseLiteralTooBig, "Non-synchronizing literal size too large"},
		{many, false, parseLineTooLong, "IMAP command line too large"},
	}
	for _, c := range cases {
		_, _, pe, err := imapCmd(c.in, c.literalMinus)
		if err != nil || pe == nil || pe.kind != c.kind || pe.msg != c.msg {
			t.Errorf("%q: %v %+v, want %d %q", c.in, err, pe, c.kind, c.msg)
		}
	}
	if _, _, pe, err := imapCmd("a NOOP {5000+}\r\n"+strings.Repeat("x", 5000)+"\r\n", false); !errors.Is(err, errBufferFull) {
		t.Errorf("a literal bigger than the input buffer: %v %v", pe, err)
	}
	if _, _, _, err := imapCmd("a LOGIN "+strings.Repeat("x", 1100)+" y\r\n", false); !errors.Is(err, errBufferFull) {
		t.Errorf("an atom bigger than the input buffer: %v", err)
	}
}

func TestIMAPTagAndName(t *testing.T) {
	for in, ret := range map[string]int{"a1 ": 1, "A.001 ": 1, "a] ": 1, " x": -1, "a+b ": -1, "a* ": -1, "a{ ": -1, "a\\ ": -1, "a\x7f ": -1} {
		n := 0
		if _, got, err := readAtom(newInput(in), true, &n); err != nil || got != ret {
			t.Errorf("tag %q: %d %v, want %d", in, got, err, ret)
		}
	}
	for in, ret := range map[string]int{"LOGIN ": 1, "x+y ": 1, "a] ": -1, "(x ": -1, "\r\n": -1} {
		n := 0
		if _, got, err := readAtom(newInput(in), false, &n); err != nil || got != ret {
			t.Errorf("name %q: %d %v, want %d", in, got, err, ret)
		}
	}
	if !isBase64("AGFsaWNl+/==") || isBase64("AGF sa") || isBase64("*") {
		t.Error("isBase64 wrong")
	}
}

func TestSieveParser(t *testing.T) {
	read := func(in string, count int) ([]string, *sieveParser, error) {
		p := &sieveParser{in: newInput(in)}
		args, err := p.read(count, false)
		return strs(args), p, err
	}
	for in, want := range map[string]string{
		"\"PLAIN\" \"AGNhcm9s\"\r\n":     "PLAIN|AGNhcm9s",
		"\"PLAIN\" {8+}\r\nAGNhcm9s\r\n": "PLAIN|AGNhcm9s",
		"\"PLAIN\" {8}\r\nAGNhcm9s\r\n":  "PLAIN|AGNhcm9s",
		"\"a\\\"b\" atom\r\n":            "a\"b|atom",
		"\"\u00e9\"\r\n":                 "\u00e9",
	} {
		got, p, err := read(in, 0)
		if err != nil || p.err != "" || strings.Join(got, "|") != want {
			t.Errorf("%q: %q %q %v", in, got, p.err, err)
		}
	}
	for in, want := range map[string]string{
		"(x)\r\n":         "Invalid characters in atom",
		"\"a\\b\"\r\n":    "Escaped quoted string character is not a QUOTED-SPECIAL.",
		"\"\xff\"\r\n":    "Invalid UTF-8 character in quoted string.",
		"{1}\r\n\xff\r\n": "Invalid UTF-8 character in literal string.",
		"x\x80\r\n":       "8bit data in atom",
	} {
		if _, p, err := read(in, 0); err != nil || p.err != want || p.fatal {
			t.Errorf("%q: %q fatal=%v %v", in, p.err, p.fatal, err)
		}
	}
	if _, p, _ := read("{9000+}\r\n", 0); p.err != "Literal size too large" || !p.fatal {
		t.Errorf("big literal: %q fatal=%v", p.err, p.fatal)
	}
	if got, _, _ := read("\"PLAIN\" rest of line\r\n", 1); strings.Join(got, "|") != "PLAIN" {
		t.Errorf("one argument: %q", got)
	}
}

func TestReadAuthLine(t *testing.T) {
	r := bufio.NewReaderSize(strings.NewReader(strings.Repeat("A", 8191)+"\r\n"), loginInbufSize)
	if line, err := readAuthLine(r); err != nil || len(line) != 8191 {
		t.Errorf("8191 bytes and CR: %d %v", len(line), err)
	}
	r = bufio.NewReaderSize(strings.NewReader(strings.Repeat("A", 8192)+"\r\n"), loginInbufSize)
	if _, err := readAuthLine(r); !errors.Is(err, errAuthTooLarge) {
		t.Errorf("8192 bytes and CR: %v", err)
	}
}

func TestTracker(t *testing.T) {
	tr := newTracker(true)
	if !tr.safe() {
		t.Fatal("fresh tracker not at a boundary")
	}
	tr.feed([]byte("* 1 FETCH (BODY[] {10}\r\n0123"))
	if tr.safe() {
		t.Error("inside a literal counted as safe")
	}
	tr.feed([]byte("4\r\n789"))
	if tr.safe() {
		t.Error("inside a literal counted as safe")
	}
	tr.feed([]byte(")\r\n"))
	if !tr.safe() {
		t.Error("after the response not safe")
	}
	tr.feed([]byte("* OK partial"))
	if tr.safe() {
		t.Error("mid-line counted as safe")
	}
	tr.feed([]byte("\r\n* 2 FETCH (BINARY[1] ~{3}\r\n\r\n\r"))
	if tr.safe() {
		t.Error("literal8 holding CRLFs counted as safe")
	}
	tr.feed([]byte(")\r\n"))
	if !tr.safe() {
		t.Error("not safe after literal8 response")
	}
	tr.feed([]byte("* 1 FETCH (BODY[HEADER.FIELDS (X-NONE)] {0}\r\n"))
	if tr.safe() {
		t.Error("an empty literal counted as the end of the response")
	}
	tr.feed([]byte(")\r\n"))
	if !tr.safe() {
		t.Error("not safe after the response with an empty literal")
	}
	p := newPOP3Tracker()
	p.client([]byte("STAT\r\nRETR 1\r\nLIST 1\r\nUIDL\r\n"))
	steps := []struct {
		in   string
		safe bool
	}{
		{"+OK 2 320\r\n", true},
		{"+OK 5 octets\r\n", false},
		{"line {5}\r\n+OK not a status\r\n", false},
		{"..\r\n", false},
		{".\r\n", true},
		{"+OK 1 120\r\n", true},
		{"+OK\r\n1 abc\r\n", false},
		{".\r\n", true},
	}
	for _, st := range steps {
		p.feed([]byte(st.in))
		if p.safe() != st.safe {
			t.Errorf("after %q: safe = %v", st.in, p.safe())
		}
	}
	e := newPOP3Tracker()
	e.client([]byte("RETR 9\r\n"))
	e.feed([]byte("-ERR no such message\r\n"))
	if !e.safe() {
		t.Error("-ERR to a multi-line command has no body")
	}
}

func TestCleanName(t *testing.T) {
	// The name keeps the client's spelling.
	for in, want := range map[string]string{"IMAP.Example.COM.": "IMAP.Example.COM.", "a_b-c.example": "a_b-c.example", "host:1": "host:1", "a..b": "", "bad name": "", "x\"y": "", "": ""} {
		if got := cleanName(in); got != want {
			t.Errorf("cleanName(%q) = %q", in, got)
		}
	}
}
