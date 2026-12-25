package doveadm

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

// readRequest reads body as the proxy's request reader does, and returns the commands it
// read before it stopped and the error it stopped with.
func readRequest(body string) ([]string, error) {
	rd, err := newRequestReader([]byte(body), nil, "192.0.2.1")
	if err != nil {
		return nil, err
	}
	var cmds []string
	for {
		c, more, err := rd.next()
		switch {
		case errors.Is(err, errRequestEnd):
			return cmds, nil
		case err != nil:
			return cmds, err
		case !more:
			return cmds, nil
		case !c.none:
			cmds = append(cmds, c.name)
		}
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Each body gets the 400 text the doveadm server answers it with, or no error where the
// server answers 200, as Dovecot 2.4.5's HTTP API answered each of them.
func TestHTTPJSONErrorTexts(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{"", "JSON parse error: JSON text has no value"},
		{"   ", "JSON parse error: JSON text has no value"},
		{"x", "JSON parse error: Expected value, but encountered 'x'"},
		{"{}", "JSON parse error: Root is not an array"},
		{"[", "JSON parse error: Encountered end of input inside array"},
		{"[ ", "JSON parse error: Encountered end of input inside array"},
		{"[[", "JSON parse error: Encountered end of input inside array"},
		{"[[\"mailboxList\"", "JSON parse error: Encountered end of input inside array"},
		{"[[\"mailboxList\",", "JSON parse error: Encountered end of input inside array"},
		{"[[\"mailboxList\",{", "JSON parse error: Encountered end of input inside object"},
		{"[[\"mailboxList\",{\"user\"", "JSON parse error: Encountered end of input inside object"},
		{"[[\"mailboxList\",{\"user\":", "JSON parse error: Encountered end of input inside object"},
		{"[[\"mailboxList\",{\"user\":\"bo", "JSON parse error: Encountered end of input inside string"},
		{"[[\"mailboxList\",{\"user\":tru", "JSON parse error: Premature end of input"},
		{"[[\"mailboxList\",{\"user\":1", ""},
		{"[[\"mailboxList\",{\"user\":-", "JSON parse error: Encountered end of input inside number"},
		{"[[\"mailboxList\",{\"user\":1.", "JSON parse error: Encountered end of input inside number"},
		{"[[\"mailboxList\",{\"user\":1e", "JSON parse error: Encountered end of input inside number"},
		{"[[\"mailboxList\",{\"user\":\"bob\"", "JSON parse error: Encountered end of input inside object"},
		{"[[\"mailboxList\",{\"user\":\"bob\"}", "JSON parse error: Encountered end of input inside array"},
		{"[[\"mailboxList\",{\"user\":\"bob\"},\"l\"", "JSON parse error: Encountered end of input inside array"},
		{"[[\"mailboxList\",{\"user\":\"bob\"},\"l\"]", "JSON parse error: Encountered end of input inside array"},
		{"[[\"mailboxList\",{\"user\":\"bob\",},\"l\"]]", "JSON parse error: Expected string, but encountered '}'"},
		{"[[\"mailboxList\",{\"user\":\"bob\" \"x\":1},\"l\"]]", "JSON parse error: Expected ',' or '}', but encountered '\"'"},
		{"[[\"mailboxList\",{1:2},\"l\"]]", "JSON parse error: Expected string, but encountered '1'"},
		{"[[\"mailboxList\",{\"user\" 1},\"l\"]]", "JSON parse error: Expected ':', but encountered '1'"},
		{"[[\"mailboxList\",{\"user\":x},\"l\"]]", "JSON parse error: Expected value, but encountered 'x'"},
		{"[[\"mailboxList\",{\"user\":tru3},\"l\"]]", "JSON parse error: Expected value 'true', but encountered 'tru' + '3'"},
		{"[[\"mailboxList\",{\"user\":nul},\"l\"]]", "JSON parse error: Expected value 'null', but encountered 'nul' + '}'"},
		{"[[\"mailboxList\",{\"user\":01},\"l\"]]", "JSON parse error: Numbers cannot have leading zeros"},
		{"[[\"mailboxList\",{\"user\":-x},\"l\"]]", "JSON parse error: Expected digit, but encountered 'x'"},
		{"[[\"mailboxList\",{\"user\":1.x},\"l\"]]", "JSON parse error: Expected digit in number fraction, but encountered 'x'"},
		{"[[\"mailboxList\",{\"user\":1ex},\"l\"]]", "JSON parse error: Expected digit in number exponent, but encountered 'x'"},
		{"[[\"mailboxList\",{\"user\":1e+x},\"l\"]]", "JSON parse error: Expected digit in number exponent, but encountered 'x'"},
		{"[[\"mailboxList\",{\"user\":\"a\\qb\"},\"l\"]]", "JSON parse error: Invalid escape sequence '\\' + 'q'"},
		{"[[\"mailboxList\",{\"user\":\"a\\u12x4\"},\"l\"]]", "JSON parse error: Invalid digit 'x' in Unicode escape sequence"},
		{"[[\"mailboxList\",{\"user\":\"a\x09b\"},\"l\"]]", "JSON parse error: String contains invalid character <TAB>"},
		{"[[\"mailboxList\",{\"user\":\"a\x01b\"},\"l\"]]", "JSON parse error: String contains invalid character U+0001"},
		{"[[\"mailboxList\",{\"user\":\"a\\u0000b\"},\"l\"]]", "JSON parse error: String contains escaped NUL character"},
		{"[[\"mailboxList\",{\"user\":\"a\\ud800b\"},\"l\"]]", "JSON parse error: String contains lonely Unicode high surrogate '\\uD800'"},
		{"[[\"mailboxList\",{\"user\":\"a\\udc00b\"},\"l\"]]", "JSON parse error: String contains lonely Unicode low surrogate '\\uDC00'"},
		{"[[\"mailboxList\",{\"user\":\"a\\ud800\\u0041\"},\"l\"]]", "JSON parse error: String contains lonely Unicode high surrogate '\\uD800'"},
		{"[[\"mailboxList\",{\"user\":\"a\\ufffe\"},\"l\"]]", ""},
		{"[[\"mailboxList\",{\"user\":\"a\xffb\"},\"l\"]]", "JSON parse error: Invalid UTF-8 character"},
		{"[[\"mailboxList\",{\"user\":\"a\xc3\"},\"l\"]]", "JSON parse error: Invalid UTF-8 character"},
		{"[[\"mailboxList\",{\"user\":\"a\xc3", "JSON parse error: Incomplete UTF-8 character at end of input"},
		{"[[\"mailboxList\",{\"us\x00er\":\"a\"},\"l\"]]", "JSON parse error: String contains invalid character <NUL>"},
		{"\xef\xbb\xbf[]", "JSON parse error: Encountered byte order mark at the beginning of input, which is not allowed"},
		{"[]x", "JSON parse error: Spurious data at end of JSON text"},
		{"[] ", ""},
		{"[],", "JSON parse error: Spurious data at end of JSON text"},
		{"[1]", "Command must be a JSON array"},
		{"[\"x\"]", "Command must be a JSON array"},
		{"[[1]]", "Command name must be a string"},
		{"[[\"mailboxList\" \"x\"]]", "JSON parse error: Expected ',' or ']', but encountered '\"'"},
		{"[[\"mailboxList\",1]]", "Parameters must be contained in a JSON object"},
		{"[[\"mailboxList\",{},1e999]]", "Command ID must be a string"},
		{"[[\"mailboxList\",{\"user\":\"bob\"},\"l\",1]]", "Unexpected JSON element at end of command"},
		{"[[\"mailboxList\",{\"user\":\"bob\"},\"l\"]]]", "JSON parse error: Spurious data at end of JSON text"},
		{"[[\"mailboxList\",{\"user\":\"bob\"},\"l\"]  x", "JSON parse error: Expected ',' or ']', but encountered 'x'"},
		{"[[\"mailboxList\",{\"user\":\"bob\"},\"l\"],]", "JSON parse error: Expected value, but encountered ']'"},
		{"[[\"mailboxList\",{\"user\":\"bob\"},\"l\"] [", "JSON parse error: Expected ',' or ']', but encountered '['"},
		{"[ \xe9 ]", "JSON parse error: Invalid UTF-8 character"},
		{"[[\"mailboxList\",{\"user\":\"bob\"},\"l\"]\xc3", "JSON parse error: Incomplete UTF-8 character at end of input"},
		{"[[\"mailboxList\",{\"mailboxMask\":{\"a\":x}},\"l\"]]", "Parameter `mailbox-mask' must be string or array"},
		{"[[\"mailboxList\",{\"mailboxMask\":[\"a\",1,x]},\"l\"]]", "Command parameter array can only containstring values"},
		{"[[\"save\",{\"user\":\"bob\",\"file\":[1,x]},\"l\"]]", "Parameter `file' must be a string"},
		{"[[\"mailboxList\",{\"user\":\"bob\"},1e999]]", "Command ID must be a string"},
		{"[1e999]", "Command must be a JSON array"},
		{"[[1e999]]", "Command name must be a string"},
		{"[[\"mailboxList\",1e999]]", "Parameters must be contained in a JSON object"},
		{"[[\"mailboxList\",{\"user\":\"bob\",\"user\":1},\"l\"]]", "Parameter `user' is duplicated"},
		{"[1", "Command must be a JSON array"},
		{"[ 1", "Command must be a JSON array"},
		{"[[\"mailboxList\",{\"user\":\"bob\"},\"a\"],1", "Command must be a JSON array"},
		{"[[\"mailboxList\",{\"user\":\"bob\"},\"a\"],[\"mailboxList\",{\"user\":1", ""},
		{"[[\"mailboxList\",{\"user\":\"bob\"},1", "Command ID must be a string"},
		{"[[\"mailboxList\",{\"user\":1.5", ""},
		{"[[\"mailboxList\",{\"user\":1e5", ""},
		{"[[\"mailboxList\",{\"user\":true", "JSON parse error: Encountered end of input inside object"},
		{"[[\"mailboxList\",{\"user\":\"bob\"},\"a\"],[1", "Command name must be a string"},
		{"1", "JSON parse error: Root is not an array"},
		{"\"x\"", "JSON parse error: Root is not an array"},
		{"{", "JSON parse error: Root is not an array"},
		{"[1x]", "Command must be a JSON array"},
		{"[[\"mailboxList\",{\"user\":1x},\"l\"]]", "JSON parse error: Expected ',' or '}', but encountered 'x'"},
		{"[[\"mailboxList\",{\"user\":10},\"l\"]]", ""},
		{"[[\"mailboxList\",{\"user\":-0},\"l\"]]", ""},
		{"[[\"mailboxList\",{\"user\":-01},\"l\"]]", "JSON parse error: Numbers cannot have leading zeros"},
		{"[[\"mailboxList\",{\"user\":0.},\"l\"]]", "JSON parse error: Expected digit in number fraction, but encountered '}'"},
		{"[[\"mailboxList\",{\"user\":1E-},\"l\"]]", "JSON parse error: Expected digit in number exponent, but encountered '}'"},
		{"[[\"mailboxList\",{\"user\":falsx},\"l\"]]", "JSON parse error: Expected value 'false', but encountered 'fals' + 'x'"},
		{"[[\"mailboxList\",{\"user\":truex},\"l\"]]", "JSON parse error: Expected ',' or '}', but encountered 'x'"},
		{"[[\"mailboxList\",{\"user\":\"bob\"}x", "JSON parse error: Expected ',' or ']', but encountered 'x'"},
		{"[[\"mailboxList\" ,{\"user\":\"bob\"} , \"l\" ] ]", ""},
		{"[\x0d\x0a[\"mailboxList\",{\"user\":\"bob\"},\"l\"]\x0d\x0a]\x0d\x0a", ""},
		{"[[\"mailboxList\",{\"user\":\"bob\"},\"l\"]]\x0d\x0a", ""},
		{"[[\"mailboxList\",{\"user\":\"b\\\"ob\"},\"l\"]]", ""},
		{"[[\"mailboxList\",{\"user\":\"\\/x\"},\"l\"]]", ""},
		{"[[\"mailboxList\",{\"user\":\"\\ud83d\\ude00\"},\"l\"]]", ""},
		{"[[\"mailboxList\",{\"user\":\"\xf0\x9f\x98\x80\"},\"l\"]]", ""},
		{"[[\"mailboxList\",{\"user\":\"\xed\xa0\x80\"},\"l\"]]", "JSON parse error: Invalid UTF-8 character"},
		{"[[\"mailboxList\",{\"user\":\"\xc0\x80\"},\"l\"]]", "JSON parse error: Invalid UTF-8 character"},
		{"[[\"mailboxList\",{\"user\":\"\xf4\x90\x80\x80\"},\"l\"]]", "JSON parse error: Invalid UTF-8 character"},
		{"[[\"mailboxList\",{\"user\":\"\xef\xbf\xbe\"},\"l\"]]", ""},
		{"[[\"mailboxList\",{\"user\":\"\xc2\x80\"},\"l\"]]", ""},
		{"[[\"mailboxList\",{\"user\":\"\\uD800\\uDBFF\"},\"l\"]]", "JSON parse error: String contains lonely Unicode high surrogate '\\uD800'"},
		{"[ \x00 ]", "JSON parse error: Expected value, but encountered <NUL>"},
		{"[[\"mailboxList\",{\"user\":\"\x7f\"},\"l\"]]", ""},
		{"[\x0b]", "JSON parse error: Expected value, but encountered U+000B"},
		{"[[\"mailboxList\",{\"user\":\"bob\"}\x09,\x09\"l\"]]", ""},
		{"[[\"x\",{\"a\":[[[[]]]]},\"l\"]]", ""},
	} {
		if _, err := readRequest(c.body); errText(err) != c.want {
			t.Errorf("%q: got %q, want %q", c.body, errText(err), c.want)
		}
	}
}

// The parser's limits: 32 levels of nesting, 1024 items in an array or fields in an
// object, 1024 bytes for an object member's name and 32 KiB for a string. A string
// parameter read as a stream reports its size in its own words.
func TestHTTPJSONLimits(t *testing.T) {
	deep := func(n int, inner string) string {
		return `[["x",{"a":` + strings.Repeat("[", n) + inner + strings.Repeat("]", n) + `},"l"]]`
	}
	objects := func(n int, inner string) string {
		return `[["x",{"a":` + strings.Repeat(`{"b":`, n) + inner + strings.Repeat("}", n) + `},"l"]]`
	}
	items := func(n int) string {
		return "[" + strings.TrimSuffix(strings.Repeat(`["nosuch",{},"x"],`, n), ",") + "]"
	}
	fields := func(n int) string {
		var b strings.Builder
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"k` + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + `":1`)
		}
		return `[["x",{` + b.String() + `},"l"]]`
	}
	tooDeep := "JSON parse error: Data is nested too deep (max 32 levels)"
	for _, c := range []struct {
		body, want string
		read       int
	}{
		{deep(29, ""), "", 1},
		{deep(30, ""), tooDeep, 0},
		{deep(27, "1"), "", 1},
		{deep(28, "1"), tooDeep, 0},
		{deep(28, `"s"`), tooDeep, 0},
		{objects(27, "1"), "", 1},
		{objects(28, "1"), tooDeep, 0},
		{objects(28, "{}"), "", 1},
		{items(1024), "", 1024},
		{items(1025), "JSON parse error: Too many items in array", 1024},
		{`[["x",{"a":[` + strings.TrimSuffix(strings.Repeat("1,", 1025), ",") + `]},"l"]]`, "JSON parse error: Too many items in array", 0},
		{fields(1024), "", 1},
		{fields(1025), "JSON parse error: Too many fields in object", 0},
		{`[["x",{"` + strings.Repeat("k", 1024) + `":1},"l"]]`, "", 1},
		{`[["x",{"` + strings.Repeat("k", 1025) + `":1},"l"]]`, "JSON parse error: Excessive object member name size", 0},
		{`[["x",{"a":"` + strings.Repeat("v", 32768) + `"},"l"]]`, "", 1},
		{`[["x",{"a":"` + strings.Repeat("v", 32769) + `"},"l"]]`, "JSON parse error: Excessive string size (> 32768)", 0},
		{`[["x",{"a":"` + strings.Repeat("v", 32767) + `\n"},"l"]]`, "", 1},
		{`[["x",{"a":"` + strings.Repeat("v", 32768) + `\n"},"l"]]`, "JSON parse error: Excessive string size (> 32768)", 0},
		{`[["mailboxList",{"user":"bob","mailboxMask":"` + strings.Repeat("v", 40000) + `"},"l"]]`, "JSON parse error: Excessive string size (> 32768)", 0},
		{`[["save",{"user":"bob","file":"` + strings.Repeat("v", 40000) + `"},"l"]]`,
			"JSON parse error: read((seekable JSON string)) failed: read((JSON string parsed from 192.0.2.1)) failed: Excessive string size (> 32768)", 0},
	} {
		cmds, err := readRequest(c.body)
		if errText(err) != c.want || len(cmds) != c.read {
			t.Errorf("%.60q...: read %d, got %q, want %d and %q", c.body, len(cmds), errText(err), c.read, c.want)
		}
	}
}

// The doveadm server reads a stream parameter's string as a stream once it has read the
// string's first character, or the character after a leading backslash, so every error
// after that comes through the stream, and an error before it does not. Each want is
// what Dovecot 2.4.5's HTTP API answered.
func TestHTTPStreamParameterErrors(t *testing.T) {
	const save = `[["save",{"user":"bob@example.com","mailbox":"INBOX","file":"`
	const stream = "JSON parse error: read((seekable JSON string)) failed: read((JSON string parsed from 192.0.2.1)) failed: "
	for _, c := range []struct{ body, want string }{
		{save + `ab\q"},"t"]]`, stream + `Invalid escape sequence '\' + 'q'`},
		{save + `\q"},"t"]]`, stream + `Invalid escape sequence '\' + 'q'`},
		{save + "ab\xffcd\"},\"t\"]]", stream + "Invalid UTF-8 character"},
		{save + `ab\u0000cd"},"t"]]`, stream + "String contains escaped NUL character"},
		{save + "a\x01b\"},\"t\"]]", stream + "String contains invalid character U+0001"},
		{save + "abc", stream + "Encountered end of input inside string"},
		{`[["mailboxList",{"user":"bob@example.com","userFile":"a\qb"},"t"]]`, stream + `Invalid escape sequence '\' + 'q'`},
		{save + "\x01ab\"},\"t\"]]", "JSON parse error: String contains invalid character U+0001"},
		{save + "\xffab\"},\"t\"]]", "JSON parse error: Invalid UTF-8 character"},
		{save, "JSON parse error: Encountered end of input inside string"},
		{save + `\`, "JSON parse error: Encountered end of input inside string"},
		{save + "\xc3", "JSON parse error: Incomplete UTF-8 character at end of input"},
		{save + "a\xc3", stream + "Incomplete UTF-8 character at end of input"},
		{save + `\u0000"},"t"]]`, stream + "String contains escaped NUL character"},
		{save + `\ud800"},"t"]]`, stream + `String contains lonely Unicode high surrogate '\uD800'`},
		{save + `\ud800x"},"t"]]`, stream + `String contains lonely Unicode high surrogate '\uD800'`},
		{save + "\xc3a\"},\"t\"]]", "JSON parse error: Invalid UTF-8 character"},
		{save + `a\`, stream + "Encountered end of input inside string"},
		{save + `ab\u00`, stream + "Premature end of input"},
		{save + `\uZZZZ"},"t"]]`, stream + "Invalid digit 'Z' in Unicode escape sequence"},
		{save + `\udc00"},"t"]]`, stream + `String contains lonely Unicode low surrogate '\uDC00'`},
		{save + "\xc2\x80x\x01\"},\"t\"]]", stream + "String contains invalid character U+0001"},
		{save + `\u`, stream + "Encountered end of input inside string"},
		{save + `\u0`, stream + "Premature end of input"},
		{save + "\\\xff", "JSON parse error: Invalid UTF-8 character"},
		{save + "\\\xc3", "JSON parse error: Incomplete UTF-8 character at end of input"},
		{save + `\"`, stream + "Encountered end of input inside string"},
		{save + `a"`, "JSON parse error: Encountered end of input inside object"},
		{save + `"},"t"]]`, ""},
		{save[:len(save)-1] + "\xff},\"t\"]]", "JSON parse error: Invalid UTF-8 character"},
		{save[:len(save)-1] + "1\xff},\"t\"]]", "JSON parse error: Invalid UTF-8 character"},
		{save[:len(save)-1] + " \x01},\"t\"]]", "JSON parse error: Expected value, but encountered U+0001"},
	} {
		if _, err := readRequest(c.body); errText(err) != c.want {
			t.Errorf("%q: got %q, want %q", c.body, errText(err), c.want)
		}
	}
}

// A \u escape with one to three bytes left in the body ends with the parser's
// "Premature end of input", and one with none left inside the string.
func TestHTTPShortUnicodeEscapeAtTheEnd(t *testing.T) {
	const user = `[["mailboxList",{"user":"`
	for _, c := range []struct{ body, want string }{
		{user + `ab\u00`, "JSON parse error: Premature end of input"},
		{user + `\u`, "JSON parse error: Encountered end of input inside string"},
		{user + `ab\u0`, "JSON parse error: Premature end of input"},
		{user + `ab\u000`, "JSON parse error: Premature end of input"},
		{user + `ab\u0041`, "JSON parse error: Encountered end of input inside string"},
		{user + `ab\ud800\u`, "JSON parse error: Encountered end of input inside string"},
		{user + "ab\\u00\xc3", "JSON parse error: Premature end of input"},
		{user + "ab\\u00\xc3\xa9", "JSON parse error: Invalid digit U+00E9 in Unicode escape sequence"},
		{`["\u00`, "JSON parse error: Premature end of input"},
	} {
		if _, err := readRequest(c.body); errText(err) != c.want {
			t.Errorf("%q: got %q, want %q", c.body, errText(err), c.want)
		}
	}
}

// The parser counts every character it reads in a number, the one after it included,
// against the 32 KiB limit, and ends a number only once it has read the character
// after it: a number that ends right at an error never arrives. Each want is what
// Dovecot 2.4.5's HTTP API answered.
func TestHTTPNumberLimits(t *testing.T) {
	sevens := func(n int) string { return strings.Repeat("7", n) }
	const excessive = "JSON parse error: Excessive number string size"
	for _, c := range []struct {
		body, want string
		read       int
	}{
		{`[["nosuch",{"a":` + sevens(32768) + `},"l"]]`, excessive, 0},
		{`[["nosuch",{"a":` + sevens(32767) + `},"l"]]`, "", 1},
		{`[["nosuch",{"a":` + sevens(32769) + `},"l"]]`, excessive, 0},
		{`[["mailboxList",{"user":` + sevens(32768) + `},"l"]]`, excessive, 0},
		{`[["mailboxList",{"user":` + sevens(32767) + `},"l"]]`, "", 1},
		{"[[\"mailboxList\",{\"user\":1\xff},\"l\"]]", "JSON parse error: Invalid UTF-8 character", 0},
		{`[["mailboxList",{"user":` + sevens(32768) + "\xff},\"l\"]]", "JSON parse error: Invalid UTF-8 character", 0},
		{`[["nosuch",{"a":` + sevens(32767) + `.},"l"]]`, excessive, 0},
		{`[["mailboxList",{"user":` + sevens(32768), "", 0},
		{`[["nosuch",{"a":` + sevens(32769), excessive, 0},
		{`[["nosuch",{"a":` + sevens(32767) + `.`, "JSON parse error: Encountered end of input inside number", 0},
		{`[["mailboxList",{"user":1 x},"l"]]`, "JSON parse error: Expected ',' or '}', but encountered 'x'", 0},
		{`[1` + sevens(32767) + `]`, excessive, 0},
		{`[["mailboxList",` + sevens(32768) + `,"l"]]`, excessive, 0},
		{`[["mailboxList",{"user":"bob@example.com","subscriptions":1},"l"]]`, "Parameter `subscriptions' must be `true' or `false', not `1'", 0},
		{"[[\"mailboxList\",{\"user\":\"bob@example.com\",\"subscriptions\":1\xff},\"l\"]]", "JSON parse error: Invalid UTF-8 character", 0},
		{`[["mailboxList",{"user":"bob@example.com","subscriptions":` + sevens(32768) + `},"l"]]`, excessive, 0},
	} {
		cmds, err := readRequest(c.body)
		if errText(err) != c.want || len(cmds) != c.read {
			t.Errorf("%.60q...: read %d, got %q, want %d and %q", c.body, len(cmds), errText(err), c.read, c.want)
		}
	}
}

// The doveadm server skips an unknown command's parameters to their end, so a body that
// ends after a number among them ends inside the innermost array or object, and the
// request fails, the commands before it included. A known command's parameter that ends
// the body still ends the request. Each want is what Dovecot 2.4.5's HTTP API answered.
func TestHTTPUnknownCommandEndsAfterANumber(t *testing.T) {
	const (
		object = "JSON parse error: Encountered end of input inside object"
		array  = "JSON parse error: Encountered end of input inside array"
	)
	for _, c := range []struct {
		body, want string
		read       int
	}{
		{`[["nosuch",{"a":1`, object, 0},
		{`[["nosuch",{"a":"x","b":1`, object, 0},
		{`[["nosuch",{"a":[1`, array, 0},
		{`[["nosuch",{"a":{"b":1`, object, 0},
		{`[["nosuch",{"a":[{"b":1`, object, 0},
		{`[["nosuch",1`, array, 0},
		{`[["nosuch",[1`, array, 0},
		{`[["nosuch",{"a":"x"},"t"],["nosuch",{"a":1`, object, 1},
		{`[["mailboxList",{"user":1`, "", 0},
		{`[["nosuch",{"a":1,"b":"x"},"t"],["mailboxList",{"user":1`, "", 1},
		{`[["nosuch",{"a":"x"},1`, "Command ID must be a string", 0},
	} {
		cmds, err := readRequest(c.body)
		if errText(err) != c.want || len(cmds) != c.read {
			t.Errorf("%s: read %d, got %q, want %d and %q", c.body, len(cmds), errText(err), c.read, c.want)
		}
	}
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	resp, body := tp.do(t, http.MethodPost, "/doveadm/v1", basicOK, `[["nosuch",{"a":"x"},"t"],["nosuch",{"a":1`)
	if resp.StatusCode != http.StatusBadRequest || body != object+"\r\n" {
		t.Errorf("after a command: %d %q", resp.StatusCode, body)
	}
}

// The doveadm server reads the parameters of every command it has, the ones the proxy
// refuses included, by their types, and a body that ends after a number in a parameter
// it has ends the request with the commands before it. Each body gets the 400 text, or
// no error, that Dovecot 2.4.5's HTTP API answered it with.
func TestHTTPServerCommandsReadTheirParameters(t *testing.T) {
	const object = "JSON parse error: Encountered end of input inside object"
	for _, c := range []struct {
		body, want string
		read       int
	}{
		{`[["statsDump",{"socket-path":1`, "", 0},
		{`[["statsDump",{"fields":1`, "", 0},
		{`[["mailboxList",{"user":"bob@example.com"},"t"],["statsDump",{"socket-path":1`, "", 1},
		{`[["reload",{},"t"],["statsDump",{"fields":1`, "", 1},
		{`[["dictGet",{"key":1`, "", 0},
		{`[["dictGet",{"user":"bob@example.com","key":1`, "", 0},
		{`[["dictGet",{"key":"x"},"t"],["dictGet",{"key":1`, "", 1},
		{`[["dictInc",{"difference":1`, "", 0},
		{`[["logErrors",{"since":1`, "", 0},
		{`[["who",{"socketPath":1`, "", 0},
		{`[["kick",{"destHost":1`, "", 0},
		{`[["stats-dump",{"socket-path":1`, "", 0},
		{`[["stats dump",{"socket-path":1`, "", 0},
		{`[["stats Dump",{"socket-path":1`, object, 0},
		{`[["statsdump",{"socket-path":1`, object, 0},
		{`[["pw",{"scheme":1`, object, 0},
		{`[["reload"]]`, "Parameters must be contained in a JSON object", 0},
		{`[["reload",{},"t"],["stop"],["reload",{},"t"]]`, "Parameters must be contained in a JSON object", 1},
		{`[["statsDump",{"reset":1`, "Parameter `reset' must be `true' or `false', not `1'", 0},
		{`[["statsDump",{"socketPath":"a","socket-path":"b"},"t"]]`, "Parameter `socket-path' is duplicated", 0},
		{`[["mailboxMutf7",{"toUtf8":"x"},"t"]]`, "Parameter `to-utf8' must be `true' or `false', not `x'", 0},
		{`[["mailboxMutf7",{"name":1`, "Parameter `name' must be string or array", 0},
		{`[["user",{"userMask":[1`, "Command parameter array can only containstring values", 0},
		{`[["who",{"separateConnections":"x"},"t"]]`, "Parameter `separate-connections' must be `true' or `false', not `x'", 0},
		{`[["who",{"mask":1},"t"]]`, "Parameter `mask' must be string or array", 0},
		{`[["who",{"mask":[1`, "Command parameter array can only containstring values", 0},
		{`[["who",{"mask":["x"],"mask":["y"]},"t"]]`, "Parameter `mask' is duplicated", 0},
	} {
		cmds, err := readRequest(c.body)
		if errText(err) != c.want || len(cmds) != c.read {
			t.Errorf("%s: read %d, got %q, want %d and %q", c.body, len(cmds), errText(err), c.read, c.want)
		}
	}
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	first := `[["mailboxList",{"user":"bob@example.com"},"t"]`
	want := tp.post(t, first+`]`)
	if out := tp.post(t, first+`,["statsDump",{"socket-path":1`); out != want {
		t.Errorf("ended in statsDump: %s, want %s", out, want)
	}
	if out := tp.post(t, `[["reload",{},"t"],["statsDump",{"fields":1`); out != `[["error",{"type":"unknownMethod","exitCode":0},"t"]]` {
		t.Errorf("ended after reload: %s", out)
	}
	if out := tp.post(t, `[["who",{"a":"b"},"w"],["kick",{"transFlags":1},"k"]]`); out != `[["error",{"type":"invalidRequest","exitCode":0},"w"],`+
		`["error",{"type":"invalidRequest","exitCode":0},"k"]]` {
		t.Errorf("unknown parameters of who and kick: %s", out)
	}
	if n := len(a.posts()) + len(b.posts()); n != 2 {
		t.Errorf("the backends got %d requests, want the two of mailboxList", n)
	}
}

// The doveadm server skips the rest of a command's parameters with json_istream_ascend
// after one the command does not have, and from the value after a number it refuses, so
// a body that ends after a number there ends inside the innermost array or object. Each
// body gets the 400 text, or no error, that Dovecot 2.4.5's HTTP API answered it with.
func TestHTTPSkippedParametersEndAfterANumber(t *testing.T) {
	const (
		object = "JSON parse error: Encountered end of input inside object"
		array  = "JSON parse error: Encountered end of input inside array"
	)
	for _, c := range []struct{ body, want string }{
		{`[["mailboxList",{"a":1`, object},
		{`[["mailboxList",{"user":"bob@example.com","a":1`, object},
		{`[["mailboxList",{"user":"bob@example.com","mailboxMask":"x","a":1`, object},
		{`[["mailboxList",{"transaction-flags":"abc","user":1`, object},
		{`[["mailboxList",{"trans-flags":"abc","user":1`, object},
		{`[["mailboxList",{"trans-flags":"abc","user":"bob@example.com","user":1`, object},
		{`[["mailboxList",{"transFlags":1.5,"user":1`, object},
		{`[["mailboxList",{"transFlags":1.5`, ""},
		{`[["mailboxList",{"a":[{"b":1`, object},
		{`[["mailboxList",{"a":[1`, array},
		{`[["who",{"a":1`, object},
		{`[["who",{"a":{"b":1`, object},
		{`[["kick",{"a":"b","mask":[1`, array},
		{`[["statsDump",{"socket-path":"x","a":1`, object},
		{`[["dictGet",{"a":1`, object},
		{`[["dictGet",{"user":"bob@example.com","a":[1`, array},
		{`[["dictInc",{"difference":"x","key":1`, object},
		{`[["logErrors",{"since":"x","a":1`, object},
		{`[["reload",{"allUsers":1`, object},
	} {
		if _, err := readRequest(c.body); errText(err) != c.want {
			t.Errorf("%s: got %q, want %q", c.body, errText(err), c.want)
		}
	}
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	resp, body := tp.do(t, http.MethodPost, "/doveadm/v1", basicOK, `[["mailboxList",{"user":"bob@example.com"},"t"],["who",{"a":1`)
	if resp.StatusCode != http.StatusBadRequest || body != object+"\r\n" {
		t.Errorf("after a command: %d %q", resp.StatusCode, body)
	}
	if n := len(a.posts()) + len(b.posts()); n != 1 {
		t.Errorf("the backends got %d requests, want the one of mailboxList", n)
	}
}

// A plugin command that doveadm.extra_mail_commands names reads its parameters by Dovecot
// 2.4.5's command list with every plugin loaded, as the doveadm server does with the
// plugin loaded, so one the command does not have skips the rest. Each of those bodies
// gets the 400 text, or no error, that the server answered it with. exampleGet stands for
// a plugin outside that list: its parameters outside the common ones are unknown here, so
// one the plugin may have keeps the end, and only a number it refuses skips the rest.
func TestHTTPPluginCommandsReadTheirParameters(t *testing.T) {
	const (
		object = "JSON parse error: Encountered end of input inside object"
		array  = "JSON parse error: Encountered end of input inside array"
		items  = "Command parameter array can only containstring values"
	)
	cmds := NewCommands([]string{"quota get", "fts lookup", "fts tokenize", "acl get", "acl set", "mailbox cryptokey password", "example get"})
	for _, c := range []struct{ body, want string }{
		{`[["quotaGet",{"transFlags":"x","a":1`, object},
		{`[["quotaGet",{"transFlags":"x","a":[1`, array},
		{`[["quotaGet",{"a":1`, object},
		{`[["quotaGet",{"userFile":1`, "Parameter `user-file' must be a string"},
		{`[["ftsLookup",{"user":"bob@example.com","zz":1`, object},
		{`[["ftsLookup",{"user":"bob@example.com","query":"x","zz":1`, object},
		{`[["ftsLookup",{"userFile":"x","zz":1`, object},
		{`[["ftsLookup",{"user":"bob@example.com","transFlags":"x","query":[1`, array},
		{`[["ftsLookup",{"user":"bob@example.com","query":[1`, items},
		{`[["ftsLookup",{"user":"bob@example.com","query":["x",1`, items},
		{`[["ftsLookup",{"user":"bob@example.com","query":1},"t"]]`, "Parameter `query' must be string or array"},
		{`[["ftsTokenize",{"user":"bob@example.com","text":[1`, items},
		{`[["aclGet",{"user":"bob@example.com","matchMe":"x"},"t"]]`, "Parameter `match-me' must be `true' or `false', not `x'"},
		{`[["aclGet",{"user":"bob@example.com","mailbox":"INBOX","matchMe":1`, "Parameter `match-me' must be `true' or `false', not `1'"},
		{`[["aclSet",{"user":"bob@example.com","right":["x"],"right":["y"]},"t"]]`, "Parameter `right' is duplicated"},
		{`[["mailboxCryptokeyPassword",{"newPassword":1`, ""},
		{`[["exampleGet",{"transFlags":"x","a":1`, object},
		{`[["exampleGet",{"transFlags":"x","a":[1`, array},
		{`[["exampleGet",{"a":1`, ""},
	} {
		rd, err := newRequestReader([]byte(c.body), cmds, "192.0.2.1")
		if err == nil {
			_, _, err = rd.next()
		}
		if errors.Is(err, errRequestEnd) {
			err = nil
		}
		if errText(err) != c.want {
			t.Errorf("%s: got %q, want %q", c.body, errText(err), c.want)
		}
	}
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	tp.cfg.Commands = cmds
	if out := tp.post(t, `[["quotaGet",{"a":"b"},"q"],["ftsLookup",{"user":"bob@example.com","verbose":"yes"},"f"]]`); out != `[["error",{"type":"invalidRequest","exitCode":0},"q"],`+
		`["error",{"type":"invalidRequest","exitCode":0},"f"]]` {
		t.Errorf("unknown parameters of plugin commands: %s", out)
	}
	if n := len(a.posts()) + len(b.posts()); n != 0 {
		t.Errorf("the backends got %d requests", n)
	}
}

// The doveadm server's process stops on an object or an array as the value of a boolean,
// integer or string parameter. who, kick and the mail commands answer one with the
// invalidRequest result of an unknown parameter, skip the rest of the parameters as after
// one, and send nothing to a backend. A command the proxy refuses keeps its unknownMethod
// result, and the commands after it run.
func TestHTTPObjectOrArrayForAScalarParameter(t *testing.T) {
	const (
		object = "JSON parse error: Encountered end of input inside object"
		array  = "JSON parse error: Encountered end of input inside array"
	)
	for _, c := range []struct{ body, want string }{
		{`[["who",{"socket-path":{"a":1`, object},
		{`[["who",{"socketPath":{},"a":1`, object},
		{`[["kick",{"destHost":[1`, array},
		{`[["mailboxList",{"user":{"a":1`, object},
		{`[["mailboxList",{"user":"bob@example.com","transFlags":[{"a":1`, object},
		{`[["statsDump",{"socket-path":{"a":1`, ""},
	} {
		if _, err := readRequest(c.body); errText(err) != c.want {
			t.Errorf("%s: got %q, want %q", c.body, errText(err), c.want)
		}
	}
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	tp.cfg.Commands = NewCommands([]string{"acl get", "example get"})
	for _, body := range []string{
		`[["who",{"socket-path":{}},"t"]]`,
		`[["who",{"separateConnections":[]},"t"]]`,
		`[["who",{"socketPath":{},"mask":1},"t"]]`,
		`[["who",{"socketPath" : {}},"t"]]`,
		`[["kick",{"destHost":[]},"t"]]`,
		`[["mailboxList",{"user":"bob@example.com","socketPath":{}},"t"]]`,
		`[["mailboxList",{"user":{}},"t"]]`,
		`[["mailboxList",{"allUsers":[]},"t"]]`,
		`[["mailboxList",{"allUsers":true,"transFlags":{}},"t"]]`,
		`[["aclGet",{"user":"bob@example.com","mailbox":["INBOX"]},"t"]]`,
		`[["exampleGet",{"user":"bob@example.com","socketPath":{}},"t"]]`,
	} {
		if out := tp.post(t, body); out != `[["error",{"type":"invalidRequest","exitCode":0},"t"]]` {
			t.Errorf("%s: %s", body, out)
		}
	}
	if n := len(a.posts()) + len(b.posts()); n != 0 {
		t.Errorf("the backends got %d requests", n)
	}
	list := tp.post(t, `[["mailboxList",{"user":"bob@example.com"},"m"]]`)
	want := `[["error",{"type":"unknownMethod","exitCode":0},"s"],` + strings.TrimPrefix(list, "[")
	if out := tp.post(t, `[["statsDump",{"socket-path":{}},"s"],["mailboxList",{"user":"bob@example.com"},"m"]]`); out != want {
		t.Errorf("refused command: %s, want %s", out, want)
	}
}
