package lmtp

import (
	"fmt"
	"strconv"
	"strings"
)

// reply is one SMTP reply: the code and the text of each line after "NNN-" or "NNN ".
type reply struct {
	code  int
	lines []string
}

// newReply is a one-line reply as smtp_server_reply writes it: the enhanced code, when
// there is one, starts the text.
func newReply(code int, enh, format string, args ...any) reply {
	text := format
	if len(args) > 0 {
		text = fmt.Sprintf(format, args...)
	}
	if enh != "" {
		text = enh + " " + text
	}
	return reply{code: code, lines: strings.Split(text, "\n")}
}

func (r reply) success() bool { return r.code/100 == 2 }

func (r reply) String() string {
	var sb strings.Builder
	for i, l := range r.lines {
		sb.WriteString(strconv.Itoa(r.code))
		if i == len(r.lines)-1 {
			sb.WriteByte(' ')
		} else {
			sb.WriteByte('-')
		}
		sb.WriteString(l)
		sb.WriteString("\r\n")
	}
	return sb.String()
}

// enhPrefix is the length of the enhanced status code and its space at the start of
// line, or 0.
func enhPrefix(code int, line string) int {
	p := 0
	digits := func() bool {
		n := 0
		for p < len(line) && line[p] >= '0' && line[p] <= '9' && n < 3 {
			p++
			n++
		}
		return n > 0
	}
	if len(line) < 2 || int(line[0]-'0') != code/100 || line[1] != '.' {
		return 0
	}
	p = 2
	if !digits() || p >= len(line) || line[p] != '.' {
		return 0
	}
	p++
	if !digits() {
		return 0
	}
	if p == len(line) {
		return p
	}
	if line[p] != ' ' {
		return 0
	}
	return p + 1
}

// withPath follows smtp_server_reply_replace_path on a forwarded reply: a path at the
// start of the first line's text becomes path, and with add a reply without one gets
// "<path> " there.
func (r reply) withPath(path string, add bool) reply {
	if len(r.lines) == 0 {
		return r
	}
	out := reply{code: r.code, lines: append([]string(nil), r.lines...)}
	first := out.lines[0]
	pre := enhPrefix(r.code, first)
	rest := first[pre:]
	plen := 0
	if strings.HasPrefix(rest, "<") {
		if i := strings.IndexByte(rest, '>'); i >= 0 && (i+1 == len(rest) || rest[i+1] == ' ') {
			plen = i + 1
		}
	}
	switch {
	case plen > 0:
		out.lines[0] = first[:pre] + "<" + path + ">" + rest[plen:]
	case add:
		out.lines[0] = first[:pre] + "<" + path + "> " + rest
	}
	return out
}

// withEnh follows lmtp_proxy_handle_reply: a reply without an enhanced code gets
// X.0.0, or def when it is set.
func (r reply) withEnh(def string) reply {
	if len(r.lines) == 0 || enhPrefix(r.code, r.lines[0]) > 0 {
		return r
	}
	enh := def
	if enh == "" {
		enh = fmt.Sprintf("%d.0.0", r.code/100)
	}
	out := reply{code: r.code}
	for _, l := range r.lines {
		out.lines = append(out.lines, enh+" "+l)
	}
	return out
}
