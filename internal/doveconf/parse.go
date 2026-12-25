package doveconf

import (
	"fmt"
	"slices"
	"strings"
)

type KV struct {
	Key   string
	Value string
	// Raw is the value as doveconf printed it, before unquoting.
	Raw string
	// Heredoc is a value doveconf printed as a heredoc.
	Heredoc bool
}

type Block struct {
	Type     string
	Name     string
	Settings []KV
	Blocks   []*Block
}

func (b *Block) Get(key string) (string, bool) {
	for _, kv := range b.Settings {
		if kv.Key == key {
			return kv.Value, true
		}
	}
	return "", false
}

func (b *Block) Children(typ string) []*Block {
	var out []*Block
	for _, c := range b.Blocks {
		if c.Type == typ {
			out = append(out, c)
		}
	}
	return out
}

func (b *Block) Child(typ, name string) *Block {
	for _, c := range b.Blocks {
		if c.Type == typ && c.Name == name {
			return c
		}
	}
	return nil
}

func (b *Block) Walk(fn func(path []*Block, blk *Block)) {
	var walk func(path []*Block, blk *Block)
	walk = func(path []*Block, blk *Block) {
		fn(path, blk)
		path = append(path, blk)
		for _, c := range blk.Blocks {
			walk(path, c)
		}
	}
	for _, c := range b.Blocks {
		walk(nil, c)
	}
}

// PathElem is one block on the way to a setting: its type and name.
type PathElem struct{ Type, Name string }

// HeredocAmbiguity is a value "<<X" whose closing X comes only after a line that opens
// another heredoc: it is either a heredoc holding such a line or the text "<<X".
type HeredocAmbiguity struct {
	Line   int
	Path   []PathElem
	Key    string
	Marker string
}

func (e *HeredocAmbiguity) Error() string {
	return fmt.Sprintf("line %d: cannot tell whether %s = <<%s starts a heredoc", e.Line+1, e.Key, e.Marker)
}

func Parse(data []byte) (*Block, error) { return parseDecided(data, nil, false) }

// parseDecided parses doveconf output. decided settles each HeredocAmbiguity by its line:
// true for a heredoc. Outside a heredoc and a quoted value, doveconf prints an empty
// line only after a list whose last element ends in a newline, so a line with nothing on
// it right after an unquoted setting on one line is that setting's final newline. strict
// refuses any other line that is empty or holds only blanks.
func parseDecided(data []byte, decided map[int]bool, strict bool) (*Block, error) {
	root := &Block{}
	stack := []*Block{root}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(data) == 0 {
		lines = nil
	}
	var last *KV
	for n := 0; n < len(lines); n++ {
		line := strings.TrimLeft(lines[n], " \t")
		prev := last
		last = nil
		if lines[n] == "" && prev != nil {
			prev.Value += "\n"
			prev.Raw += "\n"
			continue
		}
		if line == "" && strict {
			return nil, fmt.Errorf("line %d: an empty line", n+1)
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cur := stack[len(stack)-1]
		if line == "}" {
			if len(stack) == 1 {
				return nil, fmt.Errorf("line %d: unbalanced }", n+1)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		key, rest, _ := strings.Cut(line, " ")
		if strings.HasPrefix(line, `"`) {
			if k, r, ok := quotedKey(line); ok {
				key, rest = k, r
			}
		}
		if rest == "=" || strings.HasPrefix(rest, "= ") {
			// Raw keeps the blanks at either end: a one-line boollist prints an empty
			// element as nothing between its separators.
			raw := strings.TrimPrefix(strings.TrimPrefix(rest, "="), " ")
			val := strings.TrimRight(raw, " \t")
			heredoc := false
			isHeredoc := false
			// doveconf writes the closing marker alone at column 0; a value that only
			// starts with "<<" has none, or one that belongs to a later heredoc.
			if strings.HasPrefix(val, "<<") {
				if end := heredocEnd(lines, n+1, val[2:]); end >= 0 {
					isHeredoc = true
					if slices.ContainsFunc(lines[n+1:end], opensHeredoc) {
						d, ok := decided[n]
						if !ok {
							amb := &HeredocAmbiguity{Line: n, Key: key, Marker: val[2:]}
							for _, b := range stack[1:] {
								amb.Path = append(amb.Path, PathElem{b.Type, b.Name})
							}
							return nil, amb
						}
						isHeredoc = d
					}
				}
			}
			switch {
			case isHeredoc:
				end := heredocEnd(lines, n+1, val[2:])
				var sb strings.Builder
				for _, l := range lines[n+1 : end] {
					sb.WriteString(l)
					sb.WriteByte('\n')
				}
				n = end
				val = sb.String()
				raw = val
				heredoc = true
			case strings.HasPrefix(val, `"`):
				// value_need_quote quotes a value with "#" or a space at either end, and
				// str_escape leaves newlines raw, so a file value ending in a newline goes
				// on to the line holding the closing quote.
				if !closedQuote(val) {
					if end := quoteEnd(lines, n+1); end >= 0 {
						val = strings.Join(append([]string{val}, lines[n+1:end+1]...), "\n")
						n = end
						raw = val
					}
				}
				// A replacing boollist prints its quoted elements on one line; Raw keeps them.
				if uq, err := unquote(raw); err == nil {
					val = uq
				} else {
					val = raw
				}
			}
			cur.Settings = append(cur.Settings, KV{Key: key, Value: val, Raw: raw, Heredoc: heredoc})
			if !heredoc && !strings.HasPrefix(raw, `"`) {
				last = &cur.Settings[len(cur.Settings)-1]
			}
			continue
		}
		if strings.HasSuffix(line, "{") {
			hdr := strings.TrimSpace(strings.TrimSuffix(line, "{"))
			typ, name, _ := strings.Cut(hdr, " ")
			name = strings.TrimSpace(name)
			if strings.HasPrefix(name, `"`) {
				uq, err := unquote(name)
				if err != nil {
					return nil, fmt.Errorf("line %d: %w", n+1, err)
				}
				name = uq
			}
			blk := &Block{Type: typ, Name: name}
			cur.Blocks = append(cur.Blocks, blk)
			stack = append(stack, blk)
			continue
		}
		return nil, fmt.Errorf("line %d: cannot parse %q", n+1, line)
	}
	if len(stack) != 1 {
		return nil, fmt.Errorf("unterminated block %q", stack[len(stack)-1].Type)
	}
	return root, nil
}

// opensHeredoc is a line doveconf writes to open a heredoc: "key = <<MARKER".
func opensHeredoc(l string) bool {
	i := strings.LastIndex(l, " = <<")
	return i >= 0 && i+5 < len(l) && !strings.ContainsAny(l[i+5:], " \t")
}

// heredocEnd is the index of the line that closes a heredoc with marker, or -1.
func heredocEnd(lines []string, from int, marker string) int {
	for i := from; i < len(lines); i++ {
		if lines[i] == marker {
			return i
		}
	}
	return -1
}

// quoteEnd is the line that closes a quoted value continued from the line before
// from: the first line ending in an unescaped quote, with no unescaped quote before
// it on any line, as str_escape writes them. It is -1 when there is none.
func quoteEnd(lines []string, from int) int {
	for i := from; i < len(lines); i++ {
		l := strings.TrimRight(lines[i], " \t")
		for j := 0; j < len(l); j++ {
			switch l[j] {
			case '\\':
				j++
			case '"':
				if j == len(l)-1 {
					return i
				}
				return -1
			}
		}
	}
	return -1
}

// closedQuote reports whether a value that starts with a quote ends with an
// unescaped one, after trailing blanks.
func closedQuote(v string) bool {
	v = strings.TrimRight(v, " \t")
	if len(v) < 2 || v[len(v)-1] != '"' {
		return false
	}
	esc := 0
	for i := len(v) - 2; i > 0 && v[i] == '\\'; i-- {
		esc++
	}
	return esc%2 == 0
}

// quotedKey reads a key doveconf printed in quotes, followed by " ".
func quotedKey(line string) (string, string, bool) {
	for i := 1; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '"':
			k, err := unquote(line[:i+1])
			if err != nil {
				return "", "", false
			}
			return k, strings.TrimPrefix(line[i+1:], " "), true
		}
	}
	return "", "", false
}

func unquote(s string) (string, error) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", fmt.Errorf("bad quoted name %s", s)
	}
	var sb strings.Builder
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s)-1 {
			i++
			c = s[i]
		}
		sb.WriteByte(c)
	}
	return sb.String(), nil
}
