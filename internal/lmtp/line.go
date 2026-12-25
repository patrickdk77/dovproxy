package lmtp

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

const (
	// SMTP_COMMAND_PARSER_MAX_COMMAND_LENGTH and SMTP_COMMAND_DEFAULT_MAX_PARAMETERS_SIZE.
	maxCommandName = 32
	maxParams      = 4 * 1024
	// keptLine holds every byte a command error can depend on.
	keptLine = 2 * (maxCommandName + 1 + maxParams)
)

type parseErr int

const (
	errNone parseErr = iota
	errBadCommand
	errTooLong
)

const msgTooLong = "Command line is too long"

// readLine reads one line through its LF. Bytes past keptLine are read and dropped, and
// cut reports that; the kept line then has no LF.
func readLine(r *bufio.Reader) (line []byte, cut bool, err error) {
	for {
		chunk, e := r.ReadSlice('\n')
		if room := keptLine - len(line); len(chunk) > room {
			cut = true
			chunk = chunk[:room]
		}
		line = append(line, chunk...)
		switch {
		case e == nil:
			return line, cut, nil
		case errors.Is(e, bufio.ErrBufferFull):
		case errors.Is(e, io.EOF) && len(line) == 0:
			return nil, false, io.EOF
		case errors.Is(e, io.EOF):
			return line, cut, io.ErrUnexpectedEOF
		default:
			return line, cut, e
		}
	}
}

func chrSanitize(c byte) string {
	switch {
	case c >= 0x20 && c < 0x7f:
		return fmt.Sprintf("`%c'", c)
	case c == '\n':
		return "<LF>"
	case c == '\r':
		return "<CR>"
	}
	return fmt.Sprintf("<0x%02x>", c)
}

// parseCommand follows smtp_command_parse_line on one line read through its LF; cut
// means the line went on past what readLine kept.
func parseCommand(line []byte, cut bool) (name, params string, kind parseErr, msg string) {
	i := 0
	for i < len(line) && isAlpha(line[i]) {
		i++
	}
	if i > maxCommandName {
		return "", "", errBadCommand, "Command name is too long"
	}
	name = string(line[:i])
	if i >= len(line) {
		return name, "", errTooLong, msgTooLong
	}
	switch line[i] {
	case '\r', '\n':
		k, m := finishLine(line, i, "command parameters")
		return name, "", k, m
	case ' ':
		i++
	default:
		return name, "", errBadCommand, fmt.Sprintf("Unexpected character %s in command name", chrSanitize(line[i]))
	}
	start := i
	for i < len(line) {
		c := line[i]
		if c < 0x80 {
			if !charIs(c, maskTextstr) {
				break
			}
			i++
			continue
		}
		if cut && !utf8.FullRune(line[i:]) {
			return name, "", errTooLong, msgTooLong
		}
		r, n := utf8.DecodeRune(line[i:])
		if r == utf8.RuneError && n <= 1 {
			return name, "", errBadCommand, "Invalid UTF-8 character in command parameters"
		}
		i += n
	}
	if i-start > maxParams || i >= len(line) && cut {
		return name, "", errTooLong, msgTooLong
	}
	end := i
	for end > start && (line[end-1] == ' ' || line[end-1] == '\t') {
		end--
	}
	if end > start && line[start] == ' ' {
		return name, "", errBadCommand, "Duplicate space after command name"
	}
	params = string(line[start:end])
	if i >= len(line) {
		return name, params, errTooLong, msgTooLong
	}
	k, m := finishLine(line, i, "command parameters")
	return name, params, k, m
}

// finishLine follows the CR and LF states of the parser from line[i].
func finishLine(line []byte, i int, where string) (parseErr, string) {
	if line[i] == '\r' {
		i++
	} else if line[i] != '\n' {
		return errBadCommand, fmt.Sprintf("Unexpected character %s in %s", chrSanitize(line[i]), where)
	}
	if i >= len(line) || line[i] != '\n' {
		c := byte(0)
		if i < len(line) {
			c = line[i]
		}
		return errBadCommand, fmt.Sprintf("Expected LF after CR at end of command, but found %s", chrSanitize(c))
	}
	return errNone, ""
}
