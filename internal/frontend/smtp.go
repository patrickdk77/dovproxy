package frontend

import (
	"bufio"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// SMTP_COMMAND_PARSER_MAX_COMMAND_LENGTH.
	smtpMaxCommandName = 32
	// CLIENT_MAX_BAD_COMMANDS in submission-login.
	smtpMaxBadCommands = 10
	// SUBMISSION_MAX_ADDITIONAL_MAIL_SIZE: room for the Received header in the size.
	smtpAdditionalSize = 1024
	// SMTP_BASE_LINE_LENGTH_LIMIT.
	smtpBaseLineLimit = 512
	// SMTP_COMMAND_DEFAULT_MAX_PARAMETERS_SIZE, which the submission service keeps.
	smtpPostLoginMaxParams = 4 * 1024
)

// smtpCaps is enum smtp_capability.
type smtpCaps uint32

const (
	capAuth smtpCaps = 1 << iota
	capStartTLS
	capPipelining
	capSize
	capEnhanced
	cap8BitMIME
	capChunking
	capBinaryMIME
	capBURL
	capDSN
	capVRFY
	capETRN
	capXCLIENT
	capSMTPUTF8
)

// smtpCapNames is smtp_capability_names as the image builds lib-smtp, with
// EXPERIMENTAL_MAIL_UTF8. Submission's own parsers take ASCII only. SMTPUTF8 shows
// only in backend mode's pre-login EHLO, and after login the backend's submission
// service answers for it.
var smtpCapNames = []struct {
	name string
	c    smtpCaps
}{{ehloAUTH, capAuth}, {ehloSTARTTLS, capStartTLS}, {"PIPELINING", capPipelining}, {"SIZE", capSize},
	{"ENHANCEDSTATUSCODES", capEnhanced}, {"8BITMIME", cap8BitMIME}, {"CHUNKING", capChunking},
	{"BINARYMIME", capBinaryMIME}, {"BURL", capBURL}, {"DSN", capDSN}, {ehloVRFY, capVRFY},
	{"ETRN", capETRN}, {ehloXCLIENT, capXCLIENT}, {"SMTPUTF8", capSMTPUTF8}}

func smtpCapByName(name string) smtpCaps {
	for _, c := range smtpCapNames {
		if asciiUpper(name) == c.name {
			return c.c
		}
	}
	return 0
}

// ParseBackendCaps follows client_parse_backend_capabilities: "none" adds nothing, an
// unknown name is skipped, and BINARYMIME brings CHUNKING.
func ParseBackendCaps(names []string) (caps smtpCaps, unknown []string) {
	for _, n := range names {
		if n == capsNone {
			continue
		}
		c := smtpCapByName(n)
		if c == 0 {
			unknown = append(unknown, n)
			continue
		}
		caps |= c
	}
	if caps&capBinaryMIME != 0 {
		caps |= capChunking
	}
	return caps, unknown
}

// smtpCmd is one command line as smtp_command_parse_line reads it. A failed parse
// sets bad to the reply text.
type smtpCmd struct {
	name   string
	params string
	bad    string
}

const (
	badSyntax  = "Invalid command syntax"
	badTooLong = "Line too long"
	badAuth    = "Invalid AUTH response syntax"
)

var errLineGone = errors.New("connection closed in the middle of a line")

// smtpReadLine reads up to and with the LF. A line longer than limit is read to its end
// and comes back cut, with long set.
func smtpReadLine(r *bufio.Reader, limit int) (line []byte, long bool, err error) {
	for {
		chunk, err := r.ReadSlice('\n')
		if !long {
			if len(line)+len(chunk) > limit {
				long = true
				line = append(line, chunk[:limit-len(line)]...)
			} else {
				line = append(line, chunk...)
			}
		}
		if err == nil {
			return line, long, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(line) > 0 {
			return nil, false, errLineGone
		}
		return nil, false, err
	}
}

func isTextstr(c byte) bool { return c == '\t' || c >= ' ' && c <= '~' }

// smtpParams follows smtp_command_parse_parameters and the CR and LF states after it:
// textstr and, outside an AUTH response, UTF-8; trailing blanks go.
func smtpParams(rest []byte, auth bool) (string, bool) {
	i := 0
	for i < len(rest) {
		c := rest[i]
		if c < 0x80 {
			if !isTextstr(c) {
				break
			}
			i++
			continue
		}
		if auth {
			break
		}
		r, n := utf8.DecodeRune(rest[i:])
		if r == utf8.RuneError && n <= 1 {
			return "", false
		}
		i += n
	}
	if end := string(rest[i:]); end != "\r\n" && end != "\n" {
		return "", false
	}
	p := strings.TrimRight(string(rest[:i]), " \t")
	return p, true
}

// smtpParseCommand reads one command; maxParams is the limit on the parameters.
func smtpParseCommand(r *bufio.Reader, maxParams int) (smtpCmd, error) {
	line, long, err := smtpReadLine(r, maxParams+smtpMaxCommandName+3)
	if err != nil {
		return smtpCmd{}, err
	}
	i := 0
	for i < len(line) && (line[i]|0x20 >= 'a' && line[i]|0x20 <= 'z') {
		i++
	}
	if i > smtpMaxCommandName {
		return smtpCmd{bad: badSyntax}, nil
	}
	cmd := smtpCmd{name: asciiUpper(string(line[:i]))}
	rest := line[i:]
	switch {
	case long:
		if i < len(line) && line[i] != ' ' && line[i] != '\r' && line[i] != '\n' {
			return smtpCmd{bad: badSyntax}, nil
		}
		return smtpCmd{bad: badTooLong}, nil
	case len(rest) == 0:
		return smtpCmd{bad: badSyntax}, nil
	case rest[0] == '\n' || string(rest) == "\r\n":
		return cmd, nil
	case rest[0] != ' ':
		return smtpCmd{bad: badSyntax}, nil
	}
	p, ok := smtpParams(rest[1:], false)
	if !ok || strings.HasPrefix(p, " ") {
		return smtpCmd{bad: badSyntax}, nil
	}
	if len(p) > maxParams {
		return smtpCmd{bad: badTooLong}, nil
	}
	cmd.params = p
	return cmd, nil
}

// smtpAuthResponse reads a SASL response line, as smtp_command_parse_auth_response
// does, with LOGIN_MAX_AUTH_BUF_SIZE as its limit.
func smtpAuthResponse(r *bufio.Reader) (resp, bad string, err error) {
	line, long, err := smtpReadLine(r, loginAuthBufSize+2)
	if err != nil {
		return "", "", err
	}
	if long {
		return "", badTooLong, nil
	}
	p, ok := smtpParams(line, true)
	if !ok {
		return "", badAuth, nil
	}
	if len(p) > loginAuthBufSize {
		return "", badTooLong, nil
	}
	return p, "", nil
}

// smtpReply formats a one-line reply: the code, the enhanced code when there is one,
// and the text.
func smtpReply(code int, enh, text string) string {
	s := strconv.Itoa(code) + " "
	if enh != "" {
		s += enh + " "
	}
	return s + text + "\r\n"
}

// smtpMultiReply formats a reply of several lines with the same code.
func smtpMultiReply(code int, lines []string) string {
	var sb strings.Builder
	c := strconv.Itoa(code)
	for i, l := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		sb.WriteString(c + sep + l + "\r\n")
	}
	return sb.String()
}

// xtextDecode follows smtp_xtext_parse: xchars, and "+" with two upper-case hex
// digits; a NUL is refused. bad is the parser's error text.
func xtextDecode(v string) (string, string) {
	var sb strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c != '+' {
			if c < '!' || c > '~' || c == '=' {
				return "", "Invalid character in xtext"
			}
			sb.WriteByte(c)
			continue
		}
		var h, l byte
		ok := i+2 < len(v)
		if ok {
			var ok1, ok2 bool
			h, ok1 = upperHex(v[i+1])
			l, ok2 = upperHex(v[i+2])
			ok = ok1 && ok2
		}
		if !ok {
			return "", "Invalid hexchar after '+' in xtext"
		}
		sb.WriteByte(h<<4 | l)
		i += 2
	}
	if strings.IndexByte(sb.String(), 0) >= 0 {
		return "", "Encountered NUL character in xtext"
	}
	return sb.String(), ""
}

func upperHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
