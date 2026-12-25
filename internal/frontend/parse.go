package frontend

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
)

const (
	// LOGIN_MAX_INBUF_SIZE: a login process reads the client through a buffer this big.
	loginInbufSize = 1026
	// LOGIN_MAX_AUTH_BUF_SIZE bounds a SASL response.
	loginAuthBufSize = 8192
	// IMAP_LOGIN_MAX_LINE_LENGTH and MAX_MANAGESIEVE_LINE bound a command, literals included.
	imapMaxLine  = 8192
	sieveMaxLine = 8192
	// IMAP_TAG_MAX_LEN is LOGIN_MAX_MASTER_PREFIX_LEN - 2.
	imapTagMaxLen = 126
	// IMAP_LOGIN_LIST_COUNT_LIMIT in imap-login.
	maxLists = 1
	// IMAP_ID_KEY_MAX_LEN.
	idKeyMaxLen = 30

	cleartextAlert    = "cleartext authentication not allowed without SSL/TLS, but your client did it anyway. If anyone was listening, the password was exposed."
	cleartextDisabled = "Cleartext authentication disallowed on non-secure (SSL/TLS) connections."
	sslRequired       = "Authentication disallowed on non-secure (SSL/TLS) connections."
	inputFull         = "Input buffer full, aborting"
)

var (
	// errBufferFull is client_read's -2: the input buffer is full and nothing more can be parsed.
	errBufferFull error = textError(inputFull)
	// errAuthTooLarge is client_auth_read_line's "Authentication response too large".
	errAuthTooLarge error = textError("Authentication response too large")
)

type textError string

func (e textError) Error() string { return string(e) }

type wrapError struct {
	text string
	err  error
}

func (e *wrapError) Error() string { return e.text + ": " + e.err.Error() }

func (e *wrapError) Unwrap() error { return e.err }

// input is the login process's view of the client: the bytes buffered so far.
type input struct{ r *bufio.Reader }

func (in input) data() []byte {
	b, _ := in.r.Peek(in.r.Buffered())
	return b
}

// more waits for at least one more byte, as the next input event does.
func (in input) more() error {
	n := in.r.Buffered()
	if n >= loginInbufSize {
		return errBufferFull
	}
	_, err := in.r.Peek(n + 1)
	if errors.Is(err, bufio.ErrBufferFull) {
		return errBufferFull
	}
	if errors.Is(err, io.EOF) && n > 0 {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (in input) skip(n int) { _, _ = in.r.Discard(n) }

// readAuthLine follows client_auth_read_line: the rest of the line, without the LF and
// a CR before it, at most LOGIN_MAX_AUTH_BUF_SIZE bytes.
func readAuthLine(r *bufio.Reader) (string, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		line := chunk
		if err == nil {
			line = chunk[:len(chunk)-1]
		}
		if len(buf)+len(line) > loginAuthBufSize {
			return "", errAuthTooLarge
		}
		buf = append(buf, line...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(buf) > 0 {
			return "", io.ErrUnexpectedEOF
		}
		return "", err
	}
	return strings.TrimSuffix(string(buf), "\r"), nil
}

// skipLine follows imap-login's client_skip_line: it waits for the LF.
func (in input) skipLine() error {
	for {
		if i := bytes.IndexByte(in.data(), '\n'); i >= 0 {
			in.skip(i + 1)
			return nil
		}
		if err := in.more(); err != nil {
			return err
		}
	}
}

// readNextAtom follows imap_parser_read_next_atom: 1 for an atom, -1 for an invalid one,
// 0 when the buffered data holds no end yet.
func readNextAtom(in input, parsingTag bool, lineSize *int) (string, int) {
	d := in.data()
	for i, c := range d {
		switch c {
		case ' ', '\r', '\n':
			n := i
			if c == ' ' {
				n++
			}
			*lineSize += n
			in.skip(n)
			if i == 0 {
				return "", -1
			}
			return string(d[:i]), 1
		case '(', ')', '{', '%', '*', '"', '\\':
			return "", -1
		case ']':
			if !parsingTag {
				return "", -1
			}
		case '+':
			if parsingTag {
				return "", -1
			}
		default:
			if c < ' ' || c >= 0x7f {
				return "", -1
			}
		}
	}
	return "", 0
}

// readAtom waits for more data until readNextAtom decides.
func readAtom(in input, parsingTag bool, lineSize *int) (string, int, error) {
	for {
		s, ret := readNextAtom(in, parsingTag, lineSize)
		if ret != 0 {
			return s, ret, nil
		}
		if err := in.more(); err != nil {
			return "", 0, err
		}
	}
}

func isBase64(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '+' && c != '/' && c != '=' {
			return false
		}
	}
	return true
}
