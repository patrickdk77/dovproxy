// Package doveadm proxies Dovecot's doveadm TCP protocol and HTTP API to the backends.
package doveadm

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

// The multiplex formats of lib/istream-multiplex.c. A stream starts with streamHeader;
// switchPrefix then 0 and a channel ID switches channels, and switchPrefix then 1 stands
// for the prefix's first byte. A packet is a channel ID, a big-endian 32-bit length and
// the data.
const (
	formatRaw = iota
	formatPacket
	formatStream
)

var streamHeader = []byte("\xff\xff\xff\xff\xff\x00\x02\x03\xfe")

const (
	prefix0   = 0x03
	prefix1   = 0xfe
	logChanID = 'L'
)

// minor versions of doveadm-protocol.h.
const (
	minMultiplex       = 1
	minLogPassthrough  = 3
	minMultiplexStream = 4
	protocolMinor      = 4
)

func outputFormat(minor int) int {
	switch {
	case minor >= minMultiplexStream:
		return formatStream
	case minor >= minMultiplex:
		return formatPacket
	}
	return formatRaw
}

// muxWriter writes channels to a client in the format its protocol version asks for.
// The raw format has only channel 0.
type muxWriter struct {
	w          io.Writer
	format     int
	headerSent bool
	cur        byte
}

func (m *muxWriter) write(ch byte, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	var b bytes.Buffer
	switch m.format {
	case formatRaw:
		if ch != 0 {
			return nil
		}
		b.Write(data)
	case formatPacket:
		n := uint64(len(data))
		if n > math.MaxUint32 {
			return errPacketTooLarge
		}
		var hdr [5]byte
		hdr[0] = ch
		binary.BigEndian.PutUint32(hdr[1:], uint32(n))
		b.Write(hdr[:])
		b.Write(data)
	case formatStream:
		if !m.headerSent {
			b.Write(streamHeader)
			m.headerSent = true
		}
		if m.cur != ch {
			b.Write([]byte{prefix0, prefix1, 0, ch})
			m.cur = ch
		}
		// o_stream_multiplex_send_stream escapes a prefix's first byte where the
		// prefix follows, and as the last byte of a write.
		for i, c := range data {
			if c == prefix0 && (i+1 == len(data) || data[i+1] == prefix1) {
				b.Write([]byte{prefix0, prefix1, 1})
				continue
			}
			b.WriteByte(c)
		}
	}
	_, err := m.w.Write(b.Bytes())
	return err
}

var errPacketTooLarge = errors.New("the data is too large for a packet of the multiplex format")

var errMux = errors.New("doveadm server sent a broken multiplex stream")

// muxReader reads a backend's output. With multiplexing it detects the format from the
// first bytes, as i_stream_multiplex_read_header does.
type muxReader struct {
	r      *bufio.Reader
	format int
	known  bool
	cur    byte
	left   uint32
}

func newMuxReader(r *bufio.Reader, multiplex bool) *muxReader {
	m := &muxReader{r: r}
	if !multiplex {
		m.format, m.known = formatRaw, true
	}
	return m
}

// next returns the next run of bytes and its channel.
func (m *muxReader) next() (byte, []byte, error) {
	if !m.known {
		h, err := m.r.Peek(5)
		if err != nil {
			return 0, nil, err
		}
		m.known = true
		m.format = formatPacket
		if bytes.Equal(h, streamHeader[:5]) {
			h, err := m.r.Peek(len(streamHeader))
			if err != nil {
				return 0, nil, err
			}
			if !bytes.Equal(h, streamHeader) {
				return 0, nil, fmt.Errorf("%w: header %x", errMux, h)
			}
			_, _ = m.r.Discard(len(streamHeader))
			m.format = formatStream
		}
	}
	switch m.format {
	case formatRaw:
		b, err := m.take(m.r.Buffered())
		return 0, b, err
	case formatPacket:
		for m.left == 0 {
			h, err := m.r.Peek(5)
			if err != nil {
				return 0, nil, err
			}
			m.cur, m.left = h[0], binary.BigEndian.Uint32(h[1:])
			_, _ = m.r.Discard(5)
		}
		ch := m.cur
		n := min(m.left, uint32(min(max(m.r.Buffered(), 1), math.MaxInt32)))
		b, err := m.take(int(n))
		m.left -= n
		return ch, b, err
	}
	for {
		if _, err := m.r.Peek(1); err != nil {
			return 0, nil, err
		}
		buf, _ := m.r.Peek(m.r.Buffered())
		i := bytes.IndexByte(buf, prefix0)
		if i != 0 {
			if i < 0 {
				i = len(buf)
			}
			b, err := m.take(i)
			return m.cur, b, err
		}
		h, err := m.r.Peek(2)
		if err != nil {
			return 0, nil, err
		}
		if h[1] != prefix1 {
			b, terr := m.take(1)
			return m.cur, b, terr
		}
		if h, err = m.r.Peek(3); err != nil {
			return 0, nil, err
		}
		switch h[2] {
		case 0:
			if h, err = m.r.Peek(4); err != nil {
				return 0, nil, err
			}
			m.cur = h[3]
			_, _ = m.r.Discard(4)
		case 1:
			_, _ = m.r.Discard(3)
			return m.cur, []byte{prefix0}, nil
		default:
			return 0, nil, fmt.Errorf("%w: bytes 0x%02x after the switch prefix", errMux, h[2])
		}
	}
}

func (m *muxReader) take(n int) ([]byte, error) {
	if n <= 0 {
		if _, err := m.r.Peek(1); err != nil {
			return nil, err
		}
		n = m.r.Buffered()
	}
	b := make([]byte, n)
	_, err := io.ReadFull(m.r, b)
	return b, err
}

// splitTabEscaped is t_strsplit_tabescaped on a line as a C string: fields split on
// tabs, each unescaped as str_tabunescape does and ending at a NUL it unescapes. An empty
// line has no fields.
func splitTabEscaped(line string) []string {
	if i := strings.IndexByte(line, 0); i >= 0 {
		line = line[:i]
	}
	if line == "" {
		return nil
	}
	parts := bytes.Split([]byte(line), []byte{'\t'})
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = tabUnescape(p)
		if j := strings.IndexByte(out[i], 0); j >= 0 {
			out[i] = out[i][:j]
		}
	}
	return out
}

func tabUnescape(p []byte) string {
	if bytes.IndexByte(p, 1) < 0 {
		return string(p)
	}
	var b []byte
	for i := 0; i < len(p); i++ {
		if p[i] != 1 {
			b = append(b, p[i])
			continue
		}
		if i+1 == len(p) {
			break
		}
		i++
		switch p[i] {
		case '0':
			b = append(b, 0)
		case '1':
			b = append(b, 1)
		case 't':
			b = append(b, '\t')
		case 'r':
			b = append(b, '\r')
		case 'n':
			b = append(b, '\n')
		default:
			b = append(b, p[i])
		}
	}
	return string(b)
}

// tabEscaper is str_tabescape.
var tabEscaper = strings.NewReplacer("\x00", "\x010", "\x01", "\x011", "\t", "\x01t", "\r", "\x01r", "\n", "\x01n")

func tabEscape(s string) string { return tabEscaper.Replace(s) }
