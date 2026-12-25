package proxyproto

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

// The whole v2 header has to be in the first read, as the second recv on
// Dovecot's non-blocking socket takes only what has arrived. That recv consumes what
// it took, so the refusal is no PeekError, and the bytes after a header stay unread.
func TestV2HeaderInFirstRead(t *testing.T) {
	v2 := append(append([]byte{}, v2sig...), 0x21, 0x11, 0, 12, 203, 0, 113, 7, 127, 0, 0, 1, 0x0f, 0xa0, 0, 143)
	for _, c := range []struct {
		name   string
		writes [][]byte
		err    string
	}{
		{"16 bytes, then the rest", [][]byte{v2[:16], v2[16:]}, "Failed to read full header"},
		{"20 bytes, then the rest", [][]byte{v2[:20], v2[20:]}, "Failed to read full header"},
		{"whole header", [][]byte{v2}, ""},
	} {
		cl, sv := net.Pipe()
		go func() {
			for _, w := range c.writes {
				if _, err := cl.Write(w); err != nil {
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
		}()
		if err := sv.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReaderSize(sv, ReadSize)
		_, err := Read(r)
		got := ""
		if err != nil {
			got = err.Error()
		}
		if got != c.err || errors.As(err, new(PeekError)) {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil && r.Buffered() != 0 {
			t.Errorf("%s: %d bytes left unread after the refusal", c.name, r.Buffered())
		}
		_ = cl.Close()
		_ = sv.Close()
	}

	// A 1500 byte header, HAPROXY_READ_SIZE, arrives in one read, and the command
	// after it stays for the session.
	body := []byte{203, 0, 113, 7, 127, 0, 0, 1, 0x0f, 0xa0, 0, 143}
	body = append(body, 0xEE)
	body = binary.BigEndian.AppendUint16(body, u16(1500-16-len(body)-2))
	body = append(body, make([]byte, 1500-16-len(body))...)
	hdr := binary.BigEndian.AppendUint16(append(append([]byte{}, v2sig...), 0x21, 0x11), u16(len(body)))
	hdr = append(hdr, body...)
	r := bufio.NewReaderSize(bytes.NewReader(append(hdr, "a NOOP\r\n"...)), ReadSize)
	if _, err := Read(r); err != nil {
		t.Fatalf("1500 byte header: %v", err)
	}
	if rest, _ := r.ReadString('\n'); rest != "a NOOP\r\n" {
		t.Errorf("after the header: %q", rest)
	}
	hdr = binary.BigEndian.AppendUint16(append(append([]byte{}, v2sig...), 0x21, 0x11), u16(len(body)+1))
	hdr = append(append(hdr, body...), 0)
	if _, err := Read(bufio.NewReaderSize(bytes.NewReader(hdr), ReadSize)); !errors.As(err, new(PeekError)) {
		t.Errorf("1501 byte header: %v", err)
	}
}

// T_strsplit reads a v1 line as a C string, so it ends at its first NUL.
func TestV1LineEndsAtNUL(t *testing.T) {
	for line, local := range map[string]bool{
		"PROXY TCP4 203.0.113.7 127.0.0.1 4000 10110\x00junk\r\n": false,
		"PROXY UNKNOWN\x00junk\r\n":                               true,
	} {
		h, err := Read(rd([]byte(line)))
		if err != nil || h.Local != local {
			t.Errorf("%q: %+v %v", line, h, err)
		}
	}
	if _, err := Read(rd([]byte("PROXY UNKNOWNjunk\r\n"))); err == nil {
		t.Error("PROXY UNKNOWNjunk accepted")
	}
}
