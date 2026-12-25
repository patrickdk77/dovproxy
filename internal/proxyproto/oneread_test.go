package proxyproto

import (
	"bufio"
	"errors"
	"net"
	"testing"
	"time"
)

// Master_service_haproxy_read decides on one recv: a v1 line must be complete
// in it, and a v2 header's first 16 bytes, or the connection closes.
func TestHeaderInOneRead(t *testing.T) {
	v2 := append(append([]byte{}, v2sig...), 0x21, 0x11, 0, 12, 203, 0, 113, 7, 127, 0, 0, 1, 0x0f, 0xa0, 0, 143)
	for _, c := range []struct {
		name   string
		writes [][]byte
		ok     bool
	}{
		{"v1 split after the protocol", [][]byte{[]byte("PROXY TCP4 "), []byte("203.0.113.7 127.0.0.1 4000 143\r\n")}, false},
		{"v1 split in the magic", [][]byte{[]byte("PRO"), []byte("XY TCP4 203.0.113.7 127.0.0.1 4000 143\r\n")}, false},
		{"v2 split in the head", [][]byte{v2[:10], v2[10:]}, false},
		{"v1 in one write", [][]byte{[]byte("PROXY TCP4 203.0.113.7 127.0.0.1 4000 143\r\n")}, true},
		{"v1 UNKNOWN with a bare LF", [][]byte{[]byte("PROXY UNKNOWN junk\njunk\r\n")}, true},
		{"v2 head, then its body", [][]byte{v2[:16], v2[16:]}, false},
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
		_, err := Read(bufio.NewReader(sv))
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil && !errors.As(err, new(PeekError)) && err.Error() != "Failed to read full header" {
			t.Errorf("%s: %v is not a PeekError", c.name, err)
		}
		_ = cl.Close()
		_ = sv.Close()
	}
}
