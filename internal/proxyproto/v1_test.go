package proxyproto

import (
	"net/netip"
	"strings"
	"testing"
)

// Each address must be of the protocol's family, and a v1 line may take up to
// 232 bytes, CR LF included.
func TestV1FamilyAndLength(t *testing.T) {
	if _, err := Read(rd([]byte("PROXY TCP6 2001:db8::7 192.0.2.30 40001 143\r\n"))); err == nil {
		t.Error("TCP6 with an IPv4 destination accepted")
	}
	if _, err := Read(rd([]byte("PROXY TCP4 203.0.113.7 2001:db8::30 40001 143\r\n"))); err == nil {
		t.Error("TCP4 with an IPv6 destination accepted")
	}
	line := func(n int) string {
		head, tail := "PROXY TCP4 203.0.113.7 192.0.2.30 ", "40001 143\r\n"
		return head + strings.Repeat("0", n-len(head)-len(tail)) + tail
	}
	for _, n := range []int{125, 232} {
		h, err := Read(rd([]byte(line(n) + "a NOOP\r\n")))
		if err != nil || h.Src != netip.MustParseAddrPort("203.0.113.7:40001") || h.Dst.Port() != 143 {
			t.Errorf("%d-byte line: %+v %v", n, h, err)
		}
	}
	if _, err := Read(rd([]byte(line(233)))); err == nil {
		t.Error("233-byte line accepted")
	}
}
