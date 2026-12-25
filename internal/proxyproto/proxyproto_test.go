package proxyproto

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func rd(b []byte) *bufio.Reader { return bufio.NewReader(bytes.NewReader(b)) }

func TestV1(t *testing.T) {
	r := rd([]byte("PROXY TCP4 203.0.113.7 192.0.2.30 40001 143\r\na LOGIN x y\r\n"))
	h, err := Read(r)
	if err != nil {
		t.Fatal(err)
	}
	if h.Version != 1 || h.Local || h.Src != netip.MustParseAddrPort("203.0.113.7:40001") || h.Dst != netip.MustParseAddrPort("192.0.2.30:143") {
		t.Errorf("%+v", h)
	}
	rest, _ := r.ReadString('\n')
	if rest != "a LOGIN x y\r\n" {
		t.Errorf("header read past its end: %q", rest)
	}

	h, err = Read(rd([]byte("PROXY TCP6 2001:db8::7 2001:db8::30 40001 993\r\n")))
	if err != nil || h.Src.Addr().String() != "2001:db8::7" || h.Dst.Port() != 993 {
		t.Errorf("TCP6: %+v %v", h, err)
	}
	h, err = Read(rd([]byte("PROXY UNKNOWN\r\n")))
	if err != nil || !h.Local {
		t.Errorf("UNKNOWN: %+v %v", h, err)
	}
	h, err = Read(rd([]byte("PROXY UNKNOWN ffff:f...f:ffff ffff:f...f:ffff 65535 65535\r\n")))
	if err != nil || !h.Local {
		t.Errorf("UNKNOWN with addresses: %+v %v", h, err)
	}
}

func TestV1Rejects(t *testing.T) {
	for name, in := range map[string]string{
		"no CRLF":        "PROXY TCP4 203.0.113.7 192.0.2.30 40001 143\n",
		"missing fields": "PROXY TCP4 " + strings.Repeat("1", 120) + "\r\n",
		"bad address":    "PROXY TCP4 203.0.113.999 192.0.2.30 40001 143\r\n",
		"family":         "PROXY TCP4 2001:db8::7 192.0.2.30 40001 143\r\n",
		"bad port":       "PROXY TCP4 203.0.113.7 192.0.2.30 70000 143\r\n",
		"port zero":      "PROXY TCP4 203.0.113.7 192.0.2.30 0 143\r\n",
		"missing field":  "PROXY TCP4 203.0.113.7 192.0.2.30 40001\r\n",
		"unknown proto":  "PROXY UDP4 203.0.113.7 192.0.2.30 40001 143\r\n",
		"not proxy":      "PRIXY TCP4 203.0.113.7 192.0.2.30 40001 143\r\n",
		"truncated":      "PROXY TCP4 203.0.113.7",
	} {
		if _, err := Read(rd([]byte(in))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Read(rd([]byte("a LOGIN x y\r\n"))); !errors.Is(err, ErrNotProxy) {
		t.Errorf("plain IMAP: %v", err)
	}
}

func u16(n int) uint16 {
	if n < 0 || n > math.MaxUint16 {
		panic(fmt.Sprintf("%d does not fit in 16 bits", n))
	}
	return uint16(n)
}

func tlv(typ byte, v []byte) []byte {
	b := make([]byte, 3, 3+len(v))
	b[0] = typ
	binary.BigEndian.PutUint16(b[1:], u16(len(v)))
	return append(b, v...)
}

func v2(cmd, fam byte, body []byte) []byte {
	b := append([]byte{}, v2sig...)
	b = append(b, 0x20|cmd, fam, 0, 0)
	binary.BigEndian.PutUint16(b[14:], u16(len(body)))
	return append(b, body...)
}

func TestV2(t *testing.T) {
	addr := []byte{203, 0, 113, 7, 192, 0, 2, 30, 0x9c, 0x41, 0x03, 0xe1}
	ssl := append([]byte{clientSSL | clientCert, 0, 0, 0, 0}, tlv(0x21, []byte("TLSv1.3"))...)
	ssl = append(ssl, tlv(tlvSSLCN, []byte("alice"))...)
	body := slices.Concat(addr, tlv(tlvAuthority, []byte("imap.example.com")), tlv(tlvSSL, ssl), tlv(0xEE, []byte("unknown")))
	r := rd(append(v2(1, 0x11, body), []byte("next")...))
	h, err := Read(r)
	if err != nil {
		t.Fatal(err)
	}
	if h.Version != 2 || h.Local || h.Src != netip.MustParseAddrPort("203.0.113.7:40001") || h.Dst != netip.MustParseAddrPort("192.0.2.30:993") {
		t.Errorf("addresses %+v", h)
	}
	if h.Authority != "imap.example.com" || !h.SSL || !h.SSLCertValid || h.SSLCN != "alice" {
		t.Errorf("TLVs %+v", h)
	}
	rest := make([]byte, 4)
	if _, err = r.Read(rest); err != nil {
		t.Fatal(err)
	}
	if string(rest) != "next" {
		t.Errorf("header read past its end: %q", rest)
	}

	a6 := make([]byte, 36)
	copy(a6, netip.MustParseAddr("2001:db8::7").AsSlice())
	copy(a6[16:], netip.MustParseAddr("2001:db8::30").AsSlice())
	binary.BigEndian.PutUint16(a6[32:], 40001)
	binary.BigEndian.PutUint16(a6[34:], 143)
	h, err = Read(rd(v2(1, 0x21, a6)))
	if err != nil || h.Src.String() != "[2001:db8::7]:40001" || h.Dst.String() != "[2001:db8::30]:143" || h.SSL {
		t.Errorf("TCP6: %+v %v", h, err)
	}

	h, err = Read(rd(v2(0, 0x00, nil)))
	if err != nil || !h.Local {
		t.Errorf("LOCAL: %+v %v", h, err)
	}
	h, err = Read(rd(v2(1, 0x31, make([]byte, 216))))
	if err != nil || !h.Local {
		t.Errorf("AF_UNIX treated as local: %+v %v", h, err)
	}
}

func TestV2Rejects(t *testing.T) {
	addr := []byte{203, 0, 113, 7, 192, 0, 2, 30, 0x9c, 0x41, 0x03, 0xe1}
	bad := map[string][]byte{
		"short address":  v2(1, 0x11, addr[:8]),
		"bad command":    v2(5, 0x11, addr),
		"truncated body": v2(1, 0x11, addr)[:20],
		"truncated TLV":  v2(1, 0x11, append(append([]byte{}, addr...), 0x02, 0x00)),
		"TLV overrun":    v2(1, 0x11, append(append([]byte{}, addr...), 0x02, 0x00, 0x09, 'a')),
		"short SSL TLV":  v2(1, 0x11, append(append([]byte{}, addr...), tlv(tlvSSL, []byte{1, 0})...)),
	}
	ver := v2(1, 0x11, addr)
	ver[12] = 0x11
	bad["version 1 in v2 framing"] = ver
	sig := v2(1, 0x11, addr)
	sig[5] = 'X'
	bad["bad signature"] = sig
	for name, in := range bad {
		if _, err := Read(rd(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
