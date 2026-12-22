package proxyproto

import (
	"strings"
	"testing"
)

// The headers master_service_haproxy_read refuses, and the client
// certificate fields it keeps.
func TestDovecotHeaderRules(t *testing.T) {
	addr := []byte{203, 0, 113, 7, 192, 0, 2, 30, 0x9c, 0x41, 0x03, 0xe1}
	with := func(tlvs ...[]byte) []byte {
		b := append([]byte{}, addr...)
		for _, x := range tlvs {
			b = append(b, x...)
		}
		return b
	}
	for name, in := range map[string][]byte{
		"UDP4":                   v2(1, 0x12, addr),
		"UNSPEC transport":       v2(1, 0x00, nil),
		"longer than 1500":       v2(1, 0x11, with(tlv(0xEE, make([]byte, 1500)))),
		"empty authority":        v2(1, 0x11, with(tlv(tlvAuthority, nil))),
		"authority with ..":      v2(1, 0x11, with(tlv(tlvAuthority, []byte("a..example.com")))),
		"authority with a space": v2(1, 0x11, with(tlv(tlvAuthority, []byte("a example.com")))),
		"authority of 256 bytes": v2(1, 0x11, with(tlv(tlvAuthority, []byte(strings.Repeat("a", 256))))),
		"unknown address family": v2(1, 0x41, addr),
		"v1 port 0":              []byte("PROXY TCP4 203.0.113.7 192.0.2.30 0 143\r\n"),
	} {
		if h, err := Read(rd(in)); err == nil {
			t.Errorf("%s: accepted %+v", name, h)
		}
	}
	h, err := Read(rd(v2(1, 0x11, with(tlv(tlvAuthority, []byte("IMAP.Example.com.:993"))))))
	if err != nil || h.Authority != "IMAP.Example.com.:993" {
		t.Errorf("authority kept as sent: %+v %v", h, err)
	}
	if h, err := Read(rd([]byte("PROXY TCP4 203.0.113.7 192.0.2.30 040001 0143\r\n"))); err != nil || h.Src.Port() != 40001 || h.Dst.Port() != 143 {
		t.Errorf("v1 leading zeros: %+v %v", h, err)
	}
	// AF_UNSPEC over a stream keeps the socket addresses and still reads the TLVs.
	h, err = Read(rd(v2(1, 0x01, tlv(tlvSSL, []byte{clientSSL, 0, 0, 0, 0}))))
	if err != nil || !h.Local || !h.SSL {
		t.Errorf("AF_UNSPEC with an SSL TLV: %+v %v", h, err)
	}
	for _, c := range []struct {
		client byte
		verify byte
		valid  bool
	}{{clientSSL | clientCert, 0, true}, {clientSSL | clientSess, 0, true}, {clientSSL | clientCert, 1, false}, {clientSSL, 0, false}} {
		ssl := append([]byte{c.client, 0, 0, 0, c.verify}, tlv(tlvSSLCN, []byte("alice\x00evil"))...)
		h, err := Read(rd(v2(1, 0x11, with(tlv(tlvSSL, ssl)))))
		if err != nil || h.SSLCertValid != c.valid || c.valid && h.SSLCN != "alice" || !c.valid && h.SSLCN != "" {
			t.Errorf("client %#x verify %d: %+v %v", c.client, c.verify, h, err)
		}
	}
}

// The SSL TLV's version and cipher sub-TLVs, which the metrics report for TLS that ended
// at the load balancer.
func TestSSLVersionAndCipher(t *testing.T) {
	ssl := append([]byte{clientSSL, 0, 0, 0, 0}, tlv(tlvSSLVer, []byte("TLSv1.3"))...)
	ssl = append(ssl, tlv(tlvSSLCipher, []byte("TLS_AES_256_GCM_SHA384"))...)
	body := append([]byte{203, 0, 113, 7, 192, 0, 2, 30, 0x9c, 0x41, 0x03, 0xe1}, tlv(tlvSSL, ssl)...)
	h, err := Read(rd(v2(1, 0x11, body)))
	if err != nil || h.SSLVersion != "TLSv1.3" || h.SSLCipher != "TLS_AES_256_GCM_SHA384" {
		t.Errorf("SSL TLV with version and cipher: %+v %v", h, err)
	}
}
