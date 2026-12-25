package proxyproto

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"dovproxy/internal/doveconf"
)

var v2sig = []byte("\r\n\r\n\x00\r\nQUIT\n")

const (
	tlvALPN      = 0x01
	tlvAuthority = 0x02
	tlvSSL       = 0x20
	tlvSSLVer    = 0x21
	tlvSSLCN     = 0x22
	tlvSSLCipher = 0x23
	clientSSL    = 0x01
	clientCert   = 0x02
	clientSess   = 0x04
	// HAPROXY_READ_SIZE in Dovecot 2.4.5 master-service-haproxy.c.
	maxV2Size = 1500
	// sizeof(union haproxy_data_union): the most a v1 line may take, CR LF included.
	maxV1Size = 232
)

// ReadSize is the buffer Read needs: a whole v2 header has to fit in one read.
const ReadSize = maxV2Size + 16

type Header struct {
	Version int
	// Local is true for v2 LOCAL and v1 UNKNOWN: keep the socket addresses.
	Local     bool
	Src       netip.AddrPort
	Dst       netip.AddrPort
	Authority string
	SSL       bool
	// SSLCertValid is a client certificate haproxy verified; only then is SSLCN kept.
	SSLCertValid bool
	SSLCN        string
	// SSLCNSet is a CN sub-TLV kept, even an empty one.
	SSLCNSet bool
	// SSLVersion and SSLCipher are the SSL TLV's version and cipher sub-TLVs, which
	// Dovecot does not read; dovproxy only reports them.
	SSLVersion string
	SSLCipher  string
	// ALPN is the last ALPN TLV, cut at a NUL as client_alloc reads it; ALPNSet is set when the last ALPN TLV has data.
	ALPN    string
	ALPNSet bool
}

var ErrNotProxy = errors.New("no PROXY header")

// PeekError is a header master_service_haproxy_read refuses while it has only peeked
// at it: Dovecot then closes with the header unread, so the client gets a reset.
type PeekError struct{ error }

func (e PeekError) Unwrap() error { return e.error }

type shortHeaderError struct{}

func (shortHeaderError) Error() string { return "Failed to read full header" }

// Read follows master_service_haproxy_read, which decides on what one recv with
// MSG_PEEK returns: a v1 line must be complete in it, and a whole v2 header, which
// its next recv on the non-blocking socket takes. r must hold ReadSize bytes.
func Read(r *bufio.Reader) (*Header, error) {
	if _, err := r.Peek(1); err != nil {
		return nil, err
	}
	b, _ := r.Peek(min(r.Buffered(), maxV1Size))
	switch {
	case len(b) >= 8 && bytes.HasPrefix(b, []byte("PROXY")):
		h, err := readV1(r, b)
		if err != nil {
			return nil, PeekError{err}
		}
		return h, nil
	case r.Buffered() >= 16 && bytes.HasPrefix(b, v2sig):
		return readV2(r)
	}
	return nil, PeekError{ErrNotProxy}
}

func readV1(r *bufio.Reader, data []byte) (*Header, error) {
	// The line ends at the first CR, which must have an LF after it.
	end := bytes.IndexByte(data[:len(data)-1], '\r')
	if end < 0 || data[end+1] != '\n' {
		return nil, errors.New("PROXY v1 line too long or not CRLF terminated")
	}
	line := append([]byte(nil), data[:end+2]...)
	if _, err := r.Discard(end + 2); err != nil {
		return nil, err
	}
	// t_strsplit reads the line as a C string.
	text, _, _ := strings.Cut(string(line[:len(line)-2]), "\x00")
	f := strings.Split(text, " ")
	if f[0] != "PROXY" || len(f) < 2 {
		return nil, ErrNotProxy
	}
	h := &Header{Version: 1}
	switch f[1] {
	case "UNKNOWN":
		h.Local = true
		return h, nil
	case "TCP4", "TCP6":
	default:
		return nil, fmt.Errorf("PROXY v1: unknown protocol %q", f[1])
	}
	if len(f) != 6 {
		return nil, errors.New("PROXY v1: wrong field count")
	}
	src, err1 := parseAddr(f[2])
	dst, err2 := parseAddr(f[3])
	sp, err3 := parsePort(f[4])
	dp, err4 := parsePort(f[5])
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return nil, fmt.Errorf("PROXY v1: %w", err)
	}
	// net_addr2ip gives each address a family, which must be the protocol's.
	if f[1] == "TCP4" && (!src.Is4() || !dst.Is4()) || f[1] == "TCP6" && (!src.Is6() || !dst.Is6()) {
		return nil, errors.New("PROXY v1: address family does not match")
	}
	h.Src = netip.AddrPortFrom(src, sp)
	h.Dst = netip.AddrPortFrom(dst, dp)
	return h, nil
}

// parseAddr follows net_addr2ip, which takes an IPv6 address in brackets.
func parseAddr(a string) (netip.Addr, error) {
	ip, ok := doveconf.NetAddr2IP(a)
	if !ok {
		return netip.Addr{}, fmt.Errorf("bad address %q", a)
	}
	return ip, nil
}

// parsePort follows net_str2port: digits only, 1 to 65535, leading zeros allowed.
func parsePort(s string) (uint16, error) {
	if s == "" || strings.Trim(s, "0123456789") != "" {
		return 0, fmt.Errorf("bad port %q", s)
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n == 0 || n > 65535 {
		return 0, fmt.Errorf("bad port %q", s)
	}
	return uint16(n), nil
}

func readV2(r *bufio.Reader) (*Header, error) {
	hdr, _ := r.Peek(16)
	if !bytes.Equal(hdr[:12], v2sig) {
		return nil, PeekError{ErrNotProxy}
	}
	n := int(binary.BigEndian.Uint16(hdr[14:16]))
	if 16+n > maxV2Size {
		return nil, PeekError{errors.New("PROXY v2: too long header")}
	}
	// recv(MSG_WAITALL) on the non-blocking socket takes what has arrived.
	if r.Buffered() < 16+n {
		_, _ = r.Discard(r.Buffered())
		return nil, shortHeaderError{}
	}
	hdr = make([]byte, 16)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	// Dovecot checks the rest after it has read the whole header.
	if hdr[12]>>4 != 2 {
		return nil, fmt.Errorf("PROXY v2: version %d", hdr[12]>>4)
	}
	cmd := hdr[12] & 0x0f
	fam := hdr[13]
	h := &Header{Version: 2}
	switch cmd {
	case 0:
		h.Local = true
		return h, nil
	case 1:
	default:
		return nil, fmt.Errorf("PROXY v2: unknown command %d", cmd)
	}
	if fam&0x0f != 1 {
		return nil, fmt.Errorf("PROXY v2: not using TCP (type=%02x)", fam&0x0f)
	}
	var tlvs []byte
	switch fam {
	case 0x01, 0x31:
		// Dovecot ignores an unspecified or unix address family, keeps the socket
		// addresses and reads TLVs from the start of the address block.
		h.Local = true
		tlvs = body
	case 0x11:
		if n < 12 {
			return nil, errors.New("PROXY v2: short TCP4 address block")
		}
		src, _ := netip.AddrFromSlice(body[0:4])
		dst, _ := netip.AddrFromSlice(body[4:8])
		h.Src = netip.AddrPortFrom(src, binary.BigEndian.Uint16(body[8:10]))
		h.Dst = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(body[10:12]))
		tlvs = body[12:]
	case 0x21:
		if n < 36 {
			return nil, errors.New("PROXY v2: short TCP6 address block")
		}
		src, _ := netip.AddrFromSlice(body[0:16])
		dst, _ := netip.AddrFromSlice(body[16:32])
		h.Src = netip.AddrPortFrom(src, binary.BigEndian.Uint16(body[32:34]))
		h.Dst = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(body[34:36]))
		tlvs = body[36:]
	default:
		return nil, fmt.Errorf("PROXY v2: unknown address family %02x", fam>>4)
	}
	if err := h.parseTLVs(tlvs, false); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *Header) parseTLVs(b []byte, inSSL bool) error {
	for len(b) > 0 {
		if len(b) < 3 {
			return errors.New("PROXY v2: truncated TLV")
		}
		typ := b[0]
		l := int(binary.BigEndian.Uint16(b[1:3]))
		if len(b) < 3+l {
			return errors.New("PROXY v2: TLV longer than header")
		}
		v := b[3 : 3+l]
		b = b[3+l:]
		switch {
		case !inSSL && typ == tlvALPN:
			h.ALPNSet = l > 0
			h.ALPN = string(v)
			if i := strings.IndexByte(h.ALPN, 0); i >= 0 {
				h.ALPN = h.ALPN[:i]
			}
		case !inSSL && typ == tlvAuthority:
			h.Authority = string(v)
			if i := strings.IndexByte(h.Authority, 0); i >= 0 {
				h.Authority = h.Authority[:i]
			}
			if !ValidDNSName(h.Authority) {
				return errors.New("PROXY v2: invalid characters in the authority TLV")
			}
		case !inSSL && typ == tlvSSL:
			if l < 5 {
				return errors.New("PROXY v2: short SSL TLV")
			}
			h.SSL = v[0]&clientSSL != 0
			cert := v[0]&(clientCert|clientSess) != 0
			h.SSLCertValid = cert && binary.BigEndian.Uint32(v[1:5]) == 0
			if err := h.parseTLVs(v[5:], true); err != nil {
				return err
			}
		case inSSL && typ == tlvSSLVer:
			h.SSLVersion = string(v)
		case inSSL && typ == tlvSSLCipher:
			h.SSLCipher = string(v)
		case inSSL && typ == tlvSSLCN && h.SSLCertValid:
			// Dovecot copies the CN with p_strndup, which stops at a NUL.
			h.SSLCN, h.SSLCNSet = string(v), true
			if i := strings.IndexByte(h.SSLCN, 0); i >= 0 {
				h.SSLCN = h.SSLCN[:i]
			}
		}
	}
	return nil
}

// ValidDNSName follows connection_is_valid_dns_name in Dovecot 2.4.5 lib/connection.c.
func ValidDNSName(n string) bool {
	if n == "" || strings.Contains(n, "..") || len(n) >= 256 {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && c != '.' && c != '-' && c != '_' && c != ':' {
			return false
		}
	}
	return true
}
