package frontend

import (
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
	"dovproxy/internal/tlsconf"
)

type chExt struct {
	typ  uint16
	data []byte
}

// chHello is a ClientHello: split > 0 puts the first split bytes of the handshake
// message in one record and the rest in another; after follows the records.
type chHello struct {
	vers     uint16
	sid      []byte
	suites   []uint16
	exts     []chExt
	trailing []byte
	split    int
	after    []byte
}

func chU16(v int) []byte {
	if v < 0 || v > math.MaxUint16 {
		panic(fmt.Sprintf("%d does not fit in 16 bits", v))
	}
	return binary.BigEndian.AppendUint16(nil, uint16(v))
}

func testU8(v int) byte {
	if v < 0 || v > math.MaxUint8 {
		panic(fmt.Sprintf("%d does not fit in a byte", v))
	}
	return byte(v)
}

func (h chHello) bytes() []byte {
	body := chU16(int(h.vers))
	body = append(body, make([]byte, 32)...)
	body = append(body, testU8(len(h.sid)))
	body = append(body, h.sid...)
	body = append(body, chU16(2*len(h.suites))...)
	for _, s := range h.suites {
		body = append(body, chU16(int(s))...)
	}
	body = append(body, 1, 0)
	var exts []byte
	for _, e := range h.exts {
		exts = append(exts, chU16(int(e.typ))...)
		exts = append(exts, chU16(len(e.data))...)
		exts = append(exts, e.data...)
	}
	body = append(body, chU16(len(exts))...)
	body = append(body, exts...)
	body = append(body, h.trailing...)
	hs := append([]byte{1, 0}, chU16(len(body))...)
	hs = append(hs, body...)
	parts := [][]byte{hs}
	if h.split > 0 {
		parts = [][]byte{hs[:h.split], hs[h.split:]}
	}
	var out []byte
	for _, p := range parts {
		out = append(out, 0x16, 3, 1)
		out = append(out, chU16(len(p))...)
		out = append(out, p...)
	}
	return append(out, h.after...)
}

func chList16(items ...uint16) []byte {
	b := make([]byte, 0, 2*len(items))
	for _, i := range items {
		b = append(b, chU16(int(i))...)
	}
	return append(chU16(len(b)), b...)
}

func chVersions(vs ...uint16) chExt {
	b := make([]byte, 0, 2*len(vs))
	for _, v := range vs {
		b = append(b, chU16(int(v))...)
	}
	return chExt{43, append([]byte{testU8(len(b))}, b...)}
}

// chNames is a server_name extension; each entry is a name type and a name.
func chNames(entries ...any) chExt {
	var l []byte
	for i := 0; i+1 < len(entries); i += 2 {
		n := entries[i+1].(string)
		l = append(l, entries[i].(byte))
		l = append(l, chU16(len(n))...)
		l = append(l, n...)
	}
	return chExt{0, append(chU16(len(l)), l...)}
}

func chKeyShare(group uint16, key []byte) chExt {
	e := append(chU16(int(group)), chU16(len(key))...)
	e = append(e, key...)
	return chExt{51, append(chU16(len(e)), e...)}
}

func chX25519(t *testing.T) []byte {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

var chSuites13 = []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}

func chSigalgs() chExt {
	return chExt{13, chList16(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807)}
}

// chTLS13 is a TLS 1.3 ClientHello with an X25519 key share after extra.
func chTLS13(t *testing.T, extra ...chExt) chHello {
	exts := make([]chExt, 0, 5+len(extra)+1)
	exts = append(exts, chExt{10, chList16(0x001d, 0x0017, 0x0018)}, chExt{11, []byte{1, 0}}, chSigalgs(), chVersions(0x0304, 0x0303), chExt{45, []byte{1, 1}})
	exts = append(exts, extra...)
	exts = append(exts, chKeyShare(0x001d, chX25519(t)))
	return chHello{vers: 0x0303, sid: make([]byte, 32), suites: chSuites13, exts: exts}
}

// chTLS12 is a ClientHello without supported_versions.
func chTLS12(vers uint16, extra ...chExt) chHello {
	exts := make([]chExt, 0, 3+len(extra))
	exts = append(exts, chExt{10, chList16(0x001d, 0x0017, 0x0018)}, chExt{11, []byte{1, 0}}, chSigalgs())
	return chHello{vers: vers, suites: chSuites13[3:], exts: append(exts, extra...)}
}

// chSSLv2 is an SSLv2-format ClientHello offering ECDHE-RSA-AES128-SHA,
// ECDHE-ECDSA-AES128-SHA and AES128-SHA.
func chSSLv2(vers uint16) []byte {
	specs := []byte{0, 0xc0, 0x13, 0, 0xc0, 0x09, 0, 0, 0x2f}
	body := binary.BigEndian.AppendUint16([]byte{1}, vers)
	body = append(body, chU16(len(specs))...)
	body = append(body, 0, 0, 0, 16)
	body = append(body, specs...)
	body = append(body, make([]byte, 16)...)
	hdr := chU16(len(body))
	hdr[0] |= 0x80
	return append(hdr, body...)
}

var chHRRRandom, _ = hex.DecodeString("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

// chSummary reads what comes back: an alert's 7 bytes, or a ServerHello with its
// extension types and, for TLS 1.2, the leaf's common name.
func chSummary(nc net.Conn) string {
	buf := make([]byte, 16384)
	n, _ := io.ReadAtLeast(nc, buf, 5)
	if n >= 5 && buf[0] == 0x16 {
		want := 5 + (int(buf[3])<<8 | int(buf[4]))
		for n < want+5 {
			m, err := nc.Read(buf[n:])
			n += m
			if err != nil {
				break
			}
			if n >= want+5 {
				want2 := want + 5 + (int(buf[want+3])<<8 | int(buf[want+4]))
				for n < want2 {
					m, err := nc.Read(buf[n:])
					n += m
					if err != nil {
						break
					}
				}
				break
			}
		}
	} else if n > 0 && n < 7 {
		m, _ := io.ReadAtLeast(nc, buf[n:], 7-n)
		n += m
	}
	b := buf[:n]
	switch {
	case len(b) == 0:
		return "closed"
	case b[0] == 0x15:
		return "alert " + hex.EncodeToString(b[:min(7, len(b))])
	case len(b) < 43 || b[0] != 0x16 || b[5] != 2:
		return "other " + hex.EncodeToString(b[:min(16, len(b))])
	case string(b[11:43]) == string(chHRRRandom):
		return "HelloRetryRequest"
	}
	rl := int(b[3])<<8 | int(b[4])
	p := 43
	p += 1 + int(b[p])
	p += 3
	var types []string
	if p+2 <= min(5+rl, len(b)) {
		el := int(b[p])<<8 | int(b[p+1])
		p += 2
		for q := p; q+4 <= p+el && q+4 <= len(b); {
			types = append(types, fmt.Sprint(int(b[q])<<8|int(b[q+1])))
			q += 4 + (int(b[q+2])<<8 | int(b[q+3]))
		}
	}
	out := "ServerHello exts " + strings.Join(types, ",")
	if c := b[5+rl:]; len(c) > 15 && c[0] == 0x16 && c[5] == 11 {
		c = c[12:]
		if l := int(c[0])<<16 | int(c[1])<<8 | int(c[2]); len(c) >= 3+l {
			if x, err := x509.ParseCertificate(c[3 : 3+l]); err == nil {
				out += " cert " + x.Subject.CommonName
			}
		}
	}
	return out
}

func chAnswer(t *testing.T, hello []byte, opts ...func(*Deps, *Config)) string {
	t.Helper()
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, append([]func(*Deps, *Config){withTLS(t)}, opts...)...)
	nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nc.Close() }()
	if err := nc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := nc.Write(hello); err != nil {
		t.Fatal(err)
	}
	return chSummary(nc)
}

// Dovecot's default ssl_cipher_list.
const chDefaultCiphers = "ALL:!kRSA:!SRP:!kDHd:!DSS:!aNULL:!eNULL:!EXPORT:!DES:!3DES:!MD5:!PSK:!RC4:!ADH:!LOW@STRENGTH"

// withSSL sets min and ciphers on every settings and applies set, then builds the
// contexts again.
func withSSL(t *testing.T, min, ciphers string, set func(*doveconf.Settings)) func(*Deps, *Config) {
	return func(_ *Deps, cfg *Config) {
		c := tlsconf.NewCache()
		for _, st := range cfg.Snap.AllSettings() {
			st.MinProtocol, st.CipherList = min, ciphers
			if set != nil {
				set(st)
			}
			b, err := c.Build(st)
			if err != nil {
				t.Fatal(err)
			}
			cfg.TLS[st] = b
		}
	}
}

type chCase struct {
	what  string
	hello []byte
	want  string
}

func checkAnswers(t *testing.T, cases []chCase, opts ...func(*Deps, *Config)) {
	t.Helper()
	for _, c := range cases {
		if got := chAnswer(t, c.hello, opts...); got != c.want {
			t.Errorf("%s: %s, want %s", c.what, got, c.want)
		}
	}
}

// OpenSSL decides on the ClientHello, and its alert goes out as it wrote it. Each want
// is what the image's Dovecot sent for the same bytes and settings.
func TestClientHelloAsOpenSSLChecksIt(t *testing.T) {
	two := chNames(byte(0), "a.test", byte(0), "b.test")
	sid33 := func(h chHello) []byte { h.sid = make([]byte, 33); return h.bytes() }
	trailing := func(h chHello) []byte { h.trailing = []byte{0}; return h.bytes() }
	wrongGroups := chTLS13(t)
	wrongGroups.exts[0] = chExt{10, chList16(0x0017, 0x0018)}
	emptyModes := chTLS13(t)
	emptyModes.exts[4] = chExt{45, []byte{0}}
	zeroShare := chTLS13(t)
	zeroShare.exts[len(zeroShare.exts)-1] = chKeyShare(0x001d, make([]byte, 32))
	emptyShares := chTLS13(t)
	emptyShares.exts[len(emptyShares.exts)-1] = chExt{51, []byte{0, 0}}
	split := chTLS12(0x0303)
	split.split = 20
	cut := split.bytes()[:25]
	both := []chCase{
		{"session ID of 33 bytes, TLS 1.3", sid33(chTLS13(t)), "alert 15030300020232"},
		{"session ID of 33 bytes, TLS 1.2", sid33(chTLS12(0x0303)), "alert 15030300020232"},
		{"max_fragment_length 9, TLS 1.3", chTLS13(t, chExt{1, []byte{9}}).bytes(), "alert 1503030002022f"},
		{"max_fragment_length 9, TLS 1.2", chTLS12(0x0303, chExt{1, []byte{9}}).bytes(), "alert 1503030002022f"},
		{"empty psk_key_exchange_modes, TLS 1.3", emptyModes.bytes(), "alert 15030300020232"},
		{"empty psk_key_exchange_modes, TLS 1.2", chTLS12(0x0303, chExt{45, []byte{0}}).bytes(), "ServerHello exts 11 cert lab.test"},
		{"post_handshake_auth with a byte, TLS 1.3", chTLS13(t, chExt{49, []byte{0}}).bytes(), "alert 15030300020232"},
		{"post_handshake_auth with a byte, TLS 1.2", chTLS12(0x0303, chExt{49, []byte{0}}).bytes(), "ServerHello exts 11 cert lab.test"},
		{"certificate_authorities of one zero byte, TLS 1.3", chTLS13(t, chExt{47, []byte{0}}).bytes(), "alert 15030300020232"},
		{"certificate_authorities of one zero byte, TLS 1.2", chTLS12(0x0303, chExt{47, []byte{0}}).bytes(), "ServerHello exts 11 cert lab.test"},
		{"X25519 key share outside supported_groups", wrongGroups.bytes(), "alert 1503030002022f"},
		{"legacy_version 0x0301, supported_versions 1.3 1.2, two names", chHello{vers: 0x0301, suites: chSuites13, exts: append(chTLS13(t).exts, two)}.bytes(), "alert 15030300020232"},
		{"legacy_version 0x0302, supported_versions 1.3 1.2, two names", chHello{vers: 0x0302, suites: chSuites13, exts: append(chTLS13(t).exts, two)}.bytes(), "alert 15030300020232"},
		{"TLS 1.0 with a byte after the extensions", trailing(chTLS12(0x0301)), "alert 15030300020232"},
		{"TLS 1.1 with a byte after the extensions", trailing(chTLS12(0x0302)), "alert 15030300020232"},
		{"a split ClientHello, then application data", append(append([]byte(nil), cut...), 0x17, 3, 3, 0, 1, 0), "alert 1503030002020a"},
		{"a split ClientHello, then an alert", append(append([]byte(nil), cut...), 0x15, 3, 3, 0, 2, 1, 0), "alert 1503030002020a"},
		{"[type 1, host_name], TLS 1.3", chTLS13(t, chNames(byte(1), "x", byte(0), "a.test")).bytes(), "alert 15030300020232"},
		{"[host_name, type 1], TLS 1.3", chTLS13(t, chNames(byte(0), "a.test", byte(1), "x")).bytes(), "alert 15030300020232"},
		{"[type 1], TLS 1.3", chTLS13(t, chNames(byte(1), "x")).bytes(), "alert 15030300020232"},
		{"[type 1, host_name], TLS 1.2", chTLS12(0x0303, chNames(byte(1), "x", byte(0), "a.test")).bytes(), "alert 15030300020232"},
		{"repeated supported_groups, TLS 1.2", chTLS12(0x0303, chExt{10, chList16(0x001d)}).bytes(), "alert 1503030002022f"},
		{"repeated supported_groups, TLS 1.1", chTLS12(0x0302, chExt{10, chList16(0x001d)}).bytes(), "alert 1503030002022f"},
		{"all-zero X25519 key share", zeroShare.bytes(), "alert 1503030002022f"},
		{"use_srtp", chTLS12(0x0303, chExt{14, []byte{0, 2, 0, 1, 0}}).bytes(), "alert 1503030002022f"},
		{"ALPN h2 alone, TLS 1.3", chTLS13(t, chExt{16, []byte{0, 3, 2, 'h', '2'}}).bytes(), "alert 15030300020278"},
		{"ALPN h2 alone, TLS 1.2", chTLS12(0x0303, chExt{16, []byte{0, 3, 2, 'h', '2'}}).bytes(), "alert 15030300020278"},
		{"an empty key_share list", emptyShares.bytes(), "HelloRetryRequest"},
		{"control, TLS 1.3", chTLS13(t).bytes(), "ServerHello exts 43,51"},
		{"control, TLS 1.2", chTLS12(0x0303).bytes(), "ServerHello exts 11 cert lab.test"},
	}
	checkAnswers(t, append(both,
		chCase{"legacy_version 0x0303, supported_versions 1.1, two names", chTLS12(0x0303, chVersions(0x0302), two).bytes(), "alert 15030300020246"},
		chCase{"two names, TLS 1.1", chTLS12(0x0302, two).bytes(), "alert 15030200020246"},
		chCase{"two names, TLS 1.0", chTLS12(0x0301, two).bytes(), "alert 15030100020246"},
		chCase{"SSLv2-format ClientHello 0x0303", chSSLv2(0x0303), "alert 15030300020228"},
		chCase{"SSLv2-format ClientHello 0x0301", chSSLv2(0x0301), "alert 15030100020246"},
	), withSSL(t, "TLSv1.2", chDefaultCiphers, nil))
	checkAnswers(t, append(both,
		chCase{"legacy_version 0x0303, supported_versions 1.1, two names", chTLS12(0x0303, chVersions(0x0302), two).bytes(), "alert 15030200020232"},
		chCase{"two names, TLS 1.1", chTLS12(0x0302, two).bytes(), "alert 15030200020232"},
		chCase{"two names, TLS 1.0", chTLS12(0x0301, two).bytes(), "alert 15030100020232"},
	), withSSL(t, "TLSv1", "DEFAULT@SECLEVEL=0", nil))
}

// OpenSSL sends nothing for a first record that is not TLS. Dovecot's
// SSL ostream runs SSL_accept again when it flushes, and that call fails with
// internal_error for a record too long for OpenSSL's read buffer.
func TestNotTLSAsTheImageAnswers(t *testing.T) {
	checkAnswers(t, []chCase{
		{"a command", []byte("a NOOP\r\n"), "alert 15030300020250"},
		{"an HTTP request", []byte("GET / HTTP/1.0\r\n\r\n"), "closed"},
	})
}

func writeRSASelfSigned(t *testing.T, dir, name string) (string, string) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		IPAddresses: []net.IP{net.ParseIP(testNoSNI)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	testTrust(t, der)
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	certFile, keyFile := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// A client with legacy_version 0x0304 and no supported_versions negotiates TLS
// 1.2, so no_ticket keeps session_ticket out of the ServerHello, and the certificate
// follows the client's suites, as the image does.
func TestLegacyTLS13WithoutSupportedVersions(t *testing.T) {
	ticket := chTLS12(0x0304, chExt{35, nil})
	checkAnswers(t, []chCase{{"no_ticket", ticket.bytes(), "ServerHello exts 11 cert lab.test"}},
		withSSL(t, "TLSv1.2", chDefaultCiphers, func(st *doveconf.Settings) { st.SSLOptions = "no_ticket" }))
	// Go writes its extensions in its own order.
	checkAnswers(t, []chCase{{"control, tickets", ticket.bytes(), "ServerHello exts 35,11 cert lab.test"}},
		withSSL(t, "TLSv1.2", chDefaultCiphers, nil))
	dir := t.TempDir()
	rsaCert, rsaKey := writeRSASelfSigned(t, dir, "lab-rsa")
	ecCert, ecKey := writeSelfSigned(t, dir, "lab-ec")
	alt := withSSL(t, "TLSv1.2", chDefaultCiphers, func(st *doveconf.Settings) {
		st.CertFile, st.KeyFile, st.AltCertFile, st.AltKeyFile = rsaCert, rsaKey, ecCert, ecKey
	})
	rsaFirst := func(vers uint16) []byte {
		h := chTLS12(vers)
		h.suites = []uint16{0xc02f, 0xc02b}
		return h.bytes()
	}
	checkAnswers(t, []chCase{
		{"RSA suite first, ECDSA signature first", rsaFirst(0x0304), "ServerHello exts 11 cert lab-rsa"},
		{"control, legacy_version 0x0303", rsaFirst(0x0303), "ServerHello exts 11 cert lab-rsa"},
	}, alt)
}

// Client_sni_callback switches to the context of an SNI name whose settings
// have ssl = no, and the session goes on as any other TLS session.
func TestSNINameWithSSLNo(t *testing.T) {
	const name = "alt.lab.test"
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), func(_ *Deps, cfg *Config) {
		st := namedSettings(cfg, name)
		st.SSL, st.LoginGreeting = "no", "name block"
		b, err := tlsconf.NewCache().Build(st)
		if err != nil {
			t.Fatal(err)
		}
		cfg.TLS[st] = b
	})
	cl, tc := tlsClient(t, h, &tls.Config{ServerName: name, RootCAs: testRoots()})
	if err := tc.HandshakeContext(t.Context()); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if g := cl.line(); !strings.HasSuffix(g, "] name block") || strings.Contains(g, "STARTTLS") {
		t.Errorf("greeting %q", g)
	}
	cl.send("b STARTTLS\r\n")
	if l := cl.line(); l != "b BAD TLS is already active." {
		t.Errorf("STARTTLS %q", l)
	}
	cl.send("c LOGIN alice@example.com lab-alice-pass\r\n")
	if l := cl.line(); !strings.HasPrefix(l, "c OK ") {
		t.Errorf("LOGIN %q", l)
	}
}

// Before SNI, client_init_ssl still refuses ssl = no.
func TestSSLNoBeforeSNI(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.SSL = "no"
		}
	})
	nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nc.Close() }()
	if err := nc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := nc.Write(chTLS12(0x0303).bytes()); err != nil {
		t.Fatal(err)
	}
	if got := chSummary(nc); got != "closed" {
		t.Errorf("ssl = no: %s", got)
	}
}

// After the backend's tagged OK Begin compression, a
// drained session gets its BYE as one stored deflate block, which the client's inflater
// reads, when zlib stopped at a block boundary with no bits left over and the inflated
// stream is at a line end. A tag of any length counts, and an earlier OK with the same
// tag does not. Otherwise the session waits byeFollow and writes nothing into the
// stream.
func TestByeInCompressedSession(t *testing.T) {
	h := newHarness(t, "imap", labUsers)
	compressed := func(cmds, tag string) (*Session, *client, *flate.Writer, *bufio.Reader) {
		c := h.dial()
		c.line()
		c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
		c.line()
		s := <-h.sessions
		waitSpliced(t, s)
		c.send(cmds)
		for {
			l := c.line()
			if strings.HasPrefix(l, tag+" OK Begin compression") {
				break
			}
			if !strings.HasPrefix(l, tag+" OK Check") {
				t.Fatalf("COMPRESS: %q", l)
			}
		}
		zw, _ := flate.NewWriter(c.c, flate.DefaultCompression)
		return s, c, zw, bufio.NewReader(flate.NewReader(c.r))
	}
	long := strings.Repeat("t", 56)
	for _, tc := range []struct{ what, cmds, tag string }{
		{"short tag", "b COMPRESS DEFLATE\r\n", "b"},
		{"tag of 56 characters", long + " COMPRESS DEFLATE\r\n", long},
		{"another command with the same tag first", "a CHECK\r\na COMPRESS DEFLATE\r\n", "a"},
	} {
		s, c, zw, zr := compressed(tc.cmds, tc.tag)
		if _, err := io.WriteString(zw, "c NOOP\r\n"); err != nil {
			t.Fatal(err)
		}
		if err := zw.Flush(); err != nil {
			t.Fatal(err)
		}
		if l, err := zr.ReadString('\n'); l != "ECHO c NOOP\r\n" {
			t.Fatalf("%s: NOOP: %q %v", tc.what, l, err)
		}
		start := time.Now()
		s.Bye()
		if err := c.c.SetReadDeadline(time.Now().Add(byeFollow + 2*time.Second)); err != nil {
			t.Fatal(err)
		}
		if l, err := zr.ReadString('\n'); l != "* BYE Server shutting down.\r\n" {
			t.Errorf("%s: drain: %q %v", tc.what, l, err)
		}
		if d := time.Since(start); d > byeFollow/2 {
			t.Errorf("%s: BYE after %v", tc.what, d)
		}
	}

	// The backend's reply ends inside a literal, or after a whole line in a block
	// with no sync flush after it, which the client's inflater cannot finish.
	for _, tc := range []struct{ what, cmd, want string }{
		{"inside a literal", "c PARTIAL\r\n", "* 1 FETCH (BODY[] {10}\r\n01234"},
		{"a whole line, no sync flush after it", "c NOSYNC\r\n", ""},
	} {
		s, c, zw, zr := compressed("b COMPRESS DEFLATE\r\n", "b")
		if _, err := io.WriteString(zw, tc.cmd); err != nil {
			t.Fatal(err)
		}
		if err := zw.Flush(); err != nil {
			t.Fatal(err)
		}
		var rd io.Reader = zr
		if tc.want != "" {
			buf := make([]byte, len(tc.want))
			if _, err := io.ReadFull(zr, buf); err != nil || string(buf) != tc.want {
				t.Fatalf("%s: %q %v", tc.what, buf, err)
			}
		} else {
			waitUntil(t, func() bool { return slices.Contains(h.backend.all(), "c NOSYNC") })
			if err := c.c.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if n, _ := io.Copy(io.Discard, c.r); n == 0 {
				t.Fatalf("%s: no reply", tc.what)
			}
			rd = c.r
		}
		start := time.Now()
		s.Bye()
		if err := c.c.SetReadDeadline(time.Now().Add(byeFollow + 2*time.Second)); err != nil {
			t.Fatal(err)
		}
		rest, err := io.ReadAll(rd)
		if len(rest) != 0 || err != nil && !errors.Is(err, io.ErrUnexpectedEOF) || tc.want != "" && err == nil {
			t.Errorf("%s: %q %v", tc.what, rest, err)
		}
		if d := time.Since(start); d < byeFollow-200*time.Millisecond {
			t.Errorf("%s: closed after %v, before following the response for %v", tc.what, d, byeFollow)
		}
	}
}

// The backend's stream turns compressed after a tagged OK Begin compression
// alone, read a byte at a time: not an untagged line, a continuation, another tagged OK,
// another text or a line inside a literal.
func TestTrackerCompressFromTheBackendLine(t *testing.T) {
	var comp bytes.Buffer
	zw, _ := flate.NewWriter(&comp, flate.BestSpeed)
	if _, err := io.WriteString(zw, "* 1 EXISTS\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := zw.Flush(); err != nil {
		t.Fatal(err)
	}
	plain := "a OK NOOP completed (0.001 + 0.000 secs).\r\n+ OK\r\n* OK Begin compression.\r\n" +
		"x OK Begin compressions\r\n* 1 FETCH (BODY[] {25}\r\na OK Begin compression.\r\n)\r\n"
	tag := strings.Repeat("q", 100)
	for _, split := range []int{0, 1} {
		tr := newTracker(true)
		tr.imap = true
		feed := func(b []byte) {
			if split == 0 {
				tr.feed(b)
				return
			}
			for i := range b {
				tr.feed(b[i : i+1])
			}
		}
		feed([]byte(plain))
		if tr.deflating() || !tr.safe() {
			t.Fatalf("split %d: deflating %v, safe %v after the plain lines", split, tr.deflating(), tr.safe())
		}
		feed([]byte(tag + " OK Begin compression (0.001 + 0.000 secs).\r\n"))
		if !tr.deflating() || !tr.safe() {
			t.Fatalf("split %d: deflating %v, safe %v after the OK", split, tr.deflating(), tr.safe())
		}
		feed(comp.Bytes())
		if !tr.safe() {
			t.Errorf("split %d: not safe after a sync flush", split)
		}
		bye := tr.bye("* BYE x\r\n")
		zr := flate.NewReader(io.MultiReader(bytes.NewReader(comp.Bytes()), bytes.NewReader(bye)))
		got := make([]byte, len("* 1 EXISTS\r\n* BYE x\r\n"))
		if _, err := io.ReadFull(zr, got); err != nil || string(got) != "* 1 EXISTS\r\n* BYE x\r\n" {
			t.Errorf("split %d: client reads %q %v", split, got, err)
		}
		tr.close()
	}
}
