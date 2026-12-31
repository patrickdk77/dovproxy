package tlsconf

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
	"dovproxy/internal/ossl"
)

// recordingConn keeps what the TLS server read.
type recordingConn struct {
	net.Conn
	mu  sync.Mutex
	got []byte
}

func (c *recordingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	c.got = append(c.got, b[:n]...)
	c.mu.Unlock()
	return n, err
}

func (c *recordingConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.got...)
}

// probeLeaf gives hello to OpenSSL on b, answers the client hello callback with b, and
// returns the certificate OpenSSL chose.
func probeLeaf(b *Built, hello []byte) ([]byte, error) {
	p, err := b.Probe("imap")
	if err != nil {
		return nil, err
	}
	defer p.Free()
	r, err := p.Feed(hello)
	if r == ossl.ProbeName {
		b.Use(p)
		r, err = p.Feed(nil)
	}
	if err != nil {
		return nil, fmt.Errorf("OpenSSL: %v %w %s", r, err, p.Reason())
	}
	if r != ossl.ProbeAccept {
		return nil, fmt.Errorf("OpenSSL: %v <nil> %s", r, p.Reason())
	}
	return p.Leaf(), nil
}

// chosenCN is the common name of the certificate b serves for hello.
func chosenCN(b *Built, hello []byte) (string, error) {
	leaf, err := probeLeaf(b, hello)
	if err != nil {
		return "", err
	}
	c, err := b.Certificate(leaf)
	if err != nil {
		return "", err
	}
	return c.Leaf.Subject.CommonName, nil
}

// probedServer is a TLS server on conn with b's config that serves the certificate
// OpenSSL chose for the ClientHello, as the frontend's handshake does.
func probedServer(b *Built, conn net.Conn) *tls.Conn {
	rec := &recordingConn{Conn: conn}
	return tls.Server(rec, &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		leaf, err := probeLeaf(b, rec.bytes())
		if err != nil {
			return nil, err
		}
		cfg := serverConfig(b)
		cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return b.Certificate(leaf) }
		return cfg, nil
	}})
}

// rawHello is a ClientHello with these suites and signature schemes, for TLS 1.3 with
// an X25519 share or for TLS 1.2 with ECDHE groups.
func rawHello(tls13 bool, suites []uint16, schemes ...tls.SignatureScheme) []byte {
	u16 := func(v int) []byte {
		if v < 0 || v > math.MaxUint16 {
			panic(fmt.Sprintf("%d does not fit in 16 bits", v))
		}
		return binary.BigEndian.AppendUint16(nil, uint16(v))
	}
	ext := func(typ int, data []byte) []byte { return append(append(u16(typ), u16(len(data))...), data...) }
	sa := make([]byte, 0, 2*len(schemes))
	cs := make([]byte, 0, 2*len(suites))
	for _, s := range schemes {
		sa = append(sa, u16(int(s))...)
	}
	for _, s := range suites {
		cs = append(cs, u16(int(s))...)
	}
	exts := ext(10, []byte{0, 4, 0, 0x1d, 0, 0x17})
	exts = append(exts, ext(11, []byte{1, 0})...)
	exts = append(exts, ext(13, append(u16(len(sa)), sa...))...)
	if tls13 {
		k, _ := ecdh.X25519().GenerateKey(rand.Reader)
		share := append(append(u16(0x1d), u16(32)...), k.PublicKey().Bytes()...)
		exts = append(exts, ext(43, []byte{2, 3, 4})...)
		exts = append(exts, ext(51, append(u16(len(share)), share...))...)
	}
	body := append([]byte{3, 3}, make([]byte, 33)...)
	body = append(append(body, u16(len(cs))...), cs...)
	body = append(body, 1, 0)
	body = append(append(body, u16(len(exts))...), exts...)
	hs := append(append([]byte{1, 0}, u16(len(body))...), body...)
	return append(append([]byte{0x16, 3, 1}, u16(len(hs))...), hs...)
}

// With ssl_server_alt_cert_file the handshake serves the certificate OpenSSL
// chose for the ClientHello: in TLS 1.3 by the shared signature schemes, in TLS 1.2 by
// the suite, in the client's order or, with ssl_server_prefer_ciphers = server, in
// OpenSSL's.
func TestCertificateIsOpenSSLChoice(t *testing.T) {
	p := newPKI(t)
	r, rk := rsaPair(t, p, "rsa")
	edPub, edKey, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "ed"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, edPub, edKey)
	kd, _ := x509.MarshalPKCS8PrivateKey(edKey)
	ed, edk := p.write(t, "ed.crt", &pem.Block{Type: "CERTIFICATE", Bytes: der}), p.write(t, "ed.key", &pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	const ecdsa12, rsa12 = tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	pss, p256, ed25 := tls.PSSWithSHA256, tls.ECDSAWithP256AndSHA256, tls.Ed25519
	for _, c := range []struct {
		what      string
		main, alt [2]string
		server    bool
		tls13     bool
		suites    []uint16
		schemes   []tls.SignatureScheme
		want      string
	}{
		{"TLS 1.3, client order", [2]string{r, rk}, [2]string{}, false, true, []uint16{0x1301}, []tls.SignatureScheme{pss, p256}, "rsa"},
		{"TLS 1.3, server order", [2]string{r, rk}, [2]string{}, true, true, []uint16{0x1301}, []tls.SignatureScheme{pss, p256}, "lab.test"},
		{"TLS 1.2, client lists ECDHE-RSA first", [2]string{r, rk}, [2]string{}, false, false, []uint16{rsa12, ecdsa12}, []tls.SignatureScheme{p256, pss}, "rsa"},
		{"TLS 1.2, client lists ECDHE-ECDSA first", [2]string{r, rk}, [2]string{}, false, false, []uint16{ecdsa12, rsa12}, []tls.SignatureScheme{p256, pss}, "lab.test"},
		{"TLS 1.2, server order with ECDHE-ECDSA first", [2]string{r, rk}, [2]string{}, true, false, []uint16{rsa12, ecdsa12}, []tls.SignatureScheme{p256, pss}, "lab.test"},
		{"TLS 1.2, Ed25519 main, client lists ECDHE-RSA first", [2]string{ed, edk}, [2]string{r, rk}, false, false, []uint16{rsa12, ecdsa12}, []tls.SignatureScheme{ed25, pss}, "rsa"},
	} {
		b := buildWith(t, p, func(st *doveconf.Settings) {
			st.RequestClientCert, st.CAFile = "no", ""
			st.CipherList = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"
			if c.server {
				st.PreferCiphers = "server"
			}
			alt := c.alt
			if alt[0] == "" {
				alt = [2]string{st.CertFile, st.KeyFile}
			}
			st.CertFile, st.KeyFile, st.AltCertFile, st.AltKeyFile = c.main[0], c.main[1], alt[0], alt[1]
		})
		if b.Err != nil {
			t.Fatal(b.Err)
		}
		if cn, err := chosenCN(b, rawHello(c.tls13, c.suites, c.schemes...)); err != nil || cn != c.want {
			t.Errorf("%s: %q %v, want %s", c.what, cn, err, c.want)
		}
	}
}

// With an RSA-4096 main certificate and a P-384 alternative one, a TLS 1.3 client that
// lists ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256 and
// ecdsa_secp384r1_sha384, in that order, gets the P-384 certificate with
// ssl_server_prefer_ciphers = server and the RSA one in the client's order. A client
// that offers only RSA schemes gets RSA either way.
func TestRSA4096AndP384InTLS13(t *testing.T) {
	p := newPKI(t)
	self := func(name string, pub, key any) *x509.Certificate {
		p.serial++
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: name}, DNSNames: []string{"lab.test"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	rk, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rc, ec := self("rsa4096", &rk.PublicKey, rk), self("p384", &ek.PublicKey, ek)
	ekd, _ := x509.MarshalECPrivateKey(ek)
	rsaCert, rsaKey := p.write(t, "rsa4096.crt", &pem.Block{Type: "CERTIFICATE", Bytes: rc.Raw}),
		p.write(t, "rsa4096.key", &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)})
	ecCert, ecKey := p.write(t, "p384.crt", &pem.Block{Type: "CERTIFICATE", Bytes: ec.Raw}), p.write(t, "p384.key", &pem.Block{Type: "EC PRIVATE KEY", Bytes: ekd})
	mixed := []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.PKCS1WithSHA256, tls.ECDSAWithP384AndSHA384}
	rsaOnly := []tls.SignatureScheme{tls.PSSWithSHA256, tls.PKCS1WithSHA256}
	for _, c := range []struct {
		what    string
		server  bool
		schemes []tls.SignatureScheme
		want    string
	}{
		{"server order", true, mixed, "p384"},
		{"client order", false, mixed, "rsa4096"},
		{"server order, RSA schemes only", true, rsaOnly, "rsa4096"},
		{"client order, RSA schemes only", false, rsaOnly, "rsa4096"},
	} {
		b := buildWith(t, p, func(st *doveconf.Settings) {
			st.RequestClientCert, st.CAFile = "no", ""
			st.MinProtocol = "TLSv1.3"
			if c.server {
				st.PreferCiphers = "server"
			}
			st.CertFile, st.KeyFile, st.AltCertFile, st.AltKeyFile = rsaCert, rsaKey, ecCert, ecKey
		})
		if b.Err != nil {
			t.Fatal(b.Err)
		}
		if cn, err := chosenCN(b, rawHello(true, []uint16{tls.TLS_AES_256_GCM_SHA384}, c.schemes...)); err != nil || cn != c.want {
			t.Errorf("%s: %q %v, want %s", c.what, cn, err, c.want)
		}
	}
}
