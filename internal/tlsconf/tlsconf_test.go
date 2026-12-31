package tlsconf

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
)

func TestCiphersProductionString(t *testing.T) {
	got, level, err := Ciphers("ALL:!ADH:!EXP:!LOW:!MD5:!SSLV2:!NULL:!ANULL:!AECDH:!PSK:!SRP")
	if err != nil {
		t.Fatal(err)
	}
	if level != 2 {
		t.Errorf("security level %d, want OpenSSL's default 2", level)
	}
	n := names(got)
	for _, want := range []string{"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_128_CBC_SHA256"} {
		if !slices.Contains(n, want) {
			t.Errorf("production list lacks %s, which the image's OpenSSL enables", want)
		}
	}
	for _, id := range got {
		if s := tls.CipherSuiteName(id); strings.Contains(s, "3DES") || strings.Contains(s, "RC4") {
			t.Errorf("production list enables %s; the image's OpenSSL has no 3DES or RC4", s)
		}
	}
}

func names(ids []uint16) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, tls.CipherSuiteName(id))
	}
	slices.Sort(out)
	return out
}

func TestCiphersErrorsAndDefault(t *testing.T) {
	for _, bad := range []string{"NOSUCHCIPHER", "all", "ALL:@FOO", "ALL:!", "3DES:RC4"} {
		if _, _, err := Ciphers(bad); err == nil {
			t.Errorf("%q selected something", bad)
		}
	}
	// SSL_CTX_set_cipher_list takes these, and Dovecot then serves TLS 1.3 only, or DHE that Go lacks.
	for _, none := range []string{"eNULL", "MEDIUM:LOW", "DH", "COMPLEMENTOFALL", "AES128-SHA:@SECLEVEL=3", "kRSA:@SECLEVEL=3", "CAMELLIA"} {
		if ids, _, err := Ciphers(none); err != nil || ids == nil || len(ids) != 0 {
			t.Errorf("%q: %v %v, want an empty non-nil list", none, ids, err)
		}
	}
	empty, _, err := Ciphers("")
	def, _, _ := Ciphers("DEFAULT")
	if err != nil || !slices.Equal(names(empty), names(def)) {
		t.Errorf("an empty list should be OpenSSL's DEFAULT: %v %v", names(empty), err)
	}
}

func TestMinVersionAndCurves(t *testing.T) {
	for in, want := range map[string]uint16{"TLSv1": tls.VersionTLS10, "TLSv1.1": tls.VersionTLS11, "TLSv1.2": tls.VersionTLS12, "TLSv1.3": tls.VersionTLS13, "ANY": tls.VersionTLS10, "": tls.VersionTLS10, "latest": tls.VersionTLS10} {
		if got, err := MinVersion(in); err != nil || got != want {
			t.Errorf("%q: %x %v", in, got, err)
		}
	}
	for _, bad := range []string{"TLSv9", "SSLv3"} {
		if _, err := MinVersion(bad); err == nil {
			t.Errorf("%s accepted; Dovecot refuses it", bad)
		}
	}
	c, err := Curves("X25519:prime256v1:secp384r1")
	if err != nil || !slices.Equal(c, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}) {
		t.Errorf("%v %v", c, err)
	}
	if c, err := Curves("brainpoolP256r1"); err != nil || !slices.Equal(c, []tls.CurveID{noGroup}) {
		t.Errorf("a group only OpenSSL has: %v %v", c, err)
	}
}

type pki struct {
	dir     string
	caKey   *ecdsa.PrivateKey
	ca      *x509.Certificate
	serial  int64
	lastKey *ecdsa.PrivateKey
}

func newPKI(t *testing.T) *pki {
	p := &pki{dir: t.TempDir()}
	p.caKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &p.caKey.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	p.ca, _ = x509.ParseCertificate(der)
	p.serial = 10
	return p
}

// roots is a pool with p's CA, for a client that checks a server's certificate.
func (p *pki) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	return pool
}

func (p *pki) leaf(t *testing.T, cn, email string, server bool) (*x509.Certificate, *ecdsa.PrivateKey) {
	p.serial++
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sub := pkix.Name{CommonName: cn}
	if email != "" {
		sub.ExtraNames = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, Value: email}}
	}
	eku := x509.ExtKeyUsageClientAuth
	if server {
		eku = x509.ExtKeyUsageServerAuth
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.serial), Subject: sub, DNSNames: []string{"lab.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{eku}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

func (p *pki) write(t *testing.T, name string, blocks ...*pem.Block) string {
	path := filepath.Join(p.dir, name)
	var out bytes.Buffer
	for _, b := range blocks {
		if err := pem.Encode(&out, b); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (p *pki) crl(t *testing.T, revoked ...*x509.Certificate) *pem.Block {
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, c := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: c.SerialNumber, RevocationTime: time.Now()})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour),
		RevokedCertificateEntries: entries,
	}, p.ca, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return &pem.Block{Type: "X509 CRL", Bytes: der}
}

func TestBuildAndVerifyClient(t *testing.T) {
	p := newPKI(t)
	srv, srvKey := p.leaf(t, "lab.test", "", true)
	kder, _ := x509.MarshalECPrivateKey(srvKey)
	certFile := p.write(t, "srv.crt", &pem.Block{Type: "CERTIFICATE", Bytes: srv.Raw})
	keyFile := p.write(t, "srv.key", &pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	good, _ := p.leaf(t, "alice@example.com", "alice-mail@example.com", false)
	bad, _ := p.leaf(t, "mallory@example.com", "", false)
	caPEM := &pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw}
	withCRL := p.write(t, "ca-crl.pem", caPEM, p.crl(t, bad))
	noCRL := p.write(t, "ca.pem", caPEM)

	base := doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, MinProtocol: "TLSv1.2", CipherList: "HIGH", CurveList: "X25519:prime256v1", RequestClientCert: "yes", RequireCRL: true, CertUsernameField: "commonName"}
	c := NewCache()

	st := base
	st.CAFile = withCRL
	b, err := c.Build(&st)
	if err != nil {
		t.Fatal(err)
	}
	if serverConfig(b).MinVersion != tls.VersionTLS12 || serverConfig(b).ClientAuth != tls.RequestClientCert || len(serverConfig(b).CipherSuites) == 0 || len(serverConfig(b).CurvePreferences) != 2 {
		t.Errorf("config %+v", serverConfig(b))
	}
	if ok, user := b.VerifyClient([]*x509.Certificate{good}, time.Now()); !ok || user != "alice@example.com" {
		t.Errorf("good cert: %v %q", ok, user)
	}
	if ok, _ := b.VerifyClient([]*x509.Certificate{bad}, time.Now()); ok {
		t.Error("revoked cert accepted")
	}
	if ok, _ := b.VerifyClient([]*x509.Certificate{srv}, time.Now()); ok {
		t.Error("server-auth-only cert accepted as a client cert")
	}

	st2 := base
	st2.CAFile = noCRL
	b2, err := c.Build(&st2)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := b2.VerifyClient([]*x509.Certificate{good}, time.Now()); ok {
		t.Error("ssl_server_require_crl = yes but a cert without a CRL was accepted")
	}
	st3 := st2
	st3.RequireCRL = false
	st3.CertUsernameField = "emailAddress"
	b3, _ := c.Build(&st3)
	if ok, user := b3.VerifyClient([]*x509.Certificate{good}, time.Now()); !ok || user != "alice-mail@example.com" {
		t.Errorf("no CRL required: %v %q", ok, user)
	}

	// Client_sni_callback switches to the context of an SNI name with ssl = no.
	off := base
	off.SSL = "no"
	if b, err := c.Build(&off); b == nil || err != nil || b.Err != nil || serverConfig(b) == nil {
		t.Errorf("ssl = no: %v %v", b, err)
	}
	// Dovecot runs with a TLS context that fails to load and fails each handshake for it.
	missing := base
	missing.CertFile = filepath.Join(p.dir, "missing.crt")
	if b, err := c.Build(&missing); err != nil || b.Err == nil || serverConfig(b) != nil {
		t.Errorf("missing cert file: %v %v", b, err)
	}
	// With any-cert and no CA file a certificate is requested and never valid.
	anyCert := base
	anyCert.RequestClientCert = "any-cert"
	if b, err := c.Build(&anyCert); err != nil || b.Err != nil || serverConfig(b).ClientAuth != tls.RequestClientCert || serverConfig(b).ClientCAs != nil {
		t.Errorf("any-cert without a CA file: %v %v", b, err)
	} else if ok, _ := b.VerifyClient([]*x509.Certificate{good}, time.Now()); ok {
		t.Error("any-cert without a CA file found a certificate valid")
	}
	suites := base
	suites.RequestClientCert = "no"
	suites.CipherSuites = "TLS_AES_128_GCM_SHA256"
	if b4, err := c.Build(&suites); err != nil || b4.Err != nil {
		t.Errorf("ssl_cipher_suites with one Go suite: %v %v", b4, err)
	}
	suites.CipherSuites = "TLS_AES_128_CCM_SHA256"
	var u *Unsupported
	if _, err := c.Build(&suites); !errors.As(err, &u) || !strings.Contains(err.Error(), "ssl_cipher_suites") {
		t.Errorf("ssl_cipher_suites without a Go suite: %v", err)
	}
	suites.CipherSuites = " TLS_CHACHA20_POLY1305_SHA256 :BOGUS:TLS_AES_128_CCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"
	if b4, err := c.Build(&suites); err != nil || b4.Err != nil {
		t.Errorf("ssl_cipher_suites with every Go suite: %v %v", b4, err)
	}
	suites.CipherSuites = "BOGUS,TLS_AES_128_GCM_SHA256"
	if b4, err := c.Build(&suites); err != nil || b4.Err == nil || serverConfig(b4) != nil || !strings.Contains(b4.Err.Error(), "no cipher match") {
		t.Errorf("ssl_cipher_suites with no known name: %v %v", b4, err)
	}
}

func (p *pki) crlAt(t *testing.T, this, next time.Time, number int64, revoked ...*x509.Certificate) *pem.Block {
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, c := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: c.SerialNumber, RevocationTime: this})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(number), ThisUpdate: this, NextUpdate: next, RevokedCertificateEntries: entries,
	}, p.ca, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return &pem.Block{Type: "X509 CRL", Bytes: der}
}

func (p *pki) client(t *testing.T, sub pkix.Name) *x509.Certificate {
	p.serial++
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(p.serial), Subject: sub,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (p *pki) server(t *testing.T) (string, string) {
	srv, key := p.leaf(t, "lab.test", "", true)
	kder, _ := x509.MarshalECPrivateKey(key)
	return p.write(t, "srv.crt", &pem.Block{Type: "CERTIFICATE", Bytes: srv.Raw}), p.write(t, "srv.key", &pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}

// OpenSSL takes the issuer's newest current CRL, wherever it sits in the file.
func TestCRLChoice(t *testing.T) {
	p := newPKI(t)
	certFile, keyFile := p.server(t)
	good, _ := p.leaf(t, "alice@example.com", "", false)
	bad, _ := p.leaf(t, "mallory@example.com", "", false)
	caPEM := &pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw}
	now := time.Now()
	oldCRL := p.crlAt(t, now.Add(-2*time.Hour), now.Add(time.Hour), 1)
	newCRL := p.crlAt(t, now.Add(-time.Minute), now.Add(time.Hour), 2, bad)
	expired := p.crlAt(t, now.Add(-3*time.Hour), now.Add(-time.Hour), 1)
	base := doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, MinProtocol: "TLSv1.2", CipherList: "HIGH", RequestClientCert: "yes", RequireCRL: true, CertUsernameField: "commonName"}
	c := NewCache()
	build := func(name string, blocks ...*pem.Block) *Built {
		st := base
		st.CAFile = p.write(t, name, append([]*pem.Block{caPEM}, blocks...)...)
		b, err := c.Build(&st)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := build("old-then-new.pem", oldCRL, newCRL)
	if ok, _ := b.VerifyClient([]*x509.Certificate{bad}, now); ok {
		t.Error("a certificate revoked in the newer CRL was accepted because an older CRL came first")
	}
	if ok, _ := b.VerifyClient([]*x509.Certificate{good}, now); !ok {
		t.Error("good certificate refused")
	}
	b = build("expired-then-current.pem", expired, oldCRL)
	if ok, _ := b.VerifyClient([]*x509.Certificate{good}, now); !ok {
		t.Error("an expired CRL first in the file hid the current one")
	}
	b = build("expired-only.pem", expired)
	if ok, _ := b.VerifyClient([]*x509.Certificate{good}, now); ok {
		t.Error("only an expired CRL, but the certificate passed with ssl_server_require_crl = yes")
	}
	st := base
	st.RequireCRL = false
	st.CAFile = p.write(t, "no-require.pem", caPEM, newCRL)
	nb, err := c.Build(&st)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := nb.VerifyClient([]*x509.Certificate{bad}, now); !ok {
		t.Error("ssl_server_require_crl = no, so Dovecot does no CRL check, but the CRL was applied")
	}
}

func TestCertUsernameField(t *testing.T) {
	p0 := newPKI(t)
	for in, want := range map[string]string{"CN": "cn", "commonName": "cn", "2.5.4.3": "cn", "O": "org", "organizationName": "org", "UID": "uid", "emailAddress": "mail"} {
		b := buildWith(t, p0, func(st *doveconf.Settings) { st.CertUsernameField = in })
		crt := p0.client(t, pkix.Name{CommonName: "cn", Organization: []string{"org"}, ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: "uid"}, {Type: oidEmailAddress, Value: "mail"}}})
		if ok, user := b.VerifyClient([]*x509.Certificate{crt}, time.Now()); !ok || user != want {
			t.Errorf("%q: %v %q, want %s", in, ok, user, want)
		}
	}
	for _, bad := range []string{"commonname", "nosuchattribute", "", "2.5.4.250"} {
		if b := buildWith(t, p0, func(st *doveconf.Settings) { st.CertUsernameField = bad }); b.Err == nil {
			t.Errorf("%q loaded; OpenSSL's OBJ_txt2nid does not know it", bad)
		}
	}
	p := newPKI(t)
	certFile, keyFile := p.server(t)
	caFile := p.write(t, "ca.pem", &pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw})
	st := doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, CipherList: "HIGH", RequestClientCert: "yes", CAFile: caFile, CertUsernameField: "organizationName"}
	c := NewCache()
	b, err := c.Build(&st)
	if err != nil {
		t.Fatal(err)
	}
	crt := p.client(t, pkix.Name{CommonName: "alice@example.com", Organization: []string{"bob@example.com"}})
	if ok, user := b.VerifyClient([]*x509.Certificate{crt}, time.Now()); !ok || user != "bob@example.com" {
		t.Errorf("organizationName gave %v %q", ok, user)
	}
	unknown := st
	unknown.CertUsernameField = "givenname"
	if b, err := c.Build(&unknown); err != nil || b.Err == nil || !strings.Contains(b.Err.Error(), "Invalid ssl_server_cert_username_field: givenname") {
		t.Errorf("an unknown ssl_server_cert_username_field: %v %v", b, err)
	}
}

// Dovecot's login process sends no cert_username for a name with a NUL.
func TestCertUsernameWithNUL(t *testing.T) {
	p := newPKI(t)
	certFile, keyFile := p.server(t)
	caFile := p.write(t, "ca.pem", &pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw})
	st := doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, CipherList: "HIGH", RequestClientCert: "yes", CAFile: caFile, CertUsernameField: "commonName"}
	b, err := NewCache().Build(&st)
	if err != nil {
		t.Fatal(err)
	}
	crt := p.client(t, pkix.Name{CommonName: "alice@example.com\x00.attacker.example"})
	if !strings.Contains(crt.Subject.CommonName, "\x00") {
		t.Fatal("test certificate lost its NUL")
	}
	if ok, user := b.VerifyClient([]*x509.Certificate{crt}, time.Now()); !ok || user != "" {
		t.Errorf("NUL in commonName gave %v %q, want a valid certificate with no username", ok, user)
	}
}

// The certificate request names the CAs in ssl_server_ca_file, as Dovecot's
// SSL_CTX_set_client_CA_list does, and the production cipher list really
// lets a client use an RSA key exchange suite.
func TestHandshakeCANamesAndRSAKeyExchange(t *testing.T) {
	p := newPKI(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "lab.test"}, DNSNames: []string{"lab.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}, p.ca, &rsaKey.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	certFile := p.write(t, "rsa.crt", &pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyFile := p.write(t, "rsa.key", &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})
	caFile := p.write(t, "ca.pem", &pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw})
	st := doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, MinProtocol: "TLSv1", CipherList: "ALL:!ADH:!EXP:!LOW:!MD5:!SSLV2:!NULL:!ANULL:!AECDH:!PSK:!SRP", RequestClientCert: "yes", RequireCRL: false, CAFile: caFile, CertUsernameField: "commonName"}
	b, err := NewCache().Build(&st)
	if err != nil {
		t.Fatal(err)
	}
	if serverConfig(b).MinVersion != tls.VersionTLS12 {
		t.Errorf("ssl_min_protocol = TLSv1 at security level 2 gives MinVersion %x; OpenSSL refuses TLS 1.0 and 1.1 there", serverConfig(b).MinVersion)
	}
	for _, id := range []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_128_GCM_SHA256} {
		cl, sv := net.Pipe()
		var names [][]byte
		go func() {
			tc := tls.Server(sv, serverConfig(b))
			if err := tc.HandshakeContext(t.Context()); err != nil {
				t.Error(err)
			}
			_, _ = io.Copy(io.Discard, tc)
		}()
		cc := tls.Client(cl, &tls.Config{RootCAs: p.roots(), ServerName: "lab.test", MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{id}, // #nosec G402 -- the test needs a TLS 1.2 peer
			GetClientCertificate: func(r *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				names = r.AcceptableCAs
				return &tls.Certificate{}, nil
			}})
		if err := cc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := cc.HandshakeContext(t.Context()); err != nil {
			t.Errorf("%s: %v", tls.CipherSuiteName(id), err)
		} else if cs := cc.ConnectionState(); cs.CipherSuite != id {
			t.Errorf("negotiated %s, want %s", tls.CipherSuiteName(cs.CipherSuite), tls.CipherSuiteName(id))
		}
		if len(names) != 1 || !bytes.Equal(names[0], p.ca.RawSubject) {
			t.Errorf("certificate request names %d CAs, want the one in ssl_server_ca_file", len(names))
		}
		_ = cc.Close()
	}
}

func rawCN(tag int, value []byte) []byte {
	atv, _ := asn1.Marshal(struct {
		Type  asn1.ObjectIdentifier
		Value asn1.RawValue
	}{asn1.ObjectIdentifier{2, 5, 4, 3}, asn1.RawValue{Tag: tag, Bytes: value}})
	set, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: atv})
	seq, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: set})
	return seq
}

// X509_NAME_get_text_by_OBJ copies the value's bytes unconverted, so a
// BMPString name has NULs and gives no username, and a T61String name keeps
// its Latin-1 bytes.
func TestCertUsernameEncodings(t *testing.T) {
	p := newPKI(t)
	certFile, keyFile := p.server(t)
	caFile := p.write(t, "ca.pem", &pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw})
	st := doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, CipherList: "HIGH", RequestClientCert: "yes", CAFile: caFile, CertUsernameField: "commonName"}
	b, err := NewCache().Build(&st)
	if err != nil {
		t.Fatal(err)
	}
	bmp := make([]byte, 0, 2*len("alice@example.com"))
	for _, c := range []byte("alice@example.com") {
		bmp = append(bmp, 0, c)
	}
	ucs4 := make([]byte, 0, 4*len(bmp)/2)
	for i := 0; i < len(bmp); i += 2 {
		ucs4 = append(ucs4, 0, 0, bmp[i], bmp[i+1])
	}
	for _, c := range []struct {
		what string
		tag  int
		val  []byte
		want string
	}{
		{"UTF8String", asn1.TagUTF8String, []byte("alice@example.com"), "alice@example.com"},
		{"IA5String", asn1.TagIA5String, []byte("alice@example.com"), "alice@example.com"},
		{"BMPString", asn1.TagBMPString, bmp, ""},
		{"UniversalString", 28, ucs4, ""},
		{"T61String", asn1.TagT61String, []byte("alic\xe9@example.com"), "alic\xe9@example.com"},
	} {
		p.serial++
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(p.serial), RawSubject: rawCN(c.tag, c.val),
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
		}, p.ca, &key.PublicKey, p.caKey)
		if err != nil {
			t.Fatal(err)
		}
		crt, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		if ok, user := b.VerifyClient([]*x509.Certificate{crt}, time.Now()); !ok || user != c.want {
			t.Errorf("%s commonName: %v %q, want a valid certificate and %q", c.what, ok, user, c.want)
		}
	}
}

func ext(id asn1.ObjectIdentifier, critical bool, v asn1.RawValue) pkix.Extension {
	b, _ := asn1.Marshal(v)
	return pkix.Extension{Id: id, Critical: critical, Value: b}
}

func seqOf(vs ...asn1.RawValue) asn1.RawValue {
	var b []byte
	for _, v := range vs {
		e, _ := asn1.Marshal(v)
		b = append(b, e...)
	}
	return asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: b}
}

func ctx(tag int, compound bool, vs ...asn1.RawValue) asn1.RawValue {
	s := seqOf(vs...)
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: compound, Bytes: s.Bytes}
}

// idpFor is an issuingDistributionPoint with one URI as its full name.
func idpFor(uri string) pkix.Extension {
	u := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(uri)}
	return ext(asn1.ObjectIdentifier{2, 5, 29, 28}, true, seqOf(ctx(0, true, ctx(0, true, u))))
}

func (p *pki) crlWith(t *testing.T, this time.Time, number int64, exts []pkix.Extension, entries ...x509.RevocationListEntry) *pem.Block {
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(number), ThisUpdate: this, NextUpdate: this.Add(2 * time.Hour), RevokedCertificateEntries: entries, ExtraExtensions: exts,
	}, p.ca, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return &pem.Block{Type: "X509 CRL", Bytes: der}
}

// OpenSSL 3.5.10 scores each CRL by scope, unhandled critical extensions,
// time and issuer before it falls back to the newer lastUpdate, and refuses
// delta, indirect and reason-partitioned CRLs without extended CRL support.
func TestCRLScopeAndCriticalExtensions(t *testing.T) {
	p := newPKI(t)
	certFile, keyFile := p.server(t)
	p.serial++
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: "alice@example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), CRLDistributionPoints: []string{"http://crl.example/part1.crl"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	crt, _ := x509.ParseCertificate(der)
	revoked := x509.RevocationListEntry{SerialNumber: crt.SerialNumber, RevocationTime: time.Now().Add(-time.Hour)}
	now := time.Now()
	older, newer := now.Add(-time.Hour), now.Add(-time.Minute)
	unknownCritical := ext(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, true, asn1.RawValue{Tag: asn1.TagNull})
	onlyCA := ext(asn1.ObjectIdentifier{2, 5, 29, 28}, true, seqOf(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte{0xff}}))
	delta := ext(asn1.ObjectIdentifier{2, 5, 29, 27}, true, asn1.RawValue{Tag: asn1.TagInteger, Bytes: []byte{1}})
	caPEM := &pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw}
	c := NewCache()
	for i, tc := range []struct {
		what string
		crls []*pem.Block
		ok   bool
	}{
		{"the certificate's own partition revokes it, a newer CRL for another partition does not",
			[]*pem.Block{p.crlWith(t, older, 1, []pkix.Extension{idpFor("http://crl.example/part1.crl")}, revoked), p.crlWith(t, newer, 2, []pkix.Extension{idpFor("http://crl.example/part2.crl")})}, false},
		{"its own partition, not revoked", []*pem.Block{p.crlWith(t, older, 1, []pkix.Extension{idpFor("http://crl.example/part1.crl")})}, true},
		{"its own partition, not revoked, beside a newer CRL for another partition",
			[]*pem.Block{p.crlWith(t, older, 1, []pkix.Extension{idpFor("http://crl.example/part1.crl")}), p.crlWith(t, newer, 2, []pkix.Extension{idpFor("http://crl.example/part2.crl")})}, true},
		{"only another partition's CRL", []*pem.Block{p.crlWith(t, newer, 2, []pkix.Extension{idpFor("http://crl.example/part2.crl")})}, false},
		{"a newer CRL with an unhandled critical extension loses to the older one that revokes",
			[]*pem.Block{p.crlWith(t, older, 1, nil, revoked), p.crlWith(t, newer, 2, []pkix.Extension{unknownCritical})}, false},
		{"only a CRL with an unhandled critical extension", []*pem.Block{p.crlWith(t, newer, 2, []pkix.Extension{unknownCritical})}, false},
		{"only a CRL for CA certificates", []*pem.Block{p.crlWith(t, newer, 2, []pkix.Extension{onlyCA})}, false},
		{"only a delta CRL", []*pem.Block{p.crlWith(t, newer, 2, []pkix.Extension{delta})}, false},
		{"removeFromCRL is not a revocation", []*pem.Block{p.crlWith(t, newer, 2, nil, x509.RevocationListEntry{SerialNumber: crt.SerialNumber, RevocationTime: older, ReasonCode: 8})}, true},
		{"a plain current CRL", []*pem.Block{p.crlWith(t, newer, 2, nil)}, true},
	} {
		st := doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, CipherList: "HIGH", RequestClientCert: "yes", RequireCRL: true, CertUsernameField: "commonName",
			CAFile: p.write(t, fmt.Sprintf("ca-%d.pem", i), append([]*pem.Block{caPEM}, tc.crls...)...)}
		b, err := c.Build(&st)
		if err != nil {
			t.Fatal(err)
		}
		if ok, _ := b.VerifyClient([]*x509.Certificate{crt}, now); ok != tc.ok {
			t.Errorf("%s: accepted %v, want %v", tc.what, ok, tc.ok)
		}
	}
}

// A list OpenSSL accepts loads even with no TLS 1.2 suite Go has, and TLS 1.3 still works.
func TestNoTLS12SuiteLeavesTLS13(t *testing.T) {
	p := newPKI(t)
	certFile, keyFile := p.server(t)
	b, err := NewCache().Build(&doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, MinProtocol: "TLSv1.2", CipherList: "AES128-SHA:@SECLEVEL=3", CertUsernameField: "commonName"})
	if err != nil {
		t.Fatal(err)
	}
	for v, want := range map[uint16]bool{tls.VersionTLS13: true, tls.VersionTLS12: false} {
		sc, cc := net.Pipe()
		for _, c := range []net.Conn{sc, cc} {
			if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		go func() { _ = tls.Server(sc, serverConfig(b)).HandshakeContext(t.Context()) }()
		err := tls.Client(cc, &tls.Config{RootCAs: p.roots(), ServerName: "lab.test", MinVersion: v, MaxVersion: v}).HandshakeContext(t.Context())
		_ = sc.Close()
		_ = cc.Close()
		if (err == nil) != want {
			t.Errorf("version %x: handshake error %v, want success %v", v, err, want)
		}
	}
}
