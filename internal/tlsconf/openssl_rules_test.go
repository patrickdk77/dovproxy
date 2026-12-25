package tlsconf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
)

// OpenSSL 3.5's group list syntax, keeping the groups Go has.
func TestCurveListSyntax(t *testing.T) {
	def := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	for in, want := range map[string][]tls.CurveID{
		"":             def,
		"DEFAULT":      def,
		"default":      def,
		"?X448:X25519": {tls.X25519},
		"?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072": def,
		"DEFAULT:-X25519MLKEM768":    {tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
		"P-256:prime256v1:secp384r1": {tls.CurveP256, tls.CurveP384},
		"?nosuch:x25519":             {tls.X25519},
		"X25519:-X25519":             {noGroup},
		"SecP256r1MLKEM768":          {tls.SecP256r1MLKEM768},
		"DEFAULT_SUITE_B":            {tls.CurveP256, tls.CurveP384},
		"x448":                       {noGroup},
		" ":                          {noGroup},
	} {
		got, err := Curves(in)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %v %v, want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"nosuch", "X25519::P-256", "X25519:", "??X25519", "**X25519", "?DEFAULT", "-DEFAULT", "?", "*a:*b:*c:*d:*e", "X25519,P-256"} {
		if got, err := Curves(bad); err == nil {
			t.Errorf("%q accepted: %v", bad, got)
		}
	}
}

func buildWith(t *testing.T, p *pki, mutate func(*doveconf.Settings)) *Built {
	t.Helper()
	certFile, keyFile := p.server(t)
	caFile := p.write(t, "ca.pem", &pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw})
	st := doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, CipherList: "HIGH", RequestClientCert: "yes", CAFile: caFile, CertUsernameField: "commonName"}
	mutate(&st)
	b, err := NewCache().Build(&st)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// handshake runs a TLS handshake against b with the client's chain.
func handshake(t *testing.T, b *Built, chain []*x509.Certificate, key any) error {
	t.Helper()
	cs, ss := tcpPair(t)
	defer func() { _ = cs.Close() }()
	defer func() { _ = ss.Close() }()
	errc := make(chan error, 1)
	go func() {
		srv := tls.Server(ss, serverConfig(b))
		errc <- srv.HandshakeContext(t.Context())
		_ = srv.Close()
	}()
	var certs []tls.Certificate
	if chain != nil {
		c := tls.Certificate{PrivateKey: key}
		for _, x := range chain {
			c.Certificate = append(c.Certificate, x.Raw)
		}
		certs = append(certs, c)
	}
	cl := tls.Client(cs, &tls.Config{InsecureSkipVerify: true, Certificates: certs, MaxVersion: tls.VersionTLS12}) // #nosec G402 -- test client; the test is about how the server verifies its chain
	cerr := cl.HandshakeContext(t.Context())
	serr := <-errc
	if serr != nil {
		return serr
	}
	return cerr
}

// What ssl_server_request_client_cert asks for, and what an invalid
// certificate does in each mode.
func TestRequestModes(t *testing.T) {
	p := newPKI(t)
	other := newPKI(t)
	stranger, skey := other.leaf(t, "alice@example.com", "", false)
	if b := buildWith(t, p, func(st *doveconf.Settings) {
		st.RequestClientCert, st.CAFile, st.AuthRequireClientCert = "no", "", true
	}); b.Err != nil || serverConfig(b).ClientAuth != tls.NoClientCert {
		t.Errorf("auth_ssl_require_client_cert alone: %v %v", b.Err, serverConfig(b).ClientAuth)
	}
	yes := buildWith(t, p, func(*doveconf.Settings) {})
	if err := handshake(t, yes, []*x509.Certificate{stranger}, skey); err != nil {
		t.Errorf("yes: a certificate from another CA failed the handshake; Dovecot completes it: %v", err)
	}
	if ok, _ := yes.VerifyClient([]*x509.Certificate{stranger}, time.Now()); ok {
		t.Error("yes: a certificate from another CA is valid")
	}
	if err := handshake(t, yes, nil, nil); err != nil {
		t.Errorf("yes: no certificate: %v", err)
	}
	good, gkey := p.leaf(t, "alice@example.com", "", false)
	if err := handshake(t, yes, []*x509.Certificate{good}, gkey); err != nil {
		t.Errorf("yes: a valid certificate: %v", err)
	}
	anyCert := buildWith(t, p, func(st *doveconf.Settings) { st.RequestClientCert = "any-cert" })
	if err := handshake(t, anyCert, []*x509.Certificate{stranger}, skey); err != nil {
		t.Errorf("any-cert: an invalid certificate failed the handshake: %v", err)
	}
	if ok, _ := anyCert.VerifyClient([]*x509.Certificate{stranger}, time.Now()); ok {
		t.Error("any-cert: a certificate from another CA is valid")
	}
	if ok, _ := anyCert.VerifyClient([]*x509.Certificate{good}, time.Now()); !ok {
		t.Error("any-cert: a valid certificate is invalid")
	}
	fp := buildWith(t, p, func(st *doveconf.Settings) { st.FingerprintHash = "SHA256" })
	if c, k, ok := fp.Fingerprints(good); !ok || len(c) != 64 || len(k) != 64 {
		t.Errorf("fingerprints %q %q", c, k)
	}
	if b := buildWith(t, p, func(st *doveconf.Settings) { st.FingerprintHash = "nosuch" }); b.Err == nil || !strings.Contains(b.Err.Error(), "Unsupported hash algorithm 'nosuch'") {
		t.Errorf("unknown hash: %v", b.Err)
	}
}

// With ssl_server_alt_cert_file a client that takes only one key type gets that
// certificate.
func TestAltCertificate(t *testing.T) {
	p := newPKI(t)
	rkey, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "rsa"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rkey.PublicKey, rkey)
	rcert := p.write(t, "rsa.crt", &pem.Block{Type: "CERTIFICATE", Bytes: der})
	rkeyFile := p.write(t, "rsa.key", &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rkey)})
	b := buildWith(t, p, func(st *doveconf.Settings) {
		st.RequestClientCert, st.CAFile = "no", ""
		ec, eck := st.CertFile, st.KeyFile
		st.CertFile, st.KeyFile, st.AltCertFile, st.AltKeyFile = rcert, rkeyFile, ec, eck
	})
	if b.Err != nil {
		t.Fatal(b.Err)
	}
	for _, c := range []struct {
		suite uint16
		cn    string
	}{{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, "lab.test"}, {tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "rsa"}} {
		cs, ss := net.Pipe()
		go func() {
			s := probedServer(b, ss)
			if err := s.HandshakeContext(t.Context()); err != nil {
				t.Error(err)
			}
			_ = s.Close()
		}()
		cl := tls.Client(cs, &tls.Config{InsecureSkipVerify: true, ServerName: "other.test", CipherSuites: []uint16{c.suite}, MaxVersion: tls.VersionTLS12}) // #nosec G402 -- test client; the test checks which certificate the server picks
		if err := cl.HandshakeContext(t.Context()); err != nil {
			t.Errorf("TLS 1.2 client with only %s: %v", tls.CipherSuiteName(c.suite), err)
		} else if cn := cl.ConnectionState().PeerCertificates[0].Subject.CommonName; cn != c.cn {
			t.Errorf("TLS 1.2 client with only %s: got %s, want %s", tls.CipherSuiteName(c.suite), cn, c.cn)
		}
		_ = cs.Close()
	}
	for _, c := range []struct {
		schemes []tls.SignatureScheme
		cn      string
	}{{[]tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}, "lab.test"}, {[]tls.SignatureScheme{tls.PSSWithSHA256}, "rsa"}} {
		if cn, err := chosenCN(b, rawHello(true, []uint16{tls.TLS_AES_128_GCM_SHA256}, c.schemes...)); err != nil || cn != c.cn {
			t.Errorf("TLS 1.3 client taking only %v: %v %v", c.schemes, cn, err)
		}
	}
}

// Client certificates are checked as OpenSSL 3.5.10 checks them.
func TestOpenSSLChainRules(t *testing.T) {
	p := newPKI(t)
	b := buildWith(t, p, func(st *doveconf.Settings) { st.RequestClientCert = "any-cert" })
	mk := func(mut func(*x509.Certificate)) *x509.Certificate {
		p.serial++
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: "alice@example.com"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		mut(tmpl)
		der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	for name, c := range map[string]struct {
		mut   func(*x509.Certificate)
		valid bool
	}{
		"plain":                    {func(*x509.Certificate) {}, true},
		"keyUsage keyEncipherment": {func(x *x509.Certificate) { x.KeyUsage = x509.KeyUsageKeyEncipherment }, false},
		"keyUsage keyAgreement":    {func(x *x509.Certificate) { x.KeyUsage = x509.KeyUsageKeyAgreement }, true},
		"EKU anyExtendedKeyUsage":  {func(x *x509.Certificate) { x.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }, false},
		"nsCertType server only": {func(x *x509.Certificate) {
			x.ExtraExtensions = []pkix.Extension{{Id: oidNSCertType, Value: mustBits(t, 0x40)}}
		}, false},
		"nsCertType client": {func(x *x509.Certificate) {
			x.ExtraExtensions = []pkix.Extension{{Id: oidNSCertType, Value: mustBits(t, 0x80)}}
		}, true},
		// The issuer differs from the CA's subject only in case and spacing.
		"issuer in another case": {func(x *x509.Certificate) {}, true},
	} {
		crt := mk(c.mut)
		if name == "issuer in another case" {
			crt = p.withIssuer(t, "  LAB   ca ")
		}
		if ok, _ := b.VerifyClient([]*x509.Certificate{crt}, time.Now()); ok != c.valid {
			t.Errorf("%s: valid %v, OpenSSL says %v", name, ok, c.valid)
		}
	}
	// A CA file that holds only an intermediate has no trust anchor without X509_V_FLAG_PARTIAL_CHAIN.
	intKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	itmpl := &x509.Certificate{SerialNumber: big.NewInt(500), Subject: pkix.Name{CommonName: "lab intermediate"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	ider, _ := x509.CreateCertificate(rand.Reader, itmpl, p.ca, &intKey.PublicKey, p.caKey)
	inter, _ := x509.ParseCertificate(ider)
	lkey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lder, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(501), Subject: pkix.Name{CommonName: "alice@example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, inter, &lkey.PublicKey, intKey)
	leaf, _ := x509.ParseCertificate(lder)
	intOnly := buildWith(t, p, func(st *doveconf.Settings) {
		st.CAFile = p.write(t, "int.pem", &pem.Block{Type: "CERTIFICATE", Bytes: ider})
	})
	if ok, _ := intOnly.VerifyClient([]*x509.Certificate{leaf, inter}, time.Now()); ok {
		t.Error("an intermediate-only CA file accepted a chain")
	}
	full := buildWith(t, p, func(st *doveconf.Settings) {
		st.CAFile = p.write(t, "both.pem", &pem.Block{Type: "CERTIFICATE", Bytes: ider}, &pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw})
	})
	if ok, _ := full.VerifyClient([]*x509.Certificate{leaf}, time.Now()); !ok {
		t.Error("the same chain with the root in the CA file is invalid")
	}
	// A name value type X509_NAME cannot decode fails the handshake.
	utf := p.rawSubjectClient(t, asn1.RawValue{Class: 0, Tag: 12, Bytes: []byte("alice@example.com")})
	if _, err := b.Verify(b, [][]byte{utf.Raw}); err != nil {
		t.Errorf("a UTF8String commonName: %v", err)
	}
	if err := handshake(t, b, []*x509.Certificate{utf}, p.lastKey); err != nil {
		t.Errorf("control: the handshake with a UTF8String commonName: %v", err)
	}
	vis := p.rawSubjectClient(t, asn1.RawValue{Class: 0, Tag: 26, Bytes: []byte("alice@example.com")})
	if _, err := b.Verify(b, [][]byte{vis.Raw}); err == nil {
		t.Error("a VisibleString commonName decoded")
	}
	if err := handshake(t, b, []*x509.Certificate{vis}, p.lastKey); err == nil {
		t.Error("the handshake took a certificate OpenSSL cannot decode")
	}
}

func mustBits(t *testing.T, b byte) []byte {
	v, err := asn1.Marshal(asn1.BitString{Bytes: []byte{b}, BitLength: 8})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// withIssuer makes a client certificate signed by the CA whose issuer name is cn as a
// UTF8String, so only a canonical comparison finds the CA.
func (p *pki) withIssuer(t *testing.T, cn string) *x509.Certificate {
	name, _ := asn1.Marshal(pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: asn1.RawValue{Tag: 12, Bytes: []byte(cn)}}}})
	parent := *p.ca
	parent.RawSubject = name
	return p.signed(t, &parent, nil)
}

func (p *pki) rawSubjectClient(t *testing.T, v asn1.RawValue) *x509.Certificate {
	name, err := asn1.Marshal(pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: v}}})
	if err != nil {
		t.Fatal(err)
	}
	return p.signed(t, p.ca, name)
}

func (p *pki) signed(t *testing.T, parent *x509.Certificate, rawSubject []byte) *x509.Certificate {
	p.serial++
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.lastKey = key
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: "alice@example.com"}, RawSubject: rawSubject,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// Keys and DH parameters below the security level break the context, as
// ssl_security_cert and SSL_CTX_set0_tmp_dh_pkey refuse them.
func TestSecurityLevel(t *testing.T) {
	p := newPKI(t)
	rsaCert := func(bits int) (string, string) {
		k, _ := rsa.GenerateKey(rand.Reader, bits)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(bits)), Subject: pkix.Name{CommonName: "rsa"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		return p.write(t, "rsa.crt", &pem.Block{Type: "CERTIFICATE", Bytes: der}),
			p.write(t, "rsa.key", &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	}
	dh := func(bits int) string {
		pr, _ := rand.Prime(rand.Reader, bits)
		der, _ := asn1.Marshal(struct{ P, G *big.Int }{pr, big.NewInt(2)})
		return p.write(t, "dh.pem", &pem.Block{Type: "DH PARAMETERS", Bytes: der})
	}
	c1, k1 := rsaCert(1024)
	if b := buildWith(t, p, func(st *doveconf.Settings) { st.CertFile, st.KeyFile = c1, k1 }); b.Err == nil || !strings.Contains(b.Err.Error(), "ee key too small") {
		t.Errorf("RSA 1024 at level 2: %v", b.Err)
	}
	if b := buildWith(t, p, func(st *doveconf.Settings) { st.CertFile, st.KeyFile, st.CipherList = c1, k1, "ALL:@SECLEVEL=1" }); b.Err != nil {
		t.Errorf("RSA 1024 at level 1: %v", b.Err)
	}
	c2, k2 := rsaCert(2048)
	if b := buildWith(t, p, func(st *doveconf.Settings) { st.CertFile, st.KeyFile, st.CipherList = c2, k2, "ALL:@SECLEVEL=3" }); b.Err == nil {
		t.Error("RSA 2048 at level 3 loaded")
	}
	if b := buildWith(t, p, func(st *doveconf.Settings) { st.CipherList = "ALL:@SECLEVEL=3" }); b.Err != nil {
		t.Errorf("P-256 at level 3: %v", b.Err)
	}
	d := dh(1024)
	if b := buildWith(t, p, func(st *doveconf.Settings) { st.DHFile = d }); b.Err == nil || !strings.Contains(b.Err.Error(), "dh key too small") {
		t.Errorf("DH 1024 at level 2: %v", b.Err)
	}
	if b := buildWith(t, p, func(st *doveconf.Settings) { st.DHFile = d; st.CipherList = "ALL:@SECLEVEL=1" }); b.Err != nil {
		t.Errorf("DH 1024 at level 1: %v", b.Err)
	}
	if b := buildWith(t, p, func(st *doveconf.Settings) {
		st.DHFile = p.write(t, "bad.pem", &pem.Block{Type: "DH PARAMETERS", Bytes: []byte{1}})
	}); b.Err == nil {
		t.Error("unparsable DH parameters loaded")
	}
}
