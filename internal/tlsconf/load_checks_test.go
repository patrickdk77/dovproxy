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
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
)

// intermediate signs a CA certificate under p's CA with extra extensions.
func (p *pki) intermediate(t *testing.T, exts []pkix.Extension, mut func(*x509.Certificate)) (*x509.Certificate, *ecdsa.PrivateKey) {
	p.serial++
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: "int"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtraExtensions: exts}
	if mut != nil {
		mut(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

func leafUnder(t *testing.T, parent *x509.Certificate, key any, mut func(*x509.Certificate)) *x509.Certificate {
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "bob"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if mut != nil {
		mut(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &lk.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// dirNameNC is a nameConstraints extension permitting one directoryName, with an
// optional subtree maximum.
func dirNameNC(t *testing.T, name pkix.RDNSequence, maximum bool) pkix.Extension {
	n, err := asn1.Marshal(name)
	if err != nil {
		t.Fatal(err)
	}
	base := asn1.RawValue{Class: 2, Tag: 4, IsCompound: true, Bytes: n}
	b, _ := asn1.Marshal(base)
	if maximum {
		m, _ := asn1.Marshal(asn1.RawValue{Class: 2, Tag: 1, Bytes: []byte{1}})
		b = append(b, m...)
	}
	sub, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: b})
	perm, _ := asn1.Marshal(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: sub})
	v, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: perm})
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 30}, Critical: true, Value: v}
}

// A certificate below a CA with name constraints must meet them, as
// check_name_constraints and NAME_CONSTRAINTS_check decide.
func TestNameConstraints(t *testing.T) {
	p := newPKI(t)
	b := buildWith(t, p, func(st *doveconf.Settings) {})
	o := asn1.ObjectIdentifier{2, 5, 4, 10}
	example := pkix.RDNSequence{{{Type: o, Value: "Example"}}}
	cases := []struct {
		name  string
		exts  []pkix.Extension
		mutCA func(*x509.Certificate)
		mut   func(*x509.Certificate)
		valid bool
	}{
		{"no constraints", nil, nil, nil, true},
		{"dirName inside", []pkix.Extension{dirNameNC(t, example, false)}, nil, func(c *x509.Certificate) {
			c.Subject = pkix.Name{Organization: []string{"example"}, CommonName: "bob"}
		}, true},
		{"dirName outside", []pkix.Extension{dirNameNC(t, example, false)}, nil, func(c *x509.Certificate) {
			c.Subject = pkix.Name{Organization: []string{"Other"}, CommonName: "bob@example.com"}
		}, false},
		{"subtree with a maximum", []pkix.Extension{dirNameNC(t, example, true)}, nil, func(c *x509.Certificate) {
			c.Subject = pkix.Name{Organization: []string{"Example"}, CommonName: "bob"}
		}, false},
		{"DNS SAN outside", nil, func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"example.com"} }, func(c *x509.Certificate) {
			c.DNSNames = []string{"mail.example.net"}
		}, false},
		{"DNS SAN inside", nil, func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"example.com"} }, func(c *x509.Certificate) {
			c.DNSNames = []string{"mail.example.com"}
		}, true},
		{"CN host name without DNS SAN", nil, func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"example.com"} }, func(c *x509.Certificate) {
			c.Subject.CommonName = "mail.example.net"
		}, false},
		{"CN host name with a DNS SAN", nil, func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"example.com"} }, func(c *x509.Certificate) {
			c.Subject.CommonName = "mail.example.net"
			c.DNSNames = []string{"mail.example.com"}
		}, true},
		{"excluded email", nil, func(c *x509.Certificate) { c.ExcludedEmailAddresses = []string{"example.com"} }, func(c *x509.Certificate) {
			c.EmailAddresses = []string{"bob@example.com"}
		}, false},
		// An IA5String, so the domain rule decides, not the string type.
		{"subject email outside", nil, func(c *x509.Certificate) { c.PermittedEmailAddresses = []string{".example.com"} }, func(c *x509.Certificate) {
			c.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: oidEmailAddress, Value: asn1.RawValue{Tag: 22, Bytes: []byte("bob@example.net")}}}
		}, false},
		{"subject email inside", nil, func(c *x509.Certificate) { c.PermittedEmailAddresses = []string{".example.com"} }, func(c *x509.Certificate) {
			c.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: oidEmailAddress, Value: asn1.RawValue{Tag: 22, Bytes: []byte("bob@mail.example.com")}}}
		}, true},
		{"IP outside", nil, func(c *x509.Certificate) {
			c.PermittedIPRanges = []*net.IPNet{{IP: net.IP{192, 0, 2, 0}, Mask: net.CIDRMask(24, 32)}}
		}, func(c *x509.Certificate) { c.IPAddresses = []net.IP{{198, 51, 100, 1}} }, false},
		{"URI inside", nil, func(c *x509.Certificate) { c.PermittedURIDomains = []string{".example.com"} }, func(c *x509.Certificate) {
			c.URIs = []*url.URL{{Scheme: "https", Host: "mail.example.com", Path: "/x"}}
		}, true},
		{"URI outside", nil, func(c *x509.Certificate) { c.PermittedURIDomains = []string{".example.com"} }, func(c *x509.Certificate) {
			c.URIs = []*url.URL{{Scheme: "https", Host: "mail.example.net", Path: "/x"}}
		}, false},
	}
	for _, c := range cases {
		in, ik := p.intermediate(t, c.exts, c.mutCA)
		leaf := leafUnder(t, in, ik, c.mut)
		if ok, _ := b.VerifyClient([]*x509.Certificate{leaf, in}, time.Now()); ok != c.valid {
			t.Errorf("%s: valid %v, want %v", c.name, ok, c.valid)
		}
	}
}

// Groups below the level go, and from level 4 the load fails.
func TestSecurityLevelGroups(t *testing.T) {
	p := newPKI(t)
	certFile, keyFile := p.server(t)
	// A P-256 key is below level 4, so OpenSSL fails the context before anything else.
	if b, err := NewCache().Build(&doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, CipherList: "HIGH:@SECLEVEL=4", RequestClientCert: "no", CertUsernameField: "commonName"}); err != nil || b.Err == nil || !strings.Contains(b.Err.Error(), "ee key too small") {
		t.Errorf("level 4 with P-256: %v %v", b, err)
	}
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(384), Subject: pkix.Name{CommonName: "p384"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k384.PublicKey, k384)
	kder, _ := x509.MarshalPKCS8PrivateKey(k384)
	certFile = p.write(t, "p384.crt", &pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyFile = p.write(t, "p384.key", &pem.Block{Type: "PRIVATE KEY", Bytes: kder})
	_, err := NewCache().Build(&doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, CipherList: "HIGH:@SECLEVEL=4", RequestClientCert: "no", CertUsernameField: "commonName"})
	var u *Unsupported
	if !errors.As(err, &u) || !strings.Contains(err.Error(), "ssl_cipher_list") {
		t.Errorf("level 4: %v", err)
	}
}

// Every group name the image takes, removal by any name, duplicates once.
func TestGroupNames(t *testing.T) {
	for list, want := range map[string]string{
		"X25519:secp256r1:secp224r1":                            "[X25519 CurveP256]",
		"X25519:secp256r1:-P-256":                               "[X25519]",
		"X25519:prime256v1:-secp256r1:P-384":                    "[X25519 CurveP384]",
		"*secp256r1:*P-256:*X25519:*P-384:*P-521:-P-521":        "[CurveP256 X25519 CurveP384]",
		"sect163r1:secp160k1:P-192:prime192v1:secp256k1:x25519": "[X25519]",
	} {
		got, err := Curves(list)
		if err != nil || fmtCurves(got) != want {
			t.Errorf("%q: %v %v, want %s", list, fmtCurves(got), err, want)
		}
	}
	if _, err := Curves("*X25519:*P-256:*P-384:*P-521:*X25519MLKEM768"); err == nil {
		t.Error("five key shares accepted")
	}
}

func fmtCurves(c []tls.CurveID) string {
	s := make([]string, 0, len(c))
	for _, id := range c {
		s = append(s, id.String())
	}
	return "[" + strings.Join(s, " ") + "]"
}

// The digest names the image resolves, by what it does with them.
func TestFingerprintHashNames(t *testing.T) {
	p := newPKI(t)
	good, _ := p.leaf(t, "alice@example.com", "", false)
	outcome := func(name string) string {
		b := buildWith(t, p, func(st *doveconf.Settings) { st.FingerprintHash = name })
		if b.Err != nil {
			return "context fails"
		}
		if _, _, ok := b.Fingerprints(good); !ok {
			return "fails at use"
		}
		return "works"
	}
	for _, n := range []string{"SHA-1", "SSL3-SHA1", "SSL3-MD5", "MD5-SHA1", "RSA-SHA256", "sha256WithRSAEncryption", "SHA2-512/224", "sha3-256", "2.16.840.1.101.3.4.2.1",
		"ripemd160", "BLAKE2b512", "1.2.156.10197.1.401"} {
		if got := outcome(n); got != "works" {
			t.Errorf("%s: %s", n, got)
		}
	}
	for _, n := range []string{"RSA-MD4", "whirlpool", "shake128", "SHAKE-256"} {
		if got := outcome(n); got != "fails at use" {
			t.Errorf("%s: %s, want it to fail at use", n, got)
		}
	}
	for _, n := range []string{"keccak-256", "null", "SHA2-256/192", "keccak-kmac-128"} {
		if got := outcome(n); got != "context fails" {
			t.Errorf("%s: %s, want the context to fail", n, got)
		}
	}
}

// TRUSTED CERTIFICATE trust settings, X509 CERTIFICATE blocks and a CA file
// without a certificate.
func TestCAFileTypes(t *testing.T) {
	p := newPKI(t)
	in, ik := p.intermediate(t, nil, nil)
	leaf := leafUnder(t, in, ik, nil)
	aux := func(oids ...asn1.ObjectIdentifier) []byte {
		trust, _ := asn1.Marshal(oids)
		v, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: trust})
		return append(append([]byte(nil), in.Raw...), v...)
	}
	for _, c := range []struct {
		name  string
		block *pem.Block
		valid bool
	}{
		{"intermediate marked clientAuth", &pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: aux(oidClientAuth)}, true},
		{"intermediate marked serverAuth", &pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: aux(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1})}, false},
		{"plain intermediate", &pem.Block{Type: "X509 CERTIFICATE", Bytes: in.Raw}, false},
		{"root as X509 CERTIFICATE", &pem.Block{Type: "X509 CERTIFICATE", Bytes: p.ca.Raw}, true},
	} {
		ca := p.write(t, "ca-"+strings.ReplaceAll(c.name, " ", "-")+".pem", c.block)
		b := buildWith(t, p, func(st *doveconf.Settings) { st.CAFile = ca })
		if b.Err != nil {
			t.Fatalf("%s: %v", c.name, b.Err)
		}
		if ok, _ := b.VerifyClient([]*x509.Certificate{leaf, in}, time.Now()); ok != c.valid {
			t.Errorf("%s: valid %v, want %v", c.name, ok, c.valid)
		}
	}
	empty := p.write(t, "empty.pem")
	if err := os.WriteFile(empty, []byte("# no certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := buildWith(t, p, func(st *doveconf.Settings) { st.CAFile = empty })
	if b.Err != nil {
		t.Errorf("CA file without a certificate: %v", b.Err)
	} else if ok, _ := b.VerifyClient([]*x509.Certificate{leaf, in}, time.Now()); ok {
		t.Error("a certificate verified against an empty store")
	}
}

// A server certificate Go's parser refuses fails the load, naming the setting.
func TestGoRefusedCertificatesFailTheLoad(t *testing.T) {
	p := newPKI(t)
	bad := slices.Clone(p.ca.Raw)
	// Turn the CA's PrintableString commonName into one with "_" in it, which Go refuses.
	i := strings.Index(string(bad), "lab CA")
	bad[i+3] = '_'
	ca := p.write(t, "bad-ca.pem", &pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw}, &pem.Block{Type: "CERTIFICATE", Bytes: bad})
	certFile, keyFile := p.server(t)
	// OpenSSL reads the CA file, so a certificate in it that Go refuses changes nothing.
	b, err := NewCache().Build(&doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, CipherList: "HIGH", RequestClientCert: "yes", CAFile: ca, CertUsernameField: "commonName"})
	if err != nil || b.Err != nil {
		t.Errorf("CA file: %v %v", err, b.Err)
	}
	var u *Unsupported
	// A self-signed server certificate with "_" in a PrintableString, which OpenSSL takes.
	sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	name, _ := asn1.Marshal(pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: asn1.RawValue{Tag: asn1.TagPrintableString, Bytes: []byte("lab_test")}}}})
	stmpl := &x509.Certificate{SerialNumber: big.NewInt(5), RawSubject: name, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	sder, err := x509.CreateCertificate(rand.Reader, stmpl, stmpl, &sk.PublicKey, sk)
	if err != nil {
		t.Fatal(err)
	}
	skd, _ := x509.MarshalPKCS8PrivateKey(sk)
	chain := p.write(t, "bad-chain.pem", &pem.Block{Type: "CERTIFICATE", Bytes: sder})
	skFile := p.write(t, "bad-chain.key", &pem.Block{Type: "PRIVATE KEY", Bytes: skd})
	_, err = NewCache().Build(&doveconf.Settings{SSL: "yes", CertFile: chain, KeyFile: skFile, CipherList: "HIGH", RequestClientCert: "no", CertUsernameField: "commonName"})
	if !errors.As(err, &u) || !strings.Contains(err.Error(), "ssl_server_cert_file") {
		t.Errorf("server chain: %v", err)
	}
}

// OBJ_txt2nid takes any object's name.
func TestUsernameFieldNames(t *testing.T) {
	p := newPKI(t)
	alice, _ := p.leaf(t, "alice", "", false)
	for _, n := range []string{"CN", "commonName", "2.5.4.3", "msUPN", "Microsoft User Principal Name", "rsadsi"} {
		if b := buildWith(t, p, func(st *doveconf.Settings) { st.CertUsernameField = n }); b.Err != nil {
			t.Errorf("%s: %v", n, b.Err)
		}
	}
	for _, n := range []string{"UNDEF", "nosuchname", "1.2.3.4.5.6.7", "cn"} {
		if b := buildWith(t, p, func(st *doveconf.Settings) { st.CertUsernameField = n }); b.Err == nil || !strings.Contains(b.Err.Error(), "Invalid ssl_server_cert_username_field: "+n) {
			t.Errorf("%s: %v", n, b.Err)
		}
	}
	b := buildWith(t, p, func(st *doveconf.Settings) { st.CertUsernameField = "msUPN" })
	if ok, u := b.VerifyClient([]*x509.Certificate{alice}, time.Now()); !ok || u != "" {
		t.Errorf("msUPN: %v %q", ok, u)
	}
}

// PEM_read_bio_Parameters takes the first parameter block, and the image's
// rules for the level.
func TestDHFileAsOpenSSLReadsIt(t *testing.T) {
	p := newPKI(t)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kder, _ := x509.MarshalECPrivateKey(ecKey)
	big2048 := new(big.Int).Lsh(big.NewInt(1), 2047)
	big2048.Add(big2048, big.NewInt(1))
	dhDER := func(p *big.Int, l int) []byte {
		v := struct {
			P, G *big.Int
			L    int `asn1:"optional"`
		}{p, big.NewInt(2), l}
		b, _ := asn1.Marshal(v)
		return b
	}
	ecParams, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	q224 := new(big.Int).Lsh(big.NewInt(1), 223)
	dsaParams, _ := asn1.Marshal(struct{ P, Q, G *big.Int }{big2048, q224, big.NewInt(2)})
	small := new(big.Int).Lsh(big.NewInt(1), 511)
	cases := []struct {
		name   string
		blocks []*pem.Block
		level  int
		ok     bool
	}{
		{"certificate then DH, level 2", []*pem.Block{{Type: "CERTIFICATE", Bytes: p.ca.Raw}, {Type: "DH PARAMETERS", Bytes: dhDER(big2048, 0)}}, 2, true},
		{"certificate then DH, level 3", []*pem.Block{{Type: "CERTIFICATE", Bytes: p.ca.Raw}, {Type: "DH PARAMETERS", Bytes: dhDER(big2048, 0)}}, 3, false},
		{"EC key then DH, level 3", []*pem.Block{{Type: "EC PRIVATE KEY", Bytes: kder}, {Type: "DH PARAMETERS", Bytes: dhDER(big2048, 0)}}, 3, false},
		{"EC parameters, level 3", []*pem.Block{{Type: "EC PARAMETERS", Bytes: ecParams}}, 3, true},
		{"DSA parameters, level 3", []*pem.Block{{Type: "DSA PARAMETERS", Bytes: dsaParams}}, 3, false},
		{"DSA parameters, level 2", []*pem.Block{{Type: "DSA PARAMETERS", Bytes: dsaParams}}, 2, true},
		// DH_security_bits takes the private value length: 80 bits, below level 2.
		{"privateValueLength 160, level 2", []*pem.Block{{Type: "DH PARAMETERS", Bytes: dhDER(big2048, 160)}}, 2, false},
		{"privateValueLength 160, level 1", []*pem.Block{{Type: "DH PARAMETERS", Bytes: dhDER(big2048, 160)}}, 1, true},
		{"512-bit DH, level 0", []*pem.Block{{Type: "DH PARAMETERS", Bytes: dhDER(small, 0)}}, 0, false},
		{"certificate only", []*pem.Block{{Type: "CERTIFICATE", Bytes: p.ca.Raw}}, 2, false},
	}
	for _, c := range cases {
		f := p.write(t, "dh-"+strings.ReplaceAll(c.name, " ", "_")+".pem", c.blocks...)
		b := buildWith(t, p, func(st *doveconf.Settings) {
			st.DHFile, st.CipherList = f, fmt.Sprintf("ALL:@SECLEVEL=%d", c.level)
		})
		if (b.Err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, b.Err)
		}
	}
}

func rsaPair(t *testing.T, p *pki, name string) (string, string) {
	rkey, _ := rsa.GenerateKey(rand.Reader, 2048)
	p.serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rkey.PublicKey, rkey)
	return p.write(t, name+".crt", &pem.Block{Type: "CERTIFICATE", Bytes: der}), p.write(t, name+".key", &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rkey)})
}

// The alternative certificate without SNI, of the main one's type, and without a key.
func TestAltCertificateSlots(t *testing.T) {
	p := newPKI(t)
	r1, k1 := rsaPair(t, p, "rsa1")
	r2, k2 := rsaPair(t, p, "rsa2")
	b := buildWith(t, p, func(st *doveconf.Settings) {
		st.RequestClientCert, st.CAFile = "no", ""
		ec, eck := st.CertFile, st.KeyFile
		st.CertFile, st.KeyFile, st.AltCertFile, st.AltKeyFile = r1, k1, ec, eck
	})
	if cfg := cfgOf(b); len(cfg.Certificates) != 0 || cfg.GetCertificate != nil {
		t.Errorf("alternative certificate: %d certificates in the config", len(cfg.Certificates))
	}
	cs, ss := net.Pipe()
	for _, c := range []net.Conn{cs, ss} {
		if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		s := probedServer(b, ss)
		if err := s.HandshakeContext(t.Context()); err != nil {
			t.Error(err)
		}
		_ = s.Close()
	}()
	cl := tls.Client(cs, &tls.Config{RootCAs: p.roots(), ServerName: "lab.test", MaxVersion: tls.VersionTLS12}) // #nosec G402 -- the test needs a TLS 1.2 peer
	if err := cl.HandshakeContext(t.Context()); err != nil {
		t.Error(err)
	} else if cn := cl.ConnectionState().PeerCertificates[0].Subject.CommonName; cn != "lab.test" {
		t.Errorf("TLS 1.2 client without SNI listing ECDSA suites first got %s", cn)
	}
	_ = cs.Close()

	b = buildWith(t, p, func(st *doveconf.Settings) {
		st.RequestClientCert, st.CAFile = "no", ""
		st.CertFile, st.KeyFile, st.AltCertFile, st.AltKeyFile = r1, k1, r2, k2
	})
	if len(b.certs) != 1 || b.certs[0].Leaf.Subject.CommonName != "rsa2" {
		t.Errorf("two RSA certificates: %d, want only rsa2", len(b.certs))
	}
	b = buildWith(t, p, func(st *doveconf.Settings) {
		st.RequestClientCert, st.CAFile = "no", ""
		ec := st.CertFile
		st.CertFile, st.KeyFile, st.AltCertFile, st.AltKeyFile = r1, k1, ec, ""
	})
	if b.Err != nil || len(b.certs) != 1 {
		t.Errorf("EC alternative without a key: %v %d", b.Err, len(b.certs))
	}
	b = buildWith(t, p, func(st *doveconf.Settings) {
		st.RequestClientCert, st.CAFile = "no", ""
		st.CertFile, st.KeyFile, st.AltCertFile, st.AltKeyFile = r1, k1, r2, ""
	})
	if b.Err != nil || len(b.certs) != 0 {
		t.Errorf("RSA alternative without a key: %v %d", b.Err, len(b.certs))
	}
}
