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
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
)

// rawLeaf signs a client certificate under parent and returns its DER, which Go's
// parser may refuse.
func rawLeaf(t *testing.T, parent *x509.Certificate, key any, mut func(*x509.Certificate)) []byte {
	t.Helper()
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
	return der
}

// verifyRaw is VerifyClient on DER certificates.
func verifyRaw(t *testing.T, b *Built, ders ...[]byte) (bool, string) {
	t.Helper()
	v, err := b.Verify(b, ders)
	if err != nil || !v.Valid() {
		return false, ""
	}
	if v.Username == nil {
		return true, ""
	}
	return true, *v.Username
}

func hexDER(t *testing.T, s string) []byte {
	t.Helper()
	out, err := hex.DecodeString(strings.ReplaceAll(s, ":", ""))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// X509v3_addr_validate_path runs, so a leaf with resources its issuer lacks
// is invalid.
func TestRFC3779Resources(t *testing.T) {
	p := newPKI(t)
	b := buildWith(t, p, func(st *doveconf.Settings) { st.RequireCRL = false })
	ipBlocks := pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 7}, Critical: true,
		Value: hexDER(t, "30:0c:30:0a:04:02:00:01:30:04:03:02:00:0a")}
	if ok, _ := verifyRaw(t, b, rawLeaf(t, p.ca, p.caKey, func(c *x509.Certificate) { c.ExtraExtensions = []pkix.Extension{ipBlocks} })); ok {
		t.Error("sbgp-ipAddrBlock not in the issuer's resources: valid")
	}
	if ok, _ := verifyRaw(t, b, rawLeaf(t, p.ca, p.caKey, nil)); !ok {
		t.Error("control: plain leaf invalid")
	}
}

// Extensions OpenSSL marks invalid while caching them make the chain invalid.
func TestInvalidExtensions(t *testing.T) {
	p := newPKI(t)
	b := buildWith(t, p, func(st *doveconf.Settings) { st.RequireCRL = false })
	for name, ext := range map[string]pkix.Extension{
		"negative pathlen on a leaf":  {Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: hexDER(t, "30:03:02:01:ff")},
		"nsCertType not a BIT STRING": {Id: asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 1, 1}, Value: hexDER(t, "04:01:80")},
		"primitive x400Address":       {Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: hexDER(t, "30:05:82:01:61:83:00")},
		"dirName with a VisibleString": {Id: asn1.ObjectIdentifier{2, 5, 29, 17},
			Value: hexDER(t, "30:13:82:01:61:a4:0e:30:0c:31:0a:30:08:06:03:55:04:03:1a:01:78")},
	} {
		if ok, _ := verifyRaw(t, b, rawLeaf(t, p.ca, p.caKey, func(c *x509.Certificate) { c.ExtraExtensions = []pkix.Extension{ext} })); ok {
			t.Errorf("%s: valid", name)
		}
	}
	// A GeneralSubtree minimum that is not a minimal INTEGER.
	nc := func(minimum string) pkix.Extension {
		sub := "82:0b:65:78:61:6d:70:6c:65:2e:63:6f:6d"
		if minimum != "" {
			sub += ":" + minimum
		}
		der := func(tag byte, body []byte) []byte {
			n := len(body)
			if n < 0 || n > 127 {
				t.Fatalf("DER body of %d bytes", n)
				return nil
			}
			return append([]byte{tag, byte(n)}, body...)
		}
		st := der(0x30, hexDER(t, sub))
		perm := der(0xa0, st)
		return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 30}, Critical: true, Value: der(0x30, perm)}
	}
	for minimum, want := range map[string]bool{"": true, "80:02:00:00": false} {
		in, ik := p.intermediate(t, []pkix.Extension{nc(minimum)}, nil)
		leaf := rawLeaf(t, in, ik, func(c *x509.Certificate) { c.DNSNames = []string{"mail.example.com"} })
		if ok, _ := verifyRaw(t, b, leaf, in.Raw); ok != want {
			t.Errorf("subtree minimum %q: valid %v, want %v", minimum, ok, want)
		}
	}
}

func trustedCert(t *testing.T, der []byte, oids ...asn1.ObjectIdentifier) *pem.Block {
	trust, _ := asn1.Marshal(oids)
	v, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: trust})
	return &pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: append(append([]byte(nil), der...), v...)}
}

// With CRL_CHECK_ALL a trust anchor that is not self-signed needs a CRL from
// its own issuer, which no store has.
func TestTrustedIntermediateNeedsItsCRL(t *testing.T) {
	p := newPKI(t)
	in, ik := p.intermediate(t, nil, func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCRLSign })
	leaf := rawLeaf(t, in, ik, nil)
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour)}, in, ik)
	if err != nil {
		t.Fatal(err)
	}
	ca := p.write(t, "trusted-int.pem", trustedCert(t, in.Raw, oidClientAuth), &pem.Block{Type: "X509 CRL", Bytes: crl})
	for require, want := range map[bool]bool{true: false, false: true} {
		b := buildWith(t, p, func(st *doveconf.Settings) { st.CAFile, st.RequireCRL = ca, require })
		if ok, _ := verifyRaw(t, b, leaf, in.Raw); ok != want {
			t.Errorf("ssl_server_require_crl %v: valid %v, want %v", require, ok, want)
		}
	}
}

// A trust setting for clientAuth skips the anchor's purpose check, and an
// anchor that is not self-issued has no validity check.
func TestTrustedAnchorChecks(t *testing.T) {
	p := newPKI(t)
	for name, mut := range map[string]func(*x509.Certificate){
		"serverAuth-only anchor": func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
		"expired anchor": func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
		},
	} {
		in, ik := p.intermediate(t, nil, mut)
		leaf := rawLeaf(t, in, ik, nil)
		ca := p.write(t, "anchor.pem", trustedCert(t, in.Raw, oidClientAuth))
		b := buildWith(t, p, func(st *doveconf.Settings) { st.CAFile, st.RequireCRL = ca, false })
		if ok, _ := verifyRaw(t, b, leaf, in.Raw); !ok {
			t.Errorf("%s: invalid", name)
		}
	}
}

// A constructed string's content is what OpenSSL keeps, for the username and
// for name constraints.
func TestConstructedNameStrings(t *testing.T) {
	p := newPKI(t)
	b := buildWith(t, p, func(st *doveconf.Settings) { st.RequireCRL = false })
	part := func(s string) []byte { v, _ := asn1.Marshal(asn1.RawValue{Tag: 4, Bytes: []byte(s)}); return v }
	cons := func(tag int, a, c string) asn1.RawValue {
		return asn1.RawValue{Tag: tag, IsCompound: true, Bytes: append(part(a), part(c)...)}
	}
	name, _ := asn1.Marshal(pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: cons(12, "ali", "ce")}}})
	if ok, u := verifyRaw(t, b, rawLeaf(t, p.ca, p.caKey, func(c *x509.Certificate) { c.RawSubject = name })); !ok || u != "alice" {
		t.Errorf("constructed commonName: %v %q", ok, u)
	}
	excl := func(c *x509.Certificate) { c.ExcludedEmailAddresses = []string{"evil.test"} }
	in, ik := p.intermediate(t, nil, excl)
	mail, _ := asn1.Marshal(pkix.RDNSequence{{{Type: oidEmailAddress, Value: cons(22, "bob@e", "vil.test")}}})
	if ok, _ := verifyRaw(t, b, rawLeaf(t, in, ik, func(c *x509.Certificate) { c.RawSubject = mail }), in.Raw); ok {
		t.Error("an excluded email in a constructed IA5String passed the name constraints")
	}
}

// A malformed PEM block fails the whole CA or certificate file, and the context fails
// with Dovecot's text for a context that fails to load.
func TestMalformedPEMFailsTheFile(t *testing.T) {
	p := newPKI(t)
	good := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw})
	bad := p.write(t, "bad-ca.pem")
	writeFile(t, bad, append(append([]byte{}, good...), []byte("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")...))
	b := buildWith(t, p, func(st *doveconf.Settings) { st.CAFile = bad })
	if b.Err == nil || !strings.HasPrefix(b.Err.Error(), "Couldn't initialize SSL server context: Couldn't parse ssl_server_ca_file: ") {
		t.Errorf("CA file with bad base64: %v", b.Err)
	}
	certFile, keyFile := p.server(t)
	chain := readFileT(t, certFile)
	lines := strings.Split(string(good), "\n")
	cut := p.write(t, "cut-chain.pem")
	writeFile(t, cut, append(chain, []byte(strings.Join(lines[:5], "\n")+"\n")...))
	b = buildWith(t, p, func(st *doveconf.Settings) {
		st.CertFile, st.KeyFile, st.RequestClientCert, st.CAFile = cut, keyFile, "no", ""
	})
	if b.Err == nil || !strings.HasPrefix(b.Err.Error(), "Couldn't initialize SSL server context: Can't load SSL certificate (ssl_server_cert_file setting): ") {
		t.Errorf("chain cut short: %v", b.Err)
	}
}

// Ssl_options and the security level decide the tickets; compression
// has no method in the image's library; ssl_crypto_device cannot reach Go's handshake.
func TestSSLOptionsAndTickets(t *testing.T) {
	for opts, disabled := range map[string]bool{"": false, "no_ticket": true, "NO_TICKET, compression": true, "compression": false} {
		c, _, err := readBack(doveconf.Settings{SSLOptions: opts})
		if err != nil || c.SessionTicketsDisabled != disabled {
			t.Errorf("ssl_options %q: tickets disabled %v %v", opts, c != nil && c.SessionTicketsDisabled, err)
		}
	}
	if c, _, err := readBack(doveconf.Settings{CipherList: "ALL:@SECLEVEL=3"}); err != nil || !c.SessionTicketsDisabled {
		t.Errorf("level 3 refuses SSL_SECOP_TICKET: %v", err)
	}
	var u *Unsupported
	if _, _, err := readBack(doveconf.Settings{CryptoDevice: "legacy"}); !errors.As(err, &u) || !strings.Contains(err.Error(), "ssl_crypto_device") {
		t.Errorf("ssl_crypto_device: %v", err)
	}
}

// OBJ_txt2obj reads a dotted OID with a2d_ASN1_OBJECT's rules.
func TestUsernameFieldOIDForms(t *testing.T) {
	p := newPKI(t)
	crt := p.client(t, pkix.Name{CommonName: "alice"})
	for _, f := range []string{"2.5.4.03", "2 5 4 3"} {
		b := buildWith(t, p, func(st *doveconf.Settings) { st.CertUsernameField, st.RequireCRL = f, false })
		if b.Err != nil {
			t.Errorf("%q: %v", f, b.Err)
			continue
		}
		if ok, u := b.VerifyClient([]*x509.Certificate{crt}, time.Now()); !ok || u != "alice" {
			t.Errorf("%q: %v %q", f, ok, u)
		}
	}
}

// An alternative certificate for the main key keeps that key, and an
// alternative chain with a weak intermediate fails the context.
func TestAltCertificateWithoutKey(t *testing.T) {
	p := newPKI(t)
	certFile, keyFile := p.server(t)
	// buildWith writes srv.crt and srv.key again, so keep this pair under other names.
	certFile = p.write(t, "main.crt", &pem.Block{Type: "CERTIFICATE", Bytes: readPEM(t, certFile)})
	keyFile = p.write(t, "main.key", &pem.Block{Type: "EC PRIVATE KEY", Bytes: readPEM(t, keyFile)})
	srvKey := readKey(t, keyFile)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(4242), Subject: pkix.Name{CommonName: "renewed"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &srvKey.PublicKey, p.caKey)
	renewed := p.write(t, "renewed.crt", &pem.Block{Type: "CERTIFICATE", Bytes: der})
	b := buildWith(t, p, func(st *doveconf.Settings) {
		st.CertFile, st.KeyFile, st.AltCertFile, st.AltKeyFile, st.RequestClientCert, st.CAFile = certFile, keyFile, renewed, "", "no", ""
	})
	if b.Err != nil || len(b.certs) != 1 || b.certs[0].Leaf.Subject.CommonName != "renewed" {
		t.Errorf("same-key alternative without a key: %v %d", b.Err, len(b.certs))
	}
	wk, _ := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- a weak key on purpose, to test its refusal
	wt := &x509.Certificate{SerialNumber: big.NewInt(1024), Subject: pkix.Name{CommonName: "weak int"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	wder, _ := x509.CreateCertificate(rand.Reader, wt, wt, &wk.PublicKey, wk)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	alt, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "alt"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, wt, &ek.PublicKey, wk)
	altFile := p.write(t, "alt-chain.crt", &pem.Block{Type: "CERTIFICATE", Bytes: alt}, &pem.Block{Type: "CERTIFICATE", Bytes: wder})
	b = buildWith(t, p, func(st *doveconf.Settings) {
		st.AltCertFile, st.AltKeyFile, st.RequestClientCert, st.CAFile = altFile, "", "no", ""
	})
	if b.Err == nil || !strings.Contains(b.Err.Error(), "ca key too small") {
		t.Errorf("alternative chain with a 1024-bit intermediate: %v", b.Err)
	}
}

func readPEM(t *testing.T, path string) []byte {
	blk, _ := pem.Decode(readFileT(t, path))
	return blk.Bytes
}

func readKey(t *testing.T, path string) *ecdsa.PrivateKey {
	blk, _ := pem.Decode(readFileT(t, path))
	k, err := x509.ParseECPrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// A client chain signed with DSA verifies, as OpenSSL rates a 2048-bit DSA
// key at 112 bits. testdata/dsa-ca.pem and dsa-leaf.pem come from the openssl tool,
// because crypto/x509 cannot sign with DSA.
func TestDSASignedClientChain(t *testing.T) {
	p := newPKI(t)
	b := buildWith(t, p, func(st *doveconf.Settings) { st.CAFile, st.RequireCRL = "testdata/dsa-ca.pem", false })
	if ok, u := verifyRaw(t, b, readPEM(t, "testdata/dsa-leaf.pem")); !ok || u != "alice" {
		t.Errorf("DSA-signed client chain: %v %q", ok, u)
	}
}

// M1 and U2: OpenSSL issues TLS 1.3 tickets even without stateless ones, and TLS 1.2
// ones only with them. No session resumes, as with the image's single-use login
// processes, and a saved session never gets an alert, with or without a certificate
// request.
func TestTLS13TicketsWithoutStatelessOnes(t *testing.T) {
	for _, c := range []struct {
		opts, request string
		version       uint16
		ticket        bool
	}{
		{"", "no", tls.VersionTLS12, true},
		{"", "no", tls.VersionTLS13, true},
		{"no_ticket", "no", tls.VersionTLS12, false},
		{"no_ticket", "no", tls.VersionTLS13, true},
		{"", "any-cert", tls.VersionTLS12, true},
		{"no_ticket", "any-cert", tls.VersionTLS13, true},
	} {
		_, b, err := readBack(doveconf.Settings{SSLOptions: c.opts, RequestClientCert: c.request})
		if err != nil {
			t.Fatal(err)
		}
		cache := &putCounter{ClientSessionCache: tls.NewLRUClientSessionCache(4)}
		for i := 0; i < 2; i++ {
			cache.puts = 0
			cs, ss := tcpPair(t)
			cfg := serverConfig(b)
			b.Resumption(cfg, []uint16{c.version})
			done := make(chan error, 1)
			go func() {
				s := tls.Server(ss, cfg)
				err := s.HandshakeContext(t.Context())
				if err == nil {
					_, err = s.Write([]byte("x"))
				}
				_ = ss.Close()
				done <- err
			}()
			if err := cs.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			cl := tls.Client(cs, &tls.Config{ServerName: "lab.test", RootCAs: inlineRoots(t), ClientSessionCache: cache, MinVersion: c.version, MaxVersion: c.version})
			if err := cl.HandshakeContext(t.Context()); err != nil {
				t.Fatalf("%q %s %x, handshake %d: %v", c.opts, c.request, c.version, i, err)
			}
			if _, err := cl.Read(make([]byte, 1)); err != nil {
				t.Fatalf("%q %s %x, handshake %d: read: %v", c.opts, c.request, c.version, i, err)
			}
			if err := <-done; err != nil || cl.ConnectionState().DidResume {
				t.Errorf("%q %s %x, handshake %d: server %v, resumed %v", c.opts, c.request, c.version, i, err, cl.ConnectionState().DidResume)
			}
			// A session saved by this handshake, not one left from the first.
			if ok := cache.puts > 0; ok != c.ticket {
				t.Errorf("%q %s %x, handshake %d: ticket %v, want %v", c.opts, c.request, c.version, i, ok, c.ticket)
			}
			_ = cs.Close()
		}
	}
}

// putCounter counts the sessions a client saves; Go's client deletes one only when a
// handshake fails.
type putCounter struct {
	tls.ClientSessionCache
	puts int
}

func (p *putCounter) Put(key string, cs *tls.ClientSessionState) {
	if cs != nil {
		p.puts++
	}
	p.ClientSessionCache.Put(key, cs)
}
