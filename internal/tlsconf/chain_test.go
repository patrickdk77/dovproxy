package tlsconf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
)

// A certificate file with only the leaf gets the chain OpenSSL builds from the
// context's store, which holds ssl_server_ca_file when client certificates are
// requested; a CA key below the security level fails every handshake on that slot.
func TestChainFromStore(t *testing.T) {
	p := newPKI(t)
	b := buildWith(t, p, func(*doveconf.Settings) {})
	if b.Err != nil || len(b.certs) != 1 {
		t.Fatalf("with a request: %v", b.Err)
	}
	if c, err := b.chain(0); err != nil || len(c.Certificate) != 2 || string(c.Certificate[1]) != string(p.ca.Raw) {
		t.Fatalf("with a request: %v %v", c, err)
	}
	b = buildWith(t, p, func(st *doveconf.Settings) { st.RequestClientCert = "no" })
	if c, err := b.chain(0); b.Err != nil || err != nil || len(c.Certificate) != 1 {
		t.Errorf("without a request: %v %v %v", b.Err, c, err)
	}

	weakKey, err := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- a weak key on purpose, to test its refusal
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "weak CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &weakKey.PublicKey, weakKey)
	if err != nil {
		t.Fatal(err)
	}
	weak, _ := x509.ParseCertificate(der)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "lab.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, weak, &leafKey.PublicKey, weakKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(leafKey)
	certFile := p.write(t, "weak-leaf.crt", &pem.Block{Type: "CERTIFICATE", Bytes: leaf})
	keyFile := p.write(t, "weak-leaf.key", &pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	caFile := p.write(t, "weak-ca.pem", &pem.Block{Type: "CERTIFICATE", Bytes: weak.Raw})
	st := doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, RequestClientCert: "yes", CAFile: caFile, CertUsernameField: "commonName"}
	b, err = NewCache().Build(&st)
	if err != nil || b.Err != nil {
		t.Fatalf("RSA-1024 CA: %v %v", err, b.Err)
	}
	if _, err := b.chain(0); err == nil || err.Error() != "ca key too small" {
		t.Fatalf("RSA-1024 CA: %v", err)
	}
	cs, ss := tcpPair(t)
	defer func() { _ = cs.Close() }()
	defer func() { _ = ss.Close() }()
	go func() { _ = tls.Server(ss, serverConfig(b)).HandshakeContext(t.Context()) }()
	if err := cs.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := tls.Client(cs, &tls.Config{InsecureSkipVerify: true}).HandshakeContext(t.Context()); err == nil { // #nosec G402 -- test client with no certificate name to check
		t.Error("handshake on a chain with an RSA-1024 CA")
	}
}

// OpenSSL builds the chain at each handshake, and among the store's
// certificates with the same name and key it takes one valid at that moment. A CA
// certificate that expires while the context lives gives way to its renewal.
func TestChainBuiltAtEachHandshake(t *testing.T) {
	p := newPKI(t)
	t0 := time.Now().Truncate(time.Second)
	ca := func(serial int64, from, until time.Time) *pem.Block {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "lab CA"}, NotBefore: from, NotAfter: until,
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &p.caKey.PublicKey, p.caKey)
		if err != nil {
			t.Fatal(err)
		}
		return &pem.Block{Type: "CERTIFICATE", Bytes: der}
	}
	caFile := p.write(t, "renewal.pem", ca(101, t0.Add(-time.Hour), t0.Add(2*time.Second)), ca(102, t0.Add(time.Second), t0.Add(time.Hour)))
	b := buildWith(t, p, func(st *doveconf.Settings) { st.CAFile = caFile })
	serial := func() int64 {
		cs, ss := tcpPair(t)
		defer func() { _ = cs.Close() }()
		defer func() { _ = ss.Close() }()
		go func() { _ = tls.Server(ss, serverConfig(b)).HandshakeContext(t.Context()) }()
		if err := cs.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		cl := tls.Client(cs, &tls.Config{RootCAs: p.roots(), ServerName: "lab.test"})
		if err := cl.HandshakeContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		pc := cl.ConnectionState().PeerCertificates
		if len(pc) != 2 {
			t.Fatalf("%d certificates", len(pc))
		}
		return pc[1].SerialNumber.Int64()
	}
	if s := serial(); s != 101 {
		t.Errorf("before the old CA certificate expires: serial %d, want 101", s)
	}
	time.Sleep(time.Until(t0.Add(3500 * time.Millisecond)))
	if s := serial(); s != 102 {
		t.Errorf("after it expired: serial %d, want the renewal's 102", s)
	}
}

// A client Certificate message over max_cert_list.
func TestCertListTooLong(t *testing.T) {
	for _, c := range []struct {
		version uint16
		size    int
		long    bool
	}{
		{tls.VersionTLS12, 102394, false}, {tls.VersionTLS12, 102395, true},
		{tls.VersionTLS13, 102391, false}, {tls.VersionTLS13, 102392, true},
	} {
		if got := CertListTooLong(c.version, [][]byte{make([]byte, c.size)}); got != c.long {
			t.Errorf("%x, %d bytes: %v", c.version, c.size, got)
		}
	}
	if !CertListTooLong(tls.VersionTLS12, [][]byte{make([]byte, 51196), make([]byte, 51196)}) {
		t.Error("two certificates over the limit together")
	}
}
