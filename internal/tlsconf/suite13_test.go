package tlsconf

import (
	"crypto/tls"
	"slices"
	"testing"

	"dovproxy/internal/doveconf"
	"dovproxy/internal/ossl"
)

// The probe reports the TLS 1.3 suite OpenSSL chose, at its ServerHello and at its
// HelloRetryRequest: the first of ssl_cipher_suites in the client's order, or with
// ssl_server_prefer_ciphers = server in the list's order. A TLS 1.2 handshake has none.
func TestProbeReportsTheTLS13Suite(t *testing.T) {
	p := newPKI(t)
	certFile, keyFile := p.server(t)
	const ccm = 0x1304
	a256 := tls.TLS_AES_256_GCM_SHA384
	for _, c := range []struct {
		what, prefer, curves string
		hello                []byte
		stop                 ossl.ProbeResult
		suite                uint16
		tls13                bool
	}{
		{"client order", "client", "", rawHello(true, []uint16{ccm, a256}, tls.ECDSAWithP256AndSHA256), ossl.ProbeAccept, ccm, true},
		{"server order", "server", "", rawHello(true, []uint16{ccm, a256}, tls.ECDSAWithP256AndSHA256), ossl.ProbeAccept, a256, true},
		{"HelloRetryRequest", "client", "prime256v1", rawHello(true, []uint16{a256, ccm}, tls.ECDSAWithP256AndSHA256), ossl.ProbeRetry, a256, true},
		{"TLS 1.2", "client", "", rawHello(false, []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}, tls.ECDSAWithP256AndSHA256), ossl.ProbeAccept, 0, false},
	} {
		st := doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, MinProtocol: "TLSv1.2", CipherList: "HIGH", RequestClientCert: "no", CertUsernameField: "commonName",
			CipherSuites: "TLS_AES_256_GCM_SHA384:TLS_AES_128_CCM_SHA256", PreferCiphers: c.prefer, CurveList: c.curves}
		b, err := NewCache().Build(&st)
		if err != nil || b.Err != nil {
			t.Fatalf("%s: %v %v", c.what, err, b)
		}
		pr, err := b.Probe("imap")
		if err != nil {
			t.Fatal(err)
		}
		r, err := pr.Feed(c.hello)
		if r == ossl.ProbeName {
			b.Use(pr)
			r, err = pr.Feed(nil)
		}
		suite, tls13 := pr.Suite13()
		if err != nil || r != c.stop || suite != c.suite || tls13 != c.tls13 {
			t.Errorf("%s: stop %v %v, suite %s, TLS 1.3 %v", c.what, r, err, tls.CipherSuiteName(suite), tls13)
		}
		pr.Free()
	}
}

// TLS13Suite keeps OpenSSL's TLS 1.3 suite as the only one on a copy of the list, and
// fails for a suite the list lacks, so Go never falls back to its own TLS 1.3 suites.
func TestTLS13SuiteNarrowsACopy(t *testing.T) {
	ecdhe := tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	list := []uint16{ecdhe, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_128_GCM_SHA256}
	tmpl := &tls.Config{CipherSuites: slices.Clone(list)}
	cfg := tmpl.Clone()
	if err := TLS13Suite(cfg, tls.TLS_CHACHA20_POLY1305_SHA256); err != nil || !slices.Equal(cfg.CipherSuites, []uint16{ecdhe, tls.TLS_CHACHA20_POLY1305_SHA256}) {
		t.Errorf("TLS_CHACHA20_POLY1305_SHA256: %v %v", cfg.CipherSuites, err)
	}
	if !slices.Equal(tmpl.CipherSuites, list) {
		t.Errorf("the template's list became %v", tmpl.CipherSuites)
	}
	for _, s := range []uint16{0, 0x1304} {
		if err := TLS13Suite(tmpl.Clone(), s); err == nil {
			t.Errorf("suite %#04x: no error", s)
		}
	}
}
