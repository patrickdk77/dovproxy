package frontend

import (
	"crypto/tls"
	"errors"
	"testing"

	"dovproxy/internal/doveconf"
)

// A check of the second ClientHello that is still waiting when crypto/tls's
// handshake returns fails the handshake, and the hook goes before the probe is freed.
func TestSecondCheckLeftFailsHandshake(t *testing.T) {
	c := &alertConn{second: func() error { panic("the second check ran after the handshake") }}
	if err := c.handshakeDone(nil); err == nil || c.second != nil {
		t.Errorf("a handshake that ended with the second check waiting: %v, hook kept %v", err, c.second != nil)
	}
	failed := errors.New("handshake failed")
	c = &alertConn{second: func() error { return nil }}
	if err := c.handshakeDone(failed); !errors.Is(err, failed) || c.second != nil {
		t.Errorf("a failed handshake: %v, hook kept %v", err, c.second != nil)
	}
	c = &alertConn{}
	if err := c.handshakeDone(nil); err != nil {
		t.Errorf("a handshake with no second check: %v", err)
	}
}

// With ssl_server_alt_cert_file the session serves the certificate OpenSSL
// chose for the ClientHello.
func TestAltCertificateFromProbe(t *testing.T) {
	dir := t.TempDir()
	rsaCert, rsaKey := writeRSASelfSigned(t, dir, "lab-rsa")
	ecCert, ecKey := writeSelfSigned(t, dir, "lab-ec")
	alt := withSSL(t, "TLSv1.2", chDefaultCiphers, func(st *doveconf.Settings) {
		st.CertFile, st.KeyFile, st.AltCertFile, st.AltKeyFile = rsaCert, rsaKey, ecCert, ecKey
	})
	suites := func(s ...uint16) []byte {
		h := chTLS12(0x0303)
		h.suites = s
		return h.bytes()
	}
	checkAnswers(t, []chCase{
		{"TLS 1.2, ECDHE-RSA first", suites(0xc02f, 0xc02b), "ServerHello exts 11 cert lab-rsa"},
		{"TLS 1.2, ECDHE-ECDSA first", suites(0xc02b, 0xc02f), "ServerHello exts 11 cert lab-ec"},
	}, alt)
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), alt)
	for _, c := range []struct {
		suite uint16
		want  string
	}{{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "lab-rsa"}, {tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, "lab-ec"}} {
		_, tc := tlsClient(t, h, &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{c.suite}}) // #nosec G402 -- the suite comes from the test's table
		if err := tc.HandshakeContext(t.Context()); err != nil {
			t.Errorf("TLS 1.2 client with only %s: %v", tls.CipherSuiteName(c.suite), err)
		} else if cn := tc.ConnectionState().PeerCertificates[0].Subject.CommonName; cn != c.want {
			t.Errorf("TLS 1.2 client with only %s: %s, want %s", tls.CipherSuiteName(c.suite), cn, c.want)
		}
	}
	// Go's client lists rsa_pss_rsae_sha256 first, and OpenSSL follows the client.
	_, tc := tlsClient(t, h, &tls.Config{MinVersion: tls.VersionTLS13})
	if err := tc.HandshakeContext(t.Context()); err != nil {
		t.Errorf("TLS 1.3: %v", err)
	} else if cn := tc.ConnectionState().PeerCertificates[0].Subject.CommonName; cn != "lab-rsa" {
		t.Errorf("TLS 1.3: %s, want lab-rsa", cn)
	}
}
