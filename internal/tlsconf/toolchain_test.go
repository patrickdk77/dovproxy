package tlsconf

import (
	"errors"
	"strings"
	"testing"

	"dovproxy/internal/doveconf"
)

// The toolchain the tests run on carries scripts/go-tls13-suites.diff, so both halves
// of the check pass.
func TestToolchainHonorsTLS13Suites(t *testing.T) {
	if !offersOnlyItsSuites() {
		t.Error("a client offered TLS 1.3 suites its CipherSuites leaves out")
	}
	if !picksFromItsSuites() {
		t.Error("a server picked a TLS 1.3 suite its CipherSuites leaves out")
	}
}

// When the check fails, an ssl_cipher_suites that leaves out a TLS 1.3 suite Go has
// fails the load, and one that lists all three loads.
func TestToolchainCheckFailedKeepsTheRefusal(t *testing.T) {
	old := tls13Suites
	tls13Suites = func() bool { return false }
	t.Cleanup(func() { tls13Suites = old })
	p := newPKI(t)
	certFile, keyFile := p.server(t)
	st := doveconf.Settings{SSL: "yes", CertFile: certFile, KeyFile: keyFile, MinProtocol: "TLSv1.2", CipherList: "HIGH", RequestClientCert: "no", CertUsernameField: "commonName",
		CipherSuites: "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"}
	var u *Unsupported
	if _, err := NewCache().Build(&st); !errors.As(err, &u) || !strings.Contains(err.Error(), "leaves out TLS_CHACHA20_POLY1305_SHA256") {
		t.Errorf("a list without TLS_CHACHA20_POLY1305_SHA256: %v", err)
	}
	st.CipherSuites = "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"
	if b, err := NewCache().Build(&st); err != nil || b.Err != nil {
		t.Errorf("a list with every Go suite: %v %v", b, err)
	}
}
