package frontend

import (
	"crypto/x509"
	"sync"
	"testing"
)

// testNoSNI is the name a test client checks a certificate against when it sends no
// SNI: Go sends none for an IP address, and the test certificates carry this one.
const testNoSNI = "127.0.0.1"

var (
	testTrustMu sync.Mutex
	testTrusted = x509.NewCertPool()
)

// testTrust adds der, a certificate a test server presents, to the pool the test
// clients check servers against.
func testTrust(t *testing.T, der []byte) {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	testTrustMu.Lock()
	testTrusted.AddCert(c)
	testTrustMu.Unlock()
}

// testRoots is the pool of every certificate the test servers present.
func testRoots() *x509.CertPool {
	testTrustMu.Lock()
	defer testTrustMu.Unlock()
	return testTrusted.Clone()
}
