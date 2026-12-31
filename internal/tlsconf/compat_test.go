package tlsconf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
)

// cfgOf is the handshake config with b before and after SNI, nil for a context that
// fails or cannot run in Go's handshake.
func cfgOf(b *Built) *tls.Config {
	if b == nil || b.Err != nil {
		return nil
	}
	c, err := b.HandshakeConfig(b)
	if err != nil {
		return nil
	}
	return c
}

// serverConfig is cfgOf with the certificate check the frontend adds.
func serverConfig(b *Built) *tls.Config {
	tmpl := cfgOf(b)
	if tmpl == nil {
		return nil
	}
	cfg := tmpl.Clone()
	// With one slot OpenSSL can choose only that one; probedServer asks it when there
	// are two.
	if len(cfg.Certificates) == 0 && len(b.certs) == 1 {
		cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return b.Certificate(b.certs[0].Certificate[0]) }
	}
	if cfg.ClientAuth != tls.NoClientCert {
		cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error { // #nosec G123 -- copies the frontend's check, which is what the test compares
			if len(raw) == 0 {
				return nil
			}
			_, err := b.Verify(b, raw)
			return err
		}
	}
	return cfg
}

func raws(chain []*x509.Certificate) [][]byte {
	out := make([][]byte, 0, len(chain))
	for _, c := range chain {
		out = append(out, c.Raw)
	}
	return out
}

// VerifyClient is ssl_iostream_has_valid_cert and the username for a client chain.
func (b *Built) VerifyClient(chain []*x509.Certificate, _ time.Time) (bool, string) {
	v, err := b.Verify(b, raws(chain))
	if err != nil || !v.Valid() {
		return false, ""
	}
	if v.Username == nil {
		return true, ""
	}
	return true, *v.Username
}

// Fingerprints are the two fingerprints auth gets; ok is false when there is no hash
// or it fails.
func (b *Built) Fingerprints(c *x509.Certificate) (cert, pubkey string, ok bool) {
	v, err := b.Verify(b, [][]byte{c.Raw})
	if err != nil || v.FPResult <= 0 {
		return "", "", false
	}
	return v.CertFP, v.PubkeyFP, true
}

var inlinePair = sync.OnceValues(func() (string, string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "inline"}, DNSNames: []string{"lab.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return "inline:" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"inline:" + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
})

// inlineRoots is a pool with inlinePair's certificate, for a client that checks it.
func inlineRoots(t *testing.T) *x509.CertPool {
	t.Helper()
	crt, _ := inlinePair()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(strings.TrimPrefix(crt, "inline:"))) {
		t.Fatal("inlinePair's certificate does not parse")
	}
	return pool
}

func readBack(st doveconf.Settings) (*tls.Config, *Built, error) {
	st.SSL = "yes"
	st.CertFile, st.KeyFile = inlinePair()
	if st.CertUsernameField == "" {
		st.CertUsernameField = "commonName"
	}
	if st.RequestClientCert == "" {
		st.RequestClientCert = "no"
	}
	b, err := NewCache().Build(&st)
	if err != nil {
		return nil, nil, err
	}
	if b.Err != nil {
		return nil, b, b.Err
	}
	c, err := b.HandshakeConfig(b)
	return c, b, err
}

// Ciphers are the TLS 1.2 and older suites Go gets for ssl_cipher_list, and the level.
func Ciphers(list string) ([]uint16, int, error) {
	c, b, err := readBack(doveconf.Settings{CipherList: list})
	if err != nil {
		return nil, 0, err
	}
	return slices.DeleteFunc(slices.Clone(c.CipherSuites), func(id uint16) bool { return !goTLS12Suites[id] }), b.Level(), nil
}

// Curves are the groups Go gets for ssl_curve_list.
func Curves(list string) ([]tls.CurveID, error) {
	c, _, err := readBack(doveconf.Settings{CurveList: list})
	if err != nil {
		return nil, err
	}
	return c.CurvePreferences, nil
}

// MinVersion is the lowest version Go gets for ssl_min_protocol at security level 0.
func MinVersion(s string) (uint16, error) {
	c, _, err := readBack(doveconf.Settings{MinProtocol: s, CipherList: "ALL:@SECLEVEL=0"})
	if err != nil {
		return 0, err
	}
	return c.MinVersion, nil
}

var (
	oidNSCertType   = asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 1, 1}
	oidEmailAddress = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
	oidClientAuth   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
)

// tcpPair is a connected loopback pair. Unlike net.Pipe it buffers, so a server that
// fails the handshake with an alert cannot deadlock against a client still writing.
func tcpPair(t *testing.T) (client, server net.Conn) {
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := l.Accept()
		ch <- c
	}()
	client, err = new(net.Dialer).DialContext(t.Context(), "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return client, <-ch
}

func writeFile(t *testing.T, path string, data []byte) {
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFileT(t *testing.T, path string) []byte {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
