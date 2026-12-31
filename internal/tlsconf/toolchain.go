package tlsconf

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"slices"
	"sync"
	"time"
)

// tls13Suites reports whether this binary's crypto/tls honors TLS 1.3 suites in
// Config.CipherSuites, as scripts/go-tls13-suites.diff makes it do. Without that Go
// always offers and accepts its three TLS 1.3 suites, so a context must list all three.
// It runs at the first Build that needs it, once.
var tls13Suites = sync.OnceValue(func() bool { return offersOnlyItsSuites() && picksFromItsSuites() })

const checkName = "toolchain-check.invalid"

// offersOnlyItsSuites checks that a client with CipherSuites [TLS_AES_256_GCM_SHA384]
// offers only that TLS 1.3 suite.
func offersOnlyItsSuites() bool {
	var offered []uint16
	server := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveP384},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			offered = slices.DeleteFunc(slices.Clone(h.CipherSuites), func(id uint16) bool { return id>>8 != 0x13 })
			return nil, errors.New("seen")
		}}
	client := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: checkName, CurvePreferences: []tls.CurveID{tls.CurveP384},
		CipherSuites: []uint16{tls.TLS_AES_256_GCM_SHA384}}
	_, _ = checkHandshake(client, server)
	return slices.Equal(offered, []uint16{tls.TLS_AES_256_GCM_SHA384})
}

// picksFromItsSuites checks that a server with CipherSuites [TLS_AES_256_GCM_SHA384]
// picks it from a client that lists TLS_AES_128_GCM_SHA256 first.
func picksFromItsSuites() bool {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return false
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{checkName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return false
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return false
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	server := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveP384}, SessionTicketsDisabled: true,
		CipherSuites: []uint16{tls.TLS_AES_256_GCM_SHA384}, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	client := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: checkName, RootCAs: roots, CurvePreferences: []tls.CurveID{tls.CurveP384},
		CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384}}
	st, err := checkHandshake(client, server)
	return err == nil && st.CipherSuite == tls.TLS_AES_256_GCM_SHA384
}

// checkHandshake runs a handshake in memory, each side in its own goroutine, both
// bounded by a deadline, and returns the client's state and the first error.
func checkHandshake(client, server *tls.Config) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, b := net.Pipe()
	end, _ := ctx.Deadline()
	_ = a.SetDeadline(end)
	_ = b.SetDeadline(end)
	cc, sc := tls.Client(a, client), tls.Server(b, server)
	var cerr, serr error
	var wg sync.WaitGroup
	wg.Go(func() {
		cerr = cc.HandshakeContext(ctx)
		_ = a.Close()
	})
	wg.Go(func() {
		serr = sc.HandshakeContext(ctx)
		_ = b.Close()
	})
	wg.Wait()
	return cc.ConnectionState(), errors.Join(cerr, serr)
}
