package replicate

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// The link offers SecP384r1MLKEM1024 and MLKEM1024 with Go's default suites. Through
// the link's own HTTP/2 server and its client: two sides of this build agree on
// SecP384r1MLKEM1024 with no HelloRetryRequest, a peer of v0.3.2, which offers only
// SecP384r1MLKEM1024, gets it as a client and as a server, a CNSA 2.0 peer, with only
// MLKEM1024, only TLS_AES_256_GCM_SHA384 and an ML-DSA-87 certificate, gets both as a
// client and as a server, a peer that offers only TLS_AES_128_GCM_SHA256 gets it as a
// client and as a server, and a peer that offers only X25519MLKEM768 fails.
func TestLinkTLSKeyExchange(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second})
	rb := b.build()
	srv, err := rb.listen(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	client := rb.tf.clientConfig("127.0.0.1")
	with := func(c *tls.Config, suites []uint16, curves ...tls.CurveID) *tls.Config {
		c = c.Clone()
		c.CipherSuites, c.CurvePreferences = suites, curves
		return c
	}
	// peer runs another side's link server, with the link's server config changed by
	// set.
	peer := func(set func(*tls.Config)) string {
		c := rb.tf.serverConfig()
		set(c)
		ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ps := &http.Server{TLSConfig: c, ReadHeaderTimeout: 5 * time.Second, Handler: http.NotFoundHandler()}
		go func() {
			if err := ps.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("the peer's link server: %v", err)
			}
		}()
		t.Cleanup(func() { _ = ps.Close() })
		return ln.Addr().String()
	}
	v032 := peer(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024} })
	cnsa := peer(func(c *tls.Config) {
		c.MinVersion, c.CurvePreferences, c.CipherSuites = tls.VersionTLS13, []tls.CurveID{tls.MLKEM1024}, []uint16{tls.TLS_AES_256_GCM_SHA384}
	})
	aes128only := peer(func(c *tls.Config) {
		c.MinVersion, c.CipherSuites = tls.VersionTLS13, []uint16{tls.TLS_AES_128_GCM_SHA256}
	})
	x25519 := peer(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} })
	hybrid, mlkem, aes256, aes128 := tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.TLS_AES_256_GCM_SHA384, tls.TLS_AES_128_GCM_SHA256
	for _, tc := range []struct {
		name  string
		addr  string
		tc    *tls.Config
		curve tls.CurveID
		suite uint16
		retry bool
	}{
		{"both sides", b.cfg.Listen, client, hybrid, 0, false},
		{"a client of v0.3.2", b.cfg.Listen, with(client, nil, hybrid), hybrid, 0, false},
		{"a server of v0.3.2", v032, client, hybrid, 0, false},
		{"a CNSA 2.0 client", b.cfg.Listen, with(client, []uint16{aes256}, mlkem), mlkem, aes256, false},
		{"a CNSA 2.0 server", cnsa, client, mlkem, aes256, true},
		{"a client that offers only TLS_AES_128_GCM_SHA256", b.cfg.Listen, with(client, []uint16{aes128}, client.CurvePreferences...), hybrid, aes128, false},
		{"a server that offers only TLS_AES_128_GCM_SHA256", aes128only, client, hybrid, aes128, false},
		{"a client that offers only X25519MLKEM768", b.cfg.Listen, with(client, nil, tls.X25519MLKEM768), 0, 0, false},
		{"a server that offers only X25519MLKEM768", x25519, client, 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPeerClient(tc.addr, tc.tc)
			defer p.http.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := p.http.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, res.Body)
				_ = res.Body.Close()
			}
			switch {
			case tc.curve != 0 && err != nil:
				t.Fatal(err)
			case tc.curve != 0 && (res.TLS.CurveID != tc.curve || tc.suite != 0 && res.TLS.CipherSuite != tc.suite || res.TLS.HelloRetryRequest != tc.retry):
				t.Fatalf("key exchange %v, suite %s, HelloRetryRequest %v", res.TLS.CurveID, tls.CipherSuiteName(res.TLS.CipherSuite), res.TLS.HelloRetryRequest)
			case tc.curve == 0 && err == nil:
				t.Fatalf("the handshake worked with %v", res.TLS.CurveID)
			}
		})
	}
}
