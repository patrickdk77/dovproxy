package frontend

import (
	"crypto/tls"
	"net/netip"
	"strings"
	"testing"

	"dovproxy/internal/doveconf"
	"dovproxy/internal/tlsconf"
)

// The TLS 1.3 suite is OpenSSL's choice: the first suite in the client's order that
// ssl_cipher_suites holds, or with ssl_server_prefer_ciphers = server the first in
// ssl_cipher_suites order that the client offers. The client orders are the ones the
// lab compared with Dovecot 2.4.5; the last is openssl s_client's default.
func TestTLS13SuiteFollowsOpenSSL(t *testing.T) {
	a128, a256, cc := tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256
	orders := [][]uint16{{a128, a256, cc}, {a256, a128, cc}, {cc, a128, a256}, {cc, a256, a128}, {a256, cc, a128}}
	for _, c := range []struct {
		prefer, suites string
		want           []uint16
	}{
		{"client", "", []uint16{a128, a256, cc, cc, a256}},
		{"server", "", []uint16{a256, a256, a256, a256, a256}},
		{"client", "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384", []uint16{a128, a256, cc, cc, a256}},
		{"server", "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384", []uint16{cc, cc, cc, cc, cc}},
	} {
		set := withSSL(t, "TLSv1.2", chDefaultCiphers, func(st *doveconf.Settings) {
			st.PreferCiphers, st.CipherSuites = c.prefer, c.suites
		})
		h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), set)
		for i, order := range orders {
			_, tc := tlsClient(t, h, &tls.Config{MinVersion: tls.VersionTLS13, CipherSuites: order})
			if err := tc.HandshakeContext(t.Context()); err != nil {
				t.Errorf("prefer %s, ssl_cipher_suites %q, client %v: %v", c.prefer, c.suites, suiteNames(order), err)
				continue
			}
			if got := tc.ConnectionState().CipherSuite; got != c.want[i] {
				t.Errorf("prefer %s, ssl_cipher_suites %q, client %v: %s, want %s", c.prefer, c.suites, suiteNames(order),
					tls.CipherSuiteName(got), tls.CipherSuiteName(c.want[i]))
			}
		}
	}
}

// The suite stays OpenSSL's choice across an SNI switch, where the list comes from the
// SNI name's context and ssl_server_prefer_ciphers from the context before SNI, and
// across a HelloRetryRequest. A client whose only suite in common with the list is
// TLS_AES_128_CCM_SHA256, which OpenSSL picks and Go lacks, fails the handshake instead
// of getting a suite the list leaves out.
func TestTLS13SuiteAfterSNIAndRetry(t *testing.T) {
	a128, a256, cc := tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256
	const ccAES256 = "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384"
	sni := func(prefer, namedPrefer, namedSuites string) func(*Deps, *Config) {
		return func(_ *Deps, cfg *Config) {
			named := cfg.Snap.Settings("imap", netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1"), "alt.lab.test")
			c := tlsconf.NewCache()
			for _, st := range cfg.Snap.AllSettings() {
				st.MinProtocol, st.CipherList, st.PreferCiphers = "TLSv1.2", chDefaultCiphers, prefer
				if st == named {
					st.PreferCiphers, st.CipherSuites = namedPrefer, namedSuites
				}
				b, err := c.Build(st)
				if err != nil {
					t.Fatal(err)
				}
				cfg.TLS[st] = b
			}
		}
	}
	for _, c := range []struct {
		what  string
		set   func(*Deps, *Config)
		cfg   *tls.Config
		want  uint16
		retry bool
	}{
		{"SNI to other suites, prefer client", sni("client", "client", ccAES256),
			&tls.Config{ServerName: "alt.lab.test", CipherSuites: []uint16{a128, a256, cc}}, a256, false},
		{"SNI to other suites, prefer server", sni("server", "server", ccAES256),
			&tls.Config{ServerName: "alt.lab.test", CipherSuites: []uint16{a128, a256, cc}}, cc, false},
		{"SNI to other suites and prefer server, prefer client before SNI", sni("client", "server", ccAES256),
			&tls.Config{ServerName: "alt.lab.test", CipherSuites: []uint16{a128, a256, cc}}, a256, false},
		{"SNI to other suites and prefer client, prefer server before SNI", sni("server", "client", ccAES256),
			&tls.Config{ServerName: "alt.lab.test", CipherSuites: []uint16{a128, a256, cc}}, cc, false},
		{"HelloRetryRequest, prefer client", sni("client", "client", ""),
			&tls.Config{CipherSuites: []uint16{a256, a128, cc}, CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519}}, a256, true},
		{"HelloRetryRequest, prefer server", sni("server", "server", ""),
			&tls.Config{CipherSuites: []uint16{a128, a256, cc}, CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519}}, a256, true},
	} {
		h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), c.set)
		c.cfg.MinVersion = tls.VersionTLS13
		_, tc := tlsClient(t, h, c.cfg)
		if err := tc.HandshakeContext(t.Context()); err != nil {
			t.Errorf("%s: %v", c.what, err)
			continue
		}
		if st := tc.ConnectionState(); st.CipherSuite != c.want || st.HelloRetryRequest != c.retry {
			t.Errorf("%s: %s, HelloRetryRequest %v; want %s", c.what, tls.CipherSuiteName(st.CipherSuite), st.HelloRetryRequest, tls.CipherSuiteName(c.want))
		}
	}
	hello := chTLS13(t)
	hello.suites = []uint16{0x1304, a128}
	if got := chAnswer(t, hello.bytes(), withSSL(t, "TLSv1.2", chDefaultCiphers, func(st *doveconf.Settings) {
		st.CipherSuites = "TLS_AES_128_CCM_SHA256:TLS_AES_256_GCM_SHA384"
	})); !strings.HasPrefix(got, "alert ") {
		t.Errorf("a client that shares only TLS_AES_128_CCM_SHA256 with the list: %s", got)
	}
}

func suiteNames(ids []uint16) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, tls.CipherSuiteName(id))
	}
	return out
}
