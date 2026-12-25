package frontend

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
	"dovproxy/internal/tlsconf"
)

// tlsByFile loads fixture, or keeps the sample fixture with "", and gives each context a
// certificate whose common name is the base name of its cert_file, with the CA file a
// certificate of its own. A context whose cert_file has one of the names broken fails
// to load. Every context trusts the loopback network, for XCLIENT and PROXY headers.
func tlsByFile(t *testing.T, fixture string, broken ...string) func(*Deps, *Config) {
	dir := t.TempDir()
	made := map[string][2]string{}
	cert := func(name string) [2]string {
		if c, ok := made[name]; ok {
			return c
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		kder, _ := x509.MarshalECPrivateKey(key)
		c := [2]string{filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")}
		for i, b := range []*pem.Block{{Type: "CERTIFICATE", Bytes: der}, {Type: "EC PRIVATE KEY", Bytes: kder}} {
			if err := os.WriteFile(c[i], pem.EncodeToMemory(b), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		made[name] = c
		return c
	}
	return func(_ *Deps, cfg *Config) {
		if fixture != "" {
			fx, err := doveconf.ReadFixture(mustRead(t, "../doveconf/testdata/"+fixture))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Snap, err = (&doveconf.Loader{Runner: fx}).Load(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		loopback := []doveconf.Network{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}
		c := tlsconf.NewCache()
		for _, st := range cfg.Snap.AllSettings() {
			st.LoginTrustedNetworks, st.HAProxyTrustedNetworks = loopback, loopback
			name := strings.TrimSuffix(filepath.Base(st.CertFile), ".crt")
			kc := cert(name)
			st.CertFile, st.KeyFile, st.DHFile, st.AltCertFile, st.AltKeyFile = kc[0], kc[1], "", "", ""
			if st.CAFile != "" {
				st.CAFile = cert("ca")[0]
			}
			if slices.Contains(broken, name) {
				cfg.TLS[st] = &tlsconf.Built{Settings: st, Err: errors.New("the test's broken context")}
				continue
			}
			b, err := c.Build(st)
			if err != nil {
				t.Fatal(err)
			}
			cfg.TLS[st] = b
		}
	}
}

// lmtpTLSName runs a PROXY connection with hdr, the commands cmds, STARTTLS unless the
// listener runs TLS itself, and a handshake with the server name sni. It returns the
// certificate's common name, with "request" after it where the server asked for a
// client certificate, or what failed.
func lmtpTLSName(h *harness, implicit bool, hdr string, sni string, cmds ...string) string {
	cl := h.dialFrom("127.0.0.2")
	cl.send(hdr)
	if !implicit {
		if g, err := cl.tryLine(5 * time.Second); err != nil {
			return "no greeting"
		} else if !strings.HasPrefix(g, "220 ") {
			return "greeting " + g
		}
		for _, c := range cmds {
			cl.send(c + "\r\n")
			if l := readSMTP(cl.r); !strings.HasPrefix(l, "220 ") {
				return c + ": " + l
			}
		}
		cl.send("STARTTLS\r\n")
		if g := readSMTP(cl.r); g != "220 2.0.0 Begin TLS negotiation now.\r\n" {
			return "STARTTLS " + strings.TrimSpace(g)
		}
	}
	requested := ""
	tc := tls.Client(&bufConn{Conn: cl.c, r: cl.r}, &tls.Config{InsecureSkipVerify: true, ServerName: sni, // #nosec G402 -- test client; the test reads which certificate the server sends
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			requested = " request"
			return &tls.Certificate{}, nil
		}})
	if err := tc.HandshakeContext(h.t.Context()); err != nil {
		return "handshake failed"
	}
	return tc.ConnectionState().PeerCertificates[0].Subject.CommonName + requested
}

func proxyV1(src, dst string) string { return fmt.Sprintf("PROXY TCP4 %s %s 41000 24\r\n", src, dst) }

// Dovecot's lmtp reads its TLS settings through the SMTP server connection's event:
// the client address, the local address only after XCLIENT, and a server name only from
// the handshake. So only blocks of one address apply, a local one after XCLIENT, the
// PROXY header's authority picks nothing, and XCLIENT's address replaces the client's.
// The fixture is dovproxy config -record in the image, where each block sets its own
// certificate, and each case's want is the certificate Dovecot's lmtp presents. The
// contexts of the remote network block and of two more blocks fail to load, which shows
// the context a session takes before the handshake. lmtp never looks at ssl, and
// ssl = no leaves request_client_cert unparsed: remote 198.51.100.10 sets ssl = no and
// asks for client certificates, and lmtp presents its certificate and asks for none,
// at STARTTLS and on an ssl listener, as remote 198.51.100.11 asks without ssl = no.
// remote 127.0.0.0/8, where the test connects from, asks for client certificates, and
// a direct connection starts its handshake on the base context and asks for none.
func TestLMTPTLSContext(t *testing.T) {
	ud := &lookups{}
	starttls := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtp_haproxy", HAProxy: true}, labUsers,
		tlsByFile(t, "lmtp-tls-blocks.txt", "rn", "bad1", "bad2"), withLMTP(ud))
	implicit := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtps_haproxy", HAProxy: true, SSL: true}, labUsers,
		tlsByFile(t, "lmtp-tls-blocks.txt", "rn", "bad1", "bad2"), withLMTP(ud))
	direct := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtps", SSL: true}, labUsers,
		tlsByFile(t, "lmtp-tls-blocks.txt", "rn", "bad1", "bad2"), withLMTP(ud))
	for _, h := range []*harness{starttls, implicit, direct} {
		go func() {
			for range h.sessions {
			}
		}()
	}
	for _, c := range []struct {
		name, hdr, sni string
		cmds           []string
		implicit       bool
		want           string
	}{
		{"a remote block of one address", proxyV1("198.51.100.7", "192.0.2.30"), "", nil, false, "r1"},
		{"a remote network block", proxyV1("198.51.100.9", "192.0.2.30"), "", nil, false, "base"},
		{"a local block of one address", proxyV1("203.0.113.9", "192.0.2.7"), "", nil, false, "base"},
		{"XCLIENT with an address", proxyV1("203.0.113.9", "192.0.2.30"), "", []string{"XCLIENT ADDR=198.51.100.7"}, false, "r1"},
		{"XCLIENT and a local block of one address", proxyV1("203.0.113.9", "192.0.2.7"), "", []string{"XCLIENT LOGIN=u"}, false, "l1"},
		{"XCLIENT away from a remote block of one address", proxyV1("198.51.100.7", "192.0.2.30"), "", []string{"XCLIENT ADDR=198.51.100.9"}, false, "base"},
		{"XCLIENT away from a broken context", proxyV1("198.51.100.8", "192.0.2.30"), "", []string{"XCLIENT ADDR=198.51.100.9"}, false, "base"},
		{"a broken context", proxyV1("198.51.100.8", "192.0.2.30"), "", nil, false, "handshake failed"},
		{"a PROXY authority", string(lmtpProxyV2("x.example")), "", nil, false, "base"},
		{"a server name", proxyV1("203.0.113.9", "192.0.2.30"), "x.example", nil, false, "x"},
		{"a server name no block names", proxyV1("203.0.113.9", "192.0.2.7"), "y.example", nil, false, "base"},
		{"a PROXY authority on an ssl listener", string(lmtpProxyV2("z.example")), "", nil, true, "base"},
		{"a remote network block on an ssl listener", proxyV1("198.51.100.9", "192.0.2.30"), "", nil, true, "base"},
		{"a client certificate request in a remote network block, on an ssl listener without PROXY", "", "", nil, true, "base"},
		{"ssl = no in a remote block of one address", proxyV1("198.51.100.10", "192.0.2.30"), "", nil, false, "no1"},
		{"ssl = no in a remote block of one address, on an ssl listener", proxyV1("198.51.100.10", "192.0.2.30"), "", nil, true, "no1"},
		{"a client certificate request", proxyV1("198.51.100.11", "192.0.2.30"), "", nil, false, "rq request"},
		{"a client certificate request on an ssl listener", proxyV1("198.51.100.11", "192.0.2.30"), "", nil, true, "rq request"},
	} {
		h := starttls
		switch {
		case c.hdr == "":
			h = direct
		case c.implicit:
			h = implicit
		}
		if got := lmtpTLSName(h, c.implicit, c.hdr, c.sni, c.cmds...); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// sample.conf's local 203.0.113.128/25 block asks for client certificates. lmtp applies
// no local block to its TLS settings, so a connection to 203.0.113.158 gets the base
// certificate and no certificate request, as from Dovecot's lmtp.
func TestLMTPTLSSampleLocalBlock(t *testing.T) {
	var snap *doveconf.Snapshot
	h := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtp_haproxy", HAProxy: true}, labUsers, tlsByFile(t, ""), withLMTP(&lookups{}),
		func(_ *Deps, cfg *Config) { snap = cfg.Snap })
	if got := lmtpTLSName(h, false, proxyV1("203.0.113.7", "203.0.113.158"), ""); got != "default" {
		t.Errorf("%q, want the base certificate and no request", got)
	}
	if st := snap.Settings("lmtp", netip.MustParseAddr("203.0.113.158"), netip.Addr{}, ""); st.RequestClientCert != "yes" {
		t.Errorf("the run for 203.0.113.158 has request_client_cert %q", st.RequestClientCert)
	}
}

// Dovecot's lmtp reads the TLS settings of a connection only for a handshake, so a
// connection whose settings fail to expand gets the greeting, and fails at STARTTLS
// after the 220 reply, as in the image. On an ssl listener it fails before the
// handshake. Both log Dovecot's line with the client's address and port. The settings
// here are those of the fixture's remote 198.51.100.11 block.
func TestLMTPTLSSettingsFailOnlyForHandshake(t *testing.T) {
	var logs syncBuf
	const fail = "ssl settings: Failed to parse configuration: Failed to expand ssl_curve_list setting variables: system: Unsupported field 'nosuch'"
	failing := func(d *Deps, cfg *Config) {
		d.Log = slog.New(slog.NewTextHandler(&logs, nil))
		st := cfg.Snap.LMTPTLSSettings(netip.Addr{}, netip.MustParseAddr("198.51.100.11"), "")
		err := errors.New(fail)
		cfg.SSLErr = map[*doveconf.Settings]error{st: err}
		cfg.TLS[st] = &tlsconf.Built{Settings: st, Err: err}
	}
	starttls := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtp_haproxy", HAProxy: true}, labUsers,
		tlsByFile(t, "lmtp-tls-blocks.txt"), failing, withLMTP(&lookups{}))
	implicit := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtps_haproxy", HAProxy: true, SSL: true}, labUsers,
		tlsByFile(t, "lmtp-tls-blocks.txt"), failing, withLMTP(&lookups{}))
	for _, h := range []*harness{starttls, implicit} {
		go func() {
			for range h.sessions {
			}
		}()
	}
	hdr := proxyV1("198.51.100.11", "192.0.2.30")
	if got := lmtpTLSName(starttls, false, hdr, ""); got != "handshake failed" {
		t.Errorf("STARTTLS: %q, want the greeting and a failed handshake", got)
	}
	if got := lmtpTLSName(implicit, true, hdr, ""); got != "handshake failed" {
		t.Errorf("an ssl listener: %q", got)
	}
	line := strconv.Quote("Couldn't initialize SSL server for 198.51.100.11:41000: " + fail)
	if n := strings.Count(logs.String(), "msg="+line); n != 2 {
		t.Errorf("%d lines %s, want one at STARTTLS and one on the ssl listener:\n%s", n, line, logs.String())
	}
}

// Where lmtp's base ssl settings fail, each connection logs that SSL is disabled, LHLO
// offers no STARTTLS and STARTTLS is refused, and an ssl listener starts the handshake
// on the settings of the connection, as in the image.
func TestLMTPSSLDisabled(t *testing.T) {
	var logs syncBuf
	const line = "ssl settings: Failed to parse configuration: Failed to expand ssl_curve_list setting variables: system: Unsupported field 'nosuch' - disabling SSL"
	disabled := func(d *Deps, cfg *Config) {
		d.Log = slog.New(slog.NewTextHandler(&logs, nil))
		base := cfg.Snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "")
		cfg.TLS[base] = &tlsconf.Built{Settings: base, Err: errors.New(strings.TrimSuffix(line, " - disabling SSL"))}
		cfg.LMTPSSLDisabled = line
	}
	plain := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtp_haproxy", HAProxy: true}, labUsers,
		tlsByFile(t, "lmtp-tls-blocks.txt"), disabled, withLMTP(&lookups{}))
	implicit := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtps_haproxy", HAProxy: true, SSL: true}, labUsers,
		tlsByFile(t, "lmtp-tls-blocks.txt"), disabled, withLMTP(&lookups{}))
	for _, h := range []*harness{plain, implicit} {
		go func() {
			for range h.sessions {
			}
		}()
	}
	hdr := proxyV1("198.51.100.11", "192.0.2.30")
	cl := plain.dialFrom("127.0.0.2")
	cl.send(hdr)
	if g := cl.line(); !strings.HasPrefix(g, "220 ") {
		t.Fatalf("greeting %q", g)
	}
	cl.send("LHLO c.example\r\n")
	if l := readSMTP(cl.r); !strings.HasPrefix(l, "250-") || strings.Contains(l, "STARTTLS") {
		t.Errorf("LHLO %q", l)
	}
	cl.send("STARTTLS\r\n")
	if l := readSMTP(cl.r); l != "502 5.5.1 TLS support is not enabled.\r\n" {
		t.Errorf("STARTTLS %q", l)
	}
	if !strings.Contains(logs.String(), "level=ERROR msg=\""+line+"\"") {
		t.Errorf("log %q", logs.String())
	}
	if got := lmtpTLSName(implicit, true, hdr, ""); got != "rq request" {
		t.Errorf("an ssl listener: %q", got)
	}
}
