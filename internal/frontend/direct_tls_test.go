package frontend

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/userdb"
	"dovproxy/internal/userfields"
)

// tlsCA makes a CA and a server certificate for elsewhere.example.com that it signed,
// and writes the CA's PEM to a file.
func tlsCA(t *testing.T) (caFile string, cert tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "elsewhere.example.com"},
		DNSNames: []string{"elsewhere.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return caFile, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// sslRunner answers DirectTLS's two doveconf runs as doveconf 2.4.5 does for a config
// with only ssl_client_ca_file set, or none with caFile "".
type sslRunner struct{ caFile string }

func (r sslRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	switch {
	case len(args) == 4 && args[0] == "-N":
		if r.caFile == "" {
			return []byte("protocols = imap pop3 sieve\n"), nil
		}
		return []byte("protocols = imap pop3 sieve\nssl_client {\n  ca_file = " + r.caFile + "\n}\n"), nil
	case len(args) > 4 && args[0] == "-d" && args[4] == "ssl_client/":
		return []byte("ssl_client {\n  ssl_cipher_list = \n}\nssl_client_require_valid_cert = yes\nssl_client_ca_file = \n" +
			"ssl_client_cert_file = \nssl_client_key_file = \nssl_client_key_password = \n" +
			"ssl_cipher_list = ALL:!kRSA:!SRP:!kDHd:!DSS:!aNULL:!eNULL:!EXPORT:!DES:!3DES:!MD5:!PSK:!RC4:!ADH:!LOW@STRENGTH\n" +
			"ssl_min_protocol = TLSv1.2\nssl_cipher_suites = \nssl_curve_list = \nssl_options = \n" +
			"ssl_peer_certificate_fingerprint_hash = \nssl_crypto_device = \n"), nil
	}
	return nil, errors.New("unexpected doveconf run " + strings.Join(args, " "))
}

// tlsDirectServer is a direct host on 127.0.0.2 with cert. With implicit it speaks TLS
// from the start; otherwise it offers STARTTLS, or STLS, unless noStartTLS. It takes
// any master login and records what it read over TLS.
func tlsDirectServer(t *testing.T, proto string, cert tls.Certificate, implicit, noStartTLS bool, rec, alpn *recorder) string {
	addr := tlsDirectServerOn(t, "127.0.0.2:0", proto, cert, implicit, noStartTLS, rec, alpn)
	if addr == "" {
		t.Skip("no second loopback address")
	}
	return addr
}

// tlsDirectServerOn is tlsDirectServer on addr, or "" when it cannot listen there.
func tlsDirectServerOn(t *testing.T, addr, proto string, cert tls.Certificate, implicit, noStartTLS bool, rec, alpn *recorder) string {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
	if err != nil {
		return ""
	}
	t.Cleanup(func() { _ = ln.Close() })
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"imap", "pop3", "managesieve"}}
	handshake := func(c net.Conn) net.Conn {
		tc := tls.Server(c, cfg)
		if tc.HandshakeContext(t.Context()) == nil {
			alpn.add(tc.ConnectionState().NegotiatedProtocol)
		}
		return tc
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				conn := c
				if implicit {
					conn = handshake(c)
				}
				r := bufio.NewReader(conn)
				send := func(s string) {
					if _, err := io.WriteString(conn, s+"\r\n"); err != nil {
						_ = c.Close()
					}
				}
				tlsOn := implicit
				caps := func() {
					send(`"SASL" "PLAIN"`)
					if !tlsOn && !noStartTLS {
						send(`"STARTTLS"`)
					}
					send(`OK "elsewhere ready"`)
				}
				switch proto {
				case "imap":
					if tlsOn || noStartTLS {
						send("* OK [CAPABILITY IMAP4rev1 SASL-IR ID] elsewhere ready")
					} else {
						send("* OK [CAPABILITY IMAP4rev1 SASL-IR ID STARTTLS] elsewhere ready")
					}
				case "pop3":
					send("+OK elsewhere ready")
				default:
					caps()
				}
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					l = strings.TrimRight(l, "\r\n")
					if tlsOn {
						rec.add(l)
					}
					switch {
					case !tlsOn && (l == "S STARTTLS" || l == "STLS" || l == "STARTTLS"):
						switch proto {
						case "imap":
							send("S OK Begin TLS negotiation now.")
						case "pop3":
							send("+OK Begin TLS negotiation now.")
						default:
							send(`OK "Begin TLS negotiation now."`)
						}
						conn = handshake(c)
						r = bufio.NewReader(conn)
						tlsOn = true
						if proto == "sieve" {
							caps()
						}
					case strings.HasPrefix(l, "P1 ID "):
						send("P1 OK Trusted ID completed.")
					case strings.HasPrefix(l, "P2 AUTHENTICATE "):
						send("P2 OK [CAPABILITY IMAP4rev1 ELSEWHERE] Logged in")
					case strings.HasPrefix(l, "AUTH PLAIN "):
						send("+OK Logged in.")
					case strings.HasPrefix(l, "AUTHENTICATE "):
						send(`OK "Logged in."`)
					default:
						send("ECHO " + l)
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// ssl and starttls to a direct host run TLS with the ssl_client settings and check the
// host's name against the certificate; any-cert skips the check, and a certificate
// the client refuses is a configuration failure.
func TestDirectHostTLS(t *testing.T) {
	caFile, cert := tlsCA(t)
	resolveHost = func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.2")}, nil
	}
	t.Cleanup(func() { resolveHost = nil })
	refused := map[string]string{
		"imap":  "a NO [SERVERBUG] Account is temporarily unavailable.",
		"pop3":  "-ERR Account is temporarily unavailable.",
		"sieve": `NO (TRYLATER/NORETRY) "Account is temporarily unavailable."`,
	}
	for _, c := range []struct {
		name, host, mode string
		ca               bool
		noStartTLS, ok   bool
	}{
		{"ssl", "elsewhere.example.com", "ssl=yes", true, false, true},
		{"starttls", "elsewhere.example.com", "starttls=yes", true, false, true},
		{"ssl to another name", "other.example.com", "ssl=yes", true, false, false},
		{"starttls to another name", "other.example.com", "starttls=yes", true, false, false},
		{"ssl any-cert to another name", "other.example.com", "ssl=any-cert", true, false, true},
		{"starttls any-cert without the CA", "other.example.com", "starttls=any-cert", false, false, true},
		{"ssl without the CA", "elsewhere.example.com", "ssl=yes", false, false, false},
		{"starttls the host does not offer", "elsewhere.example.com", "starttls=yes", true, true, false},
	} {
		for _, proto := range protos {
			if proto == "pop3" && c.noStartTLS {
				continue
			}
			t.Run(proto+" "+c.name, func(t *testing.T) {
				rec, alpn := &recorder{}, &recorder{}
				addr := tlsDirectServer(t, proto, cert, strings.HasPrefix(c.mode, "ssl="), c.noStartTLS, rec, alpn)
				_, port, _ := net.SplitHostPort(addr)
				ca := ""
				if c.ca {
					ca = caFile
				}
				h, _, _ := fieldsHarness(t, proto, fieldsSetup{userdb: map[string]userdb.Reply{
					"alice@example.com": userReply("alice@example.com", "host="+c.host, "port="+port, c.mode)},
					deps: func(d *Deps, cfg *Config) { cfg.DirectTLS = NewDirectTLS(sslRunner{ca}) }})
				cl := h.dial()
				r := fieldsLogin(cl, proto, "alice@example.com")
				if c.ok {
					if !fieldsLoggedIn(proto, r) {
						t.Fatalf("login: %q", r)
					}
					cl.send("x NOOP\r\n")
					if l := cl.line(); l != "ECHO x NOOP" {
						t.Fatalf("after the login over TLS: %q", l)
					}
					if u := backendUser(rec); u != "alice@example.com" {
						t.Fatalf("no master login over TLS: %q", rec.all())
					}
					if a := alpn.all(); len(a) != 1 || a[0] != appProtocols[proto] {
						t.Fatalf("ALPN %q, want %q", a, appProtocols[proto])
					}
					return
				}
				if r != refused[proto] {
					t.Fatalf("reply %q, want %q", r, refused[proto])
				}
				if len(rec.all()) != 0 {
					t.Fatalf("the host got %q over TLS", rec.all())
				}
			})
		}
	}
}

// The ssl_client settings take the ssl_client block's value first, then the setting
// outside it, then the block's default and the default; a file setting's content is
// read. They are read once per protocol for the load.
func TestDirectTLSSettings(t *testing.T) {
	caFile, _ := tlsCA(t)
	runs := 0
	d := NewDirectTLS(countRunner{sslRunner{caFile}, &runs})
	s, err := d.settings(context.Background(), "imap")
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := os.ReadFile(filepath.Clean(caFile))
	if s.CA != string(ca) || !s.Verify || s.CipherList != "" || s.MinProtocol != "TLSv1.2" || !s.Tickets || s.CADir != "" {
		t.Fatalf("settings %+v", s)
	}
	if _, err := d.settings(context.Background(), "imap"); err != nil || runs != 2 {
		t.Fatalf("a second use ran doveconf again: %d runs, %v", runs, err)
	}
	if _, err := d.settings(context.Background(), "pop3"); err != nil || runs != 4 {
		t.Fatalf("pop3: %d runs, %v", runs, err)
	}
}

type countRunner struct {
	sslRunner
	n *int
}

func (r countRunner) Run(ctx context.Context, args ...string) ([]byte, error) {
	*r.n++
	return r.sslRunner.Run(ctx, args...)
}

// failWrite is one end of a pipe whose writes fail from the nth on.
type failWrite struct {
	net.Conn
	n, writes int
}

func (c *failWrite) Write(b []byte) (int, error) {
	if c.writes++; c.writes >= c.n {
		return 0, errors.New("connection reset by peer")
	}
	return c.Conn.Write(b)
}

// A socket error after the handshake finished, while the client's last flight goes
// out, is a failed connection, not a refused certificate: only the certificate checks
// are a configuration failure, as login_proxy_failed_because_invalid_cert has it.
func TestDirectTLSSocketErrorIsNoCertRefusal(t *testing.T) {
	caFile, cert := tlsCA(t)
	for _, c := range []struct {
		name string
		n    int
	}{{"the client hello", 1}, {"the client's finished", 2}} {
		t.Run(c.name, func(t *testing.T) {
			cc, sc := net.Pipe()
			t.Cleanup(func() { _ = cc.Close(); _ = sc.Close() })
			go func() {
				_ = tls.Server(sc, &tls.Config{Certificates: []tls.Certificate{cert}}).HandshakeContext(t.Context())
			}()
			s := &Session{cfg: &Config{DirectTLS: NewDirectTLS(sslRunner{caFile})}, ln: Listener{Proto: "imap"}}
			fw := &failWrite{Conn: cc, n: c.n}
			_, err := s.directTLS(context.Background(), fw, fw, &target{f: userfields.Result{Host: "elsewhere.example.com"}})
			if te := (*tempError)(nil); !errors.As(err, &te) {
				t.Fatalf("%T %v, want the temp failure", err, err)
			}
			if fw.writes < c.n {
				t.Fatalf("%d writes, want %d", fw.writes, c.n)
			}
		})
	}
}
