package backend

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDialFromSource(t *testing.T) {
	from := make(chan netip.Addr, 1)
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		from <- c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
		_ = c.Close()
	}()
	d := *dialer
	d.Source = netip.MustParseAddr("127.0.0.2")
	c, err := d.Dial(context.Background(), "", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if a := <-from; a != d.Source {
		t.Fatalf("connected from %s, want %s", a, d.Source)
	}
}

// A backend the fields mark as not trusted gets no ID or XCLIENT, only the login.
func TestNotTrustedSendsNoClientDetails(t *testing.T) {
	for _, c := range []struct {
		proto, banner, login string
	}{
		{"imap", "* OK [CAPABILITY IMAP4rev1 SASL-IR ID] Dovecot ready.\r\n", "P2 AUTHENTICATE PLAIN "},
		{"pop3", "+OK [XCLIENT] Dovecot ready.\r\n", "AUTH PLAIN "},
		{"sieve", "\"IMPLEMENTATION\" \"Dovecot Pigeonhole\"\r\n\"SASL\" \"PLAIN\"\r\n\"XCLIENT\"\r\nOK \"Dovecot ready.\"\r\n", `AUTHENTICATE "PLAIN" `},
	} {
		t.Run(c.proto, func(t *testing.T) {
			got := make(chan string, 1)
			addr := serve(t, func(conn net.Conn, r *bufio.Reader) {
				writeString(t, conn, c.banner)
				got <- line(r)
				switch c.proto {
				case "imap":
					writeString(t, conn, "P2 OK Logged in\r\n")
				case "pop3":
					writeString(t, conn, "+OK Logged in.\r\n")
				default:
					writeString(t, conn, "OK \"Logged in.\"\r\n")
				}
				_, _ = io.Copy(io.Discard, r)
			})
			l := login(c.proto)
			l.NotTrusted = true
			l.SieveArgs = greetingArgs
			res, err := run(t, l, addr)
			if err != nil {
				t.Fatal(err)
			}
			if first := <-got; !strings.HasPrefix(first, c.login) {
				t.Fatalf("first command %q, want the login", first)
			}
			if res.Trusted {
				t.Error("Trusted set without ID or XCLIENT")
			}
		})
	}
}

// A submission backend the fields mark as not trusted gets no XCLIENT, only the login.
func TestSubmissionNotTrustedSendsNoXCLIENT(t *testing.T) {
	addr, got := smtpScript(t, "220 backend.example ready", ehloEnhXclient, "250 2.0.0 Updated", ehloPlain, "", "235 2.7.0 Logged in.")
	l := login("submission")
	l.NotTrusted = true
	res, err := run(t, l, addr)
	lines := <-got
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, "XCLIENT") }) || len(lines) != 2 {
		t.Fatalf("commands %q, want EHLO and the login", lines)
	}
	if res.Trusted {
		t.Error("Trusted set without XCLIENT")
	}
}

// readerConn reads what a bufio.Reader holds before the connection.
type readerConn struct {
	net.Conn
	r io.Reader
}

func (c readerConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "backend.example"}, DNSNames: []string{"backend.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// A submission login with STARTTLS sends STARTTLS after the first EHLO, as
// submission-login's proxy_send_starttls does, says EHLO again over TLS and goes on
// with the capabilities of that EHLO alone. A backend whose first EHLO lists no
// STARTTLS fails the login before anything else goes out.
func TestSubmissionStartTLS(t *testing.T) {
	cert := selfSigned(t)
	got := make(chan []string, 1)
	addr := serve(t, func(c net.Conn, r *bufio.Reader) {
		var lines []string
		defer func() { got <- lines }()
		if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Error(err)
			return
		}
		read := func(r *bufio.Reader) bool {
			l, err := r.ReadString('\n')
			lines = append(lines, strings.TrimRight(l, "\r\n"))
			return err == nil
		}
		writeString(t, c, "220 backend.example ready\r\n")
		if !read(r) {
			return
		}
		writeString(t, c, "250-backend.example\r\n250-STARTTLS\r\n250 XCLIENT ADDR\r\n")
		if !read(r) {
			return
		}
		writeString(t, c, "220 2.0.0 Ready to start TLS\r\n")
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		tr := bufio.NewReader(tc)
		if !read(tr) {
			return
		}
		writeString(t, tc, "250-backend.example\r\n250 AUTH PLAIN\r\n")
		if read(tr) {
			writeString(t, tc, "235 2.7.0 Logged in.\r\n")
		}
	})
	l := login("submission")
	l.StartTLS = func(c net.Conn, r io.Reader) (net.Conn, error) {
		tc := tls.Client(readerConn{Conn: c, r: r}, &tls.Config{ServerName: "backend.example", RootCAs: certPool(t, cert)})
		return tc, tc.HandshakeContext(t.Context())
	}
	res, err := run(t, l, addr)
	lines := <-got
	if err != nil || res.Reply != "235 2.7.0 Logged in." {
		t.Fatalf("login over STARTTLS: %+v %v, commands %q", res, err, lines)
	}
	if len(lines) != 4 || lines[1] != "STARTTLS" || !strings.HasPrefix(lines[2], "EHLO ") || !strings.HasPrefix(lines[3], "AUTH PLAIN ") {
		t.Fatalf("commands %q, want EHLO, STARTTLS, EHLO and the login, and no XCLIENT the EHLO over TLS did not offer", lines)
	}
	addr, sent := smtpScript(t, "220 backend.example ready", ehloPlain, "", "", "", "235 2.7.0 Logged in.")
	_, err = run(t, l, addr)
	if lines := <-sent; !errors.Is(err, ErrNoStartTLS) || len(lines) != 1 {
		t.Fatalf("a backend without STARTTLS: %v, commands %q, want ErrNoStartTLS after the EHLO", err, lines)
	}
}

func certPool(t *testing.T, cert tls.Certificate) *x509.CertPool {
	t.Helper()
	c, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	p := x509.NewCertPool()
	p.AddCert(c)
	return p
}
