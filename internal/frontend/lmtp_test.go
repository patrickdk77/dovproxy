package frontend

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
	"dovproxy/internal/lmtp"
	"dovproxy/internal/userdb"
)

type lookups struct {
	mu   sync.Mutex
	reqs []userdb.Request
}

func (l *lookups) Lookup(_ context.Context, r userdb.Request) (*userdb.Reply, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reqs = append(l.reqs, r)
	return nil, userdb.ErrNotFound
}

func (l *lookups) last() userdb.Request {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reqs[len(l.reqs)-1]
}

func withLMTP(ud *lookups) func(*Deps, *Config) {
	return func(d *Deps, cfg *Config) {
		ld := &lmtp.Deps{Userdb: ud, Router: d.Router, Dial: d.Dialer.Dial,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Hostname: "proxy.example.com"}
		d.LMTP = func(ctx context.Context, c *LMTPConn) { lmtp.Serve(ctx, ld, c) }
	}
}

func trustLocal(_ *Deps, cfg *Config) {
	for _, st := range cfg.Snap.AllSettings() {
		st.HAProxyTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}
	}
}

// An LMTP connection on a PROXY listener takes its addresses from the header. Its
// settings, as Dovecot's lmtp reads them, depend on neither the addresses nor the
// header's authority: the fixture's local 192.0.2.0/25 and remote 198.51.100.0/24
// blocks set login_greeting, and so does the named context the authority picks here.
func TestLMTPProxyHeader(t *testing.T) {
	ud := &lookups{}
	named := func(_ *Deps, cfg *Config) {
		cfg.Snap.Settings("lmtp", netip.MustParseAddr("198.51.100.30"), netip.MustParseAddr("203.0.113.7"), "imap.example.com").LoginGreeting = "Named greeting"
	}
	h := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtp_haproxy", HAProxy: true}, labUsers, trustLocal, named, withLMTP(ud))
	for _, hdr := range []string{"PROXY TCP4 203.0.113.7 192.0.2.30 41000 24\r\n", "PROXY TCP4 198.51.100.7 203.0.113.30 41000 24\r\n",
		string(lmtpProxyV2("imap.example.com"))} {
		cl := h.dialFrom("127.0.0.2")
		cl.send(hdr)
		if g := cl.line(); g != "220 proxy.example.com Dovecot ready." {
			t.Errorf("%q: greeting %q", hdr, g)
		}
		testClose(t, cl.c)
	}
	cl := h.dialFrom("127.0.0.2")
	cl.send("PROXY TCP4 203.0.113.7 192.0.2.30 41000 24\r\n")
	cl.line()
	cl.send("MAIL FROM:<>\r\nRCPT TO:<nobody@example.com>\r\n")
	cl.line()
	if g := cl.line(); g != "550 5.1.1 <nobody@example.com> User doesn't exist: nobody@example.com" {
		t.Errorf("RCPT %q", g)
	}
	r := ud.last()
	if r.RemoteIP != netip.MustParseAddr("203.0.113.7") || r.RemotePort != 41000 || r.LocalIP != netip.MustParseAddr("192.0.2.30") || r.LocalPort != 24 || r.Service != "lmtp" {
		t.Errorf("lookup %+v", r)
	}
	bad := h.dialFrom("127.0.0.2")
	bad.send("GARBAGE\r\n")
	if _, err := bad.tryLine(2 * time.Second); err == nil {
		t.Error("a connection without a PROXY header got a greeting")
	}
}

// An ssl listener runs the TLS handshake before the greeting; a plain one offers
// STARTTLS and runs the same handshake for it.
func TestLMTPTLS(t *testing.T) {
	ud := &lookups{}
	h := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtps", SSL: true}, labUsers, withTLS(t), withLMTP(ud))
	c, err := (&tls.Dialer{Config: &tls.Config{RootCAs: testRoots(), ServerName: "lab.test"}}).DialContext(t.Context(), "tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	if g, _ := r.ReadString('\n'); g != "220 lab.test Dovecot ready.\r\n" {
		t.Errorf("TLS greeting %q", g)
	}
	if _, err := io.WriteString(c, "LHLO c.example\r\n"); err != nil {
		t.Fatal(err)
	}
	lhlo := readSMTP(r)
	if !strings.HasPrefix(lhlo, "250-lab.test\r\n") || strings.Contains(lhlo, "STARTTLS") {
		t.Errorf("LHLO over TLS %q", lhlo)
	}

	p := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtp"}, labUsers, withTLS(t), withLMTP(ud))
	pc := p.dial()
	if g := pc.line(); g != "220 proxy.example.com Dovecot ready." {
		t.Errorf("greeting %q", g)
	}
	pc.send("LHLO c.example\r\n")
	if l := readSMTP(pc.r); !strings.HasSuffix(l, "250 STARTTLS\r\n") {
		t.Errorf("LHLO %q", l)
	}
	pc.send("STARTTLS\r\n")
	if g := pc.line(); g != "220 2.0.0 Begin TLS negotiation now." {
		t.Fatalf("STARTTLS %q", g)
	}
	tc := tls.Client(&bufConn{Conn: pc.c, r: pc.r}, &tls.Config{RootCAs: testRoots(), ServerName: "lab.test"})
	if err := tc.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	tr := bufio.NewReader(tc)
	if _, err := io.WriteString(tc, "LHLO c.example\r\n"); err != nil {
		t.Fatal(err)
	}
	if l := readSMTP(tr); !strings.HasPrefix(l, "250-lab.test\r\n") || strings.Contains(l, "STARTTLS") {
		t.Errorf("LHLO after STARTTLS %q", l)
	}
	if _, err := io.WriteString(tc, "STARTTLS\r\n"); err != nil {
		t.Fatal(err)
	}
	if l := readSMTP(tr); l != "502 5.5.1 TLS is already active.\r\n" {
		t.Errorf("second STARTTLS %q", l)
	}
}

// Dovecot's lmtp reads its settings before the TLS handshake of an ssl listener, so a
// setting that fails to expand closes the connection with no handshake.
func TestLMTPTLSSettingsFailure(t *testing.T) {
	ud := &lookups{}
	failing := func(_ *Deps, cfg *Config) {
		x := cfg.Snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "").LMTP
		x.Run = maps.Clone(x.Run)
		if x.Run == nil {
			x.Run = map[string]string{}
		}
		x.Run["lmtp_rawlog_dir"] = "/tmp/%{foo}"
	}
	h := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtps", SSL: true}, labUsers, withTLS(t), failing, withLMTP(ud))
	raw, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	if err := raw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	c := tls.Client(raw, &tls.Config{RootCAs: testRoots(), ServerName: "lab.test"})
	if err := c.HandshakeContext(t.Context()); err == nil {
		t.Error("the TLS handshake went through")
	}
}

// After STARTTLS Dovecot's lmtp reads its settings again with no variable table, even
// when the client sends no server name: a greeting with the client's address works at
// the start and fails that read, which ends the session.
func TestLMTPTLSReadHasNoTable(t *testing.T) {
	ud := &lookups{}
	greeting := func(_ *Deps, cfg *Config) {
		cfg.Snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "").LoginGreeting = "%{remote_ip}"
	}
	p := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtp"}, labUsers, withTLS(t), greeting, withLMTP(ud))
	pc := p.dial()
	if g := pc.line(); g != "220 proxy.example.com 127.0.0.1" {
		t.Errorf("greeting %q", g)
	}
	pc.send("STARTTLS\r\n")
	if g := pc.line(); g != "220 2.0.0 Begin TLS negotiation now." {
		t.Fatalf("STARTTLS %q", g)
	}
	tc := tls.Client(&bufConn{Conn: pc.c, r: pc.r}, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI})
	if err := tc.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := tc.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tc, "LHLO c.example\r\n"); err != nil {
		return
	}
	if l, err := bufio.NewReader(tc).ReadString('\n'); err == nil {
		t.Errorf("LHLO after the TLS read failed: %q", l)
	}
}

// A drain ends an LMTP session with the 421 Dovecot sends at shutdown.
func TestLMTPDrain(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtp"}, labUsers, withLMTP(&lookups{}))
	c := h.dial()
	c.line()
	var s *Session
	select {
	case s = <-h.sessions:
	case <-time.After(5 * time.Second):
		t.Fatal("no session")
	}
	s.Bye()
	if g := c.line(); g != "421 4.3.2 proxy.example.com Server shutting down" {
		t.Errorf("%q", g)
	}
	if _, err := c.tryLine(2 * time.Second); err == nil {
		t.Error("connection still open")
	}
}

// lmtpProxyV2 is a PROXY v2 header for 203.0.113.7:40001 to 198.51.100.30:24 with the
// authority name.
func lmtpProxyV2(name string) []byte {
	body := append([]byte{203, 0, 113, 7, 198, 51, 100, 30, 0x9c, 0x41, 0, 24}, tlv(0x02, []byte(name))...)
	b := []byte("\r\n\r\n\x00\r\nQUIT\n\x21\x11")
	b = append(b, chU16(len(body))...)
	return append(b, body...)
}

func readSMTP(r *bufio.Reader) string {
	var sb strings.Builder
	for {
		l, err := r.ReadString('\n')
		sb.WriteString(l)
		if err != nil || len(l) < 4 || l[3] != '-' {
			return sb.String()
		}
	}
}

var _ net.Conn = (*bufConn)(nil)
