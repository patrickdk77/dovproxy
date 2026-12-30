package frontend

import (
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/ecdh"
	"crypto/md5" //nolint:gosec // ssl_ja3_hash is an MD5 hash
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"dovproxy/internal/ossl"
)

// chRecord reads one TLS record.
func chRecord(nc net.Conn) ([]byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(nc, hdr); err != nil {
		return nil, err
	}
	rec := make([]byte, 5+(int(hdr[3])<<8|int(hdr[4])))
	copy(rec, hdr)
	_, err := io.ReadFull(nc, rec[5:])
	return rec, err
}

// chFlight sums up the first record that is not a ChangeCipherSpec: an alert's bytes, or
// a ServerHello or HelloRetryRequest with the group of its key_share.
func chFlight(nc net.Conn) string {
	for {
		r, err := chRecord(nc)
		switch {
		case err != nil:
			return "closed"
		case r[0] == 0x14:
			continue
		case r[0] == 0x15:
			return "alert " + hex.EncodeToString(r)
		case len(r) < 44 || r[0] != 0x16 || r[5] != 2:
			return "other " + hex.EncodeToString(r[:min(16, len(r))])
		}
		kind := "ServerHello"
		if bytes.Equal(r[11:43], chHRRRandom) {
			kind = "HelloRetryRequest"
		}
		p := 43
		p += 1 + int(r[p]) + 3
		if p+2 > len(r) {
			return kind
		}
		end := min(len(r), p+2+(int(r[p])<<8|int(r[p+1])))
		for q := p + 2; q+6 <= end; q += 4 + (int(r[q+2])<<8 | int(r[q+3])) {
			if int(r[q])<<8|int(r[q+1]) == 51 {
				return fmt.Sprintf("%s group %d", kind, int(r[q+4])<<8|int(r[q+5]))
			}
		}
		return kind
	}
}

// chRetry sends first, reads up to the HelloRetryRequest, then sends second and reads
// the answer to it.
func chRetry(t *testing.T, h *harness, first, second []byte) (string, string) {
	t.Helper()
	nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nc.Close() }()
	if err := nc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := nc.Write(first); err != nil {
		t.Fatal(err)
	}
	a := chFlight(nc)
	if !strings.HasPrefix(a, "HelloRetryRequest") {
		return a, ""
	}
	if _, err := nc.Write(second); err != nil {
		t.Fatal(err)
	}
	return a, chFlight(nc)
}

// chRetryHello is a TLS 1.3 ClientHello with these supported_groups, key_share and
// extra extensions before the key_share.
func chRetryHello(groups []byte, shares chExt, extra ...chExt) chHello {
	exts := []chExt{{10, groups}, {11, []byte{1, 0}}, chSigalgs(), chVersions(0x0304, 0x0303), {45, []byte{1, 1}}}
	exts = append(exts, extra...)
	return chHello{vers: 0x0303, sid: make([]byte, 32), suites: chSuites13, exts: append(exts, shares)}
}

// chShares is a key_share extension with one entry for each group and key.
func chShares(gk ...any) chExt {
	var e []byte
	for i := 0; i+1 < len(gk); i += 2 {
		e = append(e, chU16(int(gk[i].(uint16)))...)
		k := gk[i+1].([]byte)
		e = append(e, chU16(len(k))...)
		e = append(e, k...)
	}
	return chExt{51, append(chU16(len(e)), e...)}
}

// After a HelloRetryRequest OpenSSL checks the second ClientHello too, and
// crypto/tls asks for the group OpenSSL asked for. Each want is what the image's Dovecot
// sent for the same bytes, apart from the known difference of a changed name.
func TestSecondClientHelloAsOpenSSLChecksIt(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t))
	g := chList16(0x001d, 0x0017)
	empty := chExt{51, []byte{0, 0}}
	xs := chKeyShare(0x001d, chX25519(t))
	key := func(c ecdh.Curve) []byte {
		k, err := c.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k.PublicKey().Bytes()
	}
	g3 := chList16(0x0018, 0x0019, 0x001d)
	for _, c := range []struct {
		what          string
		first, second chHello
		want1, want2  string
	}{
		{"record version 0x0301, known difference", chRetryHello(g, empty), chRetryHello(g, xs), "HelloRetryRequest group 29", "alert 15030300020246"},
		{"control", chRetryHello(g, empty), chRetryHello(g, xs), "HelloRetryRequest group 29", "ServerHello group 29"},
		{"max_fragment_length 9 added", chRetryHello(g, empty), chRetryHello(g, xs, chExt{1, []byte{9}}), "HelloRetryRequest group 29", "alert 1503030002022f"},
		{"use_srtp added", chRetryHello(g, empty), chRetryHello(g, xs, chExt{14, []byte{0, 2, 0, 1, 0}}), "HelloRetryRequest group 29", "alert 1503030002022f"},
		{"post_handshake_auth with a byte added", chRetryHello(g, empty), chRetryHello(g, xs, chExt{49, []byte{0}}), "HelloRetryRequest group 29", "alert 15030300020232"},
		{"a type 1 entry before the name", chRetryHello(g, empty, chNames(byte(0), "a.test")), chRetryHello(g, xs, chNames(byte(1), "x", byte(0), "a.test")),
			"HelloRetryRequest group 29", "alert 15030300020232"},
		{"a name that is not a DNS name", chRetryHello(g, empty, chNames(byte(0), "a.test")), chRetryHello(g, xs, chNames(byte(0), "a..b")),
			"HelloRetryRequest group 29", "alert 15030300020270"},
		{"another name, known difference", chRetryHello(g, empty, chNames(byte(0), "a.test")), chRetryHello(g, xs, chNames(byte(0), "b.test")),
			"HelloRetryRequest group 29", "alert 1503030002022f"},
		{"shares for P-384 and P-521, X25519 without one", chRetryHello(g3, chShares(uint16(0x18), key(ecdh.P384()), uint16(0x19), key(ecdh.P521()))),
			chRetryHello(g3, xs), "HelloRetryRequest group 29", "ServerHello group 29"},
	} {
		second := c.second.bytes()
		if !strings.HasPrefix(c.what, "record version 0x0301") {
			// RFC 8446 has a client send 0x0303 in every record but the first.
			second[2] = 3
		}
		got1, got2 := chRetry(t, h, c.first.bytes(), second)
		if got1 != c.want1 || got2 != c.want2 {
			t.Errorf("%s: %s, %s, want %s, %s", c.what, got1, got2, c.want1, c.want2)
		}
	}
}

// The JA3 string comes from the second ClientHello, as ssl_clienthello_callback
// builds it again for each.
func TestJA3FromSecondClientHello(t *testing.T) {
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t))
	g := chList16(0x001d, 0x0017)
	second := chRetryHello(g, chKeyShare(0x001d, chX25519(t)), chExt{21, []byte{0, 0}}).bytes()
	second[2] = 3
	got1, got2 := chRetry(t, h, chRetryHello(g, chExt{51, []byte{0, 0}}).bytes(), second)
	if got1 != "HelloRetryRequest group 29" || got2 != "ServerHello group 29" {
		t.Fatalf("%s, %s", got1, got2)
	}
	s := <-h.ended
	if !strings.Contains(s.ja3, ",10-11-13-43-45-21-51,") {
		t.Errorf("JA3 %q, want the second ClientHello's extensions 10-11-13-43-45-21-51", s.ja3)
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// A refused ClientHello logs openssl_iostream_handle_error's text, with the client
// hello callback's error after a +, as the image logged these.
func TestRefusedHelloLogsOpenSSLReason(t *testing.T) {
	for _, c := range []struct {
		what  string
		hello []byte
		want  string
	}{
		{"session ID of 33 bytes", func() []byte { h := chTLS12(0x0303); h.sid = make([]byte, 33); return h.bytes() }(),
			"SSL_accept() failed: error:0A00009F:SSL routines::length mismatch"},
		{"a name that is not a DNS name", chTLS13(t, chNames(byte(0), "a..b")).bytes(),
			"SSL_accept() failed: error:0A0000EA:SSL routines::callback failed+TLS SNI servername sent by client is not a valid DNS name"},
	} {
		var logs syncBuf
		h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), func(d *Deps, _ *Config) {
			d.Log = slog.New(slog.NewTextHandler(&logs, nil))
		})
		nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := nc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := nc.Write(c.hello); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, nc); err != nil && !errors.Is(err, syscall.ECONNRESET) {
			t.Fatal(err)
		}
		testClose(t, nc)
		<-h.ended
		if !strings.Contains(logs.String(), fmt.Sprintf("err=%q", c.want)) {
			t.Errorf("%s: log %q", c.what, logs.String())
		}
	}
}

// recordConn keeps what the client writes before it reads.
type recordConn struct {
	net.Conn
	mu    sync.Mutex
	sent  []byte
	reads bool
}

func (c *recordConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if !c.reads {
		c.sent = append(c.sent, b...)
	}
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *recordConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	c.reads = true
	c.mu.Unlock()
	return c.Conn.Read(b)
}

// The hash in the auth request is the MD5 of the string OpenSSL's
// client hello callback builds from this client's ClientHello.
func TestJA3(t *testing.T) {
	var cfg *Config
	s := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), func(_ *Deps, c *Config) { cfg = c })
	raw, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	if err = raw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	rc := &recordConn{Conn: raw}
	tc := tls.Client(rc, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI})
	cl := &client{t: t, c: tc, r: bufio.NewReader(tc)}
	cl.line()
	cl.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	cl.line()
	rc.mu.Lock()
	hello := rc.sent
	rc.mu.Unlock()
	pre := cfg.TLS[cfg.Snap.Settings("imap", netip.Addr{}, netip.Addr{}, "")]
	p, err := pre.Probe("imap")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Free()
	if r, err := p.Feed(hello); r != ossl.ProbeName || err != nil {
		t.Fatalf("probe: %v %v", r, err)
	}
	want := fmt.Sprintf("\tssl_ja3_hash=%x\t", md5.Sum([]byte(p.JA3()))) //nolint:gosec // ssl_ja3_hash is an MD5 hash
	if a := s.auth.find("AUTH\t"); !strings.Contains(a+"\t", want) {
		t.Errorf("auth request %q, want %q", a, want)
	}
}

// compressFake is a backend for a cache source session: the login commands, then
// cmd_compress, after which it answers each line through deflate.
func compressFake(t *testing.T) int {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				send := func(s string) {
					if _, err := io.WriteString(c, s+"\r\n"); err != nil {
						_ = c.Close()
					}
				}
				send("* OK [CAPABILITY IMAP4rev1 SASL-IR ID ENABLE IDLE] ready")
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					tag, rest, _ := strings.Cut(strings.TrimRight(l, "\r\n"), " ")
					switch cmd, _, _ := strings.Cut(rest, " "); cmd {
					case "ID":
						send("* ID NIL")
						send(tag + " OK Trusted ID completed.")
					case "AUTHENTICATE":
						send(tag + " OK [CAPABILITY IMAP4rev1 ENABLE IDLE UNSELECT] Logged in")
					case "COMPRESS":
						send(tag + " OK Begin compression (0.001 + 0.000 secs).")
						zw, _ := flate.NewWriter(c, flate.DefaultCompression)
						zr := bufio.NewReader(flate.NewReader(r))
						for {
							l, err := zr.ReadString('\n')
							if err != nil {
								return
							}
							reply := "ECHO " + l
							if strings.HasSuffix(l, " PARTIAL\r\n") {
								reply = "* 1 FETCH (BODY[] {10}\r\n01234"
							}
							if _, err := io.WriteString(zw, reply); err != nil {
								return
							}
							if err := zw.Flush(); err != nil {
								return
							}
						}
					default:
						send(tag + " OK done")
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// A cache source session gets the drain BYE in its compressed
// stream as a plain session does, and none inside a response.
func TestCachedSpliceByeInCompressedSession(t *testing.T) {
	port := compressFake(t)
	for _, c := range []struct{ what, cmd, reply string }{
		{"after a reply", "c NOOP\r\n", "ECHO c NOOP\r\n"},
		{"inside a literal", "c PARTIAL\r\n", "* 1 FETCH (BODY[] {10}\r\n01234"},
	} {
		e := newCacheEnvOpts(t, time.Minute, poolCfg, nil, func(_ *Deps, cfg *Config) { cfg.BackendPorts["imap"] = port })
		cl := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
		cl.send("b COMPRESS DEFLATE\r\n")
		if l := cl.line(); !strings.HasPrefix(l, "b OK Begin compression") {
			t.Fatalf("COMPRESS: %q", l)
		}
		zw, _ := flate.NewWriter(cl.c, flate.DefaultCompression)
		zr := bufio.NewReader(flate.NewReader(cl.r))
		if _, err := io.WriteString(zw, c.cmd); err != nil {
			t.Fatal(err)
		}
		if err := zw.Flush(); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(c.reply))
		if _, err := io.ReadFull(zr, buf); err != nil || string(buf) != c.reply {
			t.Fatalf("%s: %q %v", c.what, buf, err)
		}
		start := time.Now()
		e.last().Bye()
		if err := cl.c.SetReadDeadline(time.Now().Add(byeFollow + 2*time.Second)); err != nil {
			t.Fatal(err)
		}
		rest, err := io.ReadAll(zr)
		d := time.Since(start)
		if c.reply == "ECHO c NOOP\r\n" {
			if string(rest) != "* BYE Server shutting down.\r\n" || d > byeFollow/2 {
				t.Errorf("%s: %q %v after %v", c.what, rest, err, d)
			}
		} else if len(rest) != 0 || !errors.Is(err, io.ErrUnexpectedEOF) || d < byeFollow-200*time.Millisecond {
			t.Errorf("%s: %q %v after %v", c.what, rest, err, d)
		}
	}
}
