package frontend

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/backend"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/route"
	"dovproxy/internal/tlsconf"
)

type recorder struct {
	mu    sync.Mutex
	lines []string
	conns int
	open  []net.Conn
}

func (r *recorder) add(l string) {
	r.mu.Lock()
	r.lines = append(r.lines, l)
	r.mu.Unlock()
}

func (r *recorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.lines...)
}

func (r *recorder) find(prefix string) string {
	for _, l := range r.all() {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conns
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func dovecotB64Strip(s string) string {
	return strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "").Replace(s)
}

func unb64(s string) string {
	b, _ := base64.StdEncoding.DecodeString(s)
	return string(b)
}

const fakeHandshake = "VERSION\t1\t4\nMECH\tPLAIN\tplaintext\nMECH\tLOGIN\tplaintext\nMECH\tSCRAM-SHA-256\tmutual-auth\n" +
	"MECH\tDOVECOT-TOKEN\tprivate\nMECH\tSCRAM-SHA-256-PLUS\tmutual-auth\tchannel-binding\nSPID\t1\nCUID\t1\nCOOKIE\tx\nDONE\n"

func fakeAuth(t *testing.T, rec *recorder) string {
	path := filepath.Join(t.TempDir(), "auth-client")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go serveFakeAuth(ln, rec)
	return path
}

// closeAll drops every connection the fake auth server holds.
func (r *recorder) closeAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.open {
		_ = c.Close()
	}
	r.open = nil
}

func serveFakeAuth(ln net.Listener, rec *recorder) {
	verdict := func(id, resp string) string {
		// A password "fail:<fields>" fails with those fields, '|' standing for a tab.
		if _, pass, ok := strings.Cut(strings.TrimPrefix(unb64(resp), "\x00"), "\x00"); ok && strings.HasPrefix(pass, "fail:") {
			return "FAIL\t" + id + "\t" + strings.ReplaceAll(strings.TrimPrefix(pass, "fail:"), "|", "\t") + "\n"
		} else if ok && strings.HasPrefix(pass, "ok:") {
			// A password "ok:<fields>" logs in with those fields.
			return "OK\t" + id + "\t" + strings.ReplaceAll(strings.TrimPrefix(pass, "ok:"), "|", "\t") + "\n"
		}
		switch unb64(resp) {
		case "\x00alice@example.com\x00lab-alice-pass":
			return "OK\t" + id + "\tuser=alice@example.com\n"
		case "\x00Bob@Example.COM\x00lab-bob-pass":
			return "OK\t" + id + "\tuser=bob@example.com\toriginal_user=Bob@Example.COM\n"
		case "\x00nologin@example.com\x00lab-nologin-pass":
			return "OK\t" + id + "\tuser=nologin@example.com\tnologin=yes\treason=Mailbox moved, use the new server\n"
		case "\x00nomd5@example.com\x00lab-nomd5-pass":
			return "OK\t" + id + "\tuser=nomd5@example.com\n"
		case "\x00temp@example.com\x00x":
			return "FAIL\t" + id + "\tuser=temp@example.com\tcode=temp_fail\n"
		case "\x00anon@example.com\x00x":
			return "OK\t" + id + "\tuser=anon@example.com\tanonymous\n"
		case "\x00limit@example.com\x00x":
			return "OK\t" + id + "\tuser=limit@example.com\n"
		case "\x00passdb@example.com\x00x":
			return "OK\t" + id + "\tuser=passdb@example.com\tnologin\treason=moved\tlab_field=v1\n"
		}
		return "FAIL\t" + id + "\tuser=someone\n"
	}
	func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			rec.mu.Lock()
			rec.open = append(rec.open, c)
			rec.mu.Unlock()
			go func() {
				defer func() { _ = c.Close() }()
				// Like Dovecot's auth server, close the connection on a line that does
				// not fit in AUTH_CLIENT_MAX_LINE_LENGTH with its LF.
				r := bufio.NewReaderSize(c, 16384)
				write := func(s string) bool {
					if _, err := io.WriteString(c, s); err != nil {
						rec.add("CLOSED: " + err.Error())
						return false
					}
					return true
				}
				if !write(fakeHandshake) {
					return
				}
				for {
					b, err := r.ReadSlice('\n')
					if err != nil {
						rec.add("CLOSED: " + err.Error())
						return
					}
					l := strings.TrimSuffix(string(b), "\n")
					rec.add(l)
					f := strings.Split(l, "\t")
					switch f[0] {
					case "AUTH":
						resp := ""
						hasResp := false
						for _, kv := range f[3:] {
							if v, ok := strings.CutPrefix(kv, "resp="); ok {
								resp, hasResp = authclient.Unescape(v), true
							}
						}
						if !hasResp {
							if !write("CONT\t" + f[1] + "\t\n") {
								return
							}
							continue
						}
						// The auth server's base64_decode skips whitespace.
						if _, err := base64.StdEncoding.DecodeString(dovecotB64Strip(resp)); err != nil {
							if !write("FAIL\t" + f[1] + "\tcode=invalid_base64\treason=Invalid base64 data in initial response\n") {
								return
							}
							continue
						}
						if !write(verdict(f[1], dovecotB64Strip(resp))) {
							return
						}
					case "CONT":
						if !write(verdict(f[1], f[2])) {
							return
						}
					}
				}
			}()
		}
	}()
}

// tryLine reads a line within d.
func (c *client) tryLine(d time.Duration) (string, error) {
	if err := c.c.SetReadDeadline(time.Now().Add(d)); err != nil {
		return "", err
	}
	defer func() { _ = c.c.SetDeadline(time.Now().Add(10 * time.Second)) }()
	l, err := c.r.ReadString('\n')
	return strings.TrimRight(l, "\r\n"), err
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("condition not met in 5s")
		}
	}
}

func fakeBackend(t *testing.T, proto string, rec *recorder) int {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stuck := make(chan struct{})
	t.Cleanup(func() { _ = ln.Close(); close(stuck) })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			rec.mu.Lock()
			rec.conns++
			rec.mu.Unlock()
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				raw := func(s string) {
					if _, err := io.WriteString(c, s); err != nil {
						_ = c.Close()
					}
				}
				send := func(s string) { raw(s + "\r\n") }
				switch proto {
				case "imap":
					send("* OK [CAPABILITY IMAP4rev1 SASL-IR ID] backend ready")
				case "pop3":
					send("+OK [XCLIENT] backend ready")
				case "sieve":
					send(`"IMPLEMENTATION" "fake"`)
					send(`"SASL" "PLAIN"`)
					send(`"XCLIENT"`)
					send(`OK "backend ready"`)
				}
				capSeen := false
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					l = strings.TrimRight(l, "\r\n")
					rec.add(l)
					switch {
					case l == "P3 CAPABILITY":
						// Like a Dovecot backend's imap-login, which then sends the
						// capabilities untagged after the login.
						capSeen = true
						send("* CAPABILITY IMAP4rev1 SASL-IR ID")
						send("P3 OK Pre-login capabilities listed, post-login capabilities have more.")
					case strings.HasPrefix(l, "P2 AUTHENTICATE PLAIN ") && capSeen && !strings.HasPrefix(unb64(l[22:]), "limit@"):
						send("* CAPABILITY IMAP4rev1 BACKEND-CAP")
						send("P2 OK Logged in")
					case strings.HasPrefix(l, "P1 ID "):
						send("* ID NIL")
						send("P1 OK Trusted ID completed.")
					case strings.HasPrefix(l, "P2 AUTHENTICATE PLAIN ") && strings.HasPrefix(unb64(l[22:]), "limit@"):
						send("P2 NO [LIMIT] Maximum number of connections from user+IP exceeded (mail_max_userip_connections=1)")
					case strings.HasPrefix(l, "AUTH PLAIN ") && strings.HasPrefix(unb64(l[11:]), "limit@"):
						send("-ERR [IN-USE] Maximum number of connections from user+IP exceeded (mail_max_userip_connections=1)")
					case strings.HasPrefix(l, `AUTHENTICATE "PLAIN" "`) && strings.HasPrefix(unb64(strings.Trim(l[21:], `"`)), "limit@"):
						send(`NO (LIMIT/CONNECTIONS) "Maximum number of connections from user+IP exceeded (mail_max_userip_connections=1)"`)
					case strings.HasPrefix(l, "P2 AUTHENTICATE PLAIN "):
						send("P2 OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in")
					case strings.HasPrefix(l, "XCLIENT "):
						if proto == "pop3" {
							send("+OK Updated")
						} else {
							send(`OK "Updated"`)
						}
					case strings.HasPrefix(l, "AUTH PLAIN "):
						send("+OK Logged in.")
					case strings.HasPrefix(l, `AUTHENTICATE "PLAIN" `):
						send(`OK "Logged in."`)
					case strings.HasSuffix(l, " FETCHPARTIAL"):
						raw("* 1 FETCH (BODY[] {10}\r\n01234")
					case strings.HasSuffix(l, " FETCHSLOW"):
						raw("* 1 FETCH (BODY[] {10}\r\n01234")
						time.Sleep(500 * time.Millisecond)
						raw("56789)\r\nb OK Fetch completed.\r\n")
					case strings.HasSuffix(l, " STUCK"):
						<-stuck
						return
					case proto == "imap" && strings.HasSuffix(l, " CHECK"):
						send(strings.Fields(l)[0] + " OK Check completed.")
					case proto == "imap" && strings.HasSuffix(l, " COMPRESS DEFLATE"):
						// cmd_compress: the OK, then raw deflate both ways, each
						// reply ending on a sync flush.
						send(strings.Fields(l)[0] + " OK Begin compression (0.001 + 0.000 secs).")
						var zb bytes.Buffer
						zw, _ := flate.NewWriter(&zb, flate.DefaultCompression)
						zr := bufio.NewReader(flate.NewReader(r))
						for {
							zl, err := zr.ReadString('\n')
							if err != nil {
								return
							}
							zl = strings.TrimRight(zl, "\r\n")
							rec.add(zl)
							reply := "ECHO " + zl + "\r\n"
							if strings.HasSuffix(zl, " PARTIAL") {
								reply = "* 1 FETCH (BODY[] {10}\r\n01234"
							}
							if _, err := io.WriteString(zw, reply); err != nil {
								return
							}
							if err := zw.Flush(); err != nil {
								return
							}
							out := zb.Bytes()
							if strings.HasSuffix(zl, " NOSYNC") {
								// The whole line, but not the empty stored block
								// that ends the sync flush.
								out = out[:len(out)-4]
							}
							if _, err := c.Write(out); err != nil {
								return
							}
							zb.Reset()
						}
					case strings.HasSuffix(l, " FLOOD"):
						chunk := []byte(strings.Repeat("x", 64*1024))
						for {
							if _, err := c.Write(chunk); err != nil {
								return
							}
						}
					case l == "RETR 1":
						raw("+OK 14 octets\r\nline 1\r\n")
						time.Sleep(500 * time.Millisecond)
						raw("line 2\r\n.\r\n")
					default:
						send("ECHO " + l)
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

type harness struct {
	t        *testing.T
	auth     *recorder
	backend  *recorder
	addr     string
	sessions chan *Session
	ended    chan *Session
	deps     atomic.Pointer[Deps]
}

// reload serves the connections after it with a copy of the Deps that change edits, as
// a reload builds new Deps around the same caches.
func (h *harness) reload(change func(*Deps)) {
	d := *h.deps.Load()
	change(&d)
	h.deps.Store(&d)
}

func newHarness(t *testing.T, proto string, users map[string]string, opts ...func(*Deps, *Config)) *harness {
	return newListenerHarness(t, Listener{Proto: proto, Name: proto}, users, opts...)
}

func newListenerHarness(t *testing.T, ln Listener, users map[string]string, opts ...func(*Deps, *Config)) *harness {
	proto := ln.Proto
	h := &harness{t: t, auth: &recorder{}, backend: &recorder{}, sessions: make(chan *Session, 10), ended: make(chan *Session, 100)}
	fx, err := doveconf.ReadFixture(mustRead(t, "../doveconf/testdata/sample.txt"))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := (&doveconf.Loader{Runner: fx}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	port := fakeBackend(t, proto, h.backend)
	cfg := &Config{Snap: snap, TLS: map[*doveconf.Settings]*tlsconf.Built{}, BackendPorts: map[string]int{proto: port}}
	var router route.Static
	router.Set(users, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	pw := filepath.Join(t.TempDir(), "master")
	if err = os.WriteFile(pw, []byte("lab-master-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := &Deps{
		Auth:           &authclient.Client{Path: fakeAuth(t, h.auth), Timeout: 5 * time.Second},
		Router:         &router,
		Dialer:         &backend.Dialer{Connect: 2 * time.Second, Keepalive: backend.Keepalive{Idle: 30 * time.Second, Interval: 10 * time.Second, Count: 3, UserTimeout: 60 * time.Second}},
		MasterUser:     "dovproxy",
		MasterPassFile: pw,
		LoginTimeout:   5 * time.Second,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Track: func(s *Session) func() {
			h.sessions <- s
			return func() { h.ended <- s }
		},
	}
	for _, o := range opts {
		o(d, cfg)
	}
	h.deps.Store(d)
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go Serve(context.Background(), h.deps.Load(), cfg, ln, c)
		}
	}()
	h.addr = l.Addr().String()
	return h
}

func mustRead(t *testing.T, p string) []byte {
	b, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type client struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func (h *harness) dial() *client { return h.dialFrom("") }

func (h *harness) dialFrom(src string) *client {
	d := net.Dialer{}
	if src != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(src)}
	}
	c, err := d.Dial("tcp", h.addr)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		h.t.Fatal(err)
	}
	return &client{t: h.t, c: c, r: bufio.NewReader(c)}
}

func (c *client) send(s string) {
	c.t.Helper()
	if _, err := io.WriteString(c.c, s); err != nil {
		c.t.Errorf("send: %v", err)
	}
}

func testClose(t testing.TB, c io.Closer) {
	t.Helper()
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}

func (c *client) line() string {
	c.t.Helper()
	l, err := c.r.ReadString('\n')
	if err != nil {
		c.t.Fatalf("read: %v (partial %q)", err, l)
	}
	return strings.TrimRight(l, "\r\n")
}

func (c *client) until(prefix string) []string {
	c.t.Helper()
	var out []string
	for {
		l := c.line()
		out = append(out, l)
		if strings.HasPrefix(l, prefix) {
			return out
		}
	}
}

var labUsers = map[string]string{"alice@example.com": "b1", "bob@example.com": "b1", "nologin@example.com": "b1",
	"anon@example.com": "b1", "limit@example.com": "b1"}

func TestIMAPLoginWithLiteralsAndSplice(t *testing.T) {
	h := newHarness(t, "imap", labUsers)
	c := h.dial()
	greet := c.line()
	if !strings.HasPrefix(greet, "* OK [CAPABILITY IMAP4rev1 ") || !strings.HasSuffix(greet, "] Dovecot ready.") {
		t.Fatalf("greeting %q", greet)
	}
	if strings.Contains(greet, "PLUS") || strings.Contains(greet, "DOVECOT-TOKEN") || strings.Contains(greet, "STARTTLS") {
		t.Errorf("greeting offers a -PLUS, private or TLS capability on a plaintext connection without TLS config: %q", greet)
	}
	if !strings.Contains(greet, "AUTH=PLAIN AUTH=LOGIN AUTH=SCRAM-SHA-256") {
		t.Errorf("greeting mechanisms: %q", greet)
	}
	c.send("a LOGIN {17}\r\n")
	if l := c.line(); l != "+ OK" {
		t.Fatalf("no continuation for a synchronizing literal: %q", l)
	}
	c.send("alice@example.com {14+}\r\nlab-alice-pass\r\nb NOOP\r\n")
	if l := c.line(); l != "a OK [CAPABILITY IMAP4rev1 BACKEND-CAP] Logged in" {
		t.Fatalf("login reply %q", l)
	}
	if l := c.line(); l != "ECHO b NOOP" {
		t.Fatalf("pipelined command after LOGIN: %q", l)
	}
	c.send("c SELECT INBOX\r\n")
	if l := c.line(); l != "ECHO c SELECT INBOX" {
		t.Fatalf("splice: %q", l)
	}
	local := c.c.LocalAddr().(*net.TCPAddr)
	id := h.backend.find("P1 ID ")
	for _, want := range []string{`"x-originating-ip" "127.0.0.1"`, `"x-originating-port" "` + itoa(local.Port) + `"`, `"x-connected-ip" "127.0.0.1"`, `"x-client-transport" "insecure"`, `"x-session-ext-id" "`, `"x-connected-port" "`} {
		if !strings.Contains(id, want) {
			t.Errorf("backend ID %q lacks %s", id, want)
		}
	}
	login := h.backend.find("P2 AUTHENTICATE PLAIN ")
	if got := unb64(strings.TrimPrefix(login, "P2 AUTHENTICATE PLAIN ")); got != "alice@example.com\x00dovproxy\x00lab-master-secret" {
		t.Errorf("master login %q", got)
	}
	auth := h.auth.find("AUTH\t")
	for _, want := range []string{"\tPLAIN\t", "\tprotocol=imap\t", "\tlip=127.0.0.1\t", "\trip=127.0.0.1\t", "\trport=" + itoa(local.Port) + "\t", "\tsecured\t", "\tsession=", "\tresp=" + b64("\x00alice@example.com\x00lab-alice-pass")} {
		if !strings.Contains(auth+"\t", want) {
			t.Errorf("auth request %q lacks %q", auth, want)
		}
	}
	if !strings.HasSuffix(auth, "\tresp="+b64("\x00alice@example.com\x00lab-alice-pass")) {
		t.Errorf("resp= is not last: %q", auth)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestIMAPAuthenticateCanonicalUser(t *testing.T) {
	h := newHarness(t, "imap", labUsers)
	c := h.dial()
	c.line()
	c.send("a AUTHENTICATE PLAIN\r\n")
	if l := c.line(); l != "+ " {
		t.Fatalf("continuation %q", l)
	}
	c.send(b64("\x00Bob@Example.COM\x00lab-bob-pass") + "\r\n")
	if l := c.line(); !strings.HasPrefix(l, "a OK [CAPABILITY") {
		t.Fatalf("reply %q", l)
	}
	login := h.backend.find("P2 AUTHENTICATE PLAIN ")
	if got := unb64(strings.TrimPrefix(login, "P2 AUTHENTICATE PLAIN ")); got != "bob@example.com\x00dovproxy\x00lab-master-secret" {
		t.Errorf("backend login used %q, want the canonical user from auth", got)
	}
}

func TestIMAPRefusals(t *testing.T) {
	h := newHarness(t, "imap", labUsers)
	c := h.dial()
	c.line()
	c.send("a LOGIN nologin@example.com lab-nologin-pass\r\n")
	if l := c.line(); l != "a NO [CONTACTADMIN] Mailbox moved, use the new server" {
		t.Errorf("nologin reply %q", l)
	}
	c.send("b AUTHENTICATE PLAIN " + b64("\x00nomd5@example.com\x00lab-nomd5-pass") + "\r\n")
	if l := c.line(); l != "b NO [UNAVAILABLE] Account is temporarily unavailable." {
		t.Errorf("unrouted reply %q", l)
	}
	c.send("c LOGIN temp@example.com x\r\n")
	if l := c.line(); !isTemp(l, "c NO [UNAVAILABLE] ", "") {
		t.Errorf("temp fail reply %q", l)
	}
	c.send("d LOGIN alice@example.com wrong\r\n")
	if l := c.line(); l != "d NO [AUTHENTICATIONFAILED] Authentication failed." {
		t.Errorf("bad password reply %q", l)
	}
	c.send("e AUTHENTICATE SCRAM-SHA-256-PLUS biws\r\n")
	if l := c.line(); l != "e NO [ALERT] Unsupported authentication mechanism." {
		t.Errorf("-PLUS on plaintext: %q", l)
	}
	c.send("f AUTHENTICATE DOVECOT-TOKEN\r\n")
	if l := c.line(); l != "f NO [ALERT] Unsupported authentication mechanism." {
		t.Errorf("private mechanism: %q", l)
	}
	c.send("g STARTTLS\r\n")
	if l := c.line(); l != "g BAD TLS support isn't enabled." {
		t.Errorf("STARTTLS without TLS config: %q", l)
	}
	c.send("h AUTHENTICATE PLAIN\r\n")
	c.line()
	c.send("*\r\n")
	if l := c.line(); l != "h BAD Authentication aborted by client." {
		t.Errorf("abort: %q", l)
	}
	c.send("i SELECT INBOX\r\n")
	if l := c.line(); !strings.HasPrefix(l, "i BAD ") {
		t.Errorf("post-login command before login: %q", l)
	}
	c.send("j ID (\"name\" \"test\")\r\n")
	if got := c.until("j "); got[len(got)-1] != "j OK ID completed." {
		t.Errorf("ID: %q", got)
	}
	// cmd_login takes the arguments as C strings, so the user ends at the NUL.
	c.send("n LOGIN {7+}\r\nal\x00ice x\r\n")
	if l := c.line(); l != "n NO [AUTHENTICATIONFAILED] Authentication failed." {
		t.Errorf("LOGIN with a NUL: %q", l)
	}
	if !slices.ContainsFunc(h.auth.all(), func(l string) bool {
		return strings.HasPrefix(l, "AUTH\t") && strings.HasSuffix(l, "\tresp="+b64("\x00al\x00x"))
	}) {
		t.Error("LOGIN with a NUL did not ask auth with the user cut at the NUL")
	}
	c.send("k LOGOUT\r\n")
	if got := c.until("k "); got[0] != "* BYE Logging out" {
		t.Errorf("LOGOUT: %q", got)
	}
	if n := h.backend.count(); n != 0 {
		t.Errorf("%d backend connections for refused logins, want 0", n)
	}
}

func TestPOP3(t *testing.T) {
	h := newHarness(t, "pop3", labUsers)
	c := h.dial()
	if l := c.line(); l != "+OK Dovecot ready." {
		t.Fatalf("greeting %q", l)
	}
	c.send("CAPA\r\n")
	capa := strings.Join(c.until("."), "|")
	if capa != "+OK|CAPA|TOP|UIDL|RESP-CODES|PIPELINING|AUTH-RESP-CODE|USER|SASL PLAIN LOGIN SCRAM-SHA-256|." {
		t.Errorf("CAPA %q", capa)
	}
	c.send("USER nologin@example.com\r\nPASS lab-nologin-pass\r\n")
	c.line()
	if l := c.line(); l != "-ERR [AUTH] Mailbox moved, use the new server" {
		t.Errorf("nologin %q", l)
	}
	c.send("AUTH PLAIN " + b64("\x00nomd5@example.com\x00lab-nomd5-pass") + "\r\n")
	if l := c.line(); l != "-ERR [SYS/TEMP] Account is temporarily unavailable." {
		t.Errorf("unrouted %q", l)
	}
	c.send("PASS x\r\n")
	if l := c.line(); l != "-ERR No username given." {
		t.Errorf("PASS without USER %q", l)
	}
	if n := h.backend.count(); n != 0 {
		t.Errorf("%d backend connections before a good login", n)
	}
	c.send("USER alice@example.com\r\n")
	c.line()
	c.send("PASS lab-alice-pass\r\n")
	if l := c.line(); l != "+OK Logged in." {
		t.Fatalf("login %q", l)
	}
	c.send("STAT\r\n")
	if l := c.line(); l != "ECHO STAT" {
		t.Errorf("splice %q", l)
	}
	x := h.backend.find("XCLIENT ")
	for _, want := range []string{"ADDR=127.0.0.1", "PORT=" + itoa(c.c.LocalAddr().(*net.TCPAddr).Port), "DESTADDR=127.0.0.1", "DESTPORT=", "SESSION=", "CLIENT-TRANSPORT=insecure"} {
		if !strings.Contains(x, want) {
			t.Errorf("XCLIENT %q lacks %s", x, want)
		}
	}
	if got := unb64(strings.TrimPrefix(h.backend.find("AUTH PLAIN "), "AUTH PLAIN ")); got != "alice@example.com\x00dovproxy\x00lab-master-secret" {
		t.Errorf("master login %q", got)
	}

	c2 := h.dial()
	c2.line()
	c2.send("AUTH PLAIN\r\n")
	if l := c2.line(); l != "+ " {
		t.Fatalf("continuation %q", l)
	}
	c2.send(b64("\x00alice@example.com\x00lab-alice-pass") + "\r\n")
	if l := c2.line(); l != "+OK Logged in." {
		t.Fatalf("AUTH without initial response: %q", l)
	}
}

func TestSieve(t *testing.T) {
	h := newHarness(t, "sieve", labUsers)
	c := h.dial()
	greet := c.until("OK ")
	want := []string{
		`"IMPLEMENTATION" "Dovecot Pigeonhole"`,
		`"SIEVE" "fileinto reject envelope encoded-character vacation subaddress comparator-i;ascii-numeric relational regex imap4flags copy include body variables enotify environment mailbox date index ihave duplicate mime foreverypart extracttext"`,
		`"NOTIFY" "mailto"`,
		`"SASL" "PLAIN LOGIN SCRAM-SHA-256"`,
		`"STARTTLS"`,
		`"VERSION" "1.0"`,
		`OK "Dovecot ready."`,
	}
	if strings.Join(greet, "\n") != strings.Join(want, "\n") {
		t.Errorf("greeting:\n%s", strings.Join(greet, "\n"))
	}
	c.send(`AUTHENTICATE "PLAIN" "` + b64("\x00nologin@example.com\x00lab-nologin-pass") + "\"\r\n")
	if l := c.line(); l != `NO "Mailbox moved, use the new server"` {
		t.Errorf("nologin %q", l)
	}
	c.send(`AUTHENTICATE "PLAIN" "` + b64("\x00nomd5@example.com\x00lab-nomd5-pass") + "\"\r\n")
	if l := c.line(); l != `NO (TRYLATER) "Account is temporarily unavailable."` {
		t.Errorf("unrouted %q", l)
	}
	// managesieve-login keeps auth_response after an initial response, so a later
	// AUTHENTICATE without one sends an empty one; the lab shows Dovecot doing so.
	c.send(`AUTHENTICATE "PLAIN"` + "\r\n")
	if l := c.line(); l != `NO "Authentication failed."` {
		t.Errorf("no initial response after one: %q", l)
	}
	c2 := h.dial()
	c2.until("OK ")
	c2.send(`AUTHENTICATE "PLAIN"` + "\r\n")
	if l := c2.line(); l != `""` {
		t.Fatalf("continuation %q", l)
	}
	c2.send(`"*"` + "\r\n")
	if l := c2.line(); l != `NO "Authentication aborted by client."` {
		t.Errorf("abort %q", l)
	}
	if n := h.backend.count(); n != 0 {
		t.Errorf("%d backend connections before a good login", n)
	}
	ir := b64("\x00alice@example.com\x00lab-alice-pass")
	c.send(`AUTHENTICATE "PLAIN" {` + itoa(len(ir)) + "+}\r\n" + ir + "\r\n")
	if l := c.line(); l != `OK "Logged in."` {
		t.Fatalf("login %q", l)
	}
	c.send("LISTSCRIPTS\r\n")
	if l := c.line(); l != "ECHO LISTSCRIPTS" {
		t.Errorf("splice %q", l)
	}
	if x := h.backend.find("XCLIENT "); !strings.Contains(x, "ADDR=127.0.0.1") || !strings.Contains(x, "CLIENT-TRANSPORT=insecure") {
		t.Errorf("XCLIENT %q", x)
	}
	if got := unb64(strings.Trim(strings.TrimPrefix(h.backend.find(`AUTHENTICATE "PLAIN" `), `AUTHENTICATE "PLAIN" `), `"`)); got != "alice@example.com\x00dovproxy\x00lab-master-secret" {
		t.Errorf("master login %q", got)
	}
}

// A drain before the login sends each login process's shutdown line and closes the
// connection.
func TestByeBeforeLogin(t *testing.T) {
	for _, c := range []struct{ proto, want string }{
		{"imap", "* BYE Server shutting down"},
		{"pop3", "-ERR Server shutting down"},
		{"sieve", `BYE (TRYLATER) "Server shutting down"`},
	} {
		t.Run(c.proto, func(t *testing.T) {
			h := newHarness(t, c.proto, labUsers)
			cl := h.dial()
			if c.proto == "sieve" {
				cl.until("OK ")
			} else {
				cl.line()
			}
			s := <-h.sessions
			s.Bye()
			if l := cl.line(); l != c.want {
				t.Errorf("bye %q, want %q", l, c.want)
			}
			if _, err := cl.r.ReadString('\n'); err == nil {
				t.Error("connection still open after BYE")
			}
		})
	}
}

func waitSpliced(t *testing.T, s *Session) {
	t.Helper()
	for i := 0; i < 500; i++ {
		s.mu.Lock()
		p := s.phase
		s.mu.Unlock()
		if p == phaseSpliced {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("session never reached the splice")
}

func readRest(t *testing.T, c *client, within time.Duration) string {
	t.Helper()
	if err := c.c.SetReadDeadline(time.Now().Add(within)); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(c.r)
	if err != nil {
		t.Fatalf("connection not closed within %v: %v (read %q)", within, err, b)
	}
	return string(b)
}

func TestByeWhenSpliced(t *testing.T) {
	h := newHarness(t, "imap", labUsers)
	c := h.dial()
	c.line()
	c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	c.line()
	s := <-h.sessions
	waitSpliced(t, s)
	s.Bye()
	if rest := readRest(t, c, 2*time.Second); rest != "* BYE Server shutting down.\r\n" {
		t.Errorf("idle spliced session got %q", rest)
	}

	c2 := h.dial()
	c2.line()
	c2.send("a LOGIN alice@example.com lab-alice-pass\r\nb FETCHPARTIAL\r\n")
	c2.line()
	s2 := <-h.sessions
	buf := make([]byte, len("* 1 FETCH (BODY[] {10}\r\n01234"))
	if _, err := io.ReadFull(c2.r, buf); err != nil {
		t.Fatal(err)
	}
	waitSpliced(t, s2)
	start := time.Now()
	s2.Bye()
	rest := readRest(t, c2, byeFollow+2*time.Second)
	if strings.Contains(rest, "BYE") {
		t.Errorf("BYE written inside a literal: %q", rest)
	}
	if d := time.Since(start); d < byeFollow-200*time.Millisecond {
		t.Errorf("closed after %v, before following the response for %v", d, byeFollow)
	}
}

// A drain BYE waits for the response in flight to end.
func TestByeFollowsToBoundary(t *testing.T) {
	h := newHarness(t, "imap", labUsers)
	c := h.dial()
	c.line()
	c.send("a LOGIN alice@example.com lab-alice-pass\r\nb FETCHSLOW\r\n")
	c.line()
	s := <-h.sessions
	buf := make([]byte, len("* 1 FETCH (BODY[] {10}\r\n01234"))
	if _, err := io.ReadFull(c.r, buf); err != nil {
		t.Fatal(err)
	}
	waitSpliced(t, s)
	s.Bye()
	if rest := readRest(t, c, byeFollow); rest != "56789)\r\nb OK Fetch completed.\r\n* BYE Server shutting down.\r\n" && rest != "56789)\r\n* BYE Server shutting down.\r\n" {
		t.Errorf("after the rest of the response: %q", rest)
	}
}

func TestPOP3ByeAfterMultiline(t *testing.T) {
	h := newHarness(t, "pop3", labUsers)
	c := h.dial()
	c.line()
	c.send("USER alice@example.com\r\nPASS lab-alice-pass\r\n")
	c.line()
	c.line()
	s := <-h.sessions
	waitSpliced(t, s)
	c.send("RETR 1\r\n")
	if l := c.line(); l != "+OK 14 octets" {
		t.Fatalf("RETR %q", l)
	}
	if l := c.line(); l != "line 1" {
		t.Fatalf("body %q", l)
	}
	s.Bye()
	if rest := readRest(t, c, byeFollow); rest != "line 2\r\n.\r\n-ERR [SYS/TEMP] Server shutting down.\r\n" {
		t.Errorf("the drain reply landed inside the multi-line response: %q", rest)
	}
}

// When the client goes, the backend connection closes too, even if the
// backend never answers or closes.
func TestClientGoneClosesBackend(t *testing.T) {
	h := newHarness(t, "imap", labUsers)
	c := h.dial()
	c.line()
	c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	c.line()
	s := <-h.sessions
	waitSpliced(t, s)
	c.send("b STUCK\r\n")
	time.Sleep(100 * time.Millisecond)
	if err := c.c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-h.ended:
	case <-time.After(3 * time.Second):
		t.Fatal("the session stayed open on a stuck backend after the client closed")
	}
}

// A login process that never reached auth closes its clients with
// "Auth process broken" (auth_connect_notify).
func TestAuthNeverUpIsBroken(t *testing.T) {
	gone := func(d *Deps, _ *Config) {
		d.Auth = &authclient.Client{Path: filepath.Join(t.TempDir(), "missing"), Timeout: time.Second}
	}
	for proto, want := range map[string]string{"imap": "* BYE Auth process broken", "pop3": "-ERR Auth process broken",
		"sieve": `BYE (TRYLATER) "Auth process broken"`} {
		h := newHarness(t, proto, labUsers, gone)
		c := h.dial()
		if l := c.line(); l != want {
			t.Errorf("%s with auth never up: %q, want %q", proto, l, want)
		}
	}
}

// With auth gone after it was up, no greeting and no reply comes until it is
// back; imap-login sends its notice after 10 seconds before the greeting, and on input.
func TestAuthDownHoldsClients(t *testing.T) {
	defer func(d time.Duration) { authWaitingWarning = d }(authWaitingWarning)
	authWaitingWarning = 300 * time.Millisecond
	dir := t.TempDir()
	path := filepath.Join(dir, "auth")
	rec := &recorder{}
	var mu sync.Mutex
	var ln net.Listener
	up := func() {
		mu.Lock()
		defer mu.Unlock()
		l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
		if err != nil {
			t.Fatal(err)
		}
		ln = l
		go serveFakeAuth(l, rec)
	}
	down := func() {
		mu.Lock()
		defer mu.Unlock()
		if err := ln.Close(); err != nil {
			t.Fatal(err)
		}
	}
	up()
	client := &authclient.Client{Path: path, Timeout: 2 * time.Second}
	if err := client.WaitConnected(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, "imap", labUsers, func(d *Deps, _ *Config) { d.Auth = client })
	held := h.dial()
	held.line()
	down()
	// The auth server keeps its connections; a dead one is what clients notice.
	rec.closeAll()
	waitUntil(t, func() bool { return !client.Connected() })
	c := h.dial()
	start := time.Now()
	if l := c.line(); l != strings.TrimSuffix(authWaitingMsg, "\r\n") || time.Since(start) < authWaitingWarning {
		t.Errorf("before the greeting: %q after %v", l, time.Since(start))
	}
	held.send("h NOOP\r\n")
	if l := held.line(); l != strings.TrimSuffix(authWaitingMsg, "\r\n") {
		t.Errorf("a command while auth is down: %q", l)
	}
	if l, err := held.tryLine(300 * time.Millisecond); err == nil {
		t.Errorf("NOOP answered while auth is down: %q", l)
	}
	p := newHarness(t, "pop3", labUsers, func(d *Deps, _ *Config) { d.Auth = client }).dial()
	if l, err := p.tryLine(time.Second); err == nil {
		t.Errorf("POP3 greeted while auth is down: %q", l)
	}
	up()
	if l := c.line(); !strings.HasPrefix(l, "* OK [CAPABILITY ") {
		t.Errorf("greeting after auth came back: %q", l)
	}
	if l := held.line(); l != "h OK NOOP completed." {
		t.Errorf("held NOOP after auth came back: %q", l)
	}
	if l := p.line(); !strings.HasPrefix(l, "+OK ") {
		t.Errorf("POP3 greeting after auth came back: %q", l)
	}
}

func strict(cleartext bool, ssl string) func(*Deps, *Config) {
	return func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.AllowCleartext = cleartext
			st.SSL = ssl
		}
	}
}

func TestCleartextDisallowed(t *testing.T) {
	h := newHarness(t, "imap", labUsers, strict(false, "yes"))
	c := h.dialFrom("127.0.0.2")
	greet := c.line()
	if !strings.Contains(greet, "LOGINDISABLED") || strings.Contains(greet, "AUTH=PLAIN") || strings.Contains(greet, "AUTH=LOGIN") || !strings.Contains(greet, "AUTH=SCRAM-SHA-256") {
		t.Errorf("greeting %q", greet)
	}
	alert := "* BAD [ALERT] cleartext authentication not allowed without SSL/TLS, but your client did it anyway. If anyone was listening, the password was exposed."
	c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.until("a "); strings.Join(l, "|") != alert+"|a NO [PRIVACYREQUIRED] Cleartext authentication disallowed on non-secure (SSL/TLS) connections." {
		t.Errorf("LOGIN %q", l)
	}
	c.send("b AUTHENTICATE PLAIN " + b64("\x00alice@example.com\x00lab-alice-pass") + "\r\n")
	if l := c.until("b "); strings.Join(l, "|") != alert+"|b NO [PRIVACYREQUIRED] Cleartext authentication disallowed on non-secure (SSL/TLS) connections." {
		t.Errorf("AUTHENTICATE PLAIN %q", l)
	}
	same := h.dialFrom("127.0.0.1")
	if g := same.line(); strings.Contains(g, "LOGINDISABLED") || !strings.Contains(g, "AUTH=PLAIN") {
		t.Errorf("a client on the local address counts as secured, as in Dovecot: %q", g)
	}

	p := newHarness(t, "pop3", labUsers, strict(false, "yes"))
	pc := p.dialFrom("127.0.0.2")
	pc.line()
	pc.send("CAPA\r\n")
	if capa := strings.Join(pc.until("."), "|"); strings.Contains(capa, "|USER|") || strings.Contains(capa, "PLAIN") {
		t.Errorf("CAPA %q", capa)
	}
	pc.send("USER alice@example.com\r\n")
	if l := pc.line(); l != "-ERR [AUTH] Cleartext authentication disallowed on non-secure (SSL/TLS) connections." {
		t.Errorf("USER %q", l)
	}

	sv := newHarness(t, "sieve", labUsers, strict(false, "yes"))
	sc := sv.dialFrom("127.0.0.2")
	if caps := strings.Join(sc.until("OK "), "|"); !strings.Contains(caps, `"SASL" "SCRAM-SHA-256"`) {
		t.Errorf("sieve caps %q", caps)
	}
}

// The replies match what Dovecot 2.4.5 sent in the lab for ssl = required on
// a connection that is not secured.
func TestSSLRequired(t *testing.T) {
	trusted := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.LoginTrustedNetworks = append(st.LoginTrustedNetworks, doveconf.Network{Prefix: netip.MustParsePrefix("127.0.0.0/8")})
		}
	}
	h := newHarness(t, "imap", labUsers, strict(false, "required"), trusted)
	c := h.dialFrom("127.0.0.2")
	if g := c.line(); !strings.Contains(g, " LOGINDISABLED]") || strings.Contains(g, "AUTH=") {
		t.Errorf("greeting %q, want LOGINDISABLED and no mechanism even from login_trusted_networks", g)
	}
	c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.until("a "); l[len(l)-1] != "a NO [PRIVACYREQUIRED] Cleartext authentication disallowed on non-secure (SSL/TLS) connections." || len(l) != 2 {
		t.Errorf("LOGIN %q", l)
	}
	c.send("b AUTHENTICATE PLAIN " + b64("\x00alice@example.com\x00lab-alice-pass") + "\r\n")
	if l := c.line(); l != "b NO [PRIVACYREQUIRED] Authentication disallowed on non-secure (SSL/TLS) connections." {
		t.Errorf("ssl = required without TLS: %q", l)
	}
	c.send("c AUTHENTICATE NOSUCH\r\n")
	if l := c.line(); l != "c NO [PRIVACYREQUIRED] Authentication disallowed on non-secure (SSL/TLS) connections." {
		t.Errorf("unknown mechanism: %q", l)
	}
	if n := h.auth.find("AUTH\t"); n != "" {
		t.Errorf("auth was asked anyway: %q", n)
	}

	p := newHarness(t, "pop3", labUsers, strict(false, "required"))
	pc := p.dialFrom("127.0.0.2")
	pc.line()
	pc.send("CAPA\r\n")
	if capa := strings.Join(pc.until("."), "|"); capa != "+OK|CAPA|TOP|UIDL|RESP-CODES|PIPELINING|AUTH-RESP-CODE|SASL|." {
		t.Errorf("CAPA %q", capa)
	}
	pc.send("USER alice@example.com\r\nPASS x\r\n")
	for _, cmd := range []string{"USER", "PASS"} {
		if l := pc.line(); l != "-ERR [AUTH] Cleartext authentication disallowed on non-secure (SSL/TLS) connections." {
			t.Errorf("%s %q", cmd, l)
		}
	}
	pc.send("AUTH PLAIN " + b64("\x00alice@example.com\x00lab-alice-pass") + "\r\nAUTH\r\n")
	if l := pc.line(); l != "-ERR [AUTH] Authentication disallowed on non-secure (SSL/TLS) connections." {
		t.Errorf("AUTH PLAIN %q", l)
	}
	if l := strings.Join(pc.until("."), "|"); l != "+OK|." {
		t.Errorf("AUTH list %q", l)
	}

	sv := newHarness(t, "sieve", labUsers, strict(false, "required"))
	sc := sv.dialFrom("127.0.0.2")
	if caps := strings.Join(sc.until("OK "), "|"); !strings.Contains(caps, `"SASL" ""`) {
		t.Errorf("sieve caps %q", caps)
	}
	sc.send(`AUTHENTICATE "PLAIN" "` + b64("\x00alice@example.com\x00lab-alice-pass") + "\"\r\n")
	if l := sc.line(); l != `NO (ENCRYPT-NEEDED) "Authentication disallowed on non-secure (SSL/TLS) connections."` {
		t.Errorf("sieve AUTHENTICATE %q", l)
	}
}

func withTLS(t *testing.T) func(*Deps, *Config) {
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab.test"}, DNSNames: []string{"lab.test", "*.lab.test"},
		IPAddresses: []net.IP{net.ParseIP(testNoSNI)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	testTrust(t, der)
	kder, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
	return func(_ *Deps, cfg *Config) {
		c := tlsconf.NewCache()
		for _, st := range cfg.Snap.AllSettings() {
			st.CertFile, st.KeyFile, st.RequestClientCert, st.DHFile = certFile, keyFile, "no", ""
			st.AltCertFile, st.AltKeyFile = "", ""
			b, err := c.Build(st)
			if err != nil {
				t.Fatal(err)
			}
			cfg.TLS[st] = b
		}
	}
}

// Bytes pipelined behind STARTTLS go to the TLS layer as the start of the
// handshake, as Dovecot's ssl iostream reads the buffered input. A command there is
// not TLS, so the handshake fails with OpenSSL's internal_error alert; a ClientHello
// sent in the same packet as the command completes the handshake.
func TestPipelinedStartTLS(t *testing.T) {
	alert := "\x15\x03\x03\x00\x02\x02\x50"
	for _, c := range []struct{ proto, cmd, ok string }{
		{"imap", "s STARTTLS\r\n", "s OK Begin TLS negotiation now."},
		{"pop3", "STLS\r\n", "+OK Begin TLS negotiation now."},
		{"sieve", "STARTTLS\r\n", `OK "Begin TLS negotiation now."`},
	} {
		h := newHarness(t, c.proto, labUsers, withTLS(t))
		greet := func(cl *client) {
			if c.proto == "sieve" {
				cl.until("OK ")
			} else {
				cl.line()
			}
		}
		cl := h.dial()
		greet(cl)
		cl.send(c.cmd + "NOOP\r\n")
		if l := cl.line(); l != c.ok {
			t.Errorf("%s pipelined: %q", c.proto, l)
		}
		if rest := readRest(t, cl, 2*time.Second); rest != alert {
			t.Errorf("%s: after a pipelined command got %q, want the alert", c.proto, rest)
		}
		ctl := h.dial()
		greet(ctl)
		pc := &prefixConn{Conn: ctl.c, r: ctl.r, first: []byte(c.cmd), skip: c.ok + "\r\n"}
		tc := tls.Client(pc, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI})
		if err := tc.HandshakeContext(t.Context()); err != nil {
			t.Errorf("%s: ClientHello pipelined behind the command: %v", c.proto, err)
		}
	}
}

// prefixConn sends first ahead of the first write and drops skip from the input.
type prefixConn struct {
	net.Conn
	r     *bufio.Reader
	first []byte
	skip  string
}

func (c *prefixConn) Write(b []byte) (int, error) {
	if c.first != nil {
		data := slices.Concat(c.first, b)
		c.first = nil
		_, err := c.Conn.Write(data)
		return len(b), err
	}
	return c.Conn.Write(b)
}

func (c *prefixConn) Read(b []byte) (int, error) {
	if c.skip != "" {
		l, err := c.r.ReadString('\n')
		if err != nil {
			return 0, err
		}
		if l != c.skip {
			return 0, fmt.Errorf("got %q before the handshake", l)
		}
		c.skip = ""
	}
	return c.r.Read(b)
}

// Like Dovecot, the pre-login limit runs from the connect, whatever the
// client sends.
func TestPreLoginTimeout(t *testing.T) {
	short := func(_ *Deps, cfg *Config) { cfg.PreLoginTimeout = time.Second }
	for proto, want := range map[string]string{"imap": "* BYE Disconnected for inactivity.\r\n", "pop3": "-ERR Disconnected for inactivity.\r\n", "sieve": "BYE \"Disconnected for inactivity.\"\r\n"} {
		h := newHarness(t, proto, labUsers, short)
		c := h.dial()
		start := time.Now()
		if proto == "sieve" {
			c.until("OK ")
		} else {
			c.line()
		}
		time.Sleep(600 * time.Millisecond)
		c.send(map[string]string{"imap": "a NOOP\r\n", "pop3": "CAPA\r\n", "sieve": "NOOP\r\n"}[proto])
		rest := readRest(t, c, 3*time.Second)
		if d := time.Since(start); d < 900*time.Millisecond || d > 1500*time.Millisecond {
			t.Errorf("%s closed %v after connect, want 1s", proto, d)
		}
		if !strings.HasSuffix(rest, want) {
			t.Errorf("%s: %q, want it to end with %q", proto, rest, want)
		}
	}
	h := newHarness(t, "imap", labUsers, short)
	c := h.dial()
	c.line()
	c.send("a AUTHENTICATE PLAIN\r\n")
	c.line()
	if rest := readRest(t, c, 3*time.Second); rest != "* BYE Disconnected for inactivity during authentication.\r\n" {
		t.Errorf("timeout during a SASL exchange: %q", rest)
	}
}

// These sequences and replies are what Dovecot 2.4.5 sent in the lab.
func TestBadCommandLimit(t *testing.T) {
	for _, c := range []struct {
		proto string
		send  []string
		want  []string
	}{
		{"imap", []string{"a FOO", "b NOOP", "c BAR", "d BAZ"}, []string{"a BAD Error in IMAP command received by server.", "b OK NOOP completed.", "c BAD Error in IMAP command received by server.", "* BYE Too many invalid IMAP commands."}},
		{"pop3", []string{"FOO", "QUIT2", "PASS", "BAR", "BAZ", "QUX"}, []string{"-ERR Unknown command.", "-ERR Unknown command.", "-ERR No username given.", "-ERR Unknown command.", "-ERR Unknown command.", "-ERR Unknown command.", "-ERR Too many invalid bad commands."}},
		{"sieve", []string{"FOO", "NOOP", "BAR", "BAZ"}, []string{`NO "Error in MANAGESIEVE command received by server."`, `OK "NOOP Completed"`, `NO "Error in MANAGESIEVE command received by server."`, `BYE "Too many invalid MANAGESIEVE commands."`}},
	} {
		h := newHarness(t, c.proto, labUsers)
		cl := h.dial()
		if c.proto == "sieve" {
			cl.until("OK ")
		} else {
			cl.line()
		}
		for _, l := range c.send {
			cl.send(l + "\r\n")
		}
		var got []string
		for range c.want {
			got = append(got, cl.line())
		}
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s:\n got %q\nwant %q", c.proto, got, c.want)
		}
		if rest := readRest(t, cl, 2*time.Second); rest != "" {
			t.Errorf("%s: more after the limit: %q", c.proto, rest)
		}
	}
}

func TestListLimit(t *testing.T) {
	h := newHarness(t, "imap", labUsers)
	c := h.dial()
	c.line()
	c.send("a ID " + strings.Repeat("(", 50000) + "\r\nb ID ((\"x\" \"y\") \"z\")\r\nc ID (\"x\" \"y\")\r\n")
	// client_skip_line waits for the LF without dropping input, so the rest of the
	// line fills the input buffer, as the lab shows Dovecot doing.
	for _, want := range []string{"a BAD Too many '('", "* BYE Input buffer full, aborting"} {
		if l := c.line(); l != want {
			t.Errorf("%q, want %q", l, want)
		}
	}
	c = h.dial()
	c.line()
	c.send("b ID ((\"x\" \"y\") \"z\")\r\nc ID (\"x\" \"y\")\r\n")
	for _, want := range []string{"b BAD Invalid ID parameters", "* ID (\"name\" \"Dovecot\")", "c OK ID completed."} {
		if l := c.line(); l != want {
			t.Errorf("%q, want %q", l, want)
		}
	}
}

type switchRouter struct {
	mu    sync.Mutex
	calls int
	first route.Backend
	then  route.Backend
}

func (r *switchRouter) Route(string) (route.Backend, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if r.calls == 1 {
		return r.first, nil
	}
	return r.then, nil
}

func TestRouteChanges(t *testing.T) {
	sw := &switchRouter{first: route.Backend{ID: "b1", Address: "127.0.0.1"}, then: route.Backend{ID: "b2", Address: "127.0.0.1"}}
	h := newHarness(t, "imap", labUsers, func(d *Deps, _ *Config) { d.Router = sw })
	c := h.dial()
	c.line()
	c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); l != "a NO [UNAVAILABLE] Account is temporarily unavailable." {
		t.Errorf("route changed between the route and the handover: %q", l)
	}
	if n := h.backend.find("P2 AUTHENTICATE"); n == "" {
		t.Error("the backend login never ran, so the test did not reach the handover")
	}

	var router route.Static
	backends := []route.Backend{{ID: "b1", Address: "127.0.0.1"}, {ID: "b2", Address: "127.0.0.2"}}
	router.Set(map[string]string{"alice@example.com": "b1", "bob@example.com": "b1"}, backends)
	h2 := newHarness(t, "imap", labUsers, func(d *Deps, _ *Config) { d.Router = &router })
	login := func(user, pass string) (*client, *Session) {
		cl := h2.dial()
		cl.line()
		cl.send("a LOGIN " + user + " " + pass + "\r\n")
		if l := cl.line(); !strings.HasPrefix(l, "a OK") {
			t.Fatalf("%s login: %q", user, l)
		}
		s := <-h2.sessions
		waitSpliced(t, s)
		return cl, s
	}
	alice, as := login("alice@example.com", "lab-alice-pass")
	bob, bs := login("Bob@Example.COM", "lab-bob-pass")
	router.Set(map[string]string{"bob@example.com": "b1"}, backends)
	if as.CheckRoute(&router) || bs.CheckRoute(&router) {
		t.Error("a session was closed although its user lost the route or kept it")
	}
	for _, cl := range []*client{alice, bob} {
		cl.send("z NOOP\r\n")
		if l := cl.line(); l != "ECHO z NOOP" {
			t.Errorf("session after an unrelated change: %q", l)
		}
	}
	router.Set(map[string]string{"alice@example.com": "b1", "bob@example.com": "b2"}, backends)
	if as.CheckRoute(&router) || !bs.CheckRoute(&router) {
		t.Error("only bob's backend changed")
	}
	if rest := readRest(t, bob, 2*time.Second); rest != "" {
		t.Errorf("bob's session got %q", rest)
	}
	router.Set(map[string]string{"alice@example.com": "b1"}, []route.Backend{{ID: "b1", Address: "127.0.0.3"}})
	if !as.CheckRoute(&router) {
		t.Error("alice's backend moved to another address, but her session stayed")
	}
	readRest(t, alice, 2*time.Second)

	router.Set(map[string]string{route.DefaultKey: "b1"}, backends)
	bob, bs = login("Bob@Example.COM", "lab-bob-pass")
	router.Set(map[string]string{route.DefaultKey: "b1", "alice@example.com": "b2"}, backends)
	if bs.CheckRoute(&router) {
		t.Error("bob is unlisted and the default did not change")
	}
	router.Set(map[string]string{route.DefaultKey: "b2"}, backends)
	if !bs.CheckRoute(&router) {
		t.Error("the default moved to b2, but bob's session through the default stayed")
	}
	readRest(t, bob, 2*time.Second)
}

// Dovecot 2.4.5 sends no cert_username for a name with a NUL, and refuses
// the login when it needs the name.
func TestCertificateWithoutUsername(t *testing.T) {
	rec := &recorder{}
	d := &Deps{Auth: &authclient.Client{Path: fakeAuth(t, rec), Timeout: 5 * time.Second}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s := &Session{d: d, ln: Listener{Proto: "imap"}, log: d.Log, tls: &tls.ConnectionState{}, validCert: true,
		st: &doveconf.Settings{SSL: "yes", AuthUsernameFromCert: true, AuthRequireClientCert: true}}
	_, f := s.authBegin(context.Background(), "PLAIN", false)
	if f == nil || f.res != resAuthzFailed {
		t.Fatalf("%+v", f)
	}
	if l := imapFailLine("a", f); l != "a NO [AUTHORIZATIONFAILED] Unable to validate certificate\r\n" {
		t.Errorf("reply %q", l)
	}
	if rec.find("AUTH\t") != "" {
		t.Error("auth was asked")
	}
	params := s.authParams()
	keys := make([]string, 0, len(params))
	for _, p := range params {
		keys = append(keys, p.Key)
	}
	if !slices.Contains(keys, "valid-client-cert") || slices.Contains(keys, "cert_username") {
		t.Errorf("auth fields %v", keys)
	}
}

// Settings for a PROXY connection come from the header's addresses, and the
// connection counts as secured unless ssl = required, as in Dovecot.
func TestProxyHeaderSettings(t *testing.T) {
	trust := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.HAProxyTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}
		}
	}
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, trust)
	for _, c := range []struct{ src, dst, greeting string }{
		{"203.0.113.7", "192.0.2.30", "Test local 192.0.2.0/25"},
		{"198.51.100.7", "192.0.2.158", "Test remote 198.51.100.0/24"},
		{"198.51.100.7", "192.0.2.30", "Test remote 198.51.100.0/24"},
		{"203.0.113.7", "192.0.2.158", "Dovecot ready."},
	} {
		cl := h.dialFrom("127.0.0.2")
		cl.send("PROXY TCP4 " + c.src + " " + c.dst + " 41000 143\r\n")
		if g := cl.line(); !strings.HasSuffix(g, "] "+c.greeting) {
			t.Errorf("PROXY %s -> %s: greeting %q, want %q", c.src, c.dst, g, c.greeting)
		}
	}
	cl := h.dialFrom("127.0.0.2")
	cl.send("PROXY TCP4 203.0.113.7 203.0.113.30 41000 143\r\na LOGIN alice@example.com lab-alice-pass\r\n")
	cl.line()
	cl.line()
	if a := h.auth.find("AUTH\t"); !strings.Contains(a+"\t", "\tsecured\t") || !strings.Contains(a, "\tlip=203.0.113.30\t") {
		t.Errorf("PROXY connection from a source outside login_trusted_networks: %q", a)
	}
}

// A pre-login session uses the auth client of the running config, not
// the one it was accepted with.
func TestPreLoginUsesCurrentAuth(t *testing.T) {
	var cur atomic.Pointer[authclient.Client]
	h := newHarness(t, "imap", labUsers, func(d *Deps, _ *Config) {
		cur.Store(d.Auth)
		d.CurrentAuth = cur.Load
	})
	c := h.dial()
	c.line()
	old := cur.Load()
	cur.Store(&authclient.Client{Path: old.Path, Timeout: old.Timeout})
	old.Close()
	c.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.until("a "); !strings.HasPrefix(l[len(l)-1], "a OK ") {
		t.Errorf("login after the auth client was replaced: %q", l)
	}
}

// An auth server that never finishes the handshake is a broken auth process to
// a login process that never reached auth; its clients get "Auth process broken"
// instead of a greeting.
func TestAuthNeverAnsweringClosesClients(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth-client")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var dials atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			_ = c.Close()
		}
	}()
	h := newHarness(t, "imap", labUsers, func(d *Deps, _ *Config) { d.Auth = &authclient.Client{Path: path, Timeout: time.Second} })
	c := h.dial()
	if l := c.line(); l != "* BYE Auth process broken" {
		t.Errorf("greeting with auth never up: %q", l)
	}
	if n := dials.Load(); n != 1 {
		t.Errorf("auth dialed %d times, want 1", n)
	}
}

func waitEnded(t *testing.T, h *harness, s *Session, within time.Duration) bool {
	deadline := time.After(within)
	for {
		select {
		case e := <-h.ended:
			if e == s {
				return true
			}
		case <-deadline:
			return false
		}
	}
}

// A spliced write that cannot finish within user_timeout means
// the peer stalled, and both sides close, in either direction.
func TestStalledPeerEndsSplice(t *testing.T) {
	short := func(d *Deps, _ *Config) { d.Dialer.Keepalive.UserTimeout = time.Second }
	old := clientOutputTimeout
	clientOutputTimeout = time.Second
	defer func() { clientOutputTimeout = old }()
	for _, c := range []struct {
		what string
		run  func(cl *client)
	}{
		{"a client that stops reading", func(cl *client) { cl.send("b FLOOD\r\n") }},
		{"a backend that stops reading, then the client goes", func(cl *client) {
			cl.send("b STUCK\r\n")
			go func() { _, _ = cl.c.Write(make([]byte, 32<<20)) }()
			time.Sleep(300 * time.Millisecond)
			if err := cl.c.Close(); err != nil {
				cl.t.Error(err)
			}
		}},
	} {
		h := newHarness(t, "imap", labUsers, short)
		cl := h.dial()
		cl.line()
		cl.send("a LOGIN alice@example.com lab-alice-pass\r\n")
		cl.until("a ")
		s := <-h.sessions
		waitSpliced(t, s)
		start := time.Now()
		c.run(cl)
		if !waitEnded(t, h, s, 10*time.Second) {
			t.Errorf("%s: the session is still open after 10s", c.what)
		} else {
			t.Logf("%s: closed after %v", c.what, time.Since(start).Round(100*time.Millisecond))
		}
	}
}

// A pre-login write stops at the pre-login deadline, so a client that
// pipelines and never reads goes at the limit.
func TestPreLoginWriteStopsAtDeadline(t *testing.T) {
	h := newHarness(t, "imap", labUsers, func(_ *Deps, cfg *Config) { cfg.PreLoginTimeout = time.Second })
	cl := h.dial()
	s := <-h.sessions
	go func() { _, _ = cl.c.Write([]byte(strings.Repeat("a CAPABILITY\r\n", 200000))) }()
	if !waitEnded(t, h, s, 5*time.Second) {
		t.Error("a client that never reads kept the session past the 1s pre-login limit")
	}
}

// Dovecot 2.4.5's login process drops a connection whose settings have
// ssl = required with auth_allow_cleartext = yes, before any greeting.
func TestRequiredWithCleartextDropsConnection(t *testing.T) {
	for _, proto := range []string{"imap", "pop3", "sieve"} {
		h := newHarness(t, proto, labUsers, strict(true, "required"))
		cl := h.dial()
		if l, err := cl.r.ReadString('\n'); err == nil {
			t.Errorf("%s: got %q, want the connection closed", proto, l)
		}
	}
	h := newHarness(t, "imap", labUsers, strict(true, "yes"))
	if g := h.dial().line(); !strings.HasPrefix(g, "* OK ") {
		t.Errorf("control: ssl = yes with cleartext greets %q", g)
	}
}

// Commands with bad arguments get Dovecot's replies, and count
// toward the limit only where Dovecot counts them. These are the lab's sequences.
func TestBadArgumentsMatchDovecot(t *testing.T) {
	for _, c := range []struct {
		proto string
		send  []string
		want  []string
	}{
		{"imap", []string{"a LOGIN x", "b LOGIN x", "c LOGIN x"}, []string{"a BAD Error in IMAP command received by server.", "b BAD Error in IMAP command received by server.", "* BYE Too many invalid IMAP commands."}},
		{"imap", []string{"a LOGIN", "b LOGIN x y z", "c NOOP", "d LOGIN (x) y"}, []string{"a BAD Error in IMAP command received by server.", "b BAD Error in IMAP command received by server.", "c OK NOOP completed.", "* BYE Too many invalid IMAP commands."}},
		{"imap", []string{"a AUTHENTICATE", "b AUTHENTICATE \"PLAIN\"", "c AUTHENTICATE (x)", "d AUTHENTICATE PLAIN a b", "e AUTHENTICATE  PLAIN", "f NOOP"}, []string{"a BAD Error in IMAP command received by server.", "b NO [ALERT] Unsupported authentication mechanism.", "c NO [ALERT] Unsupported authentication mechanism.", "d BAD Invalid base64 data in initial response", "e BAD Error in IMAP command received by server.", "f OK NOOP completed."}},
		{"imap", []string{"a ID", "b ID x", "c ID (a b)", "d ID (\"x\" (\"y\"))", "e FOO", "f FOO"}, []string{"* ID (\"name\" \"Dovecot\")", "a OK ID completed.", "b BAD Invalid ID parameters", "c BAD Invalid ID parameters", "d BAD Invalid ID parameters", "e BAD Error in IMAP command received by server.", "f BAD Error in IMAP command received by server."}},
		{"imap", []string{"a NOOP ((x))", "b LOGIN ((x)) y", "c FOO", "d FOO", "e NOOP"}, []string{"a BAD Too many '('", "b BAD Too many '('", "c BAD Error in IMAP command received by server.", "d BAD Error in IMAP command received by server.", "e OK NOOP completed."}},
		{"imap", []string{"LOGIN x y", "LOGIN alice pass", "login NOOP", "g FOO", "h FOO", "i NOOP"}, []string{"LOGIN BAD First parameter in line is IMAP's command tag, not the command name. Add that before the command, like: a login user pass", "LOGIN BAD First parameter in line is IMAP's command tag, not the command name. Add that before the command, like: a login user pass", "login OK NOOP completed.", "g BAD Error in IMAP command received by server.", "h BAD Error in IMAP command received by server.", "i OK NOOP completed."}},
		{"sieve", []string{"AUTHENTICATE", "NOOP", "AUTHENTICATE PLAIN", "NOOP \"tag\"", "NOOP x", "NOOP \"a\" \"b\""}, []string{`NO "Error in MANAGESIEVE command received by server."`, `OK "NOOP Completed"`, `NO "Error in MANAGESIEVE command received by server."`, `OK (TAG "tag") "Done"`, `NO "Invalid echo tag."`, `BYE "Too many invalid MANAGESIEVE commands."`}},
		{"sieve", []string{"CAPABILITY x", "LOGOUT x", "AUTHENTICATE \"\""}, []string{`NO "Error in MANAGESIEVE command received by server."`, `NO "Error in MANAGESIEVE command received by server."`, `BYE "Too many invalid MANAGESIEVE commands."`}},
		{"sieve", []string{"AUTHENTICATE \"FOO\"", "AUTHENTICATE \"PLAIN\" x", "STARTTLS x", "NOOP ((x))", "NOOP"}, []string{`NO "Unsupported authentication mechanism."`, `NO "Invalid AUTHENTICATE initial response."`, `NO "Error in MANAGESIEVE command received by server."`, `NO "Invalid characters in atom"`, `OK "NOOP Completed"`}},
	} {
		h := newHarness(t, c.proto, labUsers)
		cl := h.dial()
		if c.proto == "sieve" {
			cl.until("OK ")
		} else {
			cl.line()
		}
		var got []string
		for _, l := range c.send {
			cl.send(l + "\r\n")
			for len(got) < len(c.want) {
				line, err := cl.r.ReadString('\n')
				if err != nil {
					break
				}
				got = append(got, strings.TrimRight(line, "\r\n"))
				if !strings.HasPrefix(line, "* ID ") {
					break
				}
			}
		}
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s %q:\n got %q\nwant %q", c.proto, c.send, got, c.want)
		}
	}
}

// Like Dovecot's auth client, real_* fields go out only when they differ.
func TestRealFieldsOnlyWhenTheyDiffer(t *testing.T) {
	trust := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.HAProxyTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}
		}
	}
	h := newHarness(t, "imap", labUsers)
	cl := h.dial()
	cl.line()
	cl.send("a LOGIN alice@example.com lab-alice-pass\r\n")
	cl.until("a ")
	if a := h.auth.find("AUTH\t"); a == "" || strings.Contains(a, "real_") {
		t.Errorf("a direct connection: %q", a)
	}
	p := newListenerHarness(t, Listener{Proto: "imap", Name: "imap_haproxy", HAProxy: true}, labUsers, trust)
	pc := p.dialFrom("127.0.0.2")
	// 4100 is outside the ephemeral range, so the client's own port never equals it.
	pc.send("PROXY TCP4 203.0.113.7 127.0.0.1 4100 143\r\na LOGIN alice@example.com lab-alice-pass\r\n")
	pc.line()
	pc.until("a ")
	a := p.auth.find("AUTH\t")
	for field, want := range map[string]bool{"real_lip=": false, "real_rip=127.0.0.2": true, "real_lport=": true, "real_rport=": true} {
		if strings.Contains(a, "\t"+field) != want {
			t.Errorf("PROXY from 127.0.0.2 for 203.0.113.7 to 127.0.0.1: %s sent %v, want %v in %q", field, !want, want, a)
		}
	}
}

// isTemp matches the temp failure text with the host name and time, as
// client_auth_handle_reply writes it.
func isTemp(l, prefix, suffix string) bool {
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + `Temporary authentication failure\. \[` + regexp.QuoteMeta(hostname) +
		`:\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\]` + regexp.QuoteMeta(suffix) + `$`)
	return re.MatchString(l)
}
