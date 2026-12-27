package frontend

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/backend"
	"dovproxy/internal/config"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/metrics"
	"dovproxy/internal/route"
	"dovproxy/internal/tlsconf"

	dto "github.com/prometheus/client_model/go"
)

// fakeRelay is an SMTP server that records what it gets: command lines, and each
// message as the raw bytes after DATA up to the strict end, or the BDAT chunks, in
// partial when the connection ends inside it.
type fakeRelay struct {
	mu       sync.Mutex
	lines    []string
	messages []string
	partial  []string
	conns    int
	closed   int
	ehlo     []string
	addr     string
	// reply replaces the reply to a command verb; hangup closes the connection
	// when the verb comes, and mute leaves it unanswered; tls makes the relay speak
	// TLS from the first byte, and startTLS after STARTTLS, which startTLSReply
	// answers.
	reply         map[string]string
	hangup        string
	mute          string
	tls           *tls.Config
	startTLS      *tls.Config
	startTLSReply string
	// auth answers AUTH and each line after it while the last answer was a 334;
	// ehloAuthed answers EHLO after a 2xx answer to AUTH.
	auth       []string
	ehloAuthed []string
}

func (f *fakeRelay) set(fn func(*fakeRelay)) {
	f.mu.Lock()
	fn(f)
	f.mu.Unlock()
}

func (f *fakeRelay) record(l string) {
	f.mu.Lock()
	f.lines = append(f.lines, l)
	f.mu.Unlock()
}

func (f *fakeRelay) all() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.lines...)
}

func (f *fakeRelay) msgs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.messages...)
}

var relayEHLO = []string{"relay.example", "PIPELINING", "SIZE 10240000", "ETRN", "AUTH PLAIN LOGIN", "ENHANCEDSTATUSCODES", "8BITMIME", "DSN",
	"CHUNKING", "XCLIENT NAME ADDR PORT PROTO HELO LOGIN DESTADDR DESTPORT"}

func newFakeRelay(t *testing.T, ehlo []string) *fakeRelay {
	f := &fakeRelay{ehlo: ehlo}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns++
			f.mu.Unlock()
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeRelay) serve(c net.Conn) {
	defer func() {
		_ = c.Close()
		f.mu.Lock()
		f.closed++
		f.mu.Unlock()
	}()
	f.mu.Lock()
	conf := f.tls
	f.mu.Unlock()
	if conf != nil {
		c = tls.Server(c, conf)
	}
	r := bufio.NewReader(c)
	send := func(s string) {
		if _, err := io.WriteString(c, s+"\r\n"); err != nil {
			_ = c.Close()
		}
	}
	send("220 relay.example ESMTP")
	var chunks bytes.Buffer
	authStep, authed := -1, false
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		l = strings.TrimRight(l, "\r\n")
		f.record(l)
		verb, arg, _ := strings.Cut(l, " ")
		f.mu.Lock()
		over, ok := f.reply[strings.ToUpper(verb)]
		hang := f.hangup == strings.ToUpper(verb)
		mute := f.mute == strings.ToUpper(verb)
		auth, ehloAuthed := f.auth, f.ehloAuthed
		f.mu.Unlock()
		if strings.EqualFold(verb, "AUTH") {
			authStep = 0
		}
		if auth != nil && authStep >= 0 && authStep < len(auth) && !hang && !mute {
			rep := auth[authStep]
			authStep++
			if !strings.HasPrefix(rep, "334") {
				authStep, authed = -1, rep[0] == '2'
			}
			send(rep)
			continue
		}
		if authed && ehloAuthed != nil && strings.EqualFold(verb, "EHLO") {
			send(strings.TrimSuffix(smtpMultiReply(250, ehloAuthed), "\r\n"))
			continue
		}
		if hang {
			return
		}
		if mute {
			continue
		}
		if ok {
			if strings.EqualFold(verb, "BDAT") {
				n, _ := strconv.Atoi(strings.Fields(arg)[0])
				if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
					return
				}
			}
			send(over)
			continue
		}
		switch strings.ToUpper(verb) {
		case "STARTTLS":
			f.mu.Lock()
			conf, rep := f.startTLS, f.startTLSReply
			f.mu.Unlock()
			send(cmp.Or(rep, "220 2.0.0 Ready to start TLS"))
			c = tls.Server(c, conf)
			r = bufio.NewReader(c)
		case "EHLO":
			send(smtpMultiReply(250, f.ehlo)[:len(smtpMultiReply(250, f.ehlo))-2])
		case "XCLIENT":
			send("220 relay.example ESMTP")
		case "AUTH":
			authed = true
			send("235 2.7.0 Authentication successful")
		case "MAIL", "RCPT", "RSET", "NOOP":
			send("250 2.1.0 Ok")
		case "DATA":
			send("354 End data with <CR><LF>.<CR><LF>")
			var msg []byte
			for !bytes.HasSuffix(msg, []byte("\r\n.\r\n")) && !bytes.Equal(msg, []byte(".\r\n")) {
				b, err := r.ReadByte()
				if err != nil {
					f.mu.Lock()
					f.partial = append(f.partial, string(msg))
					f.mu.Unlock()
					return
				}
				msg = append(msg, b)
			}
			f.mu.Lock()
			f.messages = append(f.messages, string(msg))
			f.mu.Unlock()
			send("250 2.0.0 Ok: queued as ABC")
		case "BDAT":
			fs := strings.Fields(arg)
			n, _ := strconv.Atoi(fs[0])
			buf := make([]byte, n)
			if k, err := io.ReadFull(r, buf); err != nil {
				f.mu.Lock()
				f.partial = append(f.partial, chunks.String()+string(buf[:k]))
				f.mu.Unlock()
				return
			}
			chunks.Write(buf)
			if len(fs) == 2 {
				f.mu.Lock()
				f.messages = append(f.messages, chunks.String())
				f.mu.Unlock()
				chunks.Reset()
				send("250 2.0.0 Ok: queued as ABC")
			} else {
				send("250 2.0.0 Ok: " + fs[0] + " bytes")
			}
		case "QUIT":
			send("221 2.0.0 Bye")
			return
		default:
			send("502 5.5.2 Error: command not recognized")
		}
	}
}

// fakeSubmissionBackend is Dovecot's submission-login as dovproxy's backend login sees
// it; after the AUTH it echoes each line.
func fakeSubmissionBackend(t *testing.T, rec *recorder) int {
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
				send("220 backend.example Dovecot ready.")
				authed := false
				helo := ""
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					l = strings.TrimRight(l, "\r\n")
					rec.add(l)
					switch {
					case authed:
						send("ECHO " + l)
					case strings.HasPrefix(l, "EHLO "):
						send("250-backend.example\r\n250-AUTH PLAIN\r\n250-ENHANCEDSTATUSCODES\r\n250 XCLIENT ADDR PORT PROTO HELO LOGIN SESSION CLIENT-TRANSPORT TTL TIMEOUT DESTNAME DESTADDR DESTPORT FORWARD")
					case strings.HasPrefix(l, "XCLIENT "):
						for _, f := range strings.Fields(l) {
							if v, ok := strings.CutPrefix(f, "HELO="); ok {
								helo = v
							}
						}
						send("220 backend.example Dovecot ready.")
					case strings.HasPrefix(l, "AUTH PLAIN ") && strings.HasPrefix(unb64(l[11:]), "limit@"):
						send("421 4.7.0 Too many user connections")
						return
					case l == "AUTH PLAIN" && helo == "refused.example":
						send("535 5.7.8 refused before the response")
					case strings.HasPrefix(l, "AUTH PLAIN ") && helo == "refused.example":
						send("535-5.7.8 first line\r\n535 5.7.0 second line")
					case strings.HasPrefix(l, "AUTH PLAIN ") && helo == "busy.example":
						send("451 4.3.0 Try again later")
					case strings.HasPrefix(l, "AUTH PLAIN ") && helo == "moved.example":
						send("550 5.2.900 alice@host.example")
					case strings.HasPrefix(l, "AUTH PLAIN ") && helo == "moved-last.example":
						send("550-5.7.1 first line\r\n550 5.2.900 alice@host.example")
					case strings.HasPrefix(l, "AUTH PLAIN ") && helo == "moved-first.example":
						send("550-5.2.900 alice@192.0.2.7\r\n550 5.7.1 last line")
					case strings.HasPrefix(l, "AUTH PLAIN "):
						send("235 2.7.0 Logged in.")
						authed = true
					default:
						send("500 5.5.1 Unknown command")
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

type submHarness struct {
	*harness
	relay *fakeRelay
	cfg   *Config
	m     *metrics.Proxy
}

// newSubmHarness serves submission in mode on a listener like ln, with the fixture of
// that mode, a fake auth server, a fake backend and a fake relay.
func newSubmHarness(t *testing.T, mode string, ln Listener, ehlo []string, opts ...func(*Deps, *Config)) *submHarness {
	h := &harness{t: t, auth: &recorder{}, backend: &recorder{}, sessions: make(chan *Session, 10), ended: make(chan *Session, 100)}
	fx, err := doveconf.ReadFixture(mustRead(t, "../doveconf/testdata/sub-"+mode+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	lmode := mode
	if mode == "backend" {
		lmode = ""
	}
	snap, err := (&doveconf.Loader{Runner: fx, SubmissionMode: lmode}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	relay := newFakeRelay(t, ehlo)
	host, port, _ := net.SplitHostPort(relay.addr)
	pn, _ := strconv.Atoi(port)
	own := &config.Submission{Mode: "own", MailSize: 10 << 20, Recipients: 2,
		Relay: config.SubmissionRelay{Host: host, Port: pn, TLS: "none", Trusted: true}}
	sc := NewSubmissionConfig(snap, own)
	sc.Hostname = "proxy.example"
	if mode != "backend" {
		sc.Relay.Host, sc.Relay.Port, sc.Relay.TLS = host, pn, "none"
	}
	cfg := &Config{Snap: snap, TLS: map[*doveconf.Settings]*tlsconf.Built{}, Submission: sc,
		BackendPorts: map[string]int{"submission": fakeSubmissionBackend(t, h.backend)}}
	var router route.Static
	router.Set(labUsers, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	pw := filepath.Join(t.TempDir(), "master")
	if err = os.WriteFile(pw, []byte("lab-master-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := metrics.New()
	d := &Deps{
		Auth:           &authclient.Client{Path: fakeAuth(t, h.auth), Timeout: 5 * time.Second},
		Router:         &router,
		Dialer:         &backend.Dialer{Connect: 2 * time.Second, Keepalive: backend.Keepalive{Idle: 30 * time.Second, Interval: 10 * time.Second, Count: 3, UserTimeout: 60 * time.Second}},
		MasterUser:     "dovproxy",
		MasterPassFile: pw,
		LoginTimeout:   5 * time.Second,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Metrics:        m,
		Track: func(s *Session) func() {
			h.sessions <- s
			return func() { h.ended <- s }
		},
	}
	for _, o := range opts {
		o(d, cfg)
	}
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
			go Serve(context.Background(), d, cfg, ln, c)
		}
	}()
	h.addr = l.Addr().String()
	return &submHarness{harness: h, relay: relay, cfg: cfg, m: m}
}

var submLn = Listener{Proto: "submission", Name: "submission", NameSetting: "submission"}

// untrusted leaves the test client outside login_trusted_networks.
func untrusted(_ *Deps, cfg *Config) {
	for _, st := range cfg.Snap.AllSettings() {
		st.LoginTrustedNetworks, st.LoginTrustedNetworksRaw = nil, []string{"192.0.2.0/24"}
	}
}

func withSubm(f func(*SubmissionConfig)) func(*Deps, *Config) {
	return func(_ *Deps, cfg *Config) { f(cfg.Submission) }
}

// reply reads one whole SMTP reply.
func (c *client) reply() []string {
	c.t.Helper()
	var out []string
	for {
		l := c.line()
		out = append(out, l)
		if len(l) < 4 || l[3] != '-' {
			return out
		}
	}
}

func plainIR(user, pass string) string { return b64("\x00" + user + "\x00" + pass) }

func counterValue(t *testing.T, m *metrics.Proxy, name string, labels map[string]string) float64 {
	t.Helper()
	mfs, err := m.Reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
	next:
		for _, mt := range mf.GetMetric() {
			for _, lp := range mt.GetLabel() {
				if v, ok := labels[lp.GetName()]; ok && v != lp.GetValue() {
					continue next
				}
			}
			return counterOf(mt)
		}
	}
	return 0
}

func counterOf(m *dto.Metric) float64 { return m.GetCounter().GetValue() }

// Before login the replies are submission-login's, as the image sends them.
func TestSubmissionPreLoginReplies(t *testing.T) {
	h := newSubmHarness(t, "backend", submLn, relayEHLO, untrusted)
	cl := h.dial()
	if g := cl.line(); g != "220 proxy.example Dovecot ready." {
		t.Fatalf("greeting %q", g)
	}
	for _, c := range []struct{ send, want string }{
		{"HELO client.example", "250 proxy.example"},
		{"EHLO", "501 Missing hostname"},
		{"HELO", "501 Missing hostname"},
		{"NOOP", "250 2.0.0 OK"},
		{"NOOP x", "250 2.0.0 OK"},
		{"RSET", "250 2.0.0 OK"},
		{"RSET x", "501 5.5.4 Invalid parameters"},
		{"VRFY bob", "530 5.7.0 Authentication required."},
		{"MAIL FROM:<a@example.com>", "530 5.7.0 Authentication required."},
		{"RCPT TO:<b@example.com>", "530 5.7.0 Authentication required."},
		{"DATA", "530 5.7.0 Authentication required."},
		{"BDAT 10", "530 5.7.0 Authentication required."},
		{"FOO", "500 5.5.1 Unknown command"},
		{"EHLO  two  spaces", "500 5.5.2 Invalid command syntax"},
		{"XCLIENT ADDR=192.0.2.1", "550 5.7.14 You are not from trusted IP"},
		{"STARTTLS", "502 5.5.1 TLS support is not enabled."},
		{"AUTH", "501 5.5.4 Missing SASL mechanism parameter"},
		{"AUTH PLAIN a b", "501 5.5.4 Invalid parameters"},
		{"AUTH FOO", "504 5.5.4 Unsupported authentication mechanism."},
		{"AUTH PLAIN =", "535 5.7.8 Authentication failed."},
		{"AUTH PLAIN " + plainIR("anon@example.com", "x"), "525 5.7.13 Anonymous login denied"},
		{"QUIT x", "501 5.5.4 Invalid parameters"},
		{"QUIT", "221 2.0.0 Bye"},
	} {
		cl.send(c.send + "\r\n")
		if got := cl.reply(); got[len(got)-1] != c.want {
			t.Errorf("%s: got %q, want %q", c.send, got, c.want)
		}
	}
}

// The EHLO before login lists what submission-login lists; BURL only in backend mode,
// and SIZE with a number where max_mail_size before login is set.
func TestSubmissionEHLOLists(t *testing.T) {
	for _, c := range []struct {
		mode string
		want []string
	}{
		{"backend", []string{"250-proxy.example", "250-8BITMIME", "250-AUTH PLAIN LOGIN SCRAM-SHA-256", "250-BURL imap", "250-CHUNKING",
			"250-ENHANCEDSTATUSCODES", "250-SIZE", "250 PIPELINING"}},
		{"dovecot", []string{"250-proxy.example", "250-8BITMIME", "250-AUTH PLAIN LOGIN SCRAM-SHA-256", "250-CHUNKING",
			"250-ENHANCEDSTATUSCODES", "250-SIZE", "250 PIPELINING"}},
		{"own", []string{"250-proxy.example", "250-8BITMIME", "250-AUTH PLAIN LOGIN SCRAM-SHA-256", "250-CHUNKING",
			"250-ENHANCEDSTATUSCODES", "250-SIZE 10485760", "250 PIPELINING"}},
	} {
		h := newSubmHarness(t, c.mode, submLn, relayEHLO, untrusted)
		cl := h.dial()
		cl.line()
		cl.send("EHLO client.example\r\n")
		if got := cl.reply(); strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s: EHLO %q, want %q", c.mode, got, c.want)
		}
	}
}

// submission_backend_capabilities names compare in ASCII case only, as
// smtp_capability_find_by_name's strcasecmp does: a name spelled with a Kelvin sign or
// a long s is unknown and skipped. Dovecot 2.4.5's submission-login listed DSN before
// login for dsn and left it out for the long s spelling.
func TestSubmissionBackendCapsASCIICase(t *testing.T) {
	for _, c := range []struct {
		names   []string
		caps    smtpCaps
		unknown []string
	}{
		{[]string{"dsn", "8BITMIME"}, capDSN | cap8BitMIME, nil},
		{[]string{"D\u017fN", "8BITMIME"}, cap8BitMIME, []string{"D\u017fN"}},
		{[]string{"CHUN\u212aING"}, 0, []string{"CHUN\u212aING"}},
	} {
		caps, unknown := ParseBackendCaps(c.names)
		if caps != c.caps || !slices.Equal(unknown, c.unknown) {
			t.Errorf("%q: caps %v unknown %q, want %v %q", c.names, caps, unknown, c.caps, c.unknown)
		}
	}
}

// A trusted client sees XCLIENT in the EHLO, and its XCLIENT sets the addresses
// the login uses.
func TestSubmissionTrustedXclient(t *testing.T) {
	h := newSubmHarness(t, "backend", submLn, relayEHLO)
	cl := h.dialFrom("127.0.0.1")
	cl.line()
	cl.send("EHLO client.example\r\n")
	got := cl.reply()
	if last := got[len(got)-1]; last != "250 XCLIENT "+smtpXclientFields {
		t.Fatalf("EHLO ends %q", last)
	}
	cl.send("XCLIENT ADDR=203.0.113.9 PORT=40001 HELO=helo.example\r\n")
	if r := cl.reply(); r[0] != "220 proxy.example Dovecot ready." {
		t.Fatalf("XCLIENT: %q", r)
	}
	cl.send("XCLIENT ADDR=nope\r\n")
	if r := cl.reply(); r[0] != "501 5.5.4 Invalid ADDR parameter" {
		t.Fatalf("bad XCLIENT: %q", r)
	}
	cl.send("AUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n")
	if r := cl.reply(); r[0] != "235 2.7.0 Logged in." {
		t.Fatalf("AUTH: %q", r)
	}
	if a := h.auth.find("AUTH\t"); !strings.Contains(a, "\trip=203.0.113.9\t") || !strings.Contains(a, "\tprotocol=submission\t") {
		t.Errorf("auth request %q", a)
	}
	x := h.backend.find("XCLIENT ")
	for _, f := range []string{"HELO=helo.example", "PROTO=ESMTP", "ADDR=203.0.113.9", "PORT=40001", "SESSION=", "CLIENT-TRANSPORT=insecure"} {
		if !strings.Contains(x, f) {
			t.Errorf("backend XCLIENT %q lacks %s", x, f)
		}
	}
}

// Eleven bad commands in a row end the connection with submission-login's 421.
func TestSubmissionBadCommandLimit(t *testing.T) {
	h := newSubmHarness(t, "backend", submLn, relayEHLO)
	cl := h.dial()
	cl.line()
	for i := 0; i < 10; i++ {
		cl.send("FOO\r\n")
		if r := cl.reply(); r[0] != "500 5.5.1 Unknown command" {
			t.Fatalf("bad command %d: %q", i+1, r)
		}
	}
	cl.send("FOO\r\n")
	if r := cl.reply(); r[0] != "421 4.7.0 proxy.example Too many invalid commands." {
		t.Fatalf("eleventh: %q", r)
	}
}

// backend mode logs in to the user's backend as Dovecot's submission-login proxy
// does and hands the backend's AUTH reply to the client, then passes bytes.
func TestSubmissionBackendLogin(t *testing.T) {
	h := newSubmHarness(t, "backend", submLn, relayEHLO)
	cl := h.dial()
	cl.line()
	cl.send("EHLO client.example\r\n")
	cl.reply()
	cl.send("AUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n")
	if r := cl.reply(); r[0] != "235 2.7.0 Logged in." {
		t.Fatalf("AUTH: %q", r)
	}
	cl.send("MAIL FROM:<alice@example.com>\r\n")
	if r := cl.line(); r != "ECHO MAIL FROM:<alice@example.com>" {
		t.Fatalf("after login: %q", r)
	}
	lines := h.backend.all()
	if len(lines) < 4 || lines[0] != "EHLO proxy.example" || !strings.HasPrefix(lines[1], "XCLIENT HELO=client.example PROTO=ESMTP TTL=6 PORT=") || lines[2] != "EHLO proxy.example" {
		t.Fatalf("backend got %q", lines)
	}
	if a := lines[3]; !strings.HasPrefix(a, "AUTH PLAIN ") || unb64(a[11:]) != "alice@example.com\x00dovproxy\x00lab-master-secret" {
		t.Errorf("backend AUTH %q", a)
	}
	if v := counterValue(t, h.m, "dovproxy_submission_logins_total", map[string]string{"mode": "backend", "result": "ok"}); v != 1 {
		t.Errorf("logins ok: %v", v)
	}
}

// A backend over its connection limit gives its 421, which the client gets.
func TestSubmissionBackendLimit(t *testing.T) {
	h := newSubmHarness(t, "backend", submLn, relayEHLO)
	cl := h.dial()
	cl.line()
	cl.send("EHLO client.example\r\nAUTH PLAIN " + plainIR("limit@example.com", "x") + "\r\n")
	cl.reply()
	if r := cl.reply(); r[0] != "421 4.7.0 Too many user connections" {
		t.Fatalf("AUTH: %q", r)
	}
	var ne net.Error
	if _, err := cl.tryLine(2 * time.Second); err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Errorf("connection still open: %v", err)
	}
	if v := counterValue(t, h.m, "dovproxy_submission_logins_total", map[string]string{"mode": "backend", "result": "backend_failed"}); v != 1 {
		t.Errorf("backend_failed logins: %v", v)
	}
}

// A backend's refusal of the login reaches the client as submission-login's proxy
// forwards it: the code, the first line's enhanced code on every line, and the texts.
// The client may try again. A redirect, a 550 whose last line has 5.2.900, to a host
// name, which submission-login cannot follow, is the proxy's own failure.
func TestSubmissionBackendRefusal(t *testing.T) {
	h := newSubmHarness(t, "backend", submLn, relayEHLO)
	cl := h.dial()
	cl.line()
	for _, c := range []struct {
		helo string
		want []string
	}{
		{"refused.example", []string{"535-5.7.8 first line", "535 5.7.8 second line"}},
		{"busy.example", []string{"451 4.3.0 Try again later"}},
		{"moved.example", []string{"454 4.7.0 Account is temporarily unavailable."}},
		{"moved-last.example", []string{"454 4.7.0 Account is temporarily unavailable."}},
		{"moved-first.example", []string{"550-5.2.900 alice@192.0.2.7", "550 5.2.900 last line"}},
	} {
		cl.send("EHLO " + c.helo + "\r\n")
		cl.reply()
		cl.send("AUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n")
		if r := cl.reply(); !slices.Equal(r, c.want) {
			t.Errorf("%s: %q, want %q", c.helo, r, c.want)
		}
	}
	cl.send("EHLO client.example\r\n")
	cl.reply()
	cl.send("AUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n")
	if r := cl.reply(); r[0] != "235 2.7.0 Logged in." {
		t.Errorf("AUTH after the refusals: %q", r)
	}
	// A master user name this long puts the backend's AUTH PLAIN past 512 bytes, so
	// the response goes after the 334, and the backend refuses before it.
	long := newSubmHarness(t, "backend", submLn, relayEHLO, func(d *Deps, _ *Config) { d.MasterUser = strings.Repeat("m", 400) })
	cl = long.dial()
	cl.line()
	cl.send("EHLO refused.example\r\nAUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n")
	cl.reply()
	if r := cl.reply(); !slices.Equal(r, []string{"535 5.7.8 refused before the response"}) {
		t.Errorf("refusal of AUTH PLAIN without a response: %q", r)
	}
}

func relayLogin(t *testing.T, h *submHarness, user, pass string) *client {
	t.Helper()
	cl := h.dial()
	cl.line()
	cl.send("EHLO client.example\r\n")
	cl.reply()
	cl.send("AUTH PLAIN " + plainIR(user, pass) + "\r\n")
	if r := cl.reply(); r[0] != "235 2.7.0 Logged in." {
		t.Fatalf("AUTH: %q", r)
	}
	return cl
}

// A trusted relay gets XCLIENT with the fields it lists before the first MAIL, then
// EHLO again, and no AUTH.
func TestSubmissionRelayTrusted(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	cl.send("MAIL FROM:<alice@example.com>\r\n")
	if r := cl.reply(); r[0] != "250 2.1.0 Ok" {
		t.Fatalf("MAIL: %q", r)
	}
	lines := h.relay.all()
	if len(lines) != 4 || lines[0] != "EHLO proxy.example" || lines[2] != "EHLO proxy.example" || lines[3] != "MAIL FROM:<alice@example.com> AUTH=alice@example.com" {
		t.Fatalf("relay got %q", lines)
	}
	x := lines[1]
	want := "XCLIENT HELO=client.example PROTO=ESMTP LOGIN=alice@example.com PORT="
	if !strings.HasPrefix(x, want) || !strings.Contains(x, " ADDR=127.0.0.1 DESTPORT=") || !strings.Contains(x, " DESTADDR=127.0.0.1") || strings.Contains(x, "SESSION=") {
		t.Errorf("XCLIENT %q", x)
	}
}

// An untrusted relay gets AUTH PLAIN as the master user for the user who logged in,
// in dovecot mode from submission_relay_master_user, user and password.
func TestSubmissionRelayAuth(t *testing.T) {
	h := newSubmHarness(t, "dovecot", submLn, relayEHLO)
	relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	waitUntil(t, func() bool { return len(h.relay.all()) >= 2 })
	lines := h.relay.all()
	if lines[0] != "EHLO proxy.example" || !strings.HasPrefix(lines[1], "AUTH PLAIN ") {
		t.Fatalf("relay got %q", lines)
	}
	if got := unb64(lines[1][11:]); got != "alice@example.com\x00relaymaster\x00relay-example-secret" {
		t.Errorf("AUTH PLAIN %q", got)
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "XCLIENT") {
			t.Errorf("untrusted relay got %q", l)
		}
	}
}

// own mode's relay.master_user logs in for the user who logged in, with the password
// file's password.
func TestSubmissionOwnRelayMasterUser(t *testing.T) {
	pw := filepath.Join(t.TempDir(), "relay-pass")
	if err := os.WriteFile(pw, []byte("relay-file-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newSubmHarness(t, "own", submLn, relayEHLO, withSubm(func(sc *SubmissionConfig) {
		sc.Relay.Trusted, sc.Relay.MasterUser, sc.Relay.PasswordFile = false, "relaymaster", pw
	}))
	relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	waitUntil(t, func() bool { return len(h.relay.all()) >= 2 })
	if l := h.relay.all()[1]; !strings.HasPrefix(l, "AUTH PLAIN ") || unb64(l[11:]) != "alice@example.com\x00relaymaster\x00relay-file-secret" {
		t.Errorf("relay got %q", h.relay.all())
	}
}

// A relay that is down: the client gets the 235, then the submission service's 421.
func TestSubmissionRelayDown(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	h := newSubmHarness(t, "own", submLn, relayEHLO, withSubm(func(sc *SubmissionConfig) { sc.Relay.Port = port }))
	cl := h.dial()
	cl.line()
	cl.send("EHLO client.example\r\nAUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n")
	cl.reply()
	if r := cl.reply(); r[0] != "235 2.7.0 Logged in." {
		t.Fatalf("AUTH: %q", r)
	}
	if r := cl.reply(); r[0] != "421 4.4.0 proxy.example Failed to connect to relay server (connect)" {
		t.Fatalf("after login: %q", r)
	}
	waitUntil(t, func() bool {
		return counterValue(t, h.m, "dovproxy_submission_logins_total", map[string]string{"mode": "own", "result": "relay_failed"}) == 1
	})
}

func sendMessage(t *testing.T, cl *client, rcpts int) []string {
	t.Helper()
	cl.send("MAIL FROM:<alice@example.com>\r\n")
	cl.reply()
	var out []string
	for i := 0; i < rcpts; i++ {
		cl.send("RCPT TO:<r" + strconv.Itoa(i) + "@example.com>\r\n")
		out = append(out, cl.reply()[0])
	}
	return out
}

// max_recipients refuses a recipient past the limit, and 0 or unlimited sets none.
func TestSubmissionMaxRecipients(t *testing.T) {
	for _, c := range []struct {
		max  uint64
		want string
	}{{2, "451 4.5.3 Too many recipients"}, {0, "250 2.1.0 Ok"}} {
		h := newSubmHarness(t, "own", submLn, relayEHLO, withSubm(func(sc *SubmissionConfig) { sc.MaxRecipients = c.max }))
		cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
		got := sendMessage(t, cl, 3)
		if got[0] != "250 2.1.0 Ok" || got[1] != "250 2.1.0 Ok" || got[2] != c.want {
			t.Errorf("max %d: RCPT replies %q", c.max, got)
		}
	}
	for _, v := range []string{"0", "unlimited"} {
		if n, err := doveconf.ParseCount(v); err != nil || n != 0 {
			t.Errorf("ParseCount(%q) = %d, %v", v, n, err)
		}
		if n, err := doveconf.ParseSizeLimit(v); err != nil || n != 0 {
			t.Errorf("ParseSizeLimit(%q) = %d, %v", v, n, err)
		}
	}
}

// max_mail_size: a MAIL SIZE= over it and a message over it get 552 5.2.3, and the
// relay keeps nothing of the message; 0 sets no limit.
func TestSubmissionMaxMailSize(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO, withSubm(func(sc *SubmissionConfig) { sc.MaxMailSize = 100 }))
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	cl.send("MAIL FROM:<alice@example.com> SIZE=101\r\n")
	if r := cl.reply(); r[0] != "552 5.2.3 Message size exceeds administrative limit" {
		t.Fatalf("MAIL SIZE=101: %q", r)
	}
	sendMessage(t, cl, 1)
	cl.send("DATA\r\n")
	if r := cl.reply(); !strings.HasPrefix(r[0], "354 ") {
		t.Fatalf("DATA: %q", r)
	}
	cl.send(strings.Repeat("x", 99) + "\r\n.\r\n")
	if r := cl.reply(); r[0] != "552 5.2.3 Message size exceeds administrative limit" {
		t.Fatalf("message of 101: %q", r)
	}
	if m := h.relay.msgs(); len(m) != 0 {
		t.Errorf("relay kept %q", m)
	}
	sendMessage(t, cl, 1)
	cl.send("DATA\r\n")
	cl.reply()
	cl.send(strings.Repeat("x", 98) + "\r\n.\r\n")
	if r := cl.reply(); r[0] != "250 2.0.0 Ok: queued as ABC" {
		t.Fatalf("message of 100: %q", r)
	}
	if v := counterValue(t, h.m, "dovproxy_submission_messages_total", map[string]string{"result": "too_large"}); v != 1 {
		t.Errorf("too_large: %v", v)
	}
	if v := counterValue(t, h.m, "dovproxy_submission_messages_total", map[string]string{"result": "accepted"}); v != 1 {
		t.Errorf("accepted: %v", v)
	}
	sendMessage(t, cl, 1)
	cl.send("BDAT 101 LAST\r\n" + strings.Repeat("y", 101))
	if r := cl.reply(); r[0] != "552 5.2.3 Message size exceeds administrative limit" {
		t.Fatalf("BDAT of 101: %q", r)
	}
	h = newSubmHarness(t, "own", submLn, relayEHLO, withSubm(func(sc *SubmissionConfig) { sc.MaxMailSize = 0 }))
	cl = relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	sendMessage(t, cl, 1)
	cl.send("DATA\r\n")
	cl.reply()
	cl.send(strings.Repeat("z", 5000) + "\r\n.\r\n")
	if r := cl.reply(); r[0] != "250 2.0.0 Ok: queued as ABC" {
		t.Fatalf("no limit: %q", r)
	}
}

// Only CR LF "." CR LF ends DATA, as in Dovecot's smtp-server: a bare-LF dot line is
// message text, not the end, and what follows it is no command.
func TestSubmissionDataStrictEnd(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	sendMessage(t, cl, 1)
	cl.send("DATA\r\n")
	cl.reply()
	body := "Subject: x\r\n\r\nA\n.\nMAIL FROM:<evil@example.com>\r\nB\r\n.\nRCPT TO:<evil@example.com>\r\n..dot\r\n.\r\n"
	cl.send(body)
	if r := cl.reply(); r[0] != "250 2.0.0 Ok: queued as ABC" {
		t.Fatalf("DATA end: %q", r)
	}
	cl.send("NOOP\r\n")
	cl.reply()
	// istream-dot keeps the bare LFs and drops the dot after CR LF; ostream-dot turns
	// each bare LF into CR LF and stuffs the dots that then start a line.
	want := "Subject: x\r\n\r\nA\r\n..\r\nMAIL FROM:<evil@example.com>\r\nB\r\n\r\nRCPT TO:<evil@example.com>\r\n..dot\r\n.\r\n"
	if m := h.relay.msgs(); len(m) != 1 || m[0] != want {
		t.Fatalf("relay messages %q, want one: %q", m, want)
	}
	for _, l := range h.relay.all() {
		if strings.Contains(l, "evil") {
			t.Errorf("relay ran %q", l)
		}
	}
}

// dovecot mode puts the submission service's Received header in front of the message,
// raises SIZE by its room, and sends it as its own chunk before the first BDAT chunk.
func TestSubmissionReceivedHeader(t *testing.T) {
	h := newSubmHarness(t, "dovecot", submLn, relayEHLO)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	cl.send("MAIL FROM:<alice@example.com> SIZE=100\r\n")
	cl.reply()
	cl.send("RCPT TO:<bob@example.com>\r\nDATA\r\n")
	cl.reply()
	cl.reply()
	cl.send("Subject: x\r\n\r\nbody\r\n.\r\n")
	cl.reply()
	var mail string
	for _, l := range h.relay.all() {
		if strings.HasPrefix(l, "MAIL ") {
			mail = l
		}
	}
	if mail != "MAIL FROM:<alice@example.com> AUTH=alice@example.com SIZE=1124" {
		t.Errorf("relay MAIL %q", mail)
	}
	m := h.relay.msgs()
	if len(m) != 1 {
		t.Fatalf("messages %q", m)
	}
	hdr, rest, _ := strings.Cut(m[0], "; ")
	want := "Received: from client.example ([127.0.0.1])\r\n\tby proxy.example with ESMTPA\r\n\tid "
	if !strings.HasPrefix(hdr, want) || !strings.HasSuffix(hdr, "\r\n\t(envelope-from <alice@example.com>)\r\n\tfor <bob@example.com>") {
		t.Errorf("header %q", hdr)
	}
	if _, msg, _ := strings.Cut(rest, "\r\n"); msg != "Subject: x\r\n\r\nbody\r\n.\r\n" {
		t.Errorf("message after the header %q", msg)
	}
	cl.send("MAIL FROM:<alice@example.com>\r\nRCPT TO:<bob@example.com>\r\nBDAT 5 LAST\r\nhello")
	cl.reply()
	cl.reply()
	cl.reply()
	var bdats []string
	for _, l := range h.relay.all() {
		if strings.HasPrefix(l, "BDAT ") {
			bdats = append(bdats, l)
		}
	}
	m = h.relay.msgs()
	if len(bdats) != 2 || bdats[1] != "BDAT 5 LAST" || len(m) != 2 || !strings.HasPrefix(m[1], "Received: from client.example") || !strings.HasSuffix(m[1], "\r\nhello") {
		t.Errorf("BDAT: commands %q, message %q", bdats, m)
	}
}

// own mode adds no header and leaves SIZE alone.
func TestSubmissionOwnNoHeader(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	cl.send("MAIL FROM:<alice@example.com> SIZE=100\r\nRCPT TO:<bob@example.com>\r\nDATA\r\n")
	cl.reply()
	cl.reply()
	cl.reply()
	cl.send("Subject: x\r\n\r\nbody\r\n.\r\n")
	cl.reply()
	if m := h.relay.msgs(); len(m) != 1 || m[0] != "Subject: x\r\n\r\nbody\r\n.\r\n" {
		t.Errorf("messages %q", m)
	}
	for _, l := range h.relay.all() {
		if strings.HasPrefix(l, "MAIL ") && l != "MAIL FROM:<alice@example.com> AUTH=alice@example.com SIZE=100" {
			t.Errorf("relay MAIL %q", l)
		}
	}
}

// A relay without CHUNKING gets the chunks as one DATA, dot-stuffed, and the client
// gets smtp-server's reply to each chunk but the last.
func TestSubmissionBDATToDATA(t *testing.T) {
	var ehlo []string
	for _, e := range relayEHLO {
		if e != "CHUNKING" {
			ehlo = append(ehlo, e)
		}
	}
	h := newSubmHarness(t, "own", submLn, ehlo)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	sendMessage(t, cl, 1)
	cl.send("BDAT 8\r\nline1\r\n.")
	if r := cl.reply(); r[0] != "250 2.0.0 Added 8 octets" {
		t.Fatalf("BDAT 8: %q", r)
	}
	last := "x\r\n.\ny\n.\r\nMAIL FROM:<evil@example.com>\r\n"
	cl.send(fmt.Sprintf("BDAT %d LAST\r\n%s", len(last), last))
	if r := cl.reply(); r[0] != "250 2.0.0 Ok: queued as ABC" {
		t.Fatalf("BDAT LAST: %q", r)
	}
	if m := h.relay.msgs(); len(m) != 1 || m[0] != "line1\r\n..x\r\n..\r\ny\r\n..\r\nMAIL FROM:<evil@example.com>\r\n.\r\n" {
		t.Errorf("messages %q", m)
	}
}

// After login an EHLO gets the submission service's list: no BURL, and SIZE below
// the relay's by the header's room in dovecot mode.
func TestSubmissionPostLoginEHLO(t *testing.T) {
	h := newSubmHarness(t, "dovecot", submLn, relayEHLO)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	cl.send("EHLO again.example\r\n")
	got := strings.Join(cl.reply(), "|")
	want := "250-proxy.example|250-8BITMIME|250-AUTH|250-CHUNKING|250-DSN|250-ENHANCEDSTATUSCODES|250-PIPELINING|250 SIZE 10238976"
	if got != want {
		t.Errorf("EHLO after login %q, want %q", got, want)
	}
}

// Both TLS forms: STARTTLS on the plain listener, which the EHLO lists only before
// TLS, and TLS from the first byte on an ssl listener. The Received header says ESMTPSA.
func TestSubmissionTLS(t *testing.T) {
	for _, implicit := range []bool{false, true} {
		ln := submLn
		if implicit {
			ln = Listener{Proto: "submission", Name: "submissions", NameSetting: "submissions", SSL: true}
		}
		h := newSubmHarness(t, "dovecot", ln, relayEHLO, withTLS(t))
		raw, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = raw.Close() }()
		if err := raw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		conn := raw
		if implicit {
			tc := tls.Client(raw, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI})
			if err := tc.HandshakeContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			conn = tc
		}
		cl := &client{t: t, c: conn, r: bufio.NewReader(conn)}
		cl.line()
		cl.send("EHLO client.example\r\n")
		pre := strings.Join(cl.reply(), "|")
		if !implicit {
			if !strings.Contains(pre, "STARTTLS") {
				t.Fatalf("EHLO before STARTTLS %q", pre)
			}
			cl.send("STARTTLS\r\n")
			if r := cl.reply(); r[0] != "220 2.0.0 Begin TLS negotiation now." {
				t.Fatalf("STARTTLS: %q", r)
			}
			tc := tls.Client(raw, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI})
			if err := tc.HandshakeContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			cl = &client{t: t, c: tc, r: bufio.NewReader(tc)}
			cl.send("EHLO client.example\r\n")
			if post := strings.Join(cl.reply(), "|"); strings.Contains(post, "STARTTLS") {
				t.Errorf("EHLO after STARTTLS %q", post)
			}
		} else if strings.Contains(pre, "STARTTLS") {
			t.Errorf("EHLO on implicit TLS %q", pre)
		}
		cl.send("AUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n")
		if r := cl.reply(); r[0] != "235 2.7.0 Logged in." {
			t.Fatalf("AUTH: %q", r)
		}
		sendMessage(t, cl, 1)
		cl.send("DATA\r\n")
		cl.reply()
		cl.send("x\r\n.\r\n")
		cl.reply()
		if m := h.relay.msgs(); len(m) != 1 || !strings.Contains(m[0], " with ESMTPSA\r\n") {
			t.Errorf("implicit=%v: message %q", implicit, m)
		}
		if a := h.auth.find("AUTH\t"); !strings.Contains(a, "\tsecured=tls\t") {
			t.Errorf("implicit=%v: auth request %q", implicit, a)
		}
	}
}

// A PROXY header on a haproxy listener from a trusted source sets the client's
// address, which the relay's XCLIENT carries.
func TestSubmissionProxyHeader(t *testing.T) {
	ln := Listener{Proto: "submission", Name: "submission_haproxy", NameSetting: "submission_haproxy", HAProxy: true}
	h := newSubmHarness(t, "own", ln, relayEHLO)
	cl := h.dialFrom("127.0.0.1")
	cl.send("PROXY TCP4 203.0.113.7 192.0.2.30 41000 587\r\n")
	if g := cl.line(); g != "220 proxy.example Dovecot ready." {
		t.Fatalf("greeting %q", g)
	}
	cl.send("EHLO client.example\r\nAUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n")
	cl.reply()
	if r := cl.reply(); r[0] != "235 2.7.0 Logged in." {
		t.Fatalf("AUTH: %q", r)
	}
	cl.send("MAIL FROM:<alice@example.com>\r\n")
	cl.reply()
	var x string
	for _, l := range h.relay.all() {
		if strings.HasPrefix(l, "XCLIENT ") {
			x = l
		}
	}
	if !strings.Contains(x, " ADDR=203.0.113.7 ") || !strings.Contains(x, " PORT=41000 ") || !strings.HasSuffix(x, " DESTPORT=587 DESTADDR=192.0.2.30") {
		t.Errorf("XCLIENT %q", x)
	}
}

// A drain sends 421 4.3.2: before login at once, and to a relay session between
// commands.
func TestSubmissionDrain(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO)
	cl := h.dial()
	cl.line()
	s := <-h.sessions
	s.Bye()
	if l, _ := cl.tryLine(2 * time.Second); l != "421 4.3.2 proxy.example Server shutting down" {
		t.Errorf("pre-login drain %q", l)
	}
	cl = relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	s = <-h.sessions
	waitUntil(t, s.LoggedIn)
	s.Bye()
	if l, _ := cl.tryLine(2 * time.Second); l != "421 4.3.2 proxy.example Server shutting down" {
		t.Errorf("relay session drain %q", l)
	}
}

// In backend mode the drain's 421 waits for the backend's reply to a command the
// client sent before the drain, and follows it.
func TestSubmissionSplicedDrainWaitsForReply(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got, release := make(chan struct{}), make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		r := bufio.NewReader(c)
		send := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
		send("220 backend.example Dovecot ready.")
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch l = strings.TrimRight(l, "\r\n"); {
			case strings.HasPrefix(l, "EHLO "):
				send("250-backend.example\r\n250-AUTH PLAIN\r\n250-ENHANCEDSTATUSCODES\r\n250 XCLIENT ADDR PORT PROTO HELO LOGIN SESSION CLIENT-TRANSPORT TTL TIMEOUT DESTNAME DESTADDR DESTPORT FORWARD")
			case strings.HasPrefix(l, "XCLIENT "):
				send("220 backend.example Dovecot ready.")
			case strings.HasPrefix(l, "AUTH PLAIN "):
				send("235 2.7.0 Logged in.")
			case strings.HasPrefix(l, "MAIL FROM:"):
				close(got)
				<-release
				send("250 2.1.0 Ok")
			default:
				send("500 5.5.1 Unknown command")
			}
		}
	}()
	h := newSubmHarness(t, "backend", submLn, relayEHLO, func(_ *Deps, cfg *Config) { cfg.BackendPorts["submission"] = ln.Addr().(*net.TCPAddr).Port })
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	s := <-h.sessions
	waitUntil(t, s.LoggedIn)
	cl.send("MAIL FROM:<alice@example.com>\r\n")
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the backend never got MAIL")
	}
	go s.Bye()
	if l, err := cl.tryLine(300 * time.Millisecond); err == nil {
		t.Fatalf("the client got %q while MAIL waited for its reply", l)
	}
	close(release)
	for _, want := range []string{"250 2.1.0 Ok", "421 4.3.2 proxy.example Server shutting down"} {
		if l, err := cl.tryLine(2 * time.Second); l != want {
			t.Fatalf("got %q (%v), want %q", l, err, want)
		}
	}
}

// The SMTP tracker lets a drain's 421 through only with no command, message, chunk or
// reply line pending.
func TestSMTPTrackerSafeOnlyBetweenCommands(t *testing.T) {
	tr := newSMTPTracker()
	tr.client([]byte("MAIL FROM:<a@example.com>\r\nDATA\r\n"))
	if tr.safe() {
		t.Fatal("safe with two commands pending")
	}
	tr.feed([]byte("250 2.1.0 Ok\r\n354 go\r\n"))
	if tr.safe() {
		t.Fatal("safe inside DATA")
	}
	tr.client([]byte("text\n.\nmore\r\n"))
	if tr.safe() {
		t.Fatal("safe after a bare-LF dot line")
	}
	tr.client([]byte(".\r\n"))
	if tr.safe() {
		t.Fatal("safe before the message's reply")
	}
	tr.feed([]byte("250-2.0.0 one\r\n"))
	if tr.safe() {
		t.Fatal("safe inside a reply")
	}
	tr.feed([]byte("250 2.0.0 queued\r\n"))
	if !tr.safe() {
		t.Fatal("not safe after every reply")
	}
	tr.client([]byte("BDAT 5\r\nab"))
	tr.feed([]byte("250 ok\r\n"))
	if tr.safe() {
		t.Fatal("safe inside a chunk")
	}
	tr.client([]byte("cde"))
	if !tr.safe() {
		t.Fatal("not safe after the chunk")
	}
}

func TestDotScanSize(t *testing.T) {
	for _, c := range []struct {
		in   string
		size uint64
		used int
	}{
		{".\r\n", 0, 3},
		{"abc\r\n.\r\nNOOP\r\n", 5, 8},
		{"..x\r\n.\r\n", 4, 8},
		{"a\r\n..b\r\n.\r\n", 7, 11},
		{"a\n.\nb\r\n.\r\n", 7, 10},
		{"a\r\n.\nb\r\n.\r\n", 7, 11},
	} {
		d := newDotScan()
		n := d.feed([]byte(c.in))
		if !d.done || d.size != c.size || n != c.used {
			t.Errorf("%q: done %v size %d used %d, want size %d used %d", c.in, d.done, d.size, n, c.size, c.used)
		}
	}
	d := newDotScan()
	for _, b := range []byte("abc\r\n.\r") {
		d.feed([]byte{b})
	}
	if d.done {
		t.Error("done before the LF")
	}
}

func TestXtext(t *testing.T) {
	if got := backend.XtextEncode("a+b=c d"); got != "a+2Bb+3Dc+20d" {
		t.Errorf("encode %q", got)
	}
	for in, want := range map[string]string{"a+2Bb": "a+b", "x": "x", "": ""} {
		if got, bad := xtextDecode(in); bad != "" || got != want {
			t.Errorf("decode %q = %q %q", in, got, bad)
		}
	}
	for in, want := range map[string]string{"a+2b": "Invalid hexchar after '+' in xtext", "a+2": "Invalid hexchar after '+' in xtext",
		"a=b": "Invalid character in xtext", "+00": "Encountered NUL character in xtext"} {
		if _, bad := xtextDecode(in); bad != want {
			t.Errorf("decode %q: %q, want %q", in, bad, want)
		}
	}
}

func TestSMTPHelo(t *testing.T) {
	for in, want := range map[string]string{"client.example": "client.example", "x y": "x", "[192.0.2.1]": "[192.0.2.1]",
		"a..b": "", "a.": "", "": "", "a_b-c": "a_b-c", "client!x": "", "[192.0.2.1]x": "",
		"[2001:db8::1]": "", "[foo]": "", "[999.0.0.1]": "", "[192.0.2]": "", "[192.0.2.1.5]": "", "[1abc:x]": "", "[IPv6:nope]": "", "[tag-:x]": "", "[tag:]": "",
		"[IPv6:2001:db8::1]": "[IPv6:2001:db8::1]", "[ipv6:2001:db8::2] x": "[ipv6:2001:db8::2]", "[x-tag:any=thing]": "[x-tag:any=thing]", "[0192.0.2.255]": "[0192.0.2.255]"} {
		got, ok := smtpHelo(in, true)
		if ok != (want != "") || ok && got != want {
			t.Errorf("smtpHelo(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
}

// A pre-login connection that idles past the timeout gets submission-login's 421.
func TestSubmissionPreLoginTimeout(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO, func(_ *Deps, cfg *Config) { cfg.PreLoginTimeout = 300 * time.Millisecond })
	cl := h.dial()
	cl.line()
	if l, _ := cl.tryLine(3 * time.Second); l != "421 4.4.2 proxy.example Disconnected for inactivity." {
		t.Errorf("idle client got %q", l)
	}
}

// Every line of a relay reply gets the reply's enhanced code, or its class with .0.0
// when it has none, as smtp_server_reply_forward writes it; a 354 stays as it is.
func TestSubmissionForwardAddsEnhancedCode(t *testing.T) {
	for _, c := range []struct {
		rr   relayReply
		want string
	}{
		{relayReply{code: 250, lines: []string{"Ok"}}, "250 2.0.0 Ok\r\n"},
		{relayReply{code: 550, lines: []string{"no such user"}, enh: "5.1.1"}, "550 5.1.1 no such user\r\n"},
		{relayReply{code: 451, lines: []string{"first", "second"}, enh: "4.3.0"}, "451-4.3.0 first\r\n451 4.3.0 second\r\n"},
		{relayReply{code: 451, lines: []string{"first", "4.3.0 second"}}, "451-4.0.0 first\r\n451 4.0.0 4.3.0 second\r\n"},
		{relayReply{code: 354, lines: []string{"go ahead"}}, "354 go ahead\r\n"},
	} {
		if got := forward(c.rr); got != c.want {
			t.Errorf("forward(%v) = %q, want %q", c.rr, got, c.want)
		}
	}
}
