package lmtp

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
	"dovproxy/internal/metrics"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
)

// fakeConn is a client connection as the front end hands it over.
type fakeConn struct {
	c         net.Conn
	r         *bufio.Reader
	client    netip.AddrPort
	local     netip.AddrPort
	real      netip.AddrPort
	st        *doveconf.Settings
	named     map[string]*doveconf.Settings
	port      int
	starttls  bool
	mu        sync.Mutex
	bye       func()
	tlsOn     bool
	startErr  error
	sniName   string
	proxyTLS  bool
	proxyName string
	// onStartTLS runs in StartTLS, and tlsRemote and tlsXClient are what it got.
	onStartTLS func()
	tlsRemote  netip.Addr
	tlsXClient bool
	// holds are the times Hold got.
	holds []time.Time
	// log, when set, gets the session's log; settingsErr fails Settings for a name.
	log         *slog.Logger
	settingsErr map[string]error
	// hostDomain is what the last Settings call got.
	hostDomain string
	// handshook is a call of ImplicitTLS, which fails with implicitFail, and reads are
	// the names of the Settings calls, the first with whether it came before it.
	handshook, implicitFail, readFirst bool
	reads                              []string
}

func (f *fakeConn) Conn() net.Conn             { return f.c }
func (f *fakeConn) Reader() *bufio.Reader      { return f.r }
func (f *fakeConn) Client() netip.AddrPort     { return f.client }
func (f *fakeConn) Local() netip.AddrPort      { return f.local }
func (f *fakeConn) RealClient() netip.AddrPort { return f.real }
func (f *fakeConn) TLS() bool                  { return f.tlsOn }
func (f *fakeConn) HAProxyTLS() bool           { return f.proxyTLS }
func (f *fakeConn) HAProxyName() string        { return f.proxyName }
func (f *fakeConn) SNIName() string            { return f.sniName }
func (f *fakeConn) StartTLSAvailable() bool    { return f.starttls }
func (f *fakeConn) StartTLS(_ context.Context, remote netip.AddrPort, xclient bool) error {
	f.mu.Lock()
	f.tlsRemote, f.tlsXClient = remote.Addr(), xclient
	f.mu.Unlock()
	if f.onStartTLS != nil {
		f.onStartTLS()
	}
	return f.startErr
}
func (f *fakeConn) ImplicitTLS(context.Context) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handshook, f.readFirst = true, len(f.reads) > 0
	return !f.implicitFail
}
func (f *fakeConn) BackendPort() int  { return f.port }
func (f *fakeConn) SessionID() string { return "test" }
func (f *fakeConn) Log() *slog.Logger {
	if f.log != nil {
		return f.log
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
func (f *fakeConn) SetBye(fn func()) { f.mu.Lock(); f.bye = fn; f.mu.Unlock() }
func (f *fakeConn) callBye()         { f.mu.Lock(); fn := f.bye; f.mu.Unlock(); fn() }

func (f *fakeConn) Settings(name, hostDomain string) (*doveconf.Settings, error) {
	f.mu.Lock()
	f.hostDomain = hostDomain
	f.reads = append(f.reads, name)
	f.mu.Unlock()
	if err := f.settingsErr[name]; err != nil {
		return nil, err
	}
	if st, ok := f.named[name]; ok {
		return st, nil
	}
	return f.st, nil
}

// TLSSettings records the read as the name, or "tls:" for none, and looks that up in
// settingsErr and named.
func (f *fakeConn) TLSSettings(name string) (*doveconf.Settings, error) {
	key := name
	if key == "" {
		key = "tls:"
	}
	f.mu.Lock()
	f.reads = append(f.reads, key)
	f.mu.Unlock()
	if err := f.settingsErr[key]; err != nil {
		return nil, err
	}
	if st, ok := f.named[key]; ok {
		return st, nil
	}
	return f.st, nil
}

func (f *fakeConn) Hold(until time.Time) {
	f.mu.Lock()
	f.holds = append(f.holds, until)
	f.mu.Unlock()
}

func (f *fakeConn) held() []time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.holds)
}

// fakeUserdb answers lookups from a map: the key is the name a lookup sends, the value
// the canonical name. "temp" makes every lookup a temporary failure.
type fakeUserdb struct {
	mu     sync.Mutex
	users  map[string]string
	fields map[string][]userdb.Field
	temp   bool
	reqs   []userdb.Request
}

func (u *fakeUserdb) Lookup(_ context.Context, r userdb.Request) (*userdb.Reply, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.reqs = append(u.reqs, r)
	if u.temp {
		return nil, fmt.Errorf("%w: auth down", userdb.ErrTemp)
	}
	if c, ok := u.users[r.User]; ok {
		return &userdb.Reply{User: c, Fields: u.fields[r.User]}, nil
	}
	return nil, userdb.ErrNotFound
}

// fakeBackend is an LMTP server that answers as Dovecot's lmtp does for the commands a
// proxy sends, and records what it got.
type fakeBackend struct {
	t        *testing.T
	ln       net.Listener
	name     string
	mu       sync.Mutex
	lines    []string
	messages []string
	// rcpt gives the reply to a RCPT line; nil is 250 2.1.5 OK.
	rcpt func(line string) string
	// dropAt closes the connection when a command starts with it, and resetAt resets it.
	dropAt  string
	resetAt string
	// dropAfter closes the connection after this many message bytes.
	dropAfter int
	// noXclient leaves XCLIENT out of LHLO, and noChunking CHUNKING.
	noXclient  bool
	noChunking bool
	// xclient is the reply to XCLIENT, which xclientDelay delays.
	xclient      string
	xclientDelay time.Duration
	// greetDelay delays the greeting and greetReply replaces it; newFakeBackend's opts
	// set them.
	greetDelay time.Duration
	greetReply string
	// lhloReply replaces the reply to the nth LHLO of a connection; "-" never answers.
	lhloReply map[int]string
	// chunkReply replaces the reply to a BDAT chunk that is not the last, and firstReply
	// the first reply after the message.
	chunkReply string
	firstReply string
	// once applies the replacements to the first connection only.
	once bool
	// conns are the lines of each connection, in the order they came.
	conns [][]string
	// lhloDelay delays the replies to LHLO, and lhloFirst replaces the first line's text;
	// mailReply replaces MAIL's.
	lhloDelay time.Duration
	lhloFirst string
	mailReply string
	// quitDelay delays the reply to QUIT.
	quitDelay time.Duration
	// dataDelay delays the reply to DATA, and dataReply replaces 354.
	dataDelay time.Duration
	dataReply string
	// chunkDelay delays the reply to a BDAT chunk that is not the last.
	chunkDelay time.Duration
	// atEnd runs when the message has ended, before the replies, which dataWait delays;
	// replyGap delays each one.
	atEnd    func()
	dataWait time.Duration
	replyGap time.Duration
	// partial sends only the first reply after the message, then waits stall and closes
	// the connection.
	partial bool
	stall   time.Duration
	// partials are the bytes of each message that ended before its end of data.
	partials []string
	// xclientCaps replaces the fields of the XCLIENT capability, and dropAfterRSET
	// closes the connection at the first command after an RSET. afterRSET is sent
	// 300 ms after the reply to RSET, or closes the connection when it is "CLOSE".
	// rsetDelay delays the reply to RSET.
	xclientCaps   string
	dropAfterRSET bool
	afterRSET     string
	rsetDelay     time.Duration
}

// newFakeBackend starts a backend. opts set fields that serve reads before any command,
// before it accepts.
func newFakeBackend(t *testing.T, name string, opts ...func(*fakeBackend)) *fakeBackend {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBackend{t: t, ln: ln, name: name}
	for _, o := range opts {
		o(b)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b.mu.Lock()
			b.conns = append(b.conns, nil)
			n := len(b.conns) - 1
			b.mu.Unlock()
			if b.once && n > 0 {
				p := &fakeBackend{t: b.t, ln: b.ln, name: b.name}
				go p.serve(c, b, n)
				continue
			}
			go b.serve(c, b, n)
		}
	}()
	return b
}

// waitLines waits up to 2 s for the backend to have n lines equal to line, which come
// after the session's own replies when they end a session.
func (b *fakeBackend) waitLines(line string, n int) int {
	got := 0
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		got = 0
		for _, l := range b.got() {
			if l == line {
				got++
			}
		}
		if got >= n {
			break
		}
	}
	return got
}

// connLines are the lines of each connection the backend accepted.
func (b *fakeBackend) connLines() [][]string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([][]string, len(b.conns))
	for i, l := range b.conns {
		out[i] = slices.Clone(l)
	}
	return out
}

func (b *fakeBackend) got() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.lines...)
}

func (b *fakeBackend) msgs() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.messages...)
}

// serve runs b's behavior on c, the nth connection of rec, which records it.
func (b *fakeBackend) serve(c net.Conn, rec *fakeBackend, n int) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReader(c)
	w := func(s string) {
		if _, err := io.WriteString(c, s); err != nil {
			_ = c.Close()
		}
	}
	hold := func() { _, _ = io.Copy(io.Discard, r) }
	time.Sleep(b.greetDelay)
	if b.greetReply != "" {
		w(b.greetReply + "\r\n")
	} else {
		w("220 " + b.name + " Dovecot ready.\r\n")
	}
	var rcpts []string
	var bdat strings.Builder
	lhlos := 0
	rset := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		rec.mu.Lock()
		rec.lines = append(rec.lines, line)
		rec.conns[n] = append(rec.conns[n], line)
		rec.mu.Unlock()
		if b.dropAt != "" && strings.HasPrefix(line, b.dropAt) || b.dropAfterRSET && rset {
			return
		}
		if b.resetAt != "" && strings.HasPrefix(line, b.resetAt) {
			if err := c.(*net.TCPConn).SetLinger(0); err != nil {
				b.t.Error(err)
			}
			return
		}
		cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		switch cmd {
		case "LHLO":
			lhlos++
			if v, ok := b.lhloReply[lhlos]; ok {
				if v == "-" {
					hold()
					return
				}
				w(v + "\r\n")
				continue
			}
			time.Sleep(b.lhloDelay)
			first := b.name
			if b.lhloFirst != "" {
				first = b.lhloFirst
			}
			caps := "250-" + first + "\r\n250-8BITMIME\r\n250-CHUNKING\r\n250-ENHANCEDSTATUSCODES\r\n250-PIPELINING\r\n250-SIZE\r\n"
			if b.noChunking {
				caps = strings.Replace(caps, "250-CHUNKING\r\n", "", 1)
			}
			if !b.noXclient {
				fields := "ADDR PORT PROTO HELO LOGIN SESSION CLIENT-TRANSPORT TTL TIMEOUT DESTNAME DESTADDR DESTPORT"
				if b.xclientCaps != "" {
					fields = b.xclientCaps
				}
				caps += "250-XCLIENT " + fields + "\r\n"
			}
			w(caps + "250 XRCPTFORWARD\r\n")
		case "XCLIENT":
			time.Sleep(b.xclientDelay)
			if b.xclient != "" {
				w(b.xclient + "\r\n")
				continue
			}
			w("220 " + b.name + " Dovecot ready.\r\n")
		case "MAIL":
			rcpts = nil
			if b.mailReply != "" {
				w(b.mailReply + "\r\n")
				continue
			}
			w("250 2.1.0 OK\r\n")
		case "RCPT":
			reply := "250 2.1.5 OK"
			if b.rcpt != nil {
				reply = b.rcpt(line)
			}
			if strings.HasPrefix(reply, "250") {
				addr := line[strings.Index(line, "<")+1 : strings.Index(line, ">")]
				rcpts = append(rcpts, addr)
			}
			w(reply + "\r\n")
		case "DATA":
			time.Sleep(b.dataDelay)
			if b.dataReply != "" {
				w(b.dataReply + "\r\n")
				continue
			}
			w("354 OK\r\n")
			msg, ok := readDot(r, b.dropAfter)
			if !ok {
				rec.mu.Lock()
				rec.partials = append(rec.partials, msg)
				rec.mu.Unlock()
				return
			}
			b.mu.Lock()
			b.messages = append(b.messages, msg)
			b.mu.Unlock()
			if !b.saved(w, rcpts) {
				return
			}
		case "BDAT":
			f := strings.Fields(line)
			var size int
			if _, err := fmt.Sscan(f[1], &size); err != nil {
				b.t.Errorf("BDAT %q: %v", line, err)
				return
			}
			buf := make([]byte, size)
			if _, err := io.ReadFull(r, buf); err != nil {
				return
			}
			bdat.Write(buf)
			if len(f) == 3 {
				b.mu.Lock()
				b.messages = append(b.messages, bdat.String())
				b.mu.Unlock()
				bdat.Reset()
				if !b.saved(w, rcpts) {
					return
				}
				continue
			}
			time.Sleep(b.chunkDelay)
			if b.chunkReply != "" {
				w(b.chunkReply + "\r\n")
				continue
			}
			w(fmt.Sprintf("250 2.0.0 Added %d octets\r\n", size))
		case "RSET":
			rcpts, rset = nil, true
			time.Sleep(b.rsetDelay)
			w("250 2.0.0 OK\r\n")
			if b.afterRSET != "" {
				time.Sleep(300 * time.Millisecond)
				if b.afterRSET == "CLOSE" {
					return
				}
				w(b.afterRSET)
			}
		case "QUIT":
			time.Sleep(b.quitDelay)
			w("221 2.0.0 Bye\r\n")
			return
		default:
			w("500 5.5.1 Unknown command\r\n")
		}
	}
}

// saved sends the replies after a message; false closes the connection.
func (b *fakeBackend) saved(w func(string), rcpts []string) bool {
	if b.atEnd != nil {
		b.atEnd()
	}
	time.Sleep(b.dataWait)
	for i, a := range rcpts {
		time.Sleep(b.replyGap)
		if i == 0 && b.firstReply != "" {
			w(b.firstReply + "\r\n")
			continue
		}
		w(fmt.Sprintf("250 2.0.0 <%s> %s-%d Saved\r\n", a, b.name, i))
		if b.partial {
			time.Sleep(b.stall)
			return false
		}
	}
	return true
}

// readDot reads a message as lib-mail's istream-dot does with ISTREAM_DOT_STRICT_EOT and
// returns the bytes it read, the end included. A connection that ends, or reaches
// dropAfter bytes, gives false and the bytes read.
func readDot(r *bufio.Reader, dropAfter int) (string, bool) {
	const (
		seenNone = iota
		seenCR
		seenCRLF
		seenCRLFDot
		seenCRLFDotCR
	)
	var msg strings.Builder
	state := seenCRLF
	for {
		c, err := r.ReadByte()
		if err != nil {
			return msg.String(), false
		}
		msg.WriteByte(c)
		if dropAfter > 0 && msg.Len() >= dropAfter {
			return msg.String(), false
		}
		switch state {
		case seenCR:
			if c == '\n' {
				state = seenCRLF
				continue
			}
			state = seenNone
		case seenCRLF:
			if c == '.' {
				state = seenCRLFDot
				continue
			}
			state = seenNone
		case seenCRLFDot:
			if c == '\r' {
				state = seenCRLFDotCR
				continue
			}
			state = seenNone
		case seenCRLFDotCR:
			if c == '\n' {
				return msg.String(), true
			}
			// flush_dot_state goes back to the CR state, and the loop skips c.
			state = seenCR
			continue
		}
		if c == '\r' {
			state = seenCR
		}
	}
}

// harness runs one session against fake backends.
type harness struct {
	t        *testing.T
	cli      net.Conn
	r        *bufio.Reader
	fc       *fakeConn
	ud       *fakeUserdb
	backends map[string]*fakeBackend
	done     chan struct{}
	metrics  *metrics.Proxy
}

func lmtpSettings() *doveconf.Settings {
	return &doveconf.Settings{
		LoginGreeting:        "Dovecot ready.",
		LoginTrustedNetworks: []doveconf.Network{{Prefix: netip.MustParsePrefix("198.51.100.0/24")}},
		LMTP:                 &doveconf.LMTPSettings{Hostname: "lmtp.example.com", RecipientDelimiter: "+-", QuotaMailSize: 1<<64 - 1},
	}
}

// newHarness starts a session; routes maps a canonical user to a fake backend name.
func newHarness(t *testing.T, routes map[string]string, users map[string]string, backends ...*fakeBackend) *harness {
	t.Helper()
	h, d := setupHarness(t, routes, users, backends...)
	return h.start(d)
}

// setupHarness builds a session that start runs.
func setupHarness(t *testing.T, routes map[string]string, users map[string]string, backends ...*fakeBackend) (*harness, *Deps) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	h := &harness{t: t, ud: &fakeUserdb{users: users}, backends: map[string]*fakeBackend{}, done: make(chan struct{}), metrics: metrics.New()}
	rb := make([]route.Backend, 0, len(backends))
	addrs := map[string]string{}
	for i, b := range backends {
		ip := fmt.Sprintf("192.0.2.%d", 11+i)
		rb = append(rb, route.Backend{ID: b.name, Address: ip})
		addrs[net.JoinHostPort(ip, "24")] = b.ln.Addr().String()
		h.backends[b.name] = b
	}
	r := &route.Static{}
	r.Set(routes, rb)
	cli, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	h.cli = cli
	h.r = bufio.NewReader(cli)
	h.fc = &fakeConn{c: srv, r: bufio.NewReader(srv), client: netip.MustParseAddrPort("198.51.100.3:40001"),
		local: netip.MustParseAddrPort("203.0.113.24:24"), real: netip.MustParseAddrPort("198.51.100.3:40001"), st: lmtpSettings(), port: 24}
	d := &Deps{
		Userdb: h.ud,
		Router: r,
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			real, ok := addrs[addr]
			if !ok {
				return nil, fmt.Errorf("dial %s: connection refused", addr)
			}
			var nd net.Dialer
			return nd.DialContext(ctx, "tcp", real)
		},
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Metrics:  h.metrics,
		Hostname: "fallback.example.com",
	}
	t.Cleanup(func() { _ = cli.Close(); <-h.done })
	return h, d
}

func (h *harness) start(d *Deps) *harness {
	go func() {
		defer close(h.done)
		Serve(context.Background(), d, h.fc)
	}()
	return h
}

// reply reads one full reply, all its lines.
func (h *harness) reply() string {
	h.t.Helper()
	if err := h.cli.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		h.t.Fatal(err)
	}
	var sb strings.Builder
	for {
		l, err := h.r.ReadString('\n')
		sb.WriteString(l)
		if err != nil {
			return sb.String() + "<" + err.Error() + ">"
		}
		if len(l) < 4 || l[3] != '-' {
			return sb.String()
		}
	}
}

func (h *harness) send(s string) {
	h.t.Helper()
	if err := h.cli.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		h.t.Fatal(err)
	}
	if _, err := io.WriteString(h.cli, s); err != nil {
		h.t.Fatal(err)
	}
}

// cmd sends a line and returns its reply. A line that holds CRLF is a command with
// the chunk after it, which goes as it is.
func (h *harness) cmd(line string) string {
	h.t.Helper()
	if strings.Contains(line, "\r\n") {
		h.send(line)
	} else {
		h.send(line + "\r\n")
	}
	return h.reply()
}

func (h *harness) expect(line, want string) {
	h.t.Helper()
	if got := h.cmd(line); got != want {
		h.t.Errorf("%q:\n got %q\nwant %q", line, got, want)
	}
}
