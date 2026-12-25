package lmtp

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var threeUsers = map[string]string{
	"alice@example.com": "alice@example.com",
	"bob@example.com":   "bob@example.com",
	"carol@example.com": "carol@example.com",
}

var threeRoutes = map[string]string{
	"alice@example.com": "dovecot-0",
	"bob@example.com":   "dovecot-1",
	"carol@example.com": "dovecot-0",
}

func (h *harness) begin(mail string, rcpts ...string) []string {
	h.t.Helper()
	h.reply()
	if g := h.cmd("LHLO postfix.example"); !strings.HasPrefix(g, "250-") {
		h.t.Fatalf("LHLO %q", g)
	}
	if g := h.cmd(mail); g != "250 2.1.0 OK\r\n" {
		h.t.Fatalf("MAIL %q", g)
	}
	out := make([]string, 0, len(rcpts))
	for _, r := range rcpts {
		out = append(out, h.cmd(r))
	}
	return out
}

func (h *harness) data(msg string, n int) []string {
	h.t.Helper()
	if g := h.cmd("DATA"); g != "354 OK\r\n" {
		h.t.Fatalf("DATA %q", g)
	}
	h.send(msg)
	out := make([]string, 0, n)
	for range n {
		out = append(out, h.reply())
	}
	return out
}

func TestSplitAcrossBackends(t *testing.T) {
	a, b := newFakeBackend(t, "dovecot-0"), newFakeBackend(t, "dovecot-1")
	h := newHarness(t, threeRoutes, threeUsers, a, b)
	rr := h.begin("MAIL FROM:<s@example.org> SIZE=24", "RCPT TO:<alice@example.com>", "RCPT TO:<Bob@example.com> ORCPT=rfc822;bob@example.com",
		"RCPT TO:<carol+x@example.com> ORCPT=rfc822;carol@example.com")
	for i, r := range rr {
		if i != 1 && r != "250 2.1.5 OK\r\n" {
			t.Errorf("RCPT %d: %q", i, r)
		}
	}
	msg := "Subject: x\r\n\r\n..dots\r\nbody\r\n.\r\n"
	got := h.data(msg, 2)
	want := []string{
		"250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n",
		"250 2.0.0 <carol+x@example.com> dovecot-0-1 Saved\r\n",
	}
	if !slices.Equal(got, want) {
		t.Errorf("DATA replies\n got %q\nwant %q", got, want)
	}
	if rr[1] != "550 5.1.1 <Bob@example.com> User doesn't exist: Bob@example.com\r\n" {
		t.Errorf("Bob %q", rr[1])
	}
	h.expect("QUIT", "221 2.0.0 Bye\r\n")
	<-h.done
	a.waitLines("QUIT", 1)
	ga := a.got()
	wantA := []string{"LHLO lmtp.example.com", "XCLIENT HELO=postfix.example PROTO=LMTP SESSION=X CLIENT-TRANSPORT=insecure TTL=5 PORT=40001 ADDR=198.51.100.3 DESTPORT=24 DESTADDR=203.0.113.24",
		"LHLO lmtp.example.com", "MAIL FROM:<s@example.org> SIZE=24", "RCPT TO:<alice@example.com>", "RCPT TO:<carol+x@example.com> ORCPT=rfc822;carol@example.com", "DATA", "QUIT"}
	for i := range ga {
		ga[i] = regexp.MustCompile(`SESSION=\S+`).ReplaceAllString(ga[i], "SESSION=X")
	}
	if !slices.Equal(ga, wantA) {
		t.Errorf("dovecot-0 got\n%q\nwant\n%q", ga, wantA)
	}
	if len(b.got()) != 0 {
		t.Errorf("dovecot-1 got %q", b.got())
	}
	if m := a.msgs(); len(m) != 1 || m[0] != msg {
		t.Errorf("message %q", m)
	}
	reqs := make([]string, 0, len(h.ud.reqs))
	for _, r := range h.ud.reqs {
		reqs = append(reqs, fmt.Sprintf("%s %s %s:%d %s:%d", r.User, r.Service, r.RemoteIP, r.RemotePort, r.LocalIP, r.LocalPort))
	}
	wantReqs := []string{"alice@example.com lmtp 198.51.100.3:40001 203.0.113.24:24", "Bob@example.com lmtp 198.51.100.3:40001 203.0.113.24:24",
		"carol@example.com lmtp 198.51.100.3:40001 203.0.113.24:24"}
	if !slices.Equal(reqs, wantReqs) {
		t.Errorf("lookups %q", reqs)
	}
}

// One recipient per backend, replies in RCPT order, each backend with only its own.
func TestRepliesInRcptOrder(t *testing.T) {
	a, b := newFakeBackend(t, "dovecot-0"), newFakeBackend(t, "dovecot-1")
	h := newHarness(t, threeRoutes, threeUsers, a, b)
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<bob@example.com>", "RCPT TO:<carol@example.com>")
	got := h.data("x\r\n.\r\n", 3)
	want := []string{
		"250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n",
		"250 2.0.0 <bob@example.com> dovecot-1-0 Saved\r\n",
		"250 2.0.0 <carol@example.com> dovecot-0-1 Saved\r\n",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	ga, gb := strings.Join(a.got(), "|"), strings.Join(b.got(), "|")
	if !strings.Contains(ga, "SESSION=") || !strings.Contains(ga, ":P1 ") || !strings.Contains(gb, ":P2 ") {
		t.Errorf("XCLIENT sessions: %s / %s", ga, gb)
	}
	if strings.Contains(ga, "bob") || strings.Contains(gb, "alice") || strings.Contains(gb, "carol") {
		t.Errorf("a backend got another backend's recipient: %s / %s", ga, gb)
	}
}

func transID(t *testing.T, a *fakeBackend) string {
	t.Helper()
	for _, l := range a.got() {
		if m := regexp.MustCompile(`SESSION=(\S+):P\d+`).FindStringSubmatch(l); m != nil {
			id, err := xtextParse(m[1])
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
	}
	t.Fatal("no XCLIENT SESSION")
	return ""
}

func TestBackendFailsAtConnect(t *testing.T) {
	a, b := newFakeBackend(t, "dovecot-0"), newFakeBackend(t, "dovecot-1")
	if err := b.ln.Close(); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, threeRoutes, threeUsers, a, b)
	rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<bob@example.com>")
	id := transID(t, a)
	if want := "451 4.4.0 Proxy failed (connect, session=" + id + ":R2)\r\n"; rr[1] != want {
		t.Errorf("bob %q, want %q", rr[1], want)
	}
	if got := h.data("m\r\n.\r\n", 1); got[0] != "250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n" {
		t.Errorf("alice %q", got)
	}
}

func TestBackendFailsAtRcpt(t *testing.T) {
	a, b := newFakeBackend(t, "dovecot-0"), newFakeBackend(t, "dovecot-1")
	b.dropAt = "RCPT"
	h := newHarness(t, threeRoutes, threeUsers, a, b)
	rr := h.begin("MAIL FROM:<>", "RCPT TO:<bob@example.com>", "RCPT TO:<alice@example.com>")
	id := transID(t, a)
	if want := "451 4.4.0 Proxy failed (connection lost, session=" + id + ")\r\n"; rr[0] != want {
		t.Errorf("bob %q, want %q", rr[0], want)
	}
	if got := h.data("m\r\n.\r\n", 1); got[0] != "250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n" {
		t.Errorf("alice %q", got)
	}
}

func TestBackendFailsInData(t *testing.T) {
	a, b := newFakeBackend(t, "dovecot-0"), newFakeBackend(t, "dovecot-1")
	b.dropAfter = 5
	h := newHarness(t, threeRoutes, threeUsers, a, b)
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<bob@example.com>", "RCPT TO:<carol@example.com>")
	id := transID(t, a)
	got := h.data("Subject: long enough\r\n\r\nbody\r\n.\r\n", 3)
	want := []string{
		"250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n",
		"451 4.4.0 Proxy failed (connection lost, session=" + id + ":R2)\r\n",
		"250 2.0.0 <carol@example.com> dovecot-0-1 Saved\r\n",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// A backend that never answers a command gets the timed-out reply once the command
// timeout passes.
func TestBackendTimesOut(t *testing.T) {
	setTimeout(t, &commandTimeout, time.Second)
	a := newFakeBackend(t, "dovecot-0")
	a.rcpt = func(string) string { time.Sleep(3 * time.Second); return "250 2.1.5 OK" }
	h := newHarness(t, threeRoutes, threeUsers, a)
	rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
	if !strings.HasPrefix(rr[0], "451 4.4.0 Proxy failed (timed out, session=") {
		t.Errorf("alice %q", rr[0])
	}
}

// A backend that stops answering in the handshake is a connect failure.
func TestBackendHandshakeTimesOut(t *testing.T) {
	setTimeout(t, &connectTimeout, time.Second)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer func() { _ = c.Close() }()
			time.Sleep(4 * time.Second)
		}
	}()
	a := &fakeBackend{t: t, ln: ln, name: "dovecot-0"}
	h := newHarness(t, threeRoutes, threeUsers, a)
	rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
	if !regexp.MustCompile(`^451 4\.4\.0 Proxy failed \(connect, session=[^)]+\)\r\n$`).MatchString(rr[0]) {
		t.Errorf("%q", rr[0])
	}
}

// Replies the backend sends at RCPT pass through as it sent them.
func TestBackendReplyPassesThrough(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	a.rcpt = func(l string) string {
		if strings.Contains(l, "alice") {
			return "552 5.2.2 <alice@example.com> Quota exceeded (mailbox for user is full)"
		}
		return "250 2.1.5 OK"
	}
	h := newHarness(t, threeRoutes, threeUsers, a)
	rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<carol@example.com>")
	if rr[0] != "552 5.2.2 <alice@example.com> Quota exceeded (mailbox for user is full)\r\n" || rr[1] != "250 2.1.5 OK\r\n" {
		t.Errorf("%q", rr)
	}
}

func TestUserdbTempFailure(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	h := newHarness(t, threeRoutes, threeUsers, a)
	h.ud.temp = true
	rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
	if rr[0] != "451 4.3.0 <alice@example.com> Temporary internal error\r\n" {
		t.Errorf("%q", rr[0])
	}
	if len(a.got()) != 0 {
		t.Errorf("backend got %q", a.got())
	}
}

// A message that holds the ends of data DotReader would take, "\n.\n" and "\r\n.\n",
// followed by lines that look like commands, reaches the backend as it was sent, and no
// command in it runs.
func TestDataEndIsStrict(t *testing.T) {
	a, b := newFakeBackend(t, "dovecot-0"), newFakeBackend(t, "dovecot-1")
	h := newHarness(t, threeRoutes, threeUsers, a, b)
	h.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>")
	msg := "Subject: smuggle\r\n\r\nfirst\n.\nMAIL FROM:<evil@example.org>\r\nRCPT TO:<bob@example.com>\r\nDATA\r\nhidden\r\n" +
		".\n" + "second\r\n.\nRCPT TO:<bob@example.com>\r\nDATA\r\nhidden2\r\n.\r\n"
	got := h.data(msg, 1)
	if got[0] != "250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n" {
		t.Errorf("reply %q", got)
	}
	h.expect("NOOP", "250 2.0.0 OK\r\n")
	if m := a.msgs(); len(m) != 1 || m[0] != msg {
		t.Errorf("stored %q\nwant %q", m, msg)
	}
	if len(b.got()) != 0 {
		t.Errorf("dovecot-1 got %q", b.got())
	}
	for _, l := range a.got() {
		if strings.Contains(l, "evil") || strings.Contains(l, "bob") {
			t.Errorf("a smuggled command ran: %q", l)
		}
	}
}

func TestBDATPassesThrough(t *testing.T) {
	a, b := newFakeBackend(t, "dovecot-0"), newFakeBackend(t, "dovecot-1")
	h := newHarness(t, threeRoutes, threeUsers, a, b)
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<bob@example.com>")
	h.expect("BDAT 7\r\nhello\r\n", "250 2.0.0 Added 7 octets\r\n")
	h.send("BDAT 8 LAST\r\nworld\r\n.")
	got := []string{h.reply(), h.reply()}
	want := []string{"250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n", "250 2.0.0 <bob@example.com> dovecot-1-0 Saved\r\n"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	for _, fb := range []*fakeBackend{a, b} {
		if m := fb.msgs(); len(m) != 1 || m[0] != "hello\r\nworld\r\n." {
			t.Errorf("%s stored %q", fb.name, m)
		}
		g := strings.Join(fb.got(), "|")
		if !strings.Contains(g, "|BDAT 7|BDAT 8 LAST") {
			t.Errorf("%s got %s", fb.name, g)
		}
	}
	h.expect("DATA", "503 5.5.0 MAIL needed first\r\n")
}

// XCLIENT from a trusted client changes what the backends get; TTL=0 makes a loop.
func TestClientXCLIENT(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	h := newHarness(t, threeRoutes, threeUsers, a)
	h.reply()
	h.expect("XCLIENT ADDR=203.0.113.9 PORT=4000 HELO=relay.example LOGIN=u+2Bv SESSION=abc TTL=3 DESTNAME=mx.example.com",
		"220 lmtp.example.com Dovecot ready.\r\n")
	h.expect("MAIL FROM:<>", "250 2.1.0 OK\r\n")
	h.expect("RCPT TO:<alice@example.com>", "250 2.1.5 OK\r\n")
	want := "XCLIENT HELO=relay.example PROTO=LMTP LOGIN=u+2Bv SESSION=abc:P1 CLIENT-TRANSPORT=insecure DESTNAME=mx.example.com TTL=2 PORT=4000 ADDR=203.0.113.9 DESTPORT=24 DESTADDR=203.0.113.24"
	if g := a.got(); len(g) < 2 || g[1] != want {
		t.Errorf("XCLIENT %q\nwant %q", g, want)
	}
	if r := h.ud.reqs[0]; r.RemoteIP != netip.MustParseAddr("203.0.113.9") || r.RemotePort != 4000 {
		t.Errorf("lookup %+v", r)
	}
	h.expect("RSET", "250 2.0.0 OK\r\n")
	h.expect("XCLIENT TTL=0", "220 lmtp.example.com Dovecot ready.\r\n")
	h.expect("MAIL FROM:<>", "250 2.1.0 OK\r\n")
	h.expect("RCPT TO:<alice@example.com>", "554 5.4.6 <alice@example.com> Proxying appears to be looping (TTL=0)\r\n")
}

func TestBackendRefusesXCLIENT(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	a.xclient = "550 5.7.14 You are not from trusted IP"
	h := newHarness(t, threeRoutes, threeUsers, a)
	rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
	if !regexp.MustCompile(`^451 4\.4\.0 Proxy failed \(connect, session=[^)]+\)\r\n$`).MatchString(rr[0]) {
		t.Errorf("%q", rr[0])
	}
}

func TestBackendWithoutXCLIENT(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	a.noXclient = true
	h := newHarness(t, threeRoutes, threeUsers, a)
	rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
	if rr[0] != "250 2.1.5 OK\r\n" {
		t.Errorf("%q", rr[0])
	}
	if g := a.got(); len(g) < 2 || g[1] != "MAIL FROM:<>" {
		t.Errorf("got %q", g)
	}
}

func TestDrainSaysShuttingDown(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reply()
	h.fc.callBye()
	if g := h.reply() + h.reply(); g != "421 4.3.2 lmtp.example.com Server shutting down\r\n<EOF>" {
		t.Errorf("%q", g)
	}
}

func TestIdleTimeout(t *testing.T) {
	old := idleTimeout
	idleTimeout = 200 * time.Millisecond
	t.Cleanup(func() { idleTimeout = old })
	h := newHarness(t, nil, nil)
	h.reply()
	if g := h.reply() + h.reply(); g != "421 4.4.2 lmtp.example.com Disconnected for inactivity\r\n<EOF>" {
		t.Errorf("%q", g)
	}
}

func TestStartTLSOffer(t *testing.T) {
	h, d := setupHarness(t, nil, nil)
	h.fc.starttls = true
	h.start(d)
	h.reply()
	if g := h.cmd("LHLO c"); !strings.Contains(g, "250-STARTTLS\r\n") {
		t.Errorf("LHLO %q", g)
	}
	h.expect("STARTTLS x", "501 5.5.4 Invalid parameters\r\n")
	h.expect("STARTTLS", "220 2.0.0 Begin TLS negotiation now.\r\n")
	h.fc.tlsOn = true
	if g := h.cmd("LHLO c"); strings.Contains(g, "STARTTLS") {
		t.Errorf("LHLO after TLS %q", g)
	}
	h.expect("STARTTLS", "502 5.5.1 TLS is already active.\r\n")
}

// With the quota plugin, SIZE carries quota_mail_size, and MAIL and DATA check it.
func TestQuotaMailSize(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	h, d := setupHarness(t, threeRoutes, threeUsers, a)
	h.fc.st.LMTP.MailPlugins = []string{"quota"}
	h.fc.st.LMTP.QuotaMailSize = 20
	h.start(d)
	h.reply()
	if g := h.cmd("LHLO c"); !strings.Contains(g, "250-SIZE 20\r\n") {
		t.Errorf("LHLO %q", g)
	}
	h.expect("MAIL FROM:<> SIZE=21", "552 5.2.3 Message size exceeds administrative limit\r\n")
	h.expect("MAIL FROM:<> SIZE=20", "250 2.1.0 OK\r\n")
	h.expect("RCPT TO:<alice@example.com>", "250 2.1.5 OK\r\n")
	got := h.data("0123456789\r\n0123456789\r\n.\r\n", 1)
	if got[0] != "552 5.2.3 Message size exceeds administrative limit\r\n" {
		t.Errorf("DATA %q", got)
	}
}
