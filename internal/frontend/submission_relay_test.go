package frontend

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/textproto"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/metrics"
)

func withoutCap(ehlo []string, name string) []string {
	var out []string
	for _, e := range ehlo {
		if kw, _, _ := strings.Cut(e, " "); kw != name {
			out = append(out, e)
		}
	}
	return out
}

func relayLines(h *submHarness, prefix string) []string {
	var out []string
	for _, l := range h.relay.all() {
		if strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return out
}

// A drain while the client is inside DATA lets the message finish: the client gets
// the relay's 250, then the drain's 421.
func TestSubmissionDrainDuringData(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	s := <-h.sessions
	sendMessage(t, cl, 1)
	cl.send("DATA\r\n")
	if r := cl.reply(); r[0] != "354 OK" {
		t.Fatalf("DATA: %q", r)
	}
	cl.send("Subject: x\r\n\r\nfirst part\r\n")
	time.Sleep(200 * time.Millisecond)
	s.Bye()
	cl.send("second part\r\n.\r\n")
	if l, _ := cl.tryLine(3 * time.Second); l != "250 2.0.0 Ok: queued as ABC" {
		t.Errorf("message during the drain got %q", l)
	}
	if l, _ := cl.tryLine(3 * time.Second); l != "421 4.3.2 proxy.example Server shutting down" {
		t.Errorf("then %q", l)
	}
	if m := h.relay.msgs(); len(m) != 1 {
		t.Errorf("relay messages %q", m)
	}
}

// A session past the login timeout still gets its replies: after login the writes
// have the submission service's deadlines, not the pre-login one.
func TestSubmissionPastLoginTimeout(t *testing.T) {
	// The login has to finish inside the pre-login timeout; a loaded host gets a
	// longer one.
	for _, d := range []time.Duration{300 * time.Millisecond, time.Second, 3 * time.Second, 10 * time.Second} {
		h := newSubmHarness(t, "own", submLn, relayEHLO, func(_ *Deps, cfg *Config) { cfg.PreLoginTimeout = d })
		start := time.Now()
		cl := h.dial()
		var last string
		for _, cmd := range []string{"", "EHLO client.example\r\n", "AUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n"} {
			cl.send(cmd)
			for {
				l, err := cl.tryLine(2 * d)
				if err != nil {
					last = "read: " + err.Error()
					break
				}
				if last = l; len(l) < 4 || l[3] != '-' {
					break
				}
			}
		}
		if last != "235 2.7.0 Logged in." {
			t.Logf("no login within %v: %q", d, last)
			continue
		}
		time.Sleep(time.Until(start.Add(2 * d)))
		for i := 0; i < 2; i++ {
			sendMessage(t, cl, 1)
			cl.send("DATA\r\n")
			cl.reply()
			cl.send("x\r\n.\r\n")
			if r := cl.reply(); r[0] != "250 2.0.0 Ok: queued as ABC" {
				t.Fatalf("message %d after the login timeout: %q", i, r)
			}
		}
		return
	}
	t.Fatal("no login finished inside its pre-login timeout")
}

// MAIL's AUTH= is the user who logged in when the relay lists AUTH, and goes when it
// does not, whatever the client sent.
func TestSubmissionMailAuthParam(t *testing.T) {
	for _, c := range []struct {
		ehlo []string
		want string
	}{
		{relayEHLO, "MAIL FROM:<alice@example.com> AUTH=alice@example.com SIZE=10"},
		{withoutCap(relayEHLO, "AUTH"), "MAIL FROM:<alice@example.com> SIZE=10"},
	} {
		h := newSubmHarness(t, "own", submLn, c.ehlo)
		cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
		cl.send("MAIL FROM:<alice@example.com> AUTH=bob@example.com SIZE=10\r\n")
		if r := cl.reply(); r[0] != "250 2.1.0 Ok" {
			t.Fatalf("MAIL: %q", r)
		}
		if got := relayLines(h, "MAIL "); len(got) != 1 || got[0] != c.want {
			t.Errorf("relay got %q, want %q", got, c.want)
		}
	}
}

// An EHLO after login relays RSET, as the relay backend does, keeps the relay's
// capabilities and resets the transaction.
func TestSubmissionPostLoginEHLOSendsRSET(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	cl.send("MAIL FROM:<alice@example.com>\r\n")
	cl.reply()
	cl.send("EHLO again.example\r\n")
	if r := cl.reply(); r[0] != "250-proxy.example" {
		t.Fatalf("EHLO: %q", r)
	}
	if e := relayLines(h, "EHLO "); len(e) != 2 {
		t.Errorf("relay EHLOs %q", e)
	}
	if r := relayLines(h, "RSET"); len(r) != 1 {
		t.Errorf("relay RSETs %q", r)
	}
	cl.send("RCPT TO:<bob@example.com>\r\n")
	if r := cl.reply(); r[0] != "503 5.5.0 MAIL needed first" {
		t.Errorf("RCPT after EHLO: %q", r)
	}
}

// NOOP and VRFY get the submission service's own replies.
func TestSubmissionNoopVrfy(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	for cmd, want := range map[string]string{
		"NOOP":     "250 2.0.0 OK",
		"NOOP a b": "501 5.5.4 Invalid string parameter: Invalid character in string",
		"VRFY bob": "252 2.3.3 Try RCPT instead",
		"VRFY":     "501 5.5.4 Invalid parameters",
		"VRFY a b": "501 5.5.4 Invalid string parameter: Invalid character in string",
	} {
		cl.send(cmd + "\r\n")
		if r := cl.reply(); r[0] != want {
			t.Errorf("%s: %q, want %q", cmd, r, want)
		}
	}
	if v := relayLines(h, "VRFY"); len(v) != 1 || v[0] != "VRFY bob" {
		t.Errorf("relay VRFYs %q", v)
	}
}

// The submission service answers commands it knows will fail itself, and refuses
// parameters of extensions its EHLO does not list; none of them reaches the relay.
func TestSubmissionLocalReplies(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	for _, c := range [][2]string{
		{"RCPT TO:<bob@example.com>", "503 5.5.0 MAIL needed first"},
		{"DATA", "503 5.5.0 MAIL needed first"},
		{"MAIL FROM:<alice@example.com> FOO=1", "555 5.5.4 Unsupported parameters"},
		{"MAIL FROM:<alice@example.com> SIZE=x", "555 5.5.4 Unsupported SIZE parameter value"},
		{"MAIL FROM:<alice@example.com> BODY=BINARYMIME", "555 5.5.4 Unsupported mail BODY type"},
		{"MAIL FROM:<alice@example.com>  SIZE=1", "501 5.5.4 Invalid MAIL parameter: Parameter is empty"},
		{"MAIL FROM: <alice@example.com>", "501 5.5.4 Invalid FROM: Unexpected whitespace before path"},
		{"MAIL FROM:<alice@example.com>x", "501 5.5.4 Invalid FROM: Invalid character in path"},
		{"MAIL TO:<alice@example.com>", "501 5.5.4 Invalid parameters"},
		{"MAIL FROM:<alice@example.com>", "250 2.1.0 Ok"},
		{"MAIL FROM:<alice@example.com>", "503 5.5.0 MAIL already given"},
		{"DATA", "554 5.5.0 No valid recipients"},
		{"RCPT TO:<bob@example.com> FOO=1", "555 5.5.4 Unsupported parameters"},
		{"RCPT TO:<bob@example.com> NOTIFY=NEVER", "250 2.1.0 Ok"},
	} {
		cl.send(c[0] + "\r\n")
		if r := cl.reply(); r[0] != c[1] {
			t.Errorf("%s: %q, want %q", c[0], r, c[1])
		}
	}
	if got := relayLines(h, "MAIL "); len(got) != 1 {
		t.Errorf("relay MAILs %q", got)
	}
	if got := relayLines(h, "RCPT "); len(got) != 1 || got[0] != "RCPT TO:<bob@example.com> NOTIFY=NEVER" {
		t.Errorf("relay RCPTs %q", got)
	}
	if got := relayLines(h, "DATA"); len(got) != 0 {
		t.Errorf("relay DATAs %q", got)
	}
}

// Relay replies that fail the relay connection get the relay backend's 421s: a 530 is
// an internal error, a refused STARTTLS no relay connection. Any 2xx to STARTTLS
// starts TLS.
func TestSubmissionRelayFailures(t *testing.T) {
	cert, _ := relayCert(t, nil)
	tlsEHLO := append(slices.Clone(relayEHLO), "STARTTLS")
	starttls := func(_ *Deps, cfg *Config) {
		cfg.Submission.Relay.TLS, cfg.Submission.Relay.Verify = "starttls", false
		cfg.Snap.RelayTLS = map[string]string{}
	}
	for _, c := range []struct {
		name  string
		set   func(*fakeRelay)
		opt   func(*Deps, *Config)
		after string
	}{
		{"530 to MAIL", func(f *fakeRelay) { f.reply = map[string]string{"MAIL": "530 5.7.0 Authentication required"} }, nil,
			"421 4.3.5 proxy.example Internal error occurred. Refer to server log for more information."},
		{"STARTTLS refused", func(f *fakeRelay) { f.reply = map[string]string{"STARTTLS": "454 4.7.0 TLS not available"} }, starttls,
			"421 4.4.0 proxy.example Failed to establish relay connection"},
		{"STARTTLS 250", func(f *fakeRelay) {
			f.startTLS = &tls.Config{Certificates: []tls.Certificate{cert}}
			f.startTLSReply = "250 2.0.0 go ahead"
		}, starttls, "250 2.1.0 Ok"},
	} {
		opts := []func(*Deps, *Config){}
		if c.opt != nil {
			opts = append(opts, c.opt)
		}
		h := newSubmHarness(t, "dovecot", submLn, tlsEHLO, opts...)
		h.relay.set(c.set)
		cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
		cl.send("MAIL FROM:<alice@example.com>\r\n")
		if r := cl.reply(); r[0] != c.after {
			t.Errorf("%s: %q, want %q", c.name, r, c.after)
		}
	}
}

// relayCredsUser: the relay credentials expand %{user} with the whole user name.
func TestSubmissionRelayCredsFullUser(t *testing.T) {
	long := strings.Repeat("a", 90) + "@example.com"
	s := &Session{ln: submLn, cfg: &Config{Submission: &SubmissionConfig{Relay: RelayConfig{User: "%{user}", Password: "x"}}}}
	s.virtualUser = &long
	user, _, _, err := s.relayCreds(long)
	if err != nil || user != long {
		t.Errorf("relay user %q, %v", user, err)
	}
}

// The redial after a refused message stops with the session's context.
func TestSubmissionRedialStopsWithSession(t *testing.T) {
	relay := newFakeRelay(t, relayEHLO)
	host, port, _ := net.SplitHostPort(relay.addr)
	pn, _ := strconv.Atoi(port)
	s := &Session{ln: submLn, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg: &Config{Submission: &SubmissionConfig{Mode: "own", Relay: RelayConfig{Host: host, Port: pn, TLS: "none", Trusted: true}}},
		d:   &Deps{Dialer: &backend.Dialer{}, Metrics: metrics.New()}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rs := &relaySess{ctx: ctx, s: s, st: &smtpState{user: "alice@example.com"}}
	if err := rs.ensure(); err == nil {
		t.Error("the redial ran with the session's context canceled")
	}
}

// In dovecot mode the submission service has its own host name: the relay's EHLO,
// the replies after login and the Received header use it, and the replies before
// login use submission-login's.
func TestSubmissionHostnames(t *testing.T) {
	h := newSubmHarness(t, "dovecot", submLn, relayEHLO, withSubm(func(sc *SubmissionConfig) { sc.LoginHostname = "login.example" }))
	cl := h.dial()
	if g := cl.line(); g != "220 login.example Submission ready." {
		t.Fatalf("greeting %q", g)
	}
	cl.send("EHLO client.example\r\n")
	if r := cl.reply(); r[0] != "250-login.example" {
		t.Errorf("EHLO before login %q", r)
	}
	cl.send("AUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n")
	cl.reply()
	cl.send("EHLO client.example\r\n")
	if r := cl.reply(); r[0] != "250-proxy.example" {
		t.Errorf("EHLO after login %q", r)
	}
	if e := relayLines(h, "EHLO "); len(e) == 0 || e[0] != "EHLO proxy.example" {
		t.Errorf("relay EHLO %q", e)
	}
}

// A relay reply of a code alone is a whole reply.
func TestSubmissionBareCodeReply(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO)
	h.relay.set(func(f *fakeRelay) { f.reply = map[string]string{"NOOP": "250"} })
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	for i := 0; i < 2; i++ {
		cl.send("NOOP\r\n")
		if r := cl.reply(); r[0] != "250 2.0.0 OK" {
			t.Fatalf("NOOP %d: %q", i, r)
		}
	}
}

// Toward a relay without CHUNKING the chunks go into one DATA. A command between
// chunks, or a refused chunk, drops that relay connection instead of landing in the
// message; the command gets its reply at once and the chunks failed.
func TestSubmissionBDATInterrupted(t *testing.T) {
	ehlo := withoutCap(relayEHLO, "CHUNKING")
	short := withSubm(func(sc *SubmissionConfig) { sc.Relay.CommandTimeout, sc.MaxMailSize = 3*time.Second, 20 })
	h := newSubmHarness(t, "own", submLn, ehlo, short)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	sendMessage(t, cl, 1)
	cl.send("BDAT 5\r\nhello")
	if r := cl.reply(); r[0] != "250 2.0.0 Added 5 octets" {
		t.Fatalf("BDAT 5: %q", r)
	}
	cl.send("NOOP\r\n")
	if l, err := cl.tryLine(time.Second); err != nil || l != "250 2.0.0 OK" {
		t.Fatalf("NOOP between chunks: %q %v", l, err)
	}
	cl.send("BDAT 3 LAST\r\nabc")
	if r := cl.reply(); r[0] != "503 5.5.0 Previous data chunk failed, issue RSET first" {
		t.Errorf("BDAT after the NOOP: %q", r)
	}
	cl.send("RSET\r\n")
	cl.reply()
	sendMessage(t, cl, 1)
	cl.send("BDAT 5\r\nhello")
	cl.reply()
	cl.send("BDAT 30\r\n" + strings.Repeat("y", 30))
	if r := cl.reply(); r[0] != "552 5.2.3 Message size exceeds administrative limit" {
		t.Fatalf("BDAT over the limit: %q", r)
	}
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		h.relay.mu.Lock()
		closed := h.relay.closed
		h.relay.mu.Unlock()
		if closed == 2 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the relay connection inside DATA is still open after the refused chunk; %d closed", closed)
		}
	}
	cl.send("QUIT\r\n")
	if l, err := cl.tryLine(time.Second); err != nil || l != "221 2.0.0 Bye" {
		t.Errorf("QUIT: %q %v", l, err)
	}
	if m := h.relay.msgs(); len(m) != 0 {
		t.Errorf("relay kept %q", m)
	}
}

// A BDAT whose size parses has its chunk read and dropped even when another
// parameter is bad, so the chunk is no command. LAST compares in ASCII case only.
func TestSubmissionBDATBadParamsSkipChunk(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	for _, c := range [][2]string{{"BDAT 10 FOO", "501 5.5.4 Invalid end marker parameter"}, {"BDAT 10 LAST x", "501 5.5.4 Invalid parameters"},
		{"BDAT 10 LA\u017fT", "501 5.5.4 Invalid end marker parameter"}} {
		cl.send(c[0] + "\r\nQUIT\r\nABCD")
		if r := cl.reply(); r[0] != c[1] {
			t.Errorf("%s: %q", c[0], r)
		}
		cl.send("NOOP\r\n")
		if r := cl.reply(); r[0] != "250 2.0.0 OK" {
			t.Errorf("after %s: %q", c[0], r)
		}
	}
}

// DATA after BDAT chunks, after a refused chunk, and after MAIL with BODY=BINARYMIME
// get smtp-server's 503s.
func TestSubmissionDataAfterChunks(t *testing.T) {
	ehlo := append(slices.Clone(relayEHLO), "BINARYMIME")
	h := newSubmHarness(t, "own", submLn, ehlo, withSubm(func(sc *SubmissionConfig) { sc.MaxMailSize = 10 }))
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	sendMessage(t, cl, 1)
	cl.send("BDAT 3\r\nabc")
	cl.reply()
	cl.send("DATA\r\n")
	if r := cl.reply(); r[0] != "503 5.5.0 Bad sequence of commands" {
		t.Errorf("DATA after a chunk: %q", r)
	}
	cl.send("RSET\r\n")
	cl.reply()
	sendMessage(t, cl, 1)
	cl.send("BDAT 11\r\n" + strings.Repeat("z", 11))
	if r := cl.reply(); r[0] != "552 5.2.3 Message size exceeds administrative limit" {
		t.Fatalf("BDAT 11: %q", r)
	}
	cl.send("DATA\r\n")
	if r := cl.reply(); r[0] != "503 5.5.0 Previous data chunk failed, issue RSET first" {
		t.Errorf("DATA after a refused chunk: %q", r)
	}
	cl.send("RSET\r\nMAIL FROM:<alice@example.com> BODY=BINARYMIME\r\nRCPT TO:<bob@example.com>\r\nDATA\r\n")
	cl.reply()
	cl.reply()
	cl.reply()
	if r := cl.reply(); r[0] != "503 5.5.0 DATA cannot be used with BINARYMIME" {
		t.Errorf("DATA after BODY=BINARYMIME: %q", r)
	}
	if got := relayLines(h, "DATA"); len(got) != 0 {
		t.Errorf("relay DATAs %q", got)
	}
}

// A refused chunk is read in steps, each with its own idle deadline, so a slow client
// that keeps sending is not cut off.
func TestSubmissionSkipChunkSlowClient(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO, withSubm(func(sc *SubmissionConfig) { sc.MaxMailSize, sc.idle = 10, 400*time.Millisecond }))
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	sendMessage(t, cl, 1)
	cl.send("BDAT 50\r\n")
	for i := 0; i < 5; i++ {
		time.Sleep(200 * time.Millisecond)
		cl.send(strings.Repeat("s", 10))
	}
	if r := cl.reply(); r[0] != "552 5.2.3 Message size exceeds administrative limit" {
		t.Fatalf("slow refused chunk: %q", r)
	}
	cl.send("NOOP\r\n")
	if r := cl.reply(); r[0] != "250 2.0.0 OK" {
		t.Errorf("NOOP: %q", r)
	}
}

// The message counter counts a chunk the relay refuses, and a relay lost while BDAT
// goes to it.
func TestSubmissionMessageCounts(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO, withSubm(func(sc *SubmissionConfig) { sc.MaxMailSize = 0 }))
	h.relay.set(func(f *fakeRelay) { f.reply = map[string]string{"BDAT": "554 5.6.0 no"} })
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	sendMessage(t, cl, 1)
	cl.send("BDAT 3\r\nabc")
	if r := cl.reply(); r[0] != "554 5.6.0 no" {
		t.Fatalf("BDAT: %q", r)
	}
	if v := counterValue(t, h.m, "dovproxy_submission_messages_total", map[string]string{"result": "rejected"}); v != 1 {
		t.Errorf("rejected: %v", v)
	}
	h.relay.set(func(f *fakeRelay) { f.reply, f.hangup = nil, "BDAT" })
	cl.send("RSET\r\n")
	cl.reply()
	sendMessage(t, cl, 1)
	// A chunk larger than the socket buffers, so writing it to the relay that hung up
	// fails before dovproxy waits for a reply.
	big := 64 << 20
	cl.send(fmt.Sprintf("BDAT %d LAST\r\n", big))
	go func() { _, _ = io.Copy(cl.c, io.LimitReader(zeros{}, int64(big))) }()
	if _, err := cl.tryLine(10 * time.Second); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if v := counterValue(t, h.m, "dovproxy_submission_messages_total", map[string]string{"result": "relay_failed"}); v != 1 {
		t.Errorf("relay_failed: %v", v)
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) {
	clear(b)
	return len(b), nil
}

// A relay reply without an enhanced code gets the one the relay backend adds: 2.1.0
// for MAIL, and the class's x.0.0 for RCPT, where relay_cmd_rcpt_callback's 2.1.5
// never applies.
func TestSubmissionRelayReplyCodes(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO)
	h.relay.set(func(f *fakeRelay) { f.reply = map[string]string{"MAIL": "250 Sender ok", "RCPT": "250 Recipient ok"} })
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	for _, c := range [][2]string{{"MAIL FROM:<alice@example.com>", "250 2.1.0 Sender ok"}, {"RCPT TO:<bob@example.com>", "250 2.0.0 Recipient ok"}} {
		cmd, want := c[0], c[1]
		cl.send(cmd + "\r\n")
		if r := cl.reply(); r[0] != want {
			t.Errorf("%s: %q, want %q", cmd, r, want)
		}
	}
}

// QUIT waits two seconds for the relay's reply, as the submission service does, then
// answers the client.
func TestSubmissionQuitWait(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO, withSubm(func(sc *SubmissionConfig) { sc.Relay.CommandTimeout = 20 * time.Second }))
	h.relay.set(func(f *fakeRelay) { f.mute = "QUIT" })
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	cl.send("NOOP\r\n")
	cl.reply()
	start := time.Now()
	cl.send("QUIT\r\n")
	if l, err := cl.tryLine(10 * time.Second); err != nil || l != "221 2.0.0 Bye" {
		t.Fatalf("QUIT: %q %v", l, err)
	}
	if d := time.Since(start); d < 1500*time.Millisecond || d > 4*time.Second {
		t.Errorf("QUIT took %v", d)
	}
}

// relayCert makes a self-signed certificate for the fake relay with ips in it.
func relayCert(t *testing.T, ips []net.IP) (tls.Certificate, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "relay.example"}, DNSNames: []string{"relay.example"},
		IPAddresses: ips, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// The relay's certificate is checked in dovecot mode when ssl_client_require_valid_cert
// and submission_relay_ssl_verify are both on, against the CA and relay.host, and in
// own mode always.
func TestSubmissionRelayCertificate(t *testing.T) {
	good, goodPEM := relayCert(t, []net.IP{net.IPv4(127, 0, 0, 1)})
	other, otherPEM := relayCert(t, nil)
	for _, c := range []struct {
		name    string
		mode    string
		cert    tls.Certificate
		ca      string
		require string
		verify  bool
		ok      bool
	}{
		{"trusted", "dovecot", good, goodPEM, "yes", true, true},
		{"name missing", "dovecot", other, otherPEM, "yes", true, false},
		{"untrusted", "dovecot", good, "", "yes", true, false},
		{"untrusted, submission_relay_ssl_verify off", "dovecot", good, "", "yes", false, true},
		{"untrusted, ssl_client_require_valid_cert off", "dovecot", good, "", "no", true, true},
		{"own mode, untrusted", "own", good, "", "no", false, false},
	} {
		h := newSubmHarness(t, c.mode, submLn, relayEHLO, func(_ *Deps, cfg *Config) {
			cfg.Submission.Relay.TLS, cfg.Submission.Relay.Verify = "implicit", c.verify
			cfg.Snap.RelayTLS = map[string]string{"ssl_client_require_valid_cert": c.require}
			if c.ca != "" {
				cfg.Snap.RelayTLS["ssl_client_ca_file"] = "inline:" + c.ca
			}
		})
		h.relay.set(func(f *fakeRelay) { f.tls = &tls.Config{Certificates: []tls.Certificate{c.cert}} })
		cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
		cl.send("MAIL FROM:<alice@example.com>\r\n")
		r := cl.reply()
		if got := r[0] == "250 2.1.0 Ok"; got != c.ok {
			t.Errorf("%s: %q", c.name, r)
		}
		if !c.ok && r[0] != "421 4.4.0 proxy.example Failed to connect to relay server (connect)" {
			t.Errorf("%s: refused with %q", c.name, r)
		}
	}
}

// smtp-client reads enhanced codes only from a relay that lists ENHANCEDSTATUSCODES;
// without it a code stays in the text and the reply gets the default one.
func TestSubmissionRelayWithoutEnhancedCodes(t *testing.T) {
	for _, c := range []struct {
		ehlo []string
		want string
	}{
		{relayEHLO, "250 2.1.0 Ok"},
		{withoutCap(relayEHLO, "ENHANCEDSTATUSCODES"), "250 2.1.0 2.1.0 Ok"},
	} {
		h := newSubmHarness(t, "own", submLn, c.ehlo)
		cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
		cl.send("MAIL FROM:<alice@example.com>\r\n")
		if r := cl.reply(); r[0] != c.want {
			t.Errorf("MAIL: %q, want %q", r, c.want)
		}
	}
}

// replyEnhanced cuts each line's code as smtp_reply_parser_parse_enhanced_code does
// and keeps the first line's for the reply.
func TestRelayReplyEnhanced(t *testing.T) {
	for _, c := range []struct {
		code      int
		in        []string
		enh, want string
	}{
		{250, []string{"2.1.0 Ok"}, "2.1.0", "Ok"},
		{451, []string{"4.3.0 a", "4.3.0 b"}, "4.3.0", "a|b"},
		{451, []string{"4.3.0 a", "4.7.0 b"}, "4.3.0", "a|b"},
		{250, []string{"5.1.0 a"}, "", "a"},
		{451, []string{"4.3.0 a", "no code here", "4.3.0 c"}, "", "a|no code here|4.3.0 c"},
		{250, []string{"Ok"}, "", "Ok"},
		{250, []string{"2.1.0xyz"}, "", "xyz"},
		{250, []string{"2.1.0000 x"}, "", "0 x"},
		{550, []string{"5.1.1"}, "", "5.1.1"},
	} {
		rr := relayReply{code: c.code, lines: append([]string(nil), c.in...)}
		enh := replyEnhanced(&rr)
		if got := strings.Join(rr.lines, "|"); enh != c.enh || got != c.want {
			t.Errorf("%d %q: %q %q, want %q %q", c.code, c.in, enh, got, c.enh, c.want)
		}
	}
}

// The relay's refusal of the RSET that an EHLO after login sends reaches the client
// without enhanced codes, as relay_cmd_helo_callback forwards it.
func TestSubmissionPostLoginEHLORefused(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	h.relay.set(func(f *fakeRelay) { f.reply = map[string]string{"RSET": "502-5.5.1 Error\r\n502 5.5.1 Second"} })
	cl.send("EHLO client.example\r\n")
	if r := cl.reply(); strings.Join(r, "|") != "502-Error|502 Second" {
		t.Errorf("EHLO: %q", r)
	}
}

// smtp-client sets no limit on the lines of a relay reply.
func TestSubmissionRelayLongReply(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	lines := make([]string, 200)
	for i := range lines {
		lines[i] = "250-2.1.5 line " + strconv.Itoa(i)
	}
	lines[len(lines)-1] = "250 2.1.5 last"
	cl.send("MAIL FROM:<alice@example.com>\r\n")
	cl.reply()
	h.relay.set(func(f *fakeRelay) { f.reply = map[string]string{"RCPT": strings.Join(lines, "\r\n")} })
	cl.send("RCPT TO:<bob@example.com>\r\n")
	if r := cl.reply(); len(r) != 200 || r[199] != "250 2.1.5 last" {
		t.Errorf("RCPT: %d lines, last %q", len(r), r[len(r)-1])
	}
}

// A relay that refuses EHLO as unknown gets HELO, as smtp-client tries it, and the
// session goes on without the relay's capabilities.
func TestSubmissionRelayHELOFallback(t *testing.T) {
	for _, refusal := range []string{"500 5.5.1 Unknown", "502 5.5.1 Not implemented"} {
		h := newSubmHarness(t, "own", submLn, relayEHLO)
		h.relay.set(func(f *fakeRelay) { f.reply = map[string]string{"EHLO": refusal, "HELO": "250 relay.example"} })
		cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
		cl.send("MAIL FROM:<alice@example.com>\r\n")
		if r := cl.reply(); r[0] != "250 2.1.0 2.1.0 Ok" {
			t.Errorf("%s: MAIL %q", refusal, r)
		}
		if got := relayLines(h, "HELO "); len(got) != 1 || got[0] != "HELO proxy.example" {
			t.Errorf("%s: relay got HELO %q", refusal, got)
		}
		cl.send("EHLO client.example\r\n")
		if r := strings.Join(cl.reply(), "|"); strings.Contains(r, "8BITMIME") || strings.Contains(r, "DSN") {
			t.Errorf("%s: EHLO after login lists the relay's capabilities: %q", refusal, r)
		}
	}
	h := newSubmHarness(t, "own", submLn, relayEHLO)
	h.relay.set(func(f *fakeRelay) { f.reply = map[string]string{"EHLO": "550 5.7.1 No"} })
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	if r := cl.reply(); r[0] != "421 4.4.0 proxy.example Failed to establish relay connection" {
		t.Errorf("EHLO refused with 550: %q", r)
	}
}

// Every step before the relay connection is ready has the connect timeout, and one
// that runs out fails the connect, as smtp-client's to_connect does.
func TestSubmissionRelayLoginSteps(t *testing.T) {
	for _, c := range []struct {
		name               string
		f                  func(*fakeRelay)
		auth, xclient, tls bool
	}{
		{"greeting", nil, false, false, false},
		{"EHLO", func(f *fakeRelay) { f.mute = "EHLO" }, false, false, false},
		{"AUTH", func(f *fakeRelay) { f.mute = "AUTH" }, true, false, false},
		{"STARTTLS", func(f *fakeRelay) { f.mute = "STARTTLS" }, false, false, true},
		{"XCLIENT before AUTH", func(f *fakeRelay) { f.mute = "XCLIENT" }, true, true, false},
	} {
		silent := ""
		if c.f == nil {
			ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			go func() {
				var conns []net.Conn
				defer func() {
					for _, c := range conns {
						_ = c.Close()
					}
				}()
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					conns = append(conns, conn)
				}
			}()
			silent = ln.Addr().String()
		}
		ehlo := relayEHLO
		if c.tls {
			ehlo = append(slices.Clone(relayEHLO), "STARTTLS")
		}
		h := newSubmHarness(t, "own", submLn, ehlo, withSubm(func(sc *SubmissionConfig) {
			sc.Relay.ConnectTimeout, sc.Relay.CommandTimeout = 300*time.Millisecond, time.Minute
			if c.auth {
				sc.Relay.Trusted, sc.Relay.User, sc.Relay.Password = c.xclient, "relayuser", "secret"
			}
			if c.tls {
				sc.Relay.TLS, sc.Relay.Verify = "starttls", false
			}
			if silent != "" {
				host, port, _ := net.SplitHostPort(silent)
				sc.Relay.Host = host
				sc.Relay.Port, _ = strconv.Atoi(port)
			}
		}))
		if c.f != nil {
			h.relay.set(c.f)
		}
		cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
		start := time.Now()
		l, err := cl.tryLine(5 * time.Second)
		if l != "421 4.4.0 proxy.example Failed to connect to relay server (connect)" || err != nil {
			t.Errorf("%s: %q %v", c.name, l, err)
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s: the 421 took %v", c.name, d)
		}
	}
}

// A client that reads nothing while its replies pile up loses the session after the
// idle limit, as smtp-server's idle timer ends it once its output buffer took them.
func TestSubmissionStalledReader(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO, withSubm(func(sc *SubmissionConfig) { sc.idle = 300 * time.Millisecond }))
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	<-h.sessions
	long := make([]string, 200)
	for i := range long {
		long[i] = "252-2.1.5 " + strings.Repeat("x", 500)
	}
	long[len(long)-1] = "252 2.1.5 last"
	h.relay.set(func(f *fakeRelay) { f.reply = map[string]string{"VRFY": strings.Join(long, "\r\n")} })
	cl.send(strings.Repeat("VRFY bob\r\n", 200))
	select {
	case <-h.ended:
	case <-time.After(30 * time.Second):
		t.Fatal("the session still runs 30s after its client stopped reading")
	}
}

// An idle limit inside DATA, a BDAT chunk or a refused chunk ends the session with
// smtp_server_connection_idle_timeout's 421, and with the drain's 421 once a drain
// began.
func TestSubmissionIdleInsideMessage(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup []string
		drain bool
		want  string
	}{
		{"DATA", []string{"DATA\r\n", "Subject: x\r\n"}, false, "421 4.4.2 proxy.example Disconnected for inactivity"},
		{"BDAT", []string{"BDAT 100 LAST\r\n", "part"}, false, "421 4.4.2 proxy.example Disconnected for inactivity"},
		{"refused BDAT", []string{"BDAT 100 FOO\r\n", "part"}, false, "421 4.4.2 proxy.example Disconnected for inactivity"},
		{"DATA in a drain", []string{"DATA\r\n", "Subject: x\r\n"}, true, "421 4.3.2 proxy.example Server shutting down"},
	} {
		h := newSubmHarness(t, "own", submLn, relayEHLO, withSubm(func(sc *SubmissionConfig) { sc.idle = 300 * time.Millisecond }))
		cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
		s := <-h.sessions
		sendMessage(t, cl, 1)
		cl.send(c.setup[0])
		if strings.HasPrefix(c.setup[0], "DATA") {
			cl.reply()
		}
		cl.send(c.setup[1])
		if c.drain {
			time.Sleep(100 * time.Millisecond)
			s.Bye()
		}
		l, err := cl.tryLine(5 * time.Second)
		if l != c.want {
			t.Errorf("%s: %q %v, want %q", c.name, l, err, c.want)
		}
	}
}

// MAIL and RCPT get the replies Dovecot 2.4.5's submission service gave to each of
// these lines, relaying to an SMTP server that lists ENHANCEDSTATUSCODES, 8BITMIME,
// DSN, SIZE and CHUNKING.
func TestSubmissionMailRcptSyntax(t *testing.T) {
	h := newSubmHarness(t, "own", submLn, relayEHLO, withSubm(func(sc *SubmissionConfig) { sc.MaxRecipients = 0 }))
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	for _, c := range []struct{ line, want string }{
		{`MAIL FROM:alice@example.com`, `501 5.5.4 Invalid FROM: Missing '<' at beginning of path`},
		{`MAIL FROM:`, `501 5.5.4 Invalid FROM: Path is empty string`},
		{`MAIL FROM:<a b@example.com>`, `501 5.5.4 Invalid FROM: Invalid character in localpart`},
		{`MAIL FROM:<>`, `250 2.1.0 Ok`},
		{`MAIL FROM:<@a.example:b@c.example>`, `250 2.1.0 Ok`},
		{`MAIL FROM:<@a.example,@d.example:b@c.example>`, `250 2.1.0 Ok`},
		{`MAIL FROM:<@a.example>`, `501 5.5.4 Invalid FROM: Missing ':' at end of source route`},
		{`MAIL FROM:<@a.example:>`, `501 5.5.4 Invalid FROM: Path only consists of source route`},
		{`MAIL FROM:<@a.example,b@c.example>`, `501 5.5.4 Invalid FROM: Missing '@' after ',' in source route`},
		{`MAIL FROM:<@:b@c.example>`, `501 5.5.4 Invalid FROM: Missing domain after '@' in source route`},
		{`MAIL FROM:<b@c.example`, `501 5.5.4 Invalid FROM: Missing '>' at end of path`},
		{`MAIL FROM:<b@c.example>x`, `501 5.5.4 Invalid FROM: Invalid character in path`},
		{`MAIL FROM:<b@>`, `501 5.5.4 Invalid FROM: Missing domain after '@'`},
		{`MAIL FROM:<b@!>`, `501 5.5.4 Invalid FROM: Invalid domain`},
		{`MAIL FROM:<b>`, `501 5.5.4 Invalid FROM: Missing domain`},
		{`MAIL FROM:<b@c..example>`, `501 5.5.4 Invalid FROM: Empty sub-domain`},
		{`MAIL FROM:<b@c!example>`, `501 5.5.4 Invalid FROM: Missing '>' at end of path`},
		{`MAIL FROM:<b@[192.0.2.1]>`, `250 2.1.0 Ok`},
		{`MAIL FROM:<b@[192.0.2]>`, `501 5.5.4 Invalid FROM: Invalid IPv4 address literal`},
		{`MAIL FROM:<b@[IPv6:2001:db8::1]>`, `250 2.1.0 Ok`},
		{`MAIL FROM:<b@[IPv6:nope]>`, `501 5.5.4 Invalid FROM: Invalid IPv6 address literal`},
		{`MAIL FROM:<b@[tag:x]>`, `250 2.1.0 Ok`},
		{`MAIL FROM:<b@[tag:]>`, `501 5.5.4 Invalid FROM: Empty address literal`},
		{`MAIL FROM:<b@[192.0.2.1>`, `501 5.5.4 Invalid FROM: Invalid character in address literal`},
		{`MAIL FROM:<"a b"@example.com>`, `250 2.1.0 Ok`},
		{`MAIL FROM:<"a\"b"@example.com>`, `250 2.1.0 Ok`},
		{`MAIL FROM:<"ab@example.com>`, `501 5.5.4 Invalid FROM: Premature end of quoted string`},
		{`MAIL FROM:<.a..b.@example.com>`, `250 2.1.0 Ok`},
		{`MAIL FROM:<b@example.com>  SIZE=10`, `501 5.5.4 Invalid MAIL parameter: Parameter is empty`},
		{`MAIL FROM:<b@example.com> AUTH=`, `501 5.5.4 Invalid AUTH= address value: Mailbox is empty string`},
		{`MAIL FROM:<b@example.com> AUTH=@@`, `501 5.5.4 Invalid AUTH= address value: Invalid character in localpart`},
		{`MAIL FROM:<b@example.com> AUTH=<>`, `250 2.1.0 Ok`},
		{`MAIL FROM:<b@example.com> AUTH=bob`, `250 2.1.0 Ok`},
		{`MAIL FROM:<b@example.com> AUTH=bob@example.com`, `250 2.1.0 Ok`},
		{`MAIL FROM:<b@example.com> AUTH=bob@`, `501 5.5.4 Invalid AUTH= address value: Missing domain after '@'`},
		{`MAIL FROM:<b@example.com> AUTH=bob@example.com+20x`, `501 5.5.4 Invalid AUTH= address value: Invalid character in mailbox`},
		{`MAIL FROM:<b@example.com> RET=FOO`, `555 5.5.4 Unsupported RET= parameter keyword`},
		{`MAIL FROM:<b@example.com> RET=hdrs`, `250 2.1.0 Ok`},
		{`MAIL FROM:<b@example.com> RET=`, `555 5.5.4 Unsupported RET= parameter keyword`},
		{`MAIL FROM:<b@example.com> RET=FULL RET=HDRS`, `501 5.5.4 Duplicate RET= parameter`},
		{`MAIL FROM:<b@example.com> ENVID=abc`, `250 2.1.0 Ok`},
		{`MAIL FROM:<b@example.com> ENVID=a+01b`, `501 5.5.4 Invalid ENVID= parameter value: Contains non-printable characters`},
		{`MAIL FROM:<b@example.com> ENVID=a+20b`, `250 2.1.0 Ok`},
		{`MAIL FROM:<b@example.com> ENVID=a+0`, `501 5.5.4 Invalid ENVID= parameter value: Invalid hexchar after '+' in xtext`},
		{`MAIL FROM:<b@example.com> ENVID=`, `250 2.1.0 Ok`},
		{`MAIL FROM:<b@example.com> ENVID=a ENVID=b`, `501 5.5.4 Duplicate ENVID= parameter`},
		{`RCPT TO:bob@example.com`, `501 5.5.4 Invalid TO: Missing '<' at beginning of path`},
		{`RCPT TO:<bob>`, `501 5.5.4 Invalid TO: Missing domain`},
		{`RCPT TO:<postmaster>`, `250 2.1.0 Ok`},
		{`RCPT TO:<PostMaster>`, `250 2.1.0 Ok`},
		{`RCPT TO:<>`, `501 5.5.4 Invalid TO: Null path not allowed`},
		{`RCPT TO:`, `501 5.5.4 Invalid TO: Path is empty string`},
		{`RCPT TO:<bob@example.com> NOTIFY=NEVER`, `250 2.1.0 Ok`},
		{`RCPT TO:<bob@example.com> NOTIFY=NEVER,SUCCESS`, `501 5.5.4 Invalid NOTIFY= parameter value`},
		{`RCPT TO:<bob@example.com> NOTIFY=SUCCESS,NEVER`, `501 5.5.4 Invalid NOTIFY= parameter value`},
		{`RCPT TO:<bob@example.com> NOTIFY=FOO`, `555 5.5.4 Invalid NOTIFY= parameter value`},
		{`RCPT TO:<bob@example.com> NOTIFY=SUCCESS,FOO`, `555 5.5.4 Invalid NOTIFY= parameter value`},
		{`RCPT TO:<bob@example.com> NOTIFY=NEVER,FOO`, `555 5.5.4 Invalid NOTIFY= parameter value`},
		{`RCPT TO:<bob@example.com> NOTIFY=`, `501 5.5.4 Invalid NOTIFY= parameter value`},
		{`RCPT TO:<bob@example.com> NOTIFY=,`, `501 5.5.4 Invalid NOTIFY= parameter value`},
		{`RCPT TO:<bob@example.com> NOTIFY=success,delay`, `250 2.1.0 Ok`},
		{`RCPT TO:<bob@example.com> ORCPT=rfc822;bob@example.com`, `250 2.1.0 Ok`},
		{`RCPT TO:<bob@example.com> ORCPT=x`, `501 5.5.4 Invalid addr-type for ORCPT= parameter`},
		{`RCPT TO:<bob@example.com> ORCPT=rfc822;`, `501 5.5.4 Invalid ORCPT= parameter: Empty address value`},
		{`RCPT TO:<bob@example.com> ORCPT=rfc822;a+01b@example.com`, `501 5.5.4 Invalid ORCPT= address value: Contains non-printable characters`},
		{`RCPT TO:<bob@example.com> ORCPT=rfc822;a+0`, `501 5.5.4 Invalid ORCPT= parameter: Invalid hexchar after '+' in xtext`},
		{`RCPT TO:<bob@example.com> ORCPT=rfc822;a=b`, `501 5.5.4 Invalid RCPT parameter: Unexpected character in parameter value`},
		{`RCPT TO:<bob@example.com> ORCPT=rfc822;bob`, `501 5.5.4 Invalid ORCPT= address value: Invalid RFC822 address`},
		{`RCPT TO:<bob@example.com> ORCPT=rfc822;Bob+20<bob@example.com>`, `250 2.1.0 Ok`},
		{`RCPT TO:<bob@example.com> ORCPT=rfc822;a@example.com,b@example.com`, `501 5.5.4 Invalid ORCPT= address value: Invalid RFC822 address`},
		{`RCPT TO:<bob@example.com> ORCPT=x-other;anything`, `250 2.1.0 Ok`},
		{`RCPT TO:<bob@example.com> ORCPT=rfc822;bob@example.com ORCPT=rfc822;bob@example.com`, `501 5.5.4 Duplicate ORCPT= parameter`},
	} {
		if strings.HasPrefix(c.line, "RCPT") {
			cl.send("MAIL FROM:<a@example.com>\r\n")
			cl.reply()
		}
		cl.send(c.line + "\r\n")
		if r := strings.Join(cl.reply(), "|"); r != c.want {
			t.Errorf("%s: %q, want %q", c.line, r, c.want)
		}
		cl.send("RSET\r\n")
		cl.reply()
	}
}

// smtp-client's reply parser: a code of 2 to 5, 0 to 5 and a digit, text of tab and
// printable ASCII, and in the first line of a 250 reply to EHLO a domain, then after a
// space any byte below 128 but CR and LF.
func TestRelayLine(t *testing.T) {
	for _, c := range []struct {
		line   string
		ehlo   bool
		ok     bool
		code   int
		text   string
		more   bool
		reason string
	}{
		{"250 2.1.0 Ok", false, true, 250, "2.1.0 Ok", false, ""},
		{"250-first", false, true, 250, "first", true, ""},
		{"250", false, true, 250, "", false, "a code without text"},
		{"250 Ok\tthere", false, true, 250, "Ok\tthere", false, "a tab"},
		{"260 Ok", false, false, 0, "", false, "a second digit above 5"},
		{"299 Ok", false, false, 0, "", false, ""},
		{"0250 Ok", false, false, 0, "", false, "a code of four digits"},
		{"0250", false, false, 0, "", false, "a code of four digits alone"},
		{"250 Ok\x80", false, false, 0, "", false, "an 8-bit byte"},
		{"250 Ok\x7f", false, false, 0, "", false, "DEL"},
		{"250 Ok\x01", false, false, 0, "", false, "a control"},
		{"250 Ok\rthere", false, false, 0, "", false, "a CR"},
		{"250-relay.example hi\x01there\x7f", true, true, 250, "relay.example hi\x01there\x7f", true, "controls in the greeting"},
		{"250-relay\t.example hi", true, true, 250, "relay\t.example hi", true, "a tab in the domain"},
		{"250 relay.example", true, true, 250, "relay.example", false, ""},
		{"250-relay.example hi\x80", true, false, 0, "", false, "an 8-bit byte in the greeting"},
		{"250-relay\x01.example hi", true, false, 0, "", false, "a control in the domain"},
		{"250-relay.example hi\rthere", true, false, 0, "", false, "a CR in the greeting"},
		{"500 no\x01", true, false, 0, "", false, "a refusal of EHLO"},
		{"250-relay.example hi\x01there", false, false, 0, "", false, "a control after the first line"},
	} {
		code, more, text, ok := relayLine(c.line, c.ehlo)
		if ok != c.ok || ok && (code != c.code || text != c.text || more != c.more) {
			t.Errorf("%q ehlo %v (%s): %d %v %q %v", c.line, c.ehlo, c.reason, code, more, text, ok)
		}
	}
}

// A reply line the parser refuses is a bad reply, which the client gets as the relay
// backend's 421.
func TestSubmissionRelayBadReplyLine(t *testing.T) {
	for _, c := range []struct {
		mail, want string
	}{
		{"260 2.1.0 Ok", "421 4.4.0 proxy.example Lost connection to relay server (bad reply)"},
		{"250 2.1.0 Ok\x80", "421 4.4.0 proxy.example Lost connection to relay server (bad reply)"},
		{"250 2.1.0 Ok\tthere", "250 2.1.0 Ok\tthere"},
	} {
		h := newSubmHarness(t, "own", submLn, relayEHLO)
		h.relay.set(func(f *fakeRelay) { f.reply = map[string]string{"MAIL": c.mail} })
		cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
		cl.send("MAIL FROM:<alice@example.com>\r\n")
		if r := cl.line(); r != c.want {
			t.Errorf("%q: %q, want %q", c.mail, r, c.want)
		}
	}
	ehlo := append([]string{"relay.example hi\x80"}, relayEHLO[1:]...)
	h := newSubmHarness(t, "own", submLn, ehlo)
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	if r := cl.line(); r != "421 4.4.0 proxy.example Lost connection to relay server (bad reply)" {
		t.Errorf("an 8-bit byte in the EHLO greeting: %q", r)
	}
}

// smtp_reply_parse_ehlo reads no enhanced codes, also from a relay that lists
// ENHANCEDSTATUSCODES.
func TestRelayEHLOKeepsCodes(t *testing.T) {
	for _, c := range []struct {
		ehlo bool
		want string
	}{{true, "2.0.0 SIZE 1000"}, {false, "SIZE 1000"}} {
		a, b := net.Pipe()
		done := make(chan error, 1)
		go func() {
			_, err := io.WriteString(b, "250-2.0.0 relay.example\r\n250 2.0.0 SIZE 1000\r\n")
			done <- errors.Join(err, b.Close())
		}()
		rl := &relay{conn: a, r: textproto.NewReader(bufio.NewReader(a)), caps: capEnhanced, cmdWait: time.Second}
		rr, err := rl.readBy(time.Now().Add(time.Second), c.ehlo)
		testClose(t, a)
		if werr := <-done; werr != nil {
			t.Error(werr)
		}
		if err != nil || rr.lines[1] != c.want {
			t.Errorf("ehlo %v: %q %v, want line %q", c.ehlo, rr.lines, err, c.want)
		}
	}
}

// smtp-client skips a relay EHLO line that smtp_ehlo_line_parse refuses, reads SIZE
// from the first parameter only, and leaves SIZE out when that is no number. Each row
// is what Dovecot 2.4.5's submission service did with submission_relay_trusted = yes
// and a client MAIL with SIZE=10.
func TestRelayEHLOLineParse(t *testing.T) {
	const x, max = "XCLIENT ADDR PORT", "SIZE 41943040"
	for _, c := range []struct {
		lines         []string
		xclient       bool
		size, mailArg string
	}{
		{[]string{"XCLIENT ADDR\tPORT"}, false, max, ""},
		{[]string{"XCLIENT ADDR PORT\tX"}, false, max, ""},
		{[]string{"XCLIENT ADDR  PORT"}, false, max, ""},
		{[]string{"XCLIENT ADDR PORT "}, false, max, ""},
		{[]string{"XCLIENT  ADDR PORT"}, true, max, ""},
		{[]string{"SIZE 100000 5"}, false, "SIZE 98976", " SIZE=1034"},
		{[]string{"SIZE 100000 "}, false, max, ""},
		{[]string{"SIZE  100000"}, false, max, ""},
		{[]string{x, "SIZE 100000"}, true, "SIZE 98976", " SIZE=1034"},
		{[]string{x, "SIZE"}, true, max, " SIZE=1034"},
		{[]string{x, "SIZE "}, true, max, ""},
		{[]string{x, "SIZE +5"}, true, max, ""},
		{[]string{x, "SIZE 18446744073709551615"}, true, max, " SIZE=1034"},
		{[]string{x, "SIZE 18446744073709551616"}, true, max, ""},
		{[]string{x, "SIZE 100000", "SIZE"}, true, "SIZE 98976", " SIZE=1034"},
		{[]string{x, "SIZE 100000", "SIZE x"}, true, "SIZE 98976", " SIZE=1034"},
	} {
		ehlo := append(append([]string{"relay.example"}, c.lines...), "8BITMIME")
		h := newSubmHarness(t, "dovecot", submLn, ehlo, withSubm(func(sc *SubmissionConfig) {
			sc.Relay.Trusted, sc.Relay.User, sc.Relay.MasterUser, sc.Relay.Password = true, "", "", ""
			sc.MaxMailSize = 40 << 20
		}))
		cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
		cl.send("EHLO client.example\r\n")
		var size []string
		for _, l := range cl.reply() {
			if strings.HasPrefix(l[4:], "SIZE") {
				size = append(size, l[4:])
			}
		}
		cl.send("MAIL FROM:<alice@example.com> SIZE=10\r\n")
		if r := cl.reply(); !strings.HasPrefix(r[0], "250 ") {
			t.Errorf("%q: MAIL %q", c.lines, r)
		}
		var xclient, mail []string
		for _, l := range h.relay.all() {
			switch {
			case strings.HasPrefix(l, "XCLIENT"):
				xclient = append(xclient, l)
			case strings.HasPrefix(l, "MAIL "):
				mail = append(mail, l)
			}
		}
		if c.xclient != (len(xclient) == 1 && strings.HasPrefix(xclient[0], "XCLIENT PORT=") && strings.HasSuffix(xclient[0], " ADDR=127.0.0.1")) || !c.xclient && xclient != nil {
			t.Errorf("%q: relay got XCLIENT %q, want one: %v", c.lines, xclient, c.xclient)
		}
		if !slices.Equal(size, []string{c.size}) || !slices.Equal(mail, []string{"MAIL FROM:<alice@example.com>" + c.mailArg}) {
			t.Errorf("%q: EHLO after login lists %q, relay got %q; want %q and MAIL with %q", c.lines, size, mail, c.size, c.mailArg)
		}
	}
}

// smtp-client sends a held initial response after a 334 of one line without text and
// fails the connection for any other 334, also for one after the response, while a 2xx
// before the response logs it in. Each row is what Dovecot 2.4.5's submission service
// did with a relay user set.
func TestRelayAuthReplies(t *testing.T) {
	const connect = "421 4.4.0 proxy.example Failed to connect to relay server (connect)"
	const refused = "421 4.4.0 proxy.example Failed to establish relay connection"
	long := strings.Repeat("p", 400)
	for _, c := range []struct {
		name, pass string
		auth       []string
		want       string
		lines      int
	}{
		{"334 after the response", "relay-pass", []string{"334 "}, connect, 2},
		{"334 with data after the response", "relay-pass", []string{"334 eA=="}, connect, 2},
		{"535", "relay-pass", []string{"535 5.7.8 Authentication failed"}, refused, 2},
		{"235 before the response", long, []string{"235 2.7.0 Authentication successful"}, "", 2},
		{"334 with data before the response", long, []string{"334 eA=="}, connect, 2},
		{"334 of two lines before the response", long, []string{"334-a\r\n334 b"}, connect, 2},
		{"334 after the held response", long, []string{"334 ", "334 "}, connect, 3},
		{"235 after the held response", long, []string{"334 ", "235 2.7.0 Authentication successful"}, "", 3},
	} {
		h := newSubmHarness(t, "dovecot", submLn, relayEHLO, withSubm(func(sc *SubmissionConfig) {
			sc.Relay.Trusted, sc.Relay.User, sc.Relay.MasterUser, sc.Relay.Password = false, "relayuser", "", c.pass
		}))
		h.relay.set(func(f *fakeRelay) { f.auth = c.auth })
		cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
		if c.want != "" {
			if l, err := cl.tryLine(5 * time.Second); l != c.want {
				t.Errorf("%s: client got %q %v, want %q", c.name, l, err, c.want)
			}
		} else {
			cl.send("MAIL FROM:<alice@example.com>\r\n")
			if r := cl.reply(); r[0] != "250 2.1.0 Ok" {
				t.Errorf("%s: MAIL %q", c.name, r)
			}
		}
		want := []string{"EHLO proxy.example", "AUTH PLAIN"}
		if c.lines == 3 {
			want = append(want, base64.StdEncoding.EncodeToString([]byte("\x00relayuser\x00"+c.pass)))
		} else if c.pass != long {
			want[1] += " " + base64.StdEncoding.EncodeToString([]byte("\x00relayuser\x00"+c.pass))
		}
		if c.want == "" {
			want = append(want, "EHLO proxy.example", "MAIL FROM:<alice@example.com> AUTH=alice@example.com")
		} else {
			want = append(want, "QUIT")
			waitUntil(t, func() bool { return h.relay.closedConns() == 1 })
		}
		got := h.relay.all()
		if !slices.Equal(got, want) {
			t.Errorf("%s: relay got %q, want %q", c.name, got, want)
		}
	}
}

func (f *fakeRelay) closedConns() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

// smtp-client sends EHLO again after AUTH and takes the relay's capabilities from that
// reply, as Dovecot 2.4.5's submission service did.
func TestRelayEHLOAfterAuth(t *testing.T) {
	h := newSubmHarness(t, "dovecot", submLn, []string{"relay.example", "AUTH PLAIN"}, withSubm(func(sc *SubmissionConfig) {
		sc.Relay.Trusted, sc.Relay.User, sc.Relay.MasterUser, sc.Relay.Password = false, "relayuser", "", "relay-pass"
		sc.MaxMailSize = 40 << 20
	}))
	h.relay.set(func(f *fakeRelay) { f.ehloAuthed = []string{"relay.example", "AUTH PLAIN", "SIZE 100000"} })
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	cl.send("EHLO client.example\r\n")
	if r := cl.reply(); !slices.Contains(r, "250 SIZE 98976") {
		t.Errorf("EHLO after login %q, want SIZE 98976", r)
	}
	cl.send("MAIL FROM:<alice@example.com> SIZE=10\r\n")
	cl.reply()
	got := h.relay.all()
	if len(got) < 4 || got[2] != "EHLO proxy.example" || got[len(got)-1] != "MAIL FROM:<alice@example.com> AUTH=alice@example.com SIZE=1034" {
		t.Errorf("relay got %q", got)
	}
}

// smtp-client sends a trusted relay XCLIENT after the EHLO that follows AUTH when only
// that EHLO lists XCLIENT, and EHLO again after it, before the RSET of the client's
// EHLO, as Dovecot 2.4.5's submission service did. A bare XCLIENT before AUTH counts
// as XCLIENT sent.
func TestRelayXclientAfterAuth(t *testing.T) {
	for _, c := range []struct {
		name    string
		before  []string
		xclient bool
	}{
		{"no XCLIENT before AUTH", []string{"relay.example", "AUTH PLAIN"}, true},
		{"a bare XCLIENT before AUTH", []string{"relay.example", "AUTH PLAIN", "XCLIENT"}, false},
	} {
		h := newSubmHarness(t, "dovecot", submLn, c.before, withSubm(func(sc *SubmissionConfig) {
			sc.Relay.Trusted, sc.Relay.User, sc.Relay.MasterUser, sc.Relay.Password = true, "relayuser", "", "relay-pass"
		}))
		h.relay.set(func(f *fakeRelay) { f.ehloAuthed = []string{"relay.example", "AUTH PLAIN", "XCLIENT ADDR PORT LOGIN"} })
		cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
		cl.send("EHLO client.example\r\n")
		cl.reply()
		cl.send("MAIL FROM:<alice@example.com>\r\n")
		if r := cl.reply(); !strings.HasPrefix(r[0], "250 ") {
			t.Errorf("%s: MAIL %q", c.name, r)
		}
		want := []string{"EHLO proxy.example", "AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00relayuser\x00relay-pass")), "EHLO proxy.example"}
		if c.xclient {
			want = append(want, fmt.Sprintf("XCLIENT LOGIN=alice@example.com PORT=%d ADDR=127.0.0.1", cl.c.LocalAddr().(*net.TCPAddr).Port), "EHLO proxy.example")
		}
		want = append(want, "RSET", "MAIL FROM:<alice@example.com> AUTH=alice@example.com")
		if got := h.relay.all(); !slices.Equal(got, want) {
			t.Errorf("%s: relay got %q, want %q", c.name, got, want)
		}
	}
}

// smtp-client writes QUIT, and waits for no reply, whenever it drops a relay
// connection it can write to: when the session ends without the client's QUIT, as
// Dovecot 2.4.5's submission service did when its client closed after MAIL. It sends
// no QUIT inside a message, where the relay would take it as message data, and none
// after the QUIT the client asked for.
func TestRelayQuitOnDrop(t *testing.T) {
	noChunking := withoutCap(relayEHLO, "CHUNKING")
	for _, c := range []struct {
		name    string
		ehlo    []string
		mute    string
		run     func(t *testing.T, cl *client)
		quits   int
		partial []string
	}{
		{"client gone after MAIL", relayEHLO, "", func(t *testing.T, cl *client) {
			cl.send("MAIL FROM:<alice@example.com>\r\n")
			cl.reply()
		}, 1, nil},
		{"client gone after a message", relayEHLO, "", func(t *testing.T, cl *client) {
			sendMessage(t, cl, 1)
			cl.send("DATA\r\n")
			cl.reply()
			cl.send("Subject: x\r\n\r\nbody\r\n.\r\n")
			if r := cl.reply(); r[0] != "250 2.0.0 Ok: queued as ABC" {
				t.Errorf("end of DATA: %q", r)
			}
		}, 1, nil},
		{"client QUIT", relayEHLO, "QUIT", func(t *testing.T, cl *client) {
			cl.send("QUIT\r\n")
			cl.reply()
		}, 1, nil},
		{"client gone after the 354", relayEHLO, "", func(t *testing.T, cl *client) {
			sendMessage(t, cl, 1)
			cl.send("DATA\r\n")
			cl.reply()
		}, 0, []string{""}},
		{"client gone inside DATA", relayEHLO, "", func(t *testing.T, cl *client) {
			sendMessage(t, cl, 1)
			cl.send("DATA\r\n")
			cl.reply()
			cl.send("Subject: x\r\n")
		}, 0, []string{"Subject: x"}},
		{"client gone before the first chunk byte of a DATA", noChunking, "", func(t *testing.T, cl *client) {
			sendMessage(t, cl, 1)
			cl.send("BDAT 5\r\n")
		}, 0, []string{""}},
		{"client gone inside a chunk", relayEHLO, "", func(t *testing.T, cl *client) {
			sendMessage(t, cl, 1)
			cl.send("BDAT 100\r\nhello")
		}, 0, []string{"hello"}},
	} {
		h := newSubmHarness(t, "own", submLn, c.ehlo)
		h.relay.set(func(f *fakeRelay) { f.mute = c.mute })
		cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
		c.run(t, cl)
		if err := cl.c.Close(); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, func() bool { return h.relay.closedConns() == 1 })
		lines := h.relay.all()
		quits := 0
		for _, l := range lines {
			if l == "QUIT" {
				quits++
			}
		}
		if quits != c.quits || c.quits > 0 && lines[len(lines)-1] != "QUIT" {
			t.Errorf("%s: relay got %q, want %d QUIT at the end", c.name, lines, c.quits)
		}
		h.relay.mu.Lock()
		partial := h.relay.partial
		h.relay.mu.Unlock()
		if !slices.Equal(partial, c.partial) {
			t.Errorf("%s: relay kept %q of an unfinished message, want %q", c.name, partial, c.partial)
		}
	}
}

// smtp-client writes QUIT on the plain stream when it can't build the TLS client, and
// nothing in the clear once the TLS stream took over and its handshake fails.
func TestRelayQuitWhenTLSFails(t *testing.T) {
	for _, c := range []struct {
		name, mode string
		set        map[string]string
		quit       bool
	}{
		{"STARTTLS, handshake never finishes", "starttls", map[string]string{}, false},
		{"STARTTLS, TLS client can't be built", "starttls", map[string]string{"ssl_cipher_list": "NOSUCHCIPHER"}, true},
		{"implicit TLS, handshake never finishes", "implicit", map[string]string{}, false},
		{"implicit TLS, TLS client can't be built", "implicit", map[string]string{"ssl_cipher_list": "NOSUCHCIPHER"}, true},
	} {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := ln.Close(); err != nil {
				t.Error(err)
			}
		})
		type relayGot struct {
			b   []byte
			err error
		}
		raw := make(chan relayGot, 1)
		go func() {
			got := relayGot{err: errors.New("dovproxy did not get as far as the TLS handshake")}
			defer func() { raw <- got }()
			conn, err := ln.Accept()
			if err != nil {
				got.err = err
				return
			}
			t.Cleanup(func() {
				if err := conn.Close(); err != nil {
					t.Error(err)
				}
			})
			if conn.SetDeadline(time.Now().Add(5*time.Second)) != nil {
				return
			}
			r := bufio.NewReader(conn)
			if c.mode == "implicit" {
				got.b, got.err = io.ReadAll(r)
				return
			}
			write := func(s string) bool {
				_, err := io.WriteString(conn, s)
				return err == nil
			}
			if !write("220 relay.example ESMTP\r\n") {
				return
			}
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				switch {
				case strings.HasPrefix(l, "EHLO "):
					if !write("250-relay.example\r\n250 STARTTLS\r\n") {
						return
					}
				case strings.HasPrefix(l, "STARTTLS"):
					if write("220 2.0.0 Ready to start TLS\r\n") {
						got.b, got.err = io.ReadAll(r)
					}
					return
				}
			}
		}()
		host, port, _ := net.SplitHostPort(ln.Addr().String())
		h := newSubmHarness(t, "dovecot", submLn, relayEHLO, func(_ *Deps, cfg *Config) {
			r := &cfg.Submission.Relay
			r.Host, r.TLS, r.Verify, r.ConnectTimeout = host, c.mode, false, 300*time.Millisecond
			r.Port, _ = strconv.Atoi(port)
			cfg.Snap.RelayTLS = c.set
		})
		cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
		if l, err := cl.tryLine(5 * time.Second); l != "421 4.4.0 proxy.example Failed to connect to relay server (connect)" {
			t.Errorf("%s: client got %q %v", c.name, l, err)
		}
		var got relayGot
		select {
		case got = <-raw:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: dovproxy never dialed the relay", c.name)
		}
		b := got.b
		switch {
		case got.err != nil:
			t.Errorf("%s: dovproxy did not close the relay connection: %v, after %q", c.name, got.err, b)
		case c.quit && string(b) != "QUIT\r\n":
			t.Errorf("%s: relay got %q in the clear, want QUIT", c.name, b)
		case !c.quit && (len(b) == 0 || b[0] != 0x16 || bytes.Contains(b, []byte("QUIT"))):
			t.Errorf("%s: relay got %q, want the TLS handshake only", c.name, b)
		}
	}
}
