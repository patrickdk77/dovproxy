package lmtp

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func xclientLine(t *testing.T, b *fakeBackend) string {
	t.Helper()
	for _, l := range b.got() {
		if strings.HasPrefix(l, "XCLIENT ") {
			return l
		}
	}
	t.Fatalf("no XCLIENT in %q", b.got())
	return ""
}

// A TLS server name becomes the local name the backends get as DESTNAME, after an
// implicit TLS handshake and after STARTTLS.
func TestDestNameFromSNI(t *testing.T) {
	t.Run("implicit", func(t *testing.T) {
		a := newFakeBackend(t, "dovecot-0")
		h, d := setupHarness(t, threeRoutes, threeUsers, a)
		h.fc.tlsOn, h.fc.sniName = true, "mx.example.com"
		h.start(d)
		h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
		if l := xclientLine(t, a); !strings.Contains(l, " CLIENT-TRANSPORT=TLS DESTNAME=mx.example.com TTL=") {
			t.Errorf("%q", l)
		}
	})
	t.Run("starttls", func(t *testing.T) {
		a := newFakeBackend(t, "dovecot-0")
		h, d := setupHarness(t, threeRoutes, threeUsers, a)
		h.fc.starttls = true
		h.fc.onStartTLS = func() { h.fc.tlsOn, h.fc.sniName = true, "mx.example.com" }
		h.start(d)
		h.reply()
		h.cmd("LHLO postfix.example")
		h.expect("STARTTLS", "220 2.0.0 Begin TLS negotiation now.\r\n")
		h.cmd("LHLO postfix.example")
		h.expect("MAIL FROM:<>", "250 2.1.0 OK\r\n")
		h.expect("RCPT TO:<alice@example.com>", "250 2.1.5 OK\r\n")
		if l := xclientLine(t, a); !strings.Contains(l, " CLIENT-TRANSPORT=TLS DESTNAME=mx.example.com TTL=") {
			t.Errorf("%q", l)
		}
	})
}

// An empty LOGIN from a trusted client's XCLIENT reaches the backends as LOGIN=.
func TestEmptyXCLIENTLogin(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	h := newHarness(t, threeRoutes, threeUsers, a)
	h.reply()
	h.expect("XCLIENT LOGIN=", "220 lmtp.example.com Dovecot ready.\r\n")
	h.expect("MAIL FROM:<>", "250 2.1.0 OK\r\n")
	h.expect("RCPT TO:<alice@example.com>", "250 2.1.5 OK\r\n")
	if l := xclientLine(t, a); !strings.Contains(l, "XCLIENT PROTO=LMTP LOGIN= SESSION=") {
		t.Errorf("%q", l)
	}
}

// A backend's RCPT reply without a path is a command error, which passes as it came.
func TestBackendCommandErrorKeepsNoPath(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	a.rcpt = func(string) string { return "501 5.5.4 Invalid ORCPT= address value: Invalid RFC822 address" }
	h := newHarness(t, threeRoutes, threeUsers, a)
	rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com> ORCPT=rfc822;<<")
	if rr[0] != "501 5.5.4 Invalid ORCPT= address value: Invalid RFC822 address\r\n" {
		t.Errorf("%q", rr[0])
	}
}

// Backend replies are read as smtp-reply-parser.c reads them: every line carries the
// first line's code, a code from 200 to 559, text of textstring bytes only, and at most
// LMTP_MAX_REPLY_SIZE of text. Any other reply fails the backend session, so a later
// recipient on that backend fails too and never reaches it.
func TestBackendReplyLimits(t *testing.T) {
	badReply := regexp.MustCompile(`^451 4\.4\.0 Proxy failed \(bad reply, session=[^)]+\)\r\n$`)
	failed := regexp.MustCompile(`^451 4\.4\.0 Proxy failed \([a-z ]+, session=[^)]+:R2\)\r\n$`)
	text := func(n int) string {
		return "5.1.1 <alice@example.com> " + strings.Repeat("x", n-len("5.1.1 <alice@example.com> "))
	}
	for _, c := range []struct {
		name, reply string
		ok          bool
	}{
		{"inconsistent codes", "550-5.1.1 <alice@example.com> first\r\n551 5.1.1 second", false},
		{"continuation without a code", "550-5.1.1 <alice@example.com> first\r\nsecond", false},
		{"text at the limit", "550 " + text(maxReplySize), true},
		{"text past the limit", "550 " + text(maxReplySize+1), false},
		{"lines past the limit", "550-" + text(maxReplySize/2) + "\r\n550 " + text(maxReplySize/2+1), false},
		{"line past the buffer", "550 " + text(2*maxReplySize), false},
		{"code 199", "199 2.1.5 OK", false},
		{"code 600", "600 6.0.0 x", false},
		{"code 560", "560 5.0.0 x", false},
		{"code 559", "559 5.0.0 <alice@example.com> x", true},
		{"NUL in text", "550 5.1.1 a\x00b", false},
		{"ESC in text", "550 5.1.1 a\x1bb", false},
		{"CR in text", "550 5.1.1 a\rb", false},
		{"0xff in text", "550 5.1.1 a\xffb", false},
		{"tab and UTF-8 in text", "550 5.1.1 <alice@example.com> a\tb \xc3\xa4", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newFakeBackend(t, "dovecot-0")
			a.rcpt = func(string) string { return c.reply }
			h := newHarness(t, threeRoutes, threeUsers, a)
			rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
			if got := badReply.MatchString(rr[0]); got == c.ok {
				t.Errorf("%.80q", rr[0])
			}
			if c.ok {
				return
			}
			if g := h.cmd("RCPT TO:<carol@example.com>"); !failed.MatchString(g) {
				t.Errorf("carol %.80q", g)
			}
			n := 0
			for _, l := range a.got() {
				if strings.HasPrefix(l, "RCPT ") {
					n++
				}
			}
			if n != 1 {
				t.Errorf("the backend got %d RCPTs", n)
			}
			for res, want := range map[string]float64{"bad_reply": 1, "ok": 0} {
				if got := testutil.ToFloat64(h.metrics.LMTP.BackendSessions.WithLabelValues("dovecot-0", res)); got != want {
					t.Errorf("%s sessions %v", res, got)
				}
			}
			if got := testutil.ToFloat64(h.metrics.LMTP.Recipients.WithLabelValues("unreachable")); got != 2 {
				t.Errorf("unreachable recipients %v", got)
			}
		})
	}
}

// lib-smtp reads LHLO's reply with the rules of every other reply, its first line too.
func TestLHLOReplyText(t *testing.T) {
	for _, c := range []struct{ first, want string }{
		{"dovecot-0 greet \xc3\xa4", "250 2.1.5 OK\r\n"},
		{"dovecot-0 \x01greet", "bad reply"},
		{"dovecot-0\x01", "bad reply"},
	} {
		a := newFakeBackend(t, "dovecot-0")
		a.lhloFirst = c.first
		h := newHarness(t, threeRoutes, threeUsers, a)
		rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
		if c.want == "bad reply" {
			if !strings.HasPrefix(rr[0], "451 4.4.0 Proxy failed (bad reply, session=") {
				t.Errorf("%q: %q", c.first, rr[0])
			}
		} else if rr[0] != c.want {
			t.Errorf("%q: %q", c.first, rr[0])
		}
	}
}

// The lookup name ends at the first byte of the local part that is a byte of
// recipient_delimiter, as strcspn finds it: a delimiter of U+00A7 cuts at the first
// byte of U+00A9.
func TestDelimiterBytes(t *testing.T) {
	h, d := setupHarness(t, nil, nil)
	h.fc.st.LMTP.RecipientDelimiter = "\u00a7"
	h.start(d)
	h.begin("MAIL FROM:<>", "RCPT TO:<a\u00a9b@example.com>")
	if len(h.ud.reqs) != 1 || h.ud.reqs[0].User != "a@example.com" {
		t.Errorf("lookups %+v", h.ud.reqs)
	}
}

// A refused BDAT chunk that comes in slowly is read to its end: the idle timeout
// restarts with each read.
func TestRefusedChunkReadSlowly(t *testing.T) {
	setTimeout(t, &idleTimeout, 300*time.Millisecond)
	h := newHarness(t, nil, nil)
	h.reply()
	h.send("BDAT 10\r\n")
	for range 5 {
		time.Sleep(150 * time.Millisecond)
		h.send("xx")
	}
	if g := h.reply(); g != "503 5.5.0 MAIL needed first\r\n" {
		t.Errorf("BDAT %q", g)
	}
	h.expect("NOOP", "250 2.0.0 OK\r\n")
}
