package lmtp

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// After CR LF "." CR, istream-dot skips the next byte, so CR LF "." CR X LF "." CR LF
// ends the data. dovproxy ends where the backend ends, and runs what follows as its own
// commands: bob's RCPT goes through the lookup to his own backend.
func TestDataEndAfterDotCR(t *testing.T) {
	a, b := newFakeBackend(t, "dovecot-0"), newFakeBackend(t, "dovecot-1")
	h := newHarness(t, threeRoutes, threeUsers, a, b)
	h.begin("MAIL FROM:<s@example.org>", "RCPT TO:<alice@example.com>")
	msg := "Subject: t\r\n\r\nline1\r\n.\rX\n.\r\n"
	if g := h.cmd("DATA"); g != "354 OK\r\n" {
		t.Fatalf("DATA %q", g)
	}
	h.send(msg + "RSET\r\nMAIL FROM:<evil@example.org>\r\nRCPT TO:<bob@example.com>\r\nDATA\r\n")
	got := []string{h.reply(), h.reply(), h.reply(), h.reply(), h.reply()}
	want := []string{"250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n", "250 2.0.0 OK\r\n", "250 2.1.0 OK\r\n",
		"250 2.1.5 OK\r\n", "354 OK\r\n"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	h.send("smuggled\r\n.\r\n")
	if g := h.reply(); g != "250 2.0.0 <bob@example.com> dovecot-1-0 Saved\r\n" {
		t.Errorf("bob %q", g)
	}
	if m := a.msgs(); len(m) != 1 || m[0] != msg {
		t.Errorf("dovecot-0 stored %q", m)
	}
	if m := b.msgs(); len(m) != 1 || m[0] != "smuggled\r\n.\r\n" {
		t.Errorf("dovecot-1 stored %q", m)
	}
	for _, l := range a.got() {
		if strings.Contains(l, "evil") || strings.Contains(l, "bob") {
			t.Errorf("dovecot-0 ran %q", l)
		}
	}
}

// A backend that drops the connection after its first reply to the message: that
// recipient keeps the reply, so Postfix does not deliver it again.
func TestBackendDropsBetweenDataReplies(t *testing.T) {
	a, b := newFakeBackend(t, "dovecot-0"), newFakeBackend(t, "dovecot-1")
	a.partial = true
	h := newHarness(t, threeRoutes, threeUsers, a, b)
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<bob@example.com>", "RCPT TO:<carol@example.com>")
	id := transID(t, a)
	got := h.data("m\r\n.\r\n", 3)
	want := []string{
		"250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n",
		"250 2.0.0 <bob@example.com> dovecot-1-0 Saved\r\n",
		"451 4.4.0 Proxy failed (connection lost, session=" + id + ":R3)\r\n",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// A drain after the end of the message waits for the replies, then sends its 421.
func TestDrainAfterFinalDot(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	h := newHarness(t, threeRoutes, threeUsers, a)
	a.atEnd = h.fc.callBye
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
	got := h.data("m\r\n.\r\n", 3)
	want := []string{"250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n", "421 4.3.2 lmtp.example.com Server shutting down\r\n", "<EOF>"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// The same for BDAT LAST, with data and empty.
func TestDrainAfterLastChunk(t *testing.T) {
	for _, c := range []struct{ send, first string }{
		{"BDAT 3 LAST\r\nabc", ""},
		{"BDAT 3\r\nabcBDAT 0 LAST\r\n", "250 2.0.0 Added 3 octets\r\n"},
	} {
		a := newFakeBackend(t, "dovecot-0")
		h := newHarness(t, threeRoutes, threeUsers, a)
		a.atEnd = h.fc.callBye
		h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
		h.send(c.send)
		want := []string{"250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n", "421 4.3.2 lmtp.example.com Server shutting down\r\n", "<EOF>"}
		if c.first != "" {
			want = append([]string{c.first}, want...)
		}
		var got []string
		for range want {
			got = append(got, h.reply())
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q: got %q\nwant %q", c.send, got, want)
		}
	}
}

// A drain during the STARTTLS handshake, before the session takes the TLS server name;
// the race detector checks it. The sleep keeps the two goroutines unsynchronized.
func TestDrainDuringStartTLS(t *testing.T) {
	h, d := setupHarness(t, nil, nil)
	h.fc.starttls = true
	h.fc.onStartTLS = func() {
		h.fc.sniName = "mx.example.com"
		go h.fc.callBye()
		time.Sleep(100 * time.Millisecond)
	}
	h.start(d)
	h.reply()
	h.expect("STARTTLS", "220 2.0.0 Begin TLS negotiation now.\r\n")
	if g := h.reply(); !strings.HasPrefix(g, "421 4.3.2 ") || !strings.HasSuffix(g, " Server shutting down\r\n") {
		t.Errorf("%q", g)
	}
}

// From the end of the client's data until its replies are written, a drain waits for
// the session until the replies' deadline, the transaction timeout after the end of the
// data. A drain that came in that time keeps waiting until the session ends.
func TestDrainWaitsForDataDeadline(t *testing.T) {
	for _, drain := range []bool{false, true} {
		a := newFakeBackend(t, "dovecot-0")
		h := newHarness(t, threeRoutes, threeUsers, a)
		if drain {
			a.atEnd = h.fc.callBye
		}
		h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
		if g := h.cmd("DATA"); g != "354 OK\r\n" {
			t.Fatalf("DATA %q", g)
		}
		before := time.Now()
		h.send("m\r\n.\r\n")
		if g := h.reply(); g != "250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n" {
			t.Errorf("drain %v: reply %q", drain, g)
		}
		after := time.Now()
		if drain {
			h.reply()
		} else {
			h.expect("NOOP", "250 2.0.0 OK\r\n")
		}
		holds := h.fc.held()
		want := 2
		if drain {
			want = 1
		}
		if len(holds) != want || holds[0].Before(before.Add(transactionTimeout)) || holds[0].After(after.Add(transactionTimeout)) ||
			len(holds) == 2 && !holds[1].IsZero() {
			t.Errorf("drain %v: holds %v, want the data end plus %v between %v and %v, then the zero time without a drain",
				drain, holds, transactionTimeout, before, after)
		}
	}
}

// The size limit counts the bytes istream-dot returns. After CR LF "." CR it skips the
// next byte. From the start of the message until a CR starts a line end, it also drops
// the CR after such a dot.
func TestQuotaCountsDecodedSize(t *testing.T) {
	for _, c := range []struct {
		msg  string
		size uint64
	}{
		{"ab\r\n.\r\n", 4},
		{"..x\r\n.\r\n", 4},
		{"ab\r\n.\rXY\r\n.\r\n", 8},
		{".\rXY\r\n.\r\n", 3},
		{".\rX\n.\rZW\r\n.\r\n", 4},
	} {
		for _, limit := range []uint64{c.size, c.size - 1} {
			a := newFakeBackend(t, "dovecot-0")
			h, d := setupHarness(t, threeRoutes, threeUsers, a)
			h.fc.st.LMTP.MailPlugins = []string{"quota"}
			h.fc.st.LMTP.QuotaMailSize = limit
			h.start(d)
			h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
			want := "250 2.0.0 <alice@example.com> dovecot-0-0 Saved\r\n"
			if limit < c.size {
				want = "552 5.2.3 Message size exceeds administrative limit\r\n"
			}
			if got := h.data(c.msg, 1); got[0] != want {
				t.Errorf("%q under %d: %q", c.msg, limit, got[0])
			}
		}
	}
}
