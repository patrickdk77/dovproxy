package lmtp

import (
	"context"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"
)

// With lmtp_verbose_replies a failed backend session gives lmtp_proxy_handle_connection_error's
// verbose reply, with lib-smtp's error text, which verbose_user_errors puts in the reply.
func TestVerboseReplies(t *testing.T) {
	long := "550 5.1.1 " + strings.Repeat("x", maxReplySize)
	for _, c := range []struct {
		name string
		opt  func(*fakeBackend)
		set  func(*fakeBackend)
		dial bool
		want string
	}{
		{name: "refused", set: func(b *fakeBackend) {
			if err := b.ln.Close(); err != nil {
				b.t.Fatal(err)
			}
		}, want: "Failed to connect to remote server"},
		{name: "dial timeout", dial: true, want: "Connection timed out after 1 seconds"},
		{name: "no greeting", opt: func(b *fakeBackend) { b.greetDelay = 3 * time.Second }, want: "Connection timed out after 1 seconds"},
		{name: "no LHLO reply", set: func(b *fakeBackend) { b.lhloReply = map[int]string{1: "-"} }, want: "SMTP handshake timed out after 1 seconds"},
		{name: "no XCLIENT reply", set: func(b *fakeBackend) { b.xclientDelay = 3 * time.Second }, want: "SMTP handshake timed out after 1 seconds"},
		{name: "2xx greeting", opt: func(b *fakeBackend) { b.greetReply = "250 dovecot-0 hi" }, want: "Received inappropriate greeting"},
		{name: "421 greeting", opt: func(b *fakeBackend) { b.greetReply = "421-4.3.2 a\r\n421 4.3.2 b" }, want: "421 4.3.2 a 4.3.2 b"},
		{name: "421 greeting without a code", opt: func(b *fakeBackend) { b.greetReply = "421 dovecot-0 busy" }, want: "421 dovecot-0 busy"},
		{name: "421 to RCPT", set: answerRCPT("421-4.3.2 a\r\n421 4.3.2 b"), want: "421 4.3.2 a b"},
		{name: "421 to RCPT without a code", set: answerRCPT("421 busy"), want: "421 busy"},
		{name: "code 600", set: answerRCPT("600 6.0.0 x"), want: "Invalid command reply: Invalid status code in reply"},
		{name: "two digits", set: answerRCPT("55 x"), want: "Invalid command reply: Invalid status code in reply"},
		{name: "after the code", set: answerRCPT("250x"), want: "Invalid command reply: Encountered unexpected 'x' after reply status code"},
		{name: "0x01", set: answerRCPT("550 5.1.1 a\x01b"), want: "Invalid command reply: Encountered stray 0x01 in reply text"},
		{name: "0xff", set: answerRCPT("550 5.1.1 a\xffb"), want: "Invalid command reply: Encountered stray 0xff in reply text"},
		{name: "CR", set: answerRCPT("550 5.1.1 a\rb"), want: "Invalid command reply: Encountered stray CR in reply text"},
		{name: "codes", set: answerRCPT("550-5.1.1 a\r\n551 5.1.1 b"), want: "Invalid command reply: Inconsistent status codes in reply"},
		{name: "size", set: answerRCPT(long), want: "Invalid command reply: Reply exceeds size limit"},
		{name: "closed", set: func(b *fakeBackend) { b.dropAt = "RCPT" }, want: "Lost connection to remote server: Remote closed connection unexpectedly"},
		{name: "reset", set: func(b *fakeBackend) { b.resetAt = "RCPT" }, want: "Connection lost: read(192.0.2.11:24) failed: Connection reset by peer"},
		{name: "timeout", set: answerRCPT("-"), want: "Command timed out, disconnecting"},
	} {
		t.Run(c.name, func(t *testing.T) {
			setTimeout(t, &connectTimeout, time.Second)
			setTimeout(t, &commandTimeout, 300*time.Millisecond)
			var opts []func(*fakeBackend)
			if c.opt != nil {
				opts = append(opts, c.opt)
			}
			a := newFakeBackend(t, "dovecot-0", opts...)
			if c.set != nil {
				c.set(a)
			}
			h, d := setupHarness(t, threeRoutes, threeUsers, a)
			h.fc.st.LMTP.VerboseReplies = true
			if c.dial {
				d.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				}
			}
			h.start(d)
			rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
			want := regexp.MustCompile(`^451 4\.4\.0 Proxy failed: ` + regexp.QuoteMeta(c.want) + ` \(session=[^)]+\)\r\n$`)
			if !want.MatchString(rr[0]) {
				t.Errorf("got %.120q\nwant %q", rr[0], c.want)
			}
		})
	}
}

func answerRCPT(r string) func(*fakeBackend) {
	return func(b *fakeBackend) {
		b.rcpt = func(string) string {
			if r == "-" {
				time.Sleep(2 * time.Second)
				return "250 2.1.5 OK"
			}
			return r
		}
	}
}

// With lmtp_verbose_replies the first recipient after a ready session failed gets the
// text of the connection lib-smtp drops.
func TestVerboseLaterRecipient(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	a.rcpt = firstRCPT("600 6.0.0 x")
	h, d := setupHarness(t, threeRoutes, threeUsers, a)
	h.fc.st.LMTP.VerboseReplies = true
	h.start(d)
	rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<carol@example.com>")
	if !regexp.MustCompile(`^451 4\.4\.0 Proxy failed: Disconnected \(session=[^)]+:R2\)\r\n$`).MatchString(rr[1]) {
		t.Errorf("carol %q", rr[1])
	}
}

// The transaction timeout keeps its reply with lmtp_verbose_replies: it is a reply
// lmtp_proxy_data_cb forwards.
func TestVerboseKeepsTransactionTimeout(t *testing.T) {
	setTimeout(t, &transactionTimeout, 300*time.Millisecond)
	b := newFakeBackend(t, "dovecot-0")
	b.dataWait = 2 * time.Second
	h, d := setupHarness(t, threeRoutes, threeUsers, b)
	h.fc.st.LMTP.VerboseReplies = true
	h.start(d)
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
	if got := h.data("m\r\n.\r\n", 1); got[0] != "451 4.4.0 <alice@example.com> "+transTimedOut+"\r\n" {
		t.Errorf("alice %q", got)
	}
}

// With lmtp_verbose_replies a failure Dovecot's lmtp proxy can't have gives dovproxy's
// error in the verbose reply.
func TestVerboseDovproxyFailures(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(*harness, *fakeBackend)
		bdat bool
		want string
	}{
		{name: "no plain listener", set: func(h *harness, _ *fakeBackend) { h.fc.port = 0 }, want: "no plain lmtp listener to connect to"},
		{name: "XCLIENT refused", set: func(_ *harness, b *fakeBackend) { b.xclient = "550 5.7.14 You are not from trusted IP" },
			want: "backend refused XCLIENT: 550 5.7.14 You are not from trusted IP"},
		{name: "no CHUNKING", set: func(_ *harness, b *fakeBackend) { b.noChunking = true }, bdat: true,
			want: "backend does not list CHUNKING"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newFakeBackend(t, "dovecot-0")
			h, d := setupHarness(t, threeRoutes, threeUsers, a)
			c.set(h, a)
			h.fc.st.LMTP.VerboseReplies = true
			h.start(d)
			got := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")[0]
			if c.bdat {
				got = h.cmd("BDAT 1 LAST\r\nx")
			}
			want := regexp.MustCompile(`^451 4\.4\.0 Proxy failed: ` + regexp.QuoteMeta(c.want) + ` \(session=[^)]+\)\r\n$`)
			if !want.MatchString(got) {
				t.Errorf("got %q\nwant %q", got, c.want)
			}
		})
	}
}
