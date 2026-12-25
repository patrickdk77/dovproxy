package backend

import (
	"bufio"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// smtpScript is a submission backend that sends banner, answers the first EHLO with
// ehlo1, XCLIENT with xclient, a later EHLO with ehlo2, a bare AUTH PLAIN with
// challenge and an AUTH line with auth, and records each line it gets.
func smtpScript(t *testing.T, banner, ehlo1, xclient, ehlo2, challenge, auth string) (string, chan []string) {
	got := make(chan []string, 1)
	addr := serve(t, func(c net.Conn, r *bufio.Reader) {
		var lines []string
		defer func() { got <- lines }()
		if err := c.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			t.Error(err)
			return
		}
		writeString(t, c, banner+"\r\n")
		ehlos := 0
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			l = strings.TrimRight(l, "\r\n")
			lines = append(lines, l)
			switch {
			case strings.HasPrefix(l, "EHLO "):
				if ehlos++; ehlos == 1 {
					writeString(t, c, ehlo1+"\r\n")
				} else {
					writeString(t, c, ehlo2+"\r\n")
				}
			case l == "XCLIENT" || strings.HasPrefix(l, "XCLIENT "):
				writeString(t, c, xclient+"\r\n")
			case l == "AUTH PLAIN":
				writeString(t, c, challenge+"\r\n")
			default:
				writeString(t, c, auth+"\r\n")
				return
			}
		}
	})
	return addr, got
}

const (
	ehloEnhXclient = "250-backend.example\r\n250-ENHANCEDSTATUSCODES\r\n250-AUTH PLAIN\r\n250 XCLIENT ADDR PORT"
	ehloPlain      = "250-backend.example\r\n250 AUTH PLAIN"
)

// submission-login clears the backend's capabilities before the EHLO after XCLIENT, so
// only that EHLO's ENHANCEDSTATUSCODES decides whether the AUTH reply's codes are read.
func TestSubmissionEnhancedCodesAfterXCLIENT(t *testing.T) {
	addr, got := smtpScript(t, "220 backend.example ready", ehloEnhXclient, "220 updated", ehloPlain, "", "421-4.3.0 first\r\n421 4.7.0 Limit")
	_, err := run(t, login("submission"), addr)
	<-got
	be := (*Error)(nil)
	if !errors.As(err, &be) || be.LastEnh != "" || be.Reply != "421-4.3.0 first\r\n421 4.7.0 Limit\r\n" {
		t.Errorf("err %v %+v, want the reply whole and no enhanced code", err, be)
	}
}

// SUBMISSION_PROXY_MAX_REPLY_LINES caps the reply to AUTH only. submission-login
// counts each line as it comes and fails on line 129, so a reply that ends the
// connection after 128 lines loses it first.
func TestSubmissionReplyLineCap(t *testing.T) {
	long := "250-backend.example\r\n" + strings.Repeat("250-X-PAD\r\n", 127) + "250 AUTH PLAIN"
	addr, got := smtpScript(t, "220 backend.example ready", long, "", "", "", "235 2.7.0 Logged in.")
	if _, err := run(t, login("submission"), addr); err != nil {
		t.Errorf("an EHLO reply of 129 lines: %v", err)
	}
	<-got
	auth := strings.Repeat("535-5.7.8 no\r\n", 128) + "535 5.7.8 no"
	addr, got = smtpScript(t, "220 backend.example ready", ehloPlain, "", "", "", auth)
	_, err := run(t, login("submission"), addr)
	<-got
	if !errors.Is(err, ErrBadReply) {
		t.Errorf("an AUTH reply of 129 lines: %v, want a protocol failure", err)
	}
	auth = strings.Repeat("535-5.7.8 no\r\n", 127) + "535-5.7.8 no"
	addr, got = smtpScript(t, "220 backend.example ready", ehloPlain, "", "", "", auth)
	_, err = run(t, login("submission"), addr)
	<-got
	if errors.Is(err, ErrBadReply) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("128 lines of an AUTH reply and then the end of the connection: %v, want the connection lost", err)
	}
}

// holdScript is a submission backend that sends banner, answers each line it gets
// with the next of replies, and then reads on without answering until the connection
// closes or 3 s pass.
func holdScript(t *testing.T, banner string, replies ...string) string {
	return serve(t, func(c net.Conn, r *bufio.Reader) {
		if c.SetDeadline(time.Now().Add(3*time.Second)) != nil {
			return
		}
		if _, err := io.WriteString(c, banner+"\r\n"); err != nil {
			return
		}
		for _, rep := range replies {
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			if _, err := io.WriteString(c, rep+"\r\n"); err != nil {
				return
			}
		}
		_, _ = io.Copy(io.Discard, r)
	})
}

// submission-login fails a backend reply at its first line that decides it: a banner
// line other than 220, an EHLO or XCLIENT line outside 2xx, and a 334 line with more
// after it. A backend that sends such a line and then nothing fails the login at once,
// as Dovecot 2.4.5's did against a backend that sent "421-backend.example busy" and
// stalled.
func TestSubmissionReplyDecidedAtFirstLine(t *testing.T) {
	const ready = "220 backend.example ready"
	for _, c := range []struct {
		name, banner string
		replies      []string
		held         bool
		stage, line  string
	}{
		{"banner", "421-backend.example busy", nil, false, "greeting", "421-backend.example busy"},
		{"EHLO", ready, []string{"550-5.0.0 no"}, false, "EHLO", "550-5.0.0 no"},
		{"XCLIENT", ready, []string{ehloEnhXclient, "550-5.7.0 no"}, false, "XCLIENT", "550-5.7.0 no"},
		{"challenge", ready, []string{ehloPlain, "334-a"}, false, "login", "334-a"},
		{"held challenge", ready, []string{ehloPlain, "334-a"}, true, "login", "334-a"},
	} {
		addr := holdScript(t, c.banner, c.replies...)
		l := login("submission")
		if c.held {
			l.MasterUser = strings.Repeat("m", 400)
		}
		start := time.Now()
		_, err := run(t, l, addr)
		d := time.Since(start)
		be := (*Error)(nil)
		if !errors.As(err, &be) || be.Stage != c.stage || be.Line != c.line || be.Err != nil || d > time.Second {
			t.Errorf("%s: %v after %v, want the line %q at stage %s at once", c.name, err, d, c.line, c.stage)
		}
	}
}

// When the initial response would put AUTH past 512 bytes, it goes after a 334 that
// is one line with empty text, as submission_proxy_continue_sasl_auth sends it; any
// other 334 is a protocol failure.
func TestSubmissionHeldInitialResponse(t *testing.T) {
	for _, c := range []struct {
		ehlo, challenge string
		ok              bool
	}{
		{ehloPlain, "334 ", true},
		{"250-backend.example\r\n250-ENHANCEDSTATUSCODES\r\n250 AUTH PLAIN", "334 2.0.0 ", true},
		{ehloPlain, "334 2.0.0 ", false},
		{ehloPlain, "334 abc", false},
		{ehloPlain, "334-x\r\n334 ", false},
		{ehloPlain, "0334 ", true},
	} {
		addr, got := smtpScript(t, "220 backend.example ready", c.ehlo, "", "", c.challenge, "235 2.7.0 Logged in.")
		l := login("submission")
		l.MasterUser = strings.Repeat("m", 400)
		_, err := run(t, l, addr)
		sent := <-got
		ir := len(sent) > 0 && strings.HasPrefix(sent[len(sent)-1], "YWxpY2VAZXhhbXBsZS5jb20A")
		be := (*Error)(nil)
		switch {
		case c.ok && (err != nil || !ir):
			t.Errorf("%q: %v, response sent %v", c.challenge, err, ir)
		case !c.ok && (ir || !errors.As(err, &be) || be.Stage != "login" || !strings.HasPrefix(be.Line, "334")):
			t.Errorf("%q: %v, response sent %v; want a 334 refused before the response", c.challenge, err, ir)
		}
	}
}

// submission_proxy_parse_line takes a code without text as invalid, and a line whose
// code differs from the line before as inconsistent, in every state. The code it
// compares is the line's leading number, 0 without digits or past an unsigned int, so
// a line that is no reply line at all is inconsistent too, unless it starts with the
// same number.
func TestSubmissionInvalidReplyLines(t *testing.T) {
	addr, got := smtpScript(t, "220", ehloPlain, "", "", "", "235 2.7.0 Logged in.")
	_, err := run(t, login("submission"), addr)
	<-got
	if be := (*Error)(nil); !errors.As(err, &be) || be.Stage != "greeting" || !errors.Is(err, ErrBadReply) || errors.Is(err, ErrInconsistent) {
		t.Errorf("a bare 220 greeting: %v", err)
	}
	for _, c := range []struct {
		second       string
		inconsistent bool
	}{
		{"251 changed", true},
		{"garbage", true},
		{"600 x", true},
		{"2500 x", true},
		{"99999999999 x", true},
		{"250x", false},
		{"250", false},
		{"0250", false},
		{"0250x", false},
	} {
		addr, got = smtpScript(t, "220 backend.example ready", ehloEnhXclient, "250-ok\r\n"+c.second, ehloPlain, "", "235 2.7.0 Logged in.")
		_, err = run(t, login("submission"), addr)
		<-got
		if be := (*Error)(nil); !errors.As(err, &be) || be.Stage != "XCLIENT" || !errors.Is(err, ErrBadReply) || errors.Is(err, ErrInconsistent) != c.inconsistent {
			t.Errorf("XCLIENT reply 250-ok then %q: %v, want inconsistent %v", c.second, err, c.inconsistent)
		}
	}
}

// submission_proxy_parse_line reads a reply code as str_parse_uint does, leading zeros
// and all, and submission-login sends the reply to AUTH with the code it read.
func TestSubmissionLeadingZeroCodes(t *testing.T) {
	ehlo := "0250-backend.example\r\n0250 AUTH PLAIN"
	addr, got := smtpScript(t, "0220 backend.example ready", ehlo, "", "", "", "0235-2.7.0 Logged\r\n00235 2.7.0 in.")
	res, err := run(t, login("submission"), addr)
	<-got
	if err != nil || res.Reply != "235-2.7.0 Logged\r\n235 2.7.0 in." {
		t.Errorf("a login with leading zeros: %v %+v", err, res)
	}
	addr, got = smtpScript(t, "220 backend.example ready", ehlo, "", "", "", "0535 5.7.8 Bad")
	_, err = run(t, login("submission"), addr)
	<-got
	if be := (*Error)(nil); !errors.As(err, &be) || be.Reply != "535 5.7.8 Bad\r\n" {
		t.Errorf("a refusal with a leading zero: %v %+v", err, be)
	}
}

// submission-login builds the reply to a login that worked as it builds a refusal, and
// reads each backend line up to its first NUL, as Dovecot 2.4.5 did against a scripted
// backend. A reply without text goes out as the backend sent it. ENHANCEDSTATUSCODES
// counts in ASCII case only, and not with a CR left after it.
func TestSubmissionLoginReplyRebuilt(t *testing.T) {
	enh := "250-backend.example\r\n250-AUTH PLAIN\r\n250 ENHANCEDSTATUSCODES"
	for _, c := range []struct{ ehlo, auth, want string }{
		{"250-backend.example\r\n250-AUTH PLAIN\r\n250 ENHANCED\u017fTATUSCODES", "235-2.7.0 a\r\n235 2.0.0 b", "235-2.7.0 a\r\n235 2.0.0 b"},
		{enh + "\r", "235-2.7.0 a\r\n235 2.0.0 b", "235-2.7.0 a\r\n235 2.0.0 b"},
		{enh, "235-2.7.0 a\r\n235-\r\n235 2.0.0 b", "235-2.7.0 a\r\n235 2.7.0 b"},
		{enh, "235-a\r\n235 2.7.0 b", "235-a\r\n235 b"},
		{ehloPlain, "235-2.7.0 a\r\n235 2.0.0 b", "235-2.7.0 a\r\n235 2.0.0 b"},
		{enh + "\x00x", "235-2.7.0 a\r\n235 2.0.0 b", "235-2.7.0 a\r\n235 2.7.0 b"},
		{enh, "235 2.7.0 Logged in.\x00x", "235 2.7.0 Logged in."},
		{enh, "235-2.7.0 \r\n0235 ", "235-2.7.0 \r\n235 "},
	} {
		addr, got := smtpScript(t, "220 backend.example ready", c.ehlo, "", "", "", c.auth)
		res, err := run(t, login("submission"), addr)
		<-got
		if err != nil || res.Reply != c.want {
			t.Errorf("AUTH reply %q after EHLO %q: %v %+v, want %q", c.auth, c.ehlo, err, res, c.want)
		}
	}
}

// submission-login notes XCLIENT from an EHLO line that starts "XCLIENT " in any ASCII
// case, splits the names after it at spaces only, and then sends XCLIENT with the
// fields it knows of those, also when it knows none, as Dovecot 2.4.5 did against a
// scripted backend. A backend that refuses the XCLIENT fails the login at that stage.
func TestSubmissionXCLIENTCapability(t *testing.T) {
	const both = "XCLIENT PORT=40001 ADDR=203.0.113.7"
	for _, c := range []struct{ name, caps, want string }{
		{"trailing space", "250-XCLIENT ", "XCLIENT"},
		{"names split by a tab", "250-XCLIENT ADDR\tPORT", "XCLIENT"},
		{"two spaces", "250-XCLIENT ADDR  PORT", both},
		{"lower case", "250-xclient addr port", both},
		{"long s", "250-XCLIENT ADDR PORT \u017fESSION", both},
		{"no names", "250-XCLIENT", ""},
		{"no names after names", "250-XCLIENT ADDR PORT\r\n250-XCLIENT ", "XCLIENT"},
	} {
		ehlo := "250-backend.example\r\n" + c.caps + "\r\n250 AUTH PLAIN"
		addr, got := smtpScript(t, "220 backend.example ready", ehlo, "250 2.0.0 Updated", ehloPlain, "", "235 2.7.0 Logged in.")
		res, err := run(t, login("submission"), addr)
		var xclient []string
		for _, l := range <-got {
			if l == "XCLIENT" || strings.HasPrefix(l, "XCLIENT ") {
				xclient = append(xclient, l)
			}
		}
		want := []string{c.want}
		if c.want == "" {
			want = nil
		}
		if err != nil || !slices.Equal(xclient, want) || res.Trusted != (c.want != "") {
			t.Errorf("%s: %v, XCLIENT %q, want %q", c.name, err, xclient, want)
		}
	}
	addr, got := smtpScript(t, "220 backend.example ready", "250-backend.example\r\n250-XCLIENT \r\n250 AUTH PLAIN", "550 5.7.0 Denied", ehloPlain, "", "235 2.7.0 Logged in.")
	_, err := run(t, login("submission"), addr)
	<-got
	if be := (*Error)(nil); !errors.As(err, &be) || be.Stage != "XCLIENT" || be.Line != "550 5.7.0 Denied" {
		t.Errorf("a refused XCLIENT without fields: %v", err)
	}
}

// submission-login cuts the enhanced code from each EHLO line after ENHANCEDSTATUSCODES
// in the same reply before it looks for XCLIENT and AUTH, as Dovecot 2.4.5 did against
// a scripted backend.
func TestSubmissionEHLOEnhancedCodes(t *testing.T) {
	const both = "XCLIENT PORT=40001 ADDR=203.0.113.7"
	for _, c := range []struct {
		name, ehlo, xclient string
		auth                bool
	}{
		{"AUTH after ENHANCEDSTATUSCODES", "250-backend.example\r\n250-ENHANCEDSTATUSCODES\r\n250 2.0.0 AUTH PLAIN", "", true},
		{"AUTH without ENHANCEDSTATUSCODES", "250-backend.example\r\n250 2.0.0 AUTH PLAIN", "", false},
		{"AUTH before ENHANCEDSTATUSCODES", "250-backend.example\r\n250-2.0.0 AUTH PLAIN\r\n250 ENHANCEDSTATUSCODES", "", false},
		{"XCLIENT after ENHANCEDSTATUSCODES", "250-backend.example\r\n250-ENHANCEDSTATUSCODES\r\n250-2.0.0 XCLIENT ADDR PORT\r\n250 AUTH PLAIN", both, true},
		{"XCLIENT without ENHANCEDSTATUSCODES", "250-backend.example\r\n250-2.0.0 XCLIENT ADDR PORT\r\n250 AUTH PLAIN", "", true},
	} {
		addr, got := smtpScript(t, "220 backend.example ready", c.ehlo, "220 backend.example ready", ehloPlain, "", "235 2.7.0 Logged in.")
		res, err := run(t, login("submission"), addr)
		var xclient, auth []string
		for _, l := range <-got {
			switch {
			case strings.HasPrefix(l, "XCLIENT"):
				xclient = append(xclient, l)
			case strings.HasPrefix(l, "AUTH "):
				auth = append(auth, l)
			}
		}
		wantX := []string{c.xclient}
		if c.xclient == "" {
			wantX = nil
		}
		if !slices.Equal(xclient, wantX) {
			t.Errorf("%s: XCLIENT %q, want %q", c.name, xclient, wantX)
		}
		if !c.auth {
			if be := (*Error)(nil); !errors.As(err, &be) || be.Stage != "capability" || !errors.Is(err, ErrNoAuth) || auth != nil {
				t.Errorf("%s: %v, AUTH %q; want ErrNoAuth before any AUTH", c.name, err, auth)
			}
			continue
		}
		if err != nil || res.Reply != "235 2.7.0 Logged in." || len(auth) != 1 || res.Trusted != (c.xclient != "") {
			t.Errorf("%s: %v %+v, AUTH %q", c.name, err, res, auth)
		}
	}
}

// submission-login takes a 2xx reply to an AUTH that held its initial response back as
// the reply to the login, as Dovecot 2.4.5 did against a scripted backend.
func TestSubmissionHeldResponseLoggedInEarly(t *testing.T) {
	ehlo := "250-backend.example\r\n250-ENHANCEDSTATUSCODES\r\n250 AUTH PLAIN"
	addr, got := smtpScript(t, "220 backend.example ready", ehlo, "", "", "235 2.7.0 Logged in without a response.", "")
	l := login("submission")
	l.MasterUser = strings.Repeat("m", 400)
	res, err := run(t, l, addr)
	sent := <-got
	if err != nil || res.Reply != "235 2.7.0 Logged in without a response." || !slices.Equal(sent, []string{"EHLO ", "AUTH PLAIN"}) {
		t.Errorf("%v %+v, backend got %q", err, res, sent)
	}
}
