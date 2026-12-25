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

const plainIR = "YWxpY2VAZXhhbXBsZS5jb20AZG92cHJveHkAbGFiLW1hc3Rlci1zZWNyZXQ="

// imapScript is a backend that sends banner, answers ID, CAPABILITY with caps and
// AUTHENTICATE, the last with replies, and records every line it gets.
func imapScript(t *testing.T, banner, caps string, replies ...string) (string, chan []string) {
	got := make(chan []string, 1)
	addr := serve(t, func(c net.Conn, r *bufio.Reader) {
		var lines []string
		defer func() { got <- lines }()
		if err := c.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			t.Error(err)
			return
		}
		writeString(t, c, banner+"\r\n")
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			l = strings.TrimRight(l, "\r\n")
			lines = append(lines, l)
			switch {
			case strings.HasPrefix(l, "P1 ID "):
				writeString(t, c, "* ID NIL\r\nP1 OK Trusted ID completed.\r\n")
			case l == "P3 CAPABILITY":
				writeString(t, c, "* CAPABILITY "+caps+"\r\nP3 OK Pre-login capabilities listed.\r\n")
			case l == "P2 AUTHENTICATE PLAIN":
				writeString(t, c, "+ \r\n")
			case strings.HasPrefix(l, "P2 AUTHENTICATE PLAIN ") || l == plainIR:
				for _, rep := range replies {
					writeString(t, c, rep+"\r\n")
				}
				return
			}
		}
	})
	return addr, got
}

// imap-login reads the banner's capabilities first: without IMAP4rev1 the login
// fails, without SASL-IR AUTHENTICATE waits for '+', and without ID, or without a
// CAPABILITY code, no ID goes out. Names compare in ASCII case only. Without the code, or for a client that sent
// CAPABILITY before login, a CAPABILITY command asks for them. Each case is what the
// Dovecot 2.4.5 image's imap-login sent.
func TestIMAPBannerCapabilities(t *testing.T) {
	id := "P1 ID " // the ID command's fields are TestIMAPLogin's
	for _, c := range []struct {
		name, banner, caps string
		ignores            bool
		sent               []string
		resCaps            string
		trusted, protocol  bool
	}{
		{"full", "* OK [CAPABILITY IMAP4rev1 SASL-IR ID] ready", "", false, []string{id, "P2 AUTHENTICATE PLAIN " + plainIR}, "IMAP4rev1 SASL-IR ID", true, false},
		{"no code", "* OK ready", "IMAP4rev1 SASL-IR ID", false, []string{"P3 CAPABILITY", "P2 AUTHENTICATE PLAIN", plainIR}, "IMAP4rev1 SASL-IR ID", false, false},
		{"no ID", "* OK [CAPABILITY IMAP4rev1 SASL-IR] ready", "", false, []string{"P2 AUTHENTICATE PLAIN " + plainIR}, "IMAP4rev1 SASL-IR", false, false},
		{"no SASL-IR", "* OK [CAPABILITY IMAP4rev1 ID] ready", "", false, []string{id, "P2 AUTHENTICATE PLAIN", plainIR}, "IMAP4rev1 ID", true, false},
		{"lower case", "* ok [capability imap4rev1 sasl-ir id] ready", "", false, []string{id, "P2 AUTHENTICATE PLAIN " + plainIR}, "imap4rev1 sasl-ir id", true, false},
		{"long s", "* OK [CAPABILITY IMAP4rev1 \u017fASL-IR] ready", "", false, []string{"P2 AUTHENTICATE PLAIN", plainIR}, "IMAP4rev1 \u017fASL-IR", false, false},
		{"no IMAP4rev1", "* OK [CAPABILITY IMAP4 SASL-IR ID] ready", "", false, nil, "", false, true},
		{"untagged no IMAP4rev1", "* OK ready", "IMAP4 SASL-IR", false, []string{"P3 CAPABILITY", "P2 AUTHENTICATE PLAIN"}, "", false, true},
		{"client sent CAPABILITY", "* OK [CAPABILITY IMAP4rev1 SASL-IR ID] ready", "IMAP4rev1 SASL-IR ID X", true, []string{id, "P3 CAPABILITY", "P2 AUTHENTICATE PLAIN " + plainIR}, "IMAP4rev1 SASL-IR ID X", true, false},
	} {
		addr, got := imapScript(t, c.banner, c.caps, "P2 OK Logged in")
		l := login("imap")
		l.Info.IgnoresCapResp = c.ignores
		res, err := run(t, l, addr)
		sent := <-got
		for i := range sent {
			if strings.HasPrefix(sent[i], id) {
				sent[i] = id
			}
		}
		if !slices.Equal(sent, c.sent) {
			t.Errorf("%s: backend got %q, want %q", c.name, sent, c.sent)
		}
		if c.protocol {
			if !errors.Is(err, ErrBadInput) {
				t.Errorf("%s: err %v, want a protocol failure", c.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if res.Caps != c.resCaps || res.Trusted != c.trusted || res.Reply != "OK Logged in" {
			t.Errorf("%s: caps %q trusted %v reply %q, want %q %v", c.name, res.Caps, res.Trusted, res.Reply, c.resCaps, c.trusted)
		}
	}
}

// The banner is "* OK " in any case, with the space.
func TestIMAPBanner(t *testing.T) {
	for banner, ok := range map[string]bool{"* OK ready": true, "* ok ready": true, "* OK": false, "* OKAY": false, "* BYE x": false} {
		addr, got := imapScript(t, banner, "IMAP4rev1", "P2 OK Logged in")
		_, err := run(t, login("imap"), addr)
		<-got
		if be := (*Error)(nil); ok != (err == nil) || !ok && (!errors.As(err, &be) || be.Stage != "greeting" || be.Line != banner) {
			t.Errorf("banner %q: %v", banner, err)
		}
	}
}

// The lines that answer a login, as imap_proxy_parse_line takes them: the tagged
// reply begins with OK in any case, then a space or the end; an untagged line other
// than CAPABILITY, ID, BYE and MULTIPLEX goes to the client, also when the login
// fails; CAPABILITY replaces the backend's list; MULTIPLEX, which dovproxy never asks
// for, is a protocol failure.
func TestIMAPLoginLines(t *testing.T) {
	for _, c := range []struct {
		name     string
		replies  []string
		reply    string
		untagged []string
		caps     string
		errLine  string
		protocol bool
	}{
		{"untagged", []string{"* OK [ALERT] Your password expires", "* FOO bar", "*nospace", "* BYE going", "* ID NIL", "* CAPABILITY IMAP4rev1 X", "P2 OK Logged in"},
			"OK Logged in", []string{"* OK [ALERT] Your password expires", "* FOO bar"}, "IMAP4rev1 X", "", false},
		{"lower case ok", []string{"P2 ok Logged in"}, "OK Logged in", nil, "IMAP4rev1 SASL-IR ID", "", false},
		{"lower case tag", []string{"p2 OK Logged in"}, "OK Logged in", nil, "IMAP4rev1 SASL-IR ID", "", false},
		{"ok alone", []string{"P2 OK"}, "OK ", nil, "IMAP4rev1 SASL-IR ID", "", false},
		{"okay", []string{"P2 OKAY Logged in"}, "", nil, "", "P2 OKAY Logged in", false},
		{"refused after an alert", []string{"* OK [ALERT] Your password expires", "P2 NO [UNAVAILABLE] busy"}, "", []string{"* OK [ALERT] Your password expires"}, "", "P2 NO [UNAVAILABLE] busy", false},
		{"multiplex", []string{"* MULTIPLEX 0", "P2 OK Logged in"}, "", nil, "", "", true},
		{"capability without IMAP4rev1", []string{"* CAPABILITY IMAP4", "P2 OK Logged in"}, "", nil, "", "", true},
		{"continuation", []string{"+ "}, "", nil, "", "+ ", false},
		{"ID SERVERBUG", []string{"P1 NO [SERVERBUG]", "P2 OK Logged in"}, "", nil, "", "P1 NO [SERVERBUG]", false},
	} {
		addr, got := imapScript(t, "* OK [CAPABILITY IMAP4rev1 SASL-IR ID] ready", "", c.replies...)
		res, err := run(t, login("imap"), addr)
		<-got
		be := (*Error)(nil)
		switch {
		case c.protocol:
			if !errors.Is(err, ErrBadInput) {
				t.Errorf("%s: err %v, want a protocol failure", c.name, err)
			}
		case c.errLine != "":
			if !errors.As(err, &be) || be.Line != c.errLine || !slices.Equal(be.Untagged, c.untagged) {
				t.Errorf("%s: err %v %+v, want line %q untagged %q", c.name, err, be, c.errLine, c.untagged)
			}
		case err != nil:
			t.Errorf("%s: %v", c.name, err)
		case res.Reply != c.reply || res.Caps != c.caps || !slices.Equal(res.Untagged, c.untagged):
			t.Errorf("%s: reply %q caps %q untagged %q, want %q %q %q", c.name, res.Reply, res.Caps, res.Untagged, c.reply, c.caps, c.untagged)
		}
	}
}

// imap-login decodes the text after '+' and one optional space as base64, which skips
// space, tab, CR and LF, so a continuation of only those bytes is the empty challenge
// PLAIN waits for, and any other is a protocol failure. Each row is what the Dovecot
// 2.4.5 image's imap-login did against a backend without SASL-IR.
func TestIMAPEmptyChallenge(t *testing.T) {
	for _, c := range []struct {
		cont string
		ok   bool
	}{
		{"+\r\r\n", true},
		{"+ \t\r\n", true},
		{"+ \r\n", true},
		{"+\t\r\n", true},
		{"+ \r\r\n", true},
		{"+ eA==\r\n", false},
	} {
		got := make(chan []string, 1)
		addr := serve(t, func(conn net.Conn, r *bufio.Reader) {
			var lines []string
			defer func() { got <- lines }()
			write := func(s string) bool {
				_, err := io.WriteString(conn, s)
				return err == nil
			}
			if conn.SetReadDeadline(time.Now().Add(time.Second)) != nil || !write("* OK [CAPABILITY IMAP4rev1] ready\r\n") {
				return
			}
			if lines = append(lines, line(r)); lines[0] != "P2 AUTHENTICATE PLAIN" || !write(c.cont) {
				return
			}
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if lines = append(lines, strings.TrimRight(l, "\r\n")); lines[1] == plainIR {
				write("P2 OK Logged in\r\n")
			}
		})
		res, err := run(t, login("imap"), addr)
		sent := <-got
		if c.ok {
			if err != nil || res.Reply != "OK Logged in" || !slices.Equal(sent, []string{"P2 AUTHENTICATE PLAIN", plainIR}) {
				t.Errorf("%q: %v %+v, backend got %q", c.cont, err, res, sent)
			}
			continue
		}
		be := (*Error)(nil)
		if !errors.As(err, &be) || be.Stage != "login" || be.Line != strings.TrimSuffix(c.cont, "\r\n") || !slices.Equal(sent, []string{"P2 AUTHENTICATE PLAIN"}) {
			t.Errorf("%q: %v, backend got %q; want the login to fail with nothing sent after the challenge", c.cont, err, sent)
		}
	}
}
