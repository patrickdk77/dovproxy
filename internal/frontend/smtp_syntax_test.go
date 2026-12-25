package frontend

import (
	"bufio"
	"crypto/tls"
	"strings"
	"testing"
)

func TestSMTPParam(t *testing.T) {
	for in, want := range map[string]string{"SIZE=10": "SIZE|10|true|", "BODY": "BODY||false|", "X-Y=": "X-Y||true|",
		"": "|||Parameter is empty", "=x": "|||Unexpected character in parameter keyword", "A_B=1": "|||Unexpected character in parameter keyword",
		"A=b=c": "|||Unexpected character in parameter value"} {
		k, v, has, bad := smtpParam(in)
		hs := ""
		if k != "" {
			hs = map[bool]string{true: "true", false: "false"}[has]
		}
		if got := k + "|" + v + "|" + hs + "|" + bad; got != want {
			t.Errorf("smtpParam(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSMTPString(t *testing.T) {
	for in, want := range map[string]string{"bob": "bob", `"a b"`: "a b", `"a\"b"`: `a"b`, "": "",
		"a b": "!Invalid character in string", `"ab`: "!Premature end of quoted string"} {
		v, ok, bad := smtpString(in)
		got := v
		if bad != "" {
			got = "!" + bad
		}
		if got != want || ok != (in != "" && bad == "") {
			t.Errorf("smtpString(%q) = %q %v %q", in, v, ok, bad)
		}
	}
	for in, want := range map[string]string{"bob": "bob", "a b": `"a b"`, `a"b`: `"a\"b"`, "": ""} {
		if got := smtpStringWrite(in); got != want {
			t.Errorf("smtpStringWrite(%q) = %q, want %q", in, got, want)
		}
	}
}

// The user name as smtp_address_write writes it for AUTH=.
func TestSMTPUserAddress(t *testing.T) {
	for in, want := range map[string]string{"alice@example.com": "alice@example.com", "alice": "alice", "a.b@example.com": "a.b@example.com",
		"a b@example.com": `"a b"@example.com`, "a..b@example.com": `"a..b"@example.com`, ".a@example.com": `".a"@example.com`,
		`a"b@example.com`: `"a\"b"@example.com`, "x@y@example.com": `"x@y"@example.com`, `"q r"@example.com`: `"q r"@example.com`,
		"alice@[192.0.2.1]": "alice@[192.0.2.1]", "@example.com": `"@example.com"`,
		"alice@": "", "alice@bad domain.example": "", "": "", "a\x01@example.com": ""} {
		got, ok := smtpUserAddress(in)
		if ok != (want != "") || got != want {
			t.Errorf("smtpUserAddress(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
}

// What istream-dot with STRICT_EOT and NO_TRIM returns for the client's DATA.
func TestDotDecode(t *testing.T) {
	for in, want := range map[string]string{
		".\r\n":                       "",
		"abc\r\n.\r\n":                "abc\r\n",
		"..x\r\n.\r\n":                ".x\r\n",
		"a\n.\nb\r\n.\r\n":            "a\n.\nb\r\n",
		"a\r\n.\nb\r\n.\r\n":          "a\r\n\nb\r\n",
		"a\rb\r\n.\r\n":               "a\rb\r\n",
		"a\r\n.\rx\r\n.\r\n":          "a\r\n\r\r\n",
		"a\r\n..\r\n.\r\n":            "a\r\n.\r\n",
		"x\r\n.\r\nMAIL FROM:<a>\r\n": "x\r\n",
	} {
		for _, step := range []int{len(in), 1} {
			d := newDotScan()
			var out []byte
			for i := 0; i < len(in) && !d.done; i += step {
				_, b := d.decode([]byte(in[i:min(i+step, len(in))]))
				out = append(out, b...)
			}
			if !d.done || string(out) != want || d.size != uint64(len(want)) {
				t.Errorf("%q in steps of %d: %q done %v size %d, want %q", in, step, out, d.done, d.size, want)
			}
		}
	}
}

// What ostream-dot writes for each input, worked out from o_stream_dot_sendv and
// o_stream_dot_finish. net/textproto's DotWriter differs for a bare CR.
func TestDotEncoder(t *testing.T) {
	for in, want := range map[string]string{
		"":             "\r\n.\r\n",
		"a\r\n":        "a\r\n.\r\n",
		".a\r\n":       "..a\r\n.\r\n",
		"a\n.b\n":      "a\r\n..b\r\n.\r\n",
		"\n":           "\r\n.\r\n",
		"a\r.b":        "a\r\n..b\r\n.\r\n",
		"a\r\r\n":      "a\r\r\n.\r\n",
		"a\r":          "a\r\r\n.\r\n",
		"a\rb\r\n":     "a\rb\r\n.\r\n",
		"\r\n.\r\n":    "\r\n..\r\n.\r\n",
		"x\r\n\r\n.y":  "x\r\n\r\n..y\r\n.\r\n",
		"a\n\n.\r\n.x": "a\r\n\r\n..\r\n..x\r\n.\r\n",
	} {
		for _, step := range []int{max(len(in), 1), 1} {
			e := &dotEncoder{}
			var out []byte
			for i := 0; i < len(in); i += step {
				out = e.encode(out, []byte(in[i:min(i+step, len(in))]))
			}
			out = append(out, e.end()...)
			if string(out) != want {
				t.Errorf("%q in steps of %d: %q, want %q", in, step, out, want)
			}
		}
	}
}

// XCLIENT keeps the client's EHLO name when it sends no HELO, as cmd_xclient_completed
// does, and its errors have smtp_server_cmd_xclient's texts.
func TestSubmissionXclientKeepsHelo(t *testing.T) {
	h := newSubmHarness(t, "backend", submLn, relayEHLO)
	cl := h.dialFrom("127.0.0.1")
	cl.line()
	cl.send("EHLO first.example\r\n")
	cl.reply()
	for cmd, want := range map[string]string{
		"XCLIENT ADDR=192.0.2.7  PORT=1": "501 5.5.4 Invalid parameter: Parameter is empty",
		"XCLIENT LOGIN=+00":              "501 5.5.4 Invalid LOGIN parameter: Encountered NUL character in xtext",
		"XCLIENT LOGIN=a+0":              "501 5.5.4 Invalid LOGIN parameter: Invalid hexchar after '+' in xtext",
	} {
		cl.send(cmd + "\r\n")
		if r := cl.reply(); r[0] != want {
			t.Errorf("%s: %q, want %q", cmd, r, want)
		}
	}
	cl.send("XCLIENT ADDR=203.0.113.9\r\n")
	cl.reply()
	cl.send("AUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n")
	if r := cl.reply(); r[0] != "235 2.7.0 Logged in." {
		t.Fatalf("AUTH: %q", r)
	}
	if x := h.backend.find("XCLIENT "); !strings.Contains(x, " HELO=first.example ") {
		t.Errorf("backend XCLIENT %q", x)
	}
}

// The 220 to STARTTLS is a good reply, so it resets the bad command count.
func TestSubmissionStartTLSResetsBadCount(t *testing.T) {
	h := newSubmHarness(t, "backend", submLn, relayEHLO, withTLS(t))
	cl := h.dial()
	cl.line()
	for i := 0; i < 10; i++ {
		cl.send("FOO\r\n")
		cl.reply()
	}
	cl.send("STARTTLS\r\n")
	if r := cl.reply(); r[0] != "220 2.0.0 Begin TLS negotiation now." {
		t.Fatalf("STARTTLS: %q", r)
	}
	conn := tls.Client(cl.c, &tls.Config{RootCAs: testRoots(), ServerName: testNoSNI})
	if err := conn.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	tc := &client{t: t, c: conn, r: bufio.NewReader(conn)}
	tc.send("FOO\r\n")
	if r := tc.reply(); r[0] != "500 5.5.1 Unknown command" {
		t.Errorf("bad command after STARTTLS: %q", r)
	}
}

// The login process's "Auth process broken" notice names submission's host name.
func TestSubmissionLoginByeHost(t *testing.T) {
	s := &Session{ln: submLn, cfg: &Config{Submission: &SubmissionConfig{Hostname: "proxy.example"}}}
	if got := s.loginBye("Auth process broken"); got != "421 4.3.2 proxy.example Auth process broken\r\n" {
		t.Errorf("loginBye %q", got)
	}
}

// Each literal is valid or not as Dovecot 2.4.5's submission-login on musl answered
// XCLIENT HELO=<literal>, which parses it as EHLO does: an IPv6 tag takes what
// net_addr2ip takes, libc's short and hex IPv4 forms included.
func TestSMTPAddressLiteralIPv6(t *testing.T) {
	for _, c := range []struct {
		lit   string
		valid bool
	}{
		{`[IPv6:3221225985]`, true},
		{`[IPv6:192.0.513]`, true},
		{`[IPv6:192.513]`, true},
		{`[IPv6:0xc0.0.2.1]`, true},
		{`[IPv6:0300.0.2.1]`, true},
		{`[IPv6:0192.0.2.1]`, true},
		{`[IPv6:0198.51.100.1]`, true},
		{`[IPv6:192.0.2.1]`, true},
		{`[IPv6:2001:db8::1]`, true},
		{`[IPv6:2001:DB8::1]`, true},
		{`[IPv6:2001:db8:0:0:0:0:0:1]`, true},
		{`[IPv6:2001:db8::192.0.2.1]`, true},
		{`[IPv6:2001:0db8:0000:0000:0000:0000:0000:0001]`, true},
		{`[IPv6:2001:db8::1%1]`, true},
		{`[IPv6:2001:db8::1%01]`, true},
		{`[ipv6:2001:db8::2]`, true},
		{`[IPV6:2001:db8::2]`, true},
		{`[IPv6:2001:db8::1%lo]`, false},
		{`[IPv6:2001:db8::1%nonexist]`, false},
		{`[IPv6:2001:db8::1%]`, false},
		{`[IPv6:2001:db8::1%4294967296]`, false},
		{`[IPv6:2001:db8::g]`, false},
		{`[IPv6:2001:db8:::1]`, false},
		{`[IPv6:2001::db8::1]`, false},
		{`[IPv6:12345:db8::1]`, false},
		{`[IPv6:2001:db8::01234]`, false},
		{`[IPv6:192.0.2.1.5]`, false},
		{`[IPv6:192.0.2.256]`, false},
		{`[IPv6:192.0.2.]`, false},
		{`[IPv6:.192.0.2.1]`, false},
		{`[IPv6:192..2.1]`, false},
		{`[IPv6:x]`, false},
		{`[IPv6:2001:db8::1/64]`, false},
		{`[IPv6:-3221225985]`, false},
		{`[IPv6:4294967296]`, false},
		{`[IPv6:0x100000000]`, false},
		{`[IPv6:3e9]`, false},
	} {
		if got, ok := smtpHelo(c.lit, true); ok != c.valid || ok && got != c.lit {
			t.Errorf("smtpHelo(%q) = %q %v, want valid %v", c.lit, got, ok, c.valid)
		}
	}
}
