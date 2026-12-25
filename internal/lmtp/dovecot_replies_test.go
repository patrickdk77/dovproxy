package lmtp

import (
	"net/netip"
	"strings"
	"testing"
)

const lhloTrusted = "250-lmtp.example.com\r\n250-8BITMIME\r\n250-CHUNKING\r\n250-ENHANCEDSTATUSCODES\r\n250-PIPELINING\r\n250-SIZE\r\n" +
	"250-XCLIENT ADDR PORT PROTO HELO LOGIN SESSION CLIENT-TRANSPORT TTL TIMEOUT DESTNAME DESTADDR DESTPORT\r\n250 XRCPTFORWARD\r\n"

// The replies below are what Dovecot 2.4.5's lmtp in the deployed image sent for the
// same lines, with its host name replaced.
var dovecotExchanges = [][2]string{
	{"LHLO", "501 Missing hostname\r\n"},
	{"LHLO bad..domain", lhloTrusted},
	{"MAIL TO:<x@y>", "501 5.5.4 Invalid parameters\r\n"},
	{"MAIL FROM: <x@y>", "501 5.5.4 Invalid FROM: Unexpected whitespace before path\r\n"},
	{"MAIL FROM:<a b@y>", "501 5.5.4 Invalid FROM: Invalid character in localpart\r\n"},
	{"MAIL FROM:x@y", "501 5.5.4 Invalid FROM: Missing '<' at beginning of path\r\n"},
	{"MAIL FROM:<x@y> BODY=8BITMIME SIZE=100", "250 2.1.0 OK\r\n"},
	{"RSET", "250 2.0.0 OK\r\n"},
	{"MAIL FROM:<x@y> BODY=BINARYMIME", "555 5.5.4 Unsupported mail BODY type\r\n"},
	{"MAIL FROM:<x@y> SIZE=abc", "555 5.5.4 Unsupported SIZE parameter value\r\n"},
	{"MAIL FROM:<x@y> AUTH=<>", "555 5.5.4 Unsupported parameters\r\n"},
	{"MAIL FROM:<x@y> SIZE", "501 5.5.4 Missing SIZE= parameter value\r\n"},
	{"MAIL FROM:<x@y>  SIZE=1", "501 5.5.4 Invalid MAIL parameter: Parameter is empty\r\n"},
	{"MAIL FROM:<x@y> =1", "501 5.5.4 Invalid MAIL parameter: Unexpected character in parameter keyword\r\n"},
	{"MAIL FROM:<x@y> SMTPUTF8", "555 5.5.4 Message requires SMTPUTF8, but next-hop server does not support that\r\n"},
	{"MAIL FROM:<x@y>junk", "501 5.5.4 Invalid FROM: Invalid character in path\r\n"},
	{"MAIL FROM:<>", "250 2.1.0 OK\r\n"},
	{"DATA", "503 5.5.0 No valid recipients\r\n"},
	{"DATA x", "501 5.5.4 Invalid parameters\r\n"},
	{"RCPT TO:<nobody@example.com>", "550 5.1.1 <nobody@example.com> User doesn't exist: nobody@example.com\r\n"},
	{"DATA", "503 5.5.0 No valid recipients\r\n"},
	{"BDAT 3 LAST\r\nabc", "503 5.5.0 No valid recipients\r\n"},
	{"BDAT 3\r\nabc", "503 5.5.0 Previous data chunk failed, issue RSET first\r\n"},
	{"RSET", "250 2.0.0 OK\r\n"},
	{"BDAT 0 LAST", "503 5.5.0 MAIL needed first\r\n"},
	{"MAIL FROM:<>", "250 2.1.0 OK\r\n"},
	{"BDAT 10 FOO\r\n0123456789", "501 5.5.4 Invalid end marker parameter\r\n"},
	{"BDAT 1\r\nx", "503 5.5.0 Previous data chunk failed, issue RSET first\r\n"},
	{"RSET", "250 2.0.0 OK\r\n"},
	{"NOOP\x01", "500 5.5.2 Invalid command syntax\r\n"},
	{"N0OP", "500 5.5.2 Invalid command syntax\r\n"},
	{"NOOP  ", "250 2.0.0 OK\r\n"},
	{"NOOP   x", "500 5.5.2 Invalid command syntax\r\n"},
	{"NOOP\rX", "500 5.5.2 Invalid command syntax\r\n"},
	{"", "500 5.5.1 Unknown command\r\n"},
	{"XCLIENT ADDR=203.0.113.9 PORT=4000", "220 lmtp.example.com Dovecot ready.\r\n"},
	{"XCLIENT FOO=1", "220 lmtp.example.com Dovecot ready.\r\n"},
	{"XCLIENT ADDR=x", "501 5.5.4 Invalid ADDR parameter\r\n"},
	{"XCLIENT TTL=x", "501 5.5.4 Invalid TTL parameter\r\n"},
	{"MAIL FROM:<>", "250 2.1.0 OK\r\n"},
	{"XCLIENT ADDR=192.0.2.4", "503 5.5.0 XCLIENT not permitted during a mail transaction\r\n"},
	{"RSET", "250 2.0.0 OK\r\n"},
	{"MAIL FROM:<sender@example.org>", "250 2.1.0 OK\r\n"},
	{"RCPT TO:<alice@example.com>", "250 2.1.5 OK\r\n"},
	{"RCPT TO:<nobody@example.com>", "550 5.1.1 <nobody@example.com> User doesn't exist: nobody@example.com\r\n"},
	{"RCPT TO:<Alice+box@Example.com>", "250 2.1.5 OK\r\n"},
	{"RCPT TO:<\"a b\"@example.com>", "550 5.1.1 <\"a b\"@example.com> User doesn't exist: a b@example.com\r\n"},
	{"RCPT TO:<nouser>", "550 5.1.1 <nouser> User doesn't exist: nouser\r\n"},
	{"RCPT TO:<\"x@y\"+z@example.com>", "501 5.5.4 Invalid TO: Missing '>' at end of path\r\n"},
	{"RCPT TO:<>", "501 5.5.4 Invalid TO: Null path not allowed\r\n"},
	{"RCPT TO:<\"\">", "550 5.1.1 <\"\"> Unacceptable TO: Empty path not allowed\r\n"},
	{"RCPT TO: <alice@example.com>", "501 5.5.4 Invalid TO: Unexpected whitespace before path\r\n"},
	{"RCPT TO:<alice@example.com> NOTIFY=NEVER", "555 5.5.4 Unsupported parameters\r\n"},
	{"RCPT TO:<alice@example.com> ORCPT=rfc822;alice@example.com", "250 2.1.5 OK\r\n"},
	{"RCPT TO:<alice@example.com> XRCPTFORWARD=abc", "250 2.1.5 OK\r\n"},
	{"RCPT TO:<alice@example.com> FOO", "555 5.5.4 Unsupported parameters\r\n"},
	{"MAIL FROM:<x@y>", "503 5.5.0 MAIL already given\r\n"},
	{"VRFY", "501 5.5.4 Invalid parameters\r\n"},
	{"VRFY x", "252 2.3.3 Try RCPT instead\r\n"},
	{"NOOP", "250 2.0.0 OK\r\n"},
	{"NOOP \"a b", "501 5.5.4 Invalid string parameter: Premature end of quoted string\r\n"},
	{"FOO", "500 5.5.1 Unknown command\r\n"},
	{"EHLO x", "500 5.5.1 Unknown command\r\n"},
	{"AUTH PLAIN", "502 5.5.1 Unsupported command\r\n"},
	{"STARTTLS", "502 5.5.1 TLS support is not enabled.\r\n"},
	{"BDAT x", "501 5.5.4 Invalid chunk size parameter\r\n"},
	{"RSET", "250 2.0.0 OK\r\n"},
	{"MAIL FROM:<>", "250 2.1.0 OK\r\n"},
	{"RCPT TO:<u+d@example.com>", "550 5.1.1 <u+d@example.com> User doesn't exist: u@example.com\r\n"},
	{"RCPT TO:<u-d+e@example.com>", "550 5.1.1 <u-d+e@example.com> User doesn't exist: u@example.com\r\n"},
	{"RCPT TO:<+d@example.com>", "550 5.1.1 <+d@example.com> User doesn't exist: @example.com\r\n"},
	{"RCPT TO:<\"a+b\"@example.com>", "550 5.1.1 <a+b@example.com> User doesn't exist: a@example.com\r\n"},
	{"RCPT TO:<\"a@b\"@example.com>", "550 5.1.1 <\"a@b\"@example.com> User doesn't exist: \"a@b\"@example.com\r\n"},
	{"RCPT TO:<\"a@b+c\"@example.com>", "550 5.1.1 <\"a@b+c\"@example.com> User doesn't exist: \"a@b\"@example.com\r\n"},
	{"RCPT TO:<a.b@example.com>", "550 5.1.1 <a.b@example.com> User doesn't exist: a.b@example.com\r\n"},
	{"RCPT TO:<.a@example.com>", "550 5.1.1 <\".a\"@example.com> User doesn't exist: .a@example.com\r\n"},
	{"RCPT TO:<a..b@example.com>", "550 5.1.1 <\"a..b\"@example.com> User doesn't exist: a..b@example.com\r\n"},
	{"RCPT TO:<\"a\\\"b\"@example.com>", "550 5.1.1 <\"a\\\"b\"@example.com> User doesn't exist: a\"b@example.com\r\n"},
	{"RCPT TO:<\"a.b\"@example.com>", "550 5.1.1 <a.b@example.com> User doesn't exist: a.b@example.com\r\n"},
	{"RCPT TO:<@relay.example:u@example.com>", "550 5.1.1 <u@example.com> User doesn't exist: u@example.com\r\n"},
	{"RCPT TO:<u@[192.0.2.1]>", "550 5.1.1 <u@[192.0.2.1]> User doesn't exist: u@[192.0.2.1]\r\n"},
	{"RCPT TO:<u@[IPv6:2001:db8::1]>", "550 5.1.1 <u@[IPv6:2001:db8::1]> User doesn't exist: u@[IPv6:2001:db8::1]\r\n"},
	{"RCPT TO:<u@[tag:x]>", "550 5.1.1 <u@[tag:x]> User doesn't exist: u@[tag:x]\r\n"},
	{"RCPT TO:<u@-x.example>", "550 5.1.1 <u@-x.example> User doesn't exist: u@-x.example\r\n"},
	{"RCPT TO:<Postmaster>", "550 5.1.1 <Postmaster> User doesn't exist: Postmaster\r\n"},
	{"RCPT TO:<u@exa_mple.com>", "550 5.1.1 <u@exa_mple.com> User doesn't exist: u@exa_mple.com\r\n"},
	{"RCPT TO:<u@example..com>", "501 5.5.4 Invalid TO: Empty sub-domain\r\n"},
	{"RCPT TO:<u@>", "501 5.5.4 Invalid TO: Missing domain after '@'\r\n"},
	{"RCPT TO:<u@[1.2.3]>", "501 5.5.4 Invalid TO: Invalid IPv4 address literal\r\n"},
	{"RCPT TO:<u>junk", "501 5.5.4 Invalid TO: Invalid character in path\r\n"},
	{"RCPT TO:<u> X=1", "555 5.5.4 Unsupported parameters\r\n"},
	{"RCPT TO:<\xc3\xbc@example.com>", "550 5.1.1 <\xc3\xbc@example.com> User doesn't exist: \xc3\xbc@example.com\r\n"},
	{"RCPT TO:<u@ex\xc3\xa4mple.example>", "550 5.1.1 <u@ex\xc3\xa4mple.example> User doesn't exist: u@ex\xc3\xa4mple.example\r\n"},
	{"RCPT TO:<\"\">x", "501 5.5.4 Invalid TO: Invalid character in path\r\n"},
	{"RCPT TO:u@example.com", "501 5.5.4 Invalid TO: Missing '<' at beginning of path\r\n"},
	{"RCPT TO:<u@example.com> ORCPT=rfc822", "501 5.5.4 Invalid addr-type for ORCPT= parameter\r\n"},
	{"RCPT TO:<u@example.com> ORCPT=rfc822;", "501 5.5.4 Invalid ORCPT= parameter: Empty address value\r\n"},
	{"RCPT TO:<u@example.com> ORCPT=rfc822;a+2", "501 5.5.4 Invalid ORCPT= parameter: Invalid hexchar after '+' in xtext\r\n"},
	{"RCPT TO:<u@example.com> ORCPT=x;a+00", "501 5.5.4 Invalid ORCPT= address value: Contains non-printable characters\r\n"},
	{"RCPT TO:<u@example.com> XRCPTFORWARD=a+0", "501 5.5.4 Invalid XRCPTFORWARD= parameter: Invalid hexchar after '+' in xtext\r\n"},
	{"RCPT TO:<u@example.com> ORCPT=rfc822;a ORCPT=rfc822;b", "501 5.5.4 Duplicate ORCPT= parameter\r\n"},
	{"QUIT", "221 2.0.0 Bye\r\n"},
}

func TestRepliesMatchDovecot(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	h := newHarness(t, map[string]string{"alice@example.com": "dovecot-0"},
		map[string]string{"alice@example.com": "alice@example.com", "Alice@Example.com": "alice@example.com"}, a)
	if g := h.reply(); g != "220 lmtp.example.com Dovecot ready.\r\n" {
		t.Fatalf("greeting %q", g)
	}
	for _, e := range dovecotExchanges {
		h.expect(e[0], e[1])
	}
}

// The command parser reads a bare LF as the end of a line and refuses a CR inside one.
func TestCommandLineEnds(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reply()
	h.send("noop\n")
	if g := h.reply(); g != "250 2.0.0 OK\r\n" {
		t.Errorf("bare LF %q", g)
	}
	// SMTP_COMMAND_DEFAULT_MAX_PARAMETERS_SIZE is 4 KiB.
	long := "NOOP " + strings.Repeat("a", 4*1024+1)
	if g := h.cmd(long); g != "500 5.5.2 Line too long\r\n" {
		t.Errorf("long line %q", g)
	}
	if g := h.cmd("NOOP " + strings.Repeat("a", 4*1024)); g != "250 2.0.0 OK\r\n" {
		t.Errorf("line at the limit %q", g)
	}
	if g := h.cmd("NOOP \xc3("); g != "500 5.5.2 Invalid command syntax\r\n" {
		t.Errorf("bad UTF-8 %q", g)
	}
	if g := h.cmd(strings.Repeat("A", 33)); g != "500 5.5.2 Invalid command syntax\r\n" {
		t.Errorf("long name %q", g)
	}
}

// smtp_server_command_replied closes the connection after the eleventh bad command in a
// row.
func TestTooManyInvalidCommands(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reply()
	for i := range 10 {
		if g := h.cmd("VRFY"); g != "501 5.5.4 Invalid parameters\r\n" {
			t.Fatalf("%d: %q", i, g)
		}
	}
	if g := h.cmd("NOOP"); g != "250 2.0.0 OK\r\n" {
		t.Fatalf("good command %q", g)
	}
	for range 10 {
		h.cmd("VRFY")
	}
	got := h.cmd("VRFY") + h.reply() + h.reply()
	if got != "501 5.5.4 Invalid parameters\r\n421 4.7.0 lmtp.example.com Too many invalid commands.\r\n<EOF>" {
		t.Errorf("eleventh %q", got)
	}
}

// XCLIENT and XRCPTFORWARD are offered to login_trusted_networks only, which the
// connection's real peer is matched against.
func TestUntrustedClient(t *testing.T) {
	h, d := setupHarness(t, nil, nil)
	h.fc.real = netip.MustParseAddrPort("192.0.2.200:4000")
	h.start(d)
	h.reply()
	h.expect("LHLO c.example", "250-lmtp.example.com\r\n250-8BITMIME\r\n250-CHUNKING\r\n250-ENHANCEDSTATUSCODES\r\n250-PIPELINING\r\n250 SIZE\r\n")
	h.expect("XCLIENT ADDR=192.0.2.1", "550 5.7.14 You are not from trusted IP\r\n")
	h.expect("MAIL FROM:<>", "250 2.1.0 OK\r\n")
	h.expect("RCPT TO:<u@example.com> XRCPTFORWARD=abc", "550 5.7.14 Unacceptable XRCPTFORWARD= parameter: You are not from trusted IP\r\n")
}
