package doveadm

import (
	"bufio"
	"encoding/base64"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func bufioReader(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }

func packet(ch byte, msg string) string {
	return string([]byte{ch, 0, 0, byte(len(msg) >> 8 & 0xff), byte(len(msg) & 0xff)}) + msg
}

// The bytes the doveadm server of Dovecot 2.4.5 sends, recorded with a client on
// 192.0.2.1; the tests' client is on 127.0.0.1, an address of the same length.
const (
	hdr             = "\xff\xff\xff\xff\xff\x00\x02\x03\xfe"
	unknownCmdLog   = "\x03\xfe\x00L\x04doveadm(127.0.0.1): doveadm: doveadm: Client sent unknown command: reload\n"
	toMain          = "\x03\xfe\x00\x00"
	noCommandLog    = "\x03\xfe\x00L\x04doveadm(127.0.0.1): doveadm: doveadm client: No command given\n"
	unknownFlagLog  = "\x03\xfe\x00L\x04doveadm(127.0.0.1): doveadm: doveadm client: Unknown flag: Q\n"
	mailboxListLine = "x\tproxy-ttl=5\talice@example.com\tmailbox list\t--"
)

var packetUnknown = packet('L', "\x04doveadm(127.0.0.1): doveadm: doveadm: Client sent unknown command: reload\n") + packet(0, "\n-\n")

func plainLine(user, pass string) string {
	return "PLAIN\t" + base64.StdEncoding.EncodeToString([]byte("\x00"+user+"\x00"+pass)) + "\n"
}

func mailboxes(line string) []string {
	line = strings.ToLower(line)
	switch {
	case strings.Contains(line, "\twho"):
		return nil
	case strings.Contains(line, "\talice@example.com\t"):
		return []string{"INBOX\t", "\n+\n"}
	case strings.Contains(line, "\tbob@example.com\t"):
		return []string{"Sent\tINBOX\t", "\n+\n"}
	}
	return []string{"\n-NOUSER\n"}
}

func twoBackends() (*fakeBackend, *fakeBackend) {
	a := &fakeBackend{addr: "127.0.0.2", password: "secret-2", tcp: mailboxes}
	b := &fakeBackend{addr: "127.0.0.3", password: "secret-3", tcp: mailboxes}
	return a, b
}

var testUsers = map[string]string{"alice@example.com": "mail1", "bob@example.com": "mail2", "carol@example.net": "mail1", "dave@example.com": "mail1"}

func TestTCPAuthentication(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.dial(t)
	c.login(4)
	for _, bad := range []string{
		plainLine("doveadm", "wrong"),
		plainLine("admin", clientPass),
		plainLine("dovecot", clientPass),
		plainLine("doveadm", clientPass+"x"),
		plainLine("doveadm", ""),
		"PLAIN\t!!!\n",
		"LOGIN\tx\n",
		"STARTTLS\n",
	} {
		bc := tp.dial(t)
		bc.send("VERSION\tdoveadm-server\t1\t4\n")
		bc.expect("VERSION\tdoveadm-client\t1\t4\n-\n")
		bc.send(bad)
		bc.expect("-\n")
		if !bc.closed() {
			t.Errorf("%q: connection left open", bad)
		}
	}
	c = tp.dial(t)
	c.send("VERSION\tdoveadm-server\t2\t0\n")
	if !c.closed() {
		t.Error("major version 2: connection left open")
	}
	c = tp.dial(t)
	c.send("VERSION\tdoveadm-server\t1\t0\n")
	c.expect("-\n")
	c.send(plainLine("doveadm", clientPass))
	c.expect("+\n")
	nc := *tp.cfg
	nc.Secrets = func(_, _ netip.Addr) Secrets { return Secrets{} }
	tp.p.SetConfig(&nc)
	c = tp.dial(t)
	c.send("VERSION\tdoveadm-server\t1\t4\n")
	c.expect("VERSION\tdoveadm-client\t1\t4\n-\n")
	c.send(plainLine("doveadm", clientPass))
	c.expect("-\n")
	if !c.closed() {
		t.Error("no doveadm_password: connection left open")
	}
}

func TestTCPPerUserRouting(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.dial(t)
	c.login(4)
	c.send("\t\tOPTION\tlog-passthrough\n")
	c.send(mailboxListLine + "\n")
	c.expect(hdr + "INBOX\t\n+\n")
	c.send("x\tproxy-ttl=5\tBOB@example.com\tmailbox list\t--\n")
	c.expect("Sent\tINBOX\t\n+\n")
	c.send("x\tproxy-ttl=5\tdave@example.com\tmailbox list\t--\n")
	c.expect("\n-NOUSER\n")
	if got := a.got(); !slices.Equal(got, []string{mailboxListLine, "x\tproxy-ttl=5\tdave@example.com\tmailbox list\t--"}) {
		t.Errorf("mail1 got %q", got)
	}
	if got := b.got(); !slices.Equal(got, []string{"x\tproxy-ttl=5\tBOB@example.com\tmailbox list\t--"}) {
		t.Errorf("mail2 got %q", got)
	}
	if ap, bp := a.sentPasswords(), b.sentPasswords(); len(ap) == 0 || len(bp) == 0 || ap[0] != "secret-2" || bp[0] != "secret-3" {
		t.Errorf("passwords sent %q %q", ap, bp)
	}
	if n := a.connCount(); n != 2 {
		t.Errorf("mail1 got %d connections for two commands, want one each", n)
	}
}

// Each command gets a backend connection of its own. On a connection's second command
// the doveadm server sends the rows after the status line, in a packet of their own,
// which a reused connection would lose.
func TestTCPEachCommandItsOwnBackendConnection(t *testing.T) {
	a, b := twoBackends()
	a.tcpN = func(line string, n int) []string {
		if n > 1 {
			return []string{"\n+\n", "INBOX\t"}
		}
		return []string{"INBOX\t\n+\n"}
	}
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.dial(t)
	c.login(4)
	for i := range 3 {
		c.send(mailboxListLine + "\n")
		if i == 0 {
			c.expect(hdr)
		}
		c.expect("INBOX\t\n+\n")
	}
	a.mu.Lock()
	conns := a.conns
	a.mu.Unlock()
	if conns != 3 {
		t.Errorf("mail1 got %d connections for three commands", conns)
	}
}

// Output that follows the status line in the reply's last packet goes to the client
// after the status, as the backend sent it, with what comes after it.
func TestTCPOutputAfterTheStatusLine(t *testing.T) {
	a, b := twoBackends()
	a.tcp = func(string) []string { return []string{"\n+\nINBOX\t", "Sent\t"} }
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.dial(t)
	c.login(4)
	c.send(mailboxListLine + "\n")
	c.expect(hdr + "\n+\nINBOX\tSent\t")
	c.send("x\tproxy-ttl=5\tbob@example.com\tmailbox list\t--\n")
	c.expect("Sent\tINBOX\t\n+\n")
}

func TestTCPCommandWithoutUser(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.dial(t)
	c.login(4)
	c.send("\t\tOPTION\tlog-passthrough\n")
	c.send("\t\treload\n")
	c.expect(hdr + unknownCmdLog + toMain + "\n-\n")
	c.send(mailboxListLine + "\n")
	c.expect("INBOX\t\n+\n")
	if len(a.got())+len(b.got()) != 1 {
		t.Errorf("a command without a user reached a backend: %q %q", a.got(), b.got())
	}
	c = tp.dial(t)
	c.login(3)
	c.send("\t\tOPTION\tlog-passthrough\n")
	c.send("\t\treload\n")
	c.expect(packetUnknown)
	c = tp.dial(t)
	c.login(0)
	c.send("\t\treload\n")
	c.expect("\n-\n")
	c.send(mailboxListLine + "\n")
	c.expect("INBOX\t\n+\n")
}

func TestTCPBrokenLinesClose(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	for _, c := range []struct{ line, log string }{{"a", noCommandLog}, {"Q\talice@example.com\tmailbox list", unknownFlagLog}} {
		cl := tp.dial(t)
		cl.login(4)
		cl.send("\t\tOPTION\tlog-passthrough\n")
		cl.send(c.line + "\n")
		cl.expect(hdr + c.log)
		if !cl.closed() {
			t.Errorf("%q: connection left open", c.line)
		}
	}
	cl := tp.dial(t)
	cl.login(2)
	cl.send("a\n")
	cl.expect(packet('L', "\x04doveadm(127.0.0.1): doveadm: doveadm client: No command given\n"))
}

func TestTCPWhoAndKickMerge(t *testing.T) {
	who := func(row string, count string) func(string) []string {
		return func(line string) []string {
			switch {
			case strings.HasSuffix(line, "\twho"):
				return []string{row, "\n+\n"}
			case strings.Contains(line, "\tkick\t"):
				return []string{"\n+\n", count}
			}
			return mailboxes(line)
		}
	}
	a := &fakeBackend{addr: "127.0.0.2", password: "secret-2", tcp: who("alice@example.com\t1\timap\t(10)\t(192.0.2.1)\t", "1\t")}
	b := &fakeBackend{addr: "127.0.0.3", password: "secret-3", tcp: who("bob@example.com\t2\timap\t(20 21)\t(192.0.2.2)\t", "2\t")}
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.dial(t)
	c.login(4)
	c.send("\t\twho\n")
	c.expect(hdr + "alice@example.com\t1\timap\t(10)\t(192.0.2.1)\tbob@example.com\t2\timap\t(20 21)\t(192.0.2.2)\t\n+\n")
	c.send("x\tproxy-ttl=5\t\tkick\t*@example.com\n")
	c.expect("\n+\n3\t")
	c.send(mailboxListLine + "\n")
	c.expect("INBOX\t\n+\n")
	if got := b.got(); !slices.Equal(got, []string{"\t\twho", "x\tproxy-ttl=5\t\tkick\t*@example.com"}) {
		t.Errorf("mail2 got %q", got)
	}
}

func TestTCPWhoWithABackendDown(t *testing.T) {
	a := &fakeBackend{addr: "127.0.0.2", password: "secret-2", tcp: func(string) []string { return []string{"alice@example.com\t1\timap\t(10)\t(192.0.2.1)\t", "\n+\n"} }}
	b := &fakeBackend{addr: "127.0.0.3", password: "secret-3", tcp: func(string) []string { return []string{"CLOSE"} }}
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.dial(t)
	c.login(4)
	c.send("\t\twho\n")
	c.expect(hdr + "alice@example.com\t1\timap\t(10)\t(192.0.2.1)\t\n-TEMPFAIL\n")
}

func TestTCPTempFailures(t *testing.T) {
	a := &fakeBackend{addr: "127.0.0.2", password: "secret-2", tcp: func(line string) []string {
		if strings.Contains(line, "carol") {
			return []string{"INB", "CLOSE"}
		}
		return mailboxes(line)
	}}
	b := &fakeBackend{addr: "127.0.0.3", password: "secret-3", accept: "other", tcp: mailboxes}
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.dial(t)
	c.login(4)
	c.send("\t\tOPTION\tlog-passthrough\n")
	c.send("x\tproxy-ttl=5\tnobody@example.com\tmailbox list\t--\n")
	c.expect(hdr + "\x03\xfe\x00L\x04doveadm(127.0.0.1,nobody@example.com): dovproxy: no route: user has no route\n" + toMain + "\n-TEMPFAIL\n")
	c.send("x\tproxy-ttl=5\tcarol@example.net\tmailbox list\t--\n")
	c.expect("INB\x03\xfe\x00L\x04doveadm(127.0.0.1,carol@example.net): dovproxy: backend mail1: EOF\n" + toMain + "\n-TEMPFAIL\n")
	c.send("x\tproxy-ttl=5\tbob@example.com\tmailbox list\t--\n")
	c.expect("\x03\xfe\x00L\x04doveadm(127.0.0.1,bob@example.com): dovproxy: backend mail2: doveadm authentication failed\n" + toMain + "\n-TEMPFAIL\n")
	c.send(mailboxListLine + "\n")
	c.expect("INBOX\t\n+\n")
	if n := a.connCount(); n != 2 {
		t.Errorf("mail1 got %d connections, want a new one after the broken reply", n)
	}
}

func TestTCPInputGoesToTheBackend(t *testing.T) {
	a, b := twoBackends()
	a.tcp = func(line string) []string { return []string{"unused"} }
	users := map[string]string{"input@example.com": "mail1", "bob@example.com": "mail2"}
	tp := newTestProxy(t, users, a, b)
	c := tp.dial(t)
	c.login(4)
	c.send("x\tproxy-ttl=5\tinput@example.com\tsave\t-m\tINBOX\n")
	time.Sleep(50 * time.Millisecond)
	c.send("Subject: x\ty\r\n..dot\r\n.\r\nx\tproxy-ttl=5\tbob@example.com\tmailbox list\t--\n")
	c.expect(hdr + "Subject: x\x01ty\x01n.dot\t\n+\n")
	c.expect("Sent\tINBOX\t\n+\n")
	if got := a.got(); len(got) != 1 {
		t.Errorf("mail1 got %q after save's input", got)
	}
}

// A line the client sends before the reply to the last one ends is the next command:
// it goes to its own user's backend, not to the running command's.
func TestTCPPipelinedLineIsRouted(t *testing.T) {
	a, b := twoBackends()
	a.tcp = func(line string) []string {
		return []string{"INBOX\t", "\n+\n"}
	}
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.dial(t)
	c.login(4)
	c.send("x\tproxy-ttl=5\talice@example.com\tmailbox list\t--\nx\tproxy-ttl=5\tbob@example.com\tmailbox list\t--\n")
	c.expect(hdr + "INBOX\t\n+\n")
	c.expect("Sent\tINBOX\t\n+\n")
	if got := a.got(); len(got) != 1 || !strings.Contains(got[0], "alice@example.com") {
		t.Errorf("mail1 got %q", got)
	}
	if got := b.got(); len(got) != 1 || !strings.Contains(got[0], "bob@example.com") {
		t.Errorf("mail2 got %q", got)
	}
}

// Only mail commands route by their user; -A and -F in a per-user line are refused,
// and the PLAIN line may carry whitespace inside its base64, as Dovecot's decoder
// skips it.
func TestTCPMailCommandsOnly(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.dial(t)
	c.send("VERSION\tdoveadm-server\t1\t4\n")
	c.expect("VERSION\tdoveadm-client\t1\t4\n-\n")
	plain := base64.StdEncoding.EncodeToString([]byte("\x00doveadm\x00" + clientPass))
	c.send("PLAIN\t" + plain[:4] + " \t" + plain[4:] + "\n")
	c.expect("+\n")
	for _, l := range []string{"\talice@example.com\tindexer add\tbob@example.com\tINBOX", "\talice@example.com\treload",
		"\talice@example.com\tdict get\t-u\tbob@example.com\tx"} {
		c.send(l + "\n")
		want := "\n-\n"
		if strings.Contains(l, "indexer") {
			want = hdr + want
		}
		c.expect(want)
	}
	for _, l := range []string{"\talice@example.com\tmailbox list\t-A\t--", "\talice@example.com\tmailbox list\t-sA",
		"\talice@example.com\tfetch\t--all\ttext", "\talice@example.com\tsearch\t-F\t/tmp/users", "\talice@example.com\tmailbox list\t--user-f=x"} {
		c.send(l + "\n")
		c.expect("\n-USAGE\n")
	}
	c.send("\talice@example.com\tmailbox\tlist\t--\t-A\n")
	c.expect("INBOX\t\n+\n")
	if got := a.got(); len(got) != 1 || got[0] != "\talice@example.com\tmailbox\tlist\t--\t-A" {
		t.Errorf("mail1 got %q", got)
	}
	if got := b.got(); len(got) != 0 {
		t.Errorf("mail2 got %q", got)
	}
}

func TestStreamEscapes(t *testing.T) {
	var b strings.Builder
	w := &muxWriter{w: &b, format: formatStream}
	for _, p := range []struct {
		ch   byte
		data string
	}{{0, "a\x03\xfeb\x03c\x03"}, {logChanID, "l\n"}, {0, "\x03"}} {
		if err := w.write(p.ch, []byte(p.data)); err != nil {
			t.Fatal(err)
		}
	}
	want := hdr + "a\x03\xfe\x01\xfeb\x03c\x03\xfe\x01" + "\x03\xfe\x00Ll\n" + toMain + "\x03\xfe\x01"
	if b.String() != want {
		t.Fatalf("stream %q, want %q", b.String(), want)
	}
	m := newMuxReader(bufioReader(b.String()), true)
	var got [2]string
	for {
		ch, data, err := m.next()
		if err != nil {
			break
		}
		if ch == 0 {
			got[0] += string(data)
		} else {
			got[1] += string(data)
		}
	}
	if got[0] != "a\x03\xfeb\x03c\x03\x03" || got[1] != "l\n" {
		t.Errorf("decoded %q", got)
	}
	p := newMuxReader(bufioReader(packetUnknown), true)
	ch, data, err := p.next()
	if err != nil || ch != 'L' || !strings.HasSuffix(string(data), "reload\n") {
		t.Errorf("packet %c %q %v", ch, data, err)
	}
	if ch, data, _ := p.next(); ch != 0 || string(data) != "\n-\n" {
		t.Errorf("packet %c %q", ch, data)
	}
}

func TestSplitTabEscaped(t *testing.T) {
	got := splitTabEscaped("x\tproxy-ttl=5\x01tforward=a\tal\x01nice\x010z\tcmd\x01")
	want := []string{"x", "proxy-ttl=5\tforward=a", "al\nice", "cmd"}
	if !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
	if got := splitTabEscaped(""); got != nil {
		t.Errorf("empty line: %q", got)
	}
	if got := splitTabEscaped("a\x00\tb"); !slices.Equal(got, []string{"a"}) {
		t.Errorf("NUL: %q", got)
	}
}

func TestCCDAS(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"", "", true}, {"", "-", false}, {"-", "", false}, {"-", "-", true}, {"", "a", false}, {"a", "", false},
		{"a", "a", true}, {"a-", "a-", true}, {"a-a", "a-a", true}, {"ca", "ba", false},
		{"camel case", "camel case", true}, {"camel case", "camel-case", true}, {"camel case", "camelCase", true},
		{"camelCase", "camel-case", true}, {"all-users", "allUsers", true}, {"user", "User", false},
		{"user-file", "userFile", true}, {"user", "userFile", false}, {"mailbox list", "mailboxList", true},
	} {
		if got := ccdasEqual(c.a, c.b); got != c.want {
			t.Errorf("ccdasEqual(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestLabels(t *testing.T) {
	var c *Commands
	for in, want := range map[string]string{"mailboxList": "mailbox list", "mailbox-list": "mailbox list", "fetch": "fetch",
		"forceResync": "force-resync", "who": "who", "kick": "kick", "Kick": "other", "zz1": "other", "reload": "other", "x\ny": "other", "": "other"} {
		if got := c.HTTPLabel(in); got != want {
			t.Errorf("HTTPLabel(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"mailbox list": "mailbox list", "mailbox\tlist\tINBOX": "mailbox list", "force-resync": "force-resync",
		"who": "who", "zz1": "other", "mailbox": "other", "reload": "other", "mailbox lis\tt": "other", "mailbox\tlist": "mailbox list",
		"force\tresync": "other", "dsync server": "other"} {
		if got := NewCommands([]string{"quota get"}).TCPLabel(strings.Split(in, "\t")); got != want {
			t.Errorf("TCPLabel(%q) = %q, want %q", in, got, want)
		}
	}
	if got := NewCommands([]string{"quota get"}).TCPLabel([]string{"quota get"}); got != "quota get" {
		t.Errorf("an extra mail command: %q", got)
	}
	dashed, first := NewCommands([]string{"dict-set"}), NewCommands([]string{"quota"})
	for _, c := range []struct{ got, want string }{
		{dashed.TCPLabel([]string{"dict", "set", "f"}), "dict set"},
		{dashed.TCPLabel([]string{"dict set", "f"}), "dict set"},
		{dashed.TCPLabel([]string{"dict-set", "f"}), "dict-set"},
		{dashed.HTTPLabel("dictSet"), "dict set"},
		{dashed.HTTPLabel("dict-set"), "dict set"},
		{first.TCPLabel([]string{"quota", "get"}), "quota get"},
		{first.TCPLabel([]string{"quota", "recalc"}), "quota recalc"},
		{NewCommands([]string{"quota-get"}).HTTPLabel("quotaGet"), "quota get"},
		{NewCommands([]string{"dict-", "dict--set"}).TCPLabel([]string{"dict", "set"}), "other"},
	} {
		if c.got != c.want {
			t.Errorf("label %q, want %q", c.got, c.want)
		}
	}
	for in, want := range map[string]string{"+": "ok", "-TEMPFAIL": "tempfail", "-": "failed", "-REFERRAL x@y": "referral", "-BOGUS": "failed"} {
		if got := resultLabel(in); got != want {
			t.Errorf("resultLabel(%q) = %q", in, got)
		}
	}
}
