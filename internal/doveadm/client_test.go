package doveadm

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"dovproxy/internal/route"
)

func clientFor(t *testing.T, f *fakeBackend) (*Client, route.Backend) {
	t.Helper()
	tcpPort, _ := startBackends(t, f)
	cfg := &Config{
		Secrets: func(local, remote netip.Addr) Secrets {
			if local.String() == f.addr {
				return Secrets{Password: f.password}
			}
			return Secrets{}
		},
		TCPPort: tcpPort, Connect: 2 * time.Second,
	}
	return NewClient(cfg), route.Backend{ID: "mail1", Address: f.addr}
}

// The calls the move and fence code use: kick's count comes after the reply, who sums
// the user's connections, who -1 rows carry anvil's alternative username fields, and
// anvil's PID comes from process status.
func TestClientKickWhoProcessesAnvil(t *testing.T) {
	f := &fakeBackend{addr: "127.0.0.21", password: "pw", tcp: func(line string) []string {
		switch line {
		case "\t\tkick\t--\talice@example.com":
			return []string{"\n+\n", "2\t"}
		case "\t\tkick\t--\tAlice@Example.com":
			return []string{"\n+\n1\t"}
		case "\t\twho\t--\tnobody@example.com":
			return []string{"\n+\n"}
		case "\t\tkick\t--\tnobody@example.com":
			return []string{"\n+\n0\t"}
		case "\t\twho\t--\tal*ce@example.com":
			return []string{"Alice@Example.com\t2\timap\t(10 11)\t(192.0.2.5)\t", "alice@example.com\t1\tpop3\t(12)\t()\t\n+\n"}
		case "\t\twho\t-1":
			return []string{"alice@example.com\timap\t10\t192.0.2.5\t\talt-a\t" +
				"bob@example.com\tlmtp\t13\t\t\t\t\n+\n"}
		case "\t\tprocess\tstatus\tanvil":
			// Rows after the status line, as the doveadm server sends them on a
			// connection's second command, in the same flush.
			return []string{"\n+\nanvil\t42\t0\t1\t0\t1766300000\t0\t"}
		}
		return []string{"\n-NOTFOUND\n"}
	}}
	c, b := clientFor(t, f)
	ctx := t.Context()
	if n, err := c.Kick(ctx, b, "alice@example.com"); err != nil || n != 3 {
		t.Errorf("kick: %d %v", n, err)
	}
	if n, err := c.Kick(ctx, b, "nobody@example.com"); err != nil || n != 0 {
		t.Errorf("kick nobody: %d %v", n, err)
	}
	if n, err := c.Who(ctx, b, "alice@example.com"); err != nil || n != 3 {
		t.Errorf("who: %d %v", n, err)
	}
	ps, err := c.Processes(ctx, b)
	want := []Process{{"alice@example.com", "imap", 10}, {"bob@example.com", "lmtp", 13}}
	if err != nil || !reflect.DeepEqual(ps, want) {
		t.Errorf("processes: %+v %v", ps, err)
	}
	if pid, err := c.AnvilPID(ctx, b); err != nil || pid != 42 {
		t.Errorf("anvil pid: %d %v", pid, err)
	}
	var se *StatusError
	if _, err := c.Who(ctx, b, "carol@example.net"); !errors.As(err, &se) || se.Status != "-NOTFOUND" {
		t.Errorf("who failing: %v", err)
	}
}

// A user who logged in as RJ@example.com has sessions anvil keeps under that name.
// who finds them for rj@example.com, and Kick kicks them by the name who lists.
// whoMask sends a '*' for 'i' and 'k' because strings.ToLower makes them of U+0130 and
// U+212A. A Go release that maps another rune to ASCII fails here.
func TestToLowerMakesASCIIOfOnlyTwoRunes(t *testing.T) {
	var got []rune
	for r := rune(utf8.RuneSelf); r <= unicode.MaxRune; r++ {
		if l := strings.ToLower(string(r)); strings.IndexFunc(l, func(c rune) bool { return c < utf8.RuneSelf }) >= 0 {
			got = append(got, r)
		}
	}
	if want := []rune{0x0130, 0x212A}; !slices.Equal(got, want) {
		t.Errorf("strings.ToLower makes ASCII of %U, want %U", got, want)
	}
}

func TestKickKicksTheNamesWhoLists(t *testing.T) {
	var kicked []string
	f := &fakeBackend{addr: "127.0.0.22", password: "pw", tcp: func(line string) []string {
		switch line {
		case "\t\twho\t--\trj@example.com":
			return []string{"RJ@example.com\t3\timap\t(10 11 12)\t(192.0.2.7)\t\n+\n"}
		case "\t\tkick\t--\trj@example.com":
			kicked = append(kicked, "rj@example.com")
			return []string{"\n+\n0\t"}
		case "\t\tkick\t--\tRJ@example.com":
			kicked = append(kicked, "RJ@example.com")
			return []string{"\n+\n3\t"}
		case "\t\twho\t--\t*va@example.com":
			return []string{"\u00c9va@example.com\t1\timap\t(13)\t(192.0.2.8)\t", "Xva@example.com\t1\timap\t(14)\t(192.0.2.9)\t\n+\n"}
		case "\t\tkick\t--\t\u00e9va@example.com":
			kicked = append(kicked, "\u00e9va@example.com")
			return []string{"\n+\n0\t"}
		case "\t\tkick\t--\t\u00c9va@example.com":
			kicked = append(kicked, "\u00c9va@example.com")
			return []string{"\n+\n1\t"}
		case "\t\tkick\t--\ttemp@example.com":
			kicked = append(kicked, "temp@example.com")
			return []string{"\n+\n0\t"}
		case "\t\twho\t--\t*@example.com":
			return []string{"\u039d\u0399\u039a\u039f\u03a3@example.com\t1\timap\t(15)\t(192.0.2.10)\t",
				"\u03bd\u03b9\u03ba\u03bf\u03c2@example.com\t1\timap\t(16)\t(192.0.2.11)\t\n+\n"}
		case "\t\tkick\t--\t\u03bd\u03b9\u03ba\u03bf\u03c3@example.com":
			kicked = append(kicked, "\u03bd\u03b9\u03ba\u03bf\u03c3@example.com")
			return []string{"\n+\n0\t"}
		case "\t\tkick\t--\t\u039d\u0399\u039a\u039f\u03a3@example.com":
			kicked = append(kicked, "\u039d\u0399\u039a\u039f\u03a3@example.com")
			return []string{"\n+\n1\t"}
		case "\t\twho\t--\t*brah*m@example.com":
			return []string{"\u0130brahim@example.com\t1\timap\t(17)\t(192.0.2.12)\t\n+\n"}
		case "\t\tkick\t--\tibrahim@example.com":
			kicked = append(kicked, "ibrahim@example.com")
			return []string{"\n+\n0\t"}
		case "\t\tkick\t--\t\u0130brahim@example.com":
			kicked = append(kicked, "\u0130brahim@example.com")
			return []string{"\n+\n1\t"}
		}
		return []string{"\n-NOTFOUND\n"}
	}}
	c, b := clientFor(t, f)
	ctx := t.Context()
	if n, err := c.Kick(ctx, b, "rj@example.com"); err != nil || n != 3 {
		t.Errorf("kick: %d %v", n, err)
	}
	// Dovecot folds only ASCII case, so who goes out with a '*' for the non-ASCII
	// letter, and only the rows that fold to the user count.
	if n, err := c.Who(ctx, b, "\u00e9va@example.com"); err != nil || n != 1 {
		t.Errorf("who \u00e9va: %d %v", n, err)
	}
	if n, err := c.Kick(ctx, b, "\u00e9va@example.com"); err != nil || n != 1 {
		t.Errorf("kick \u00e9va: %d %v", n, err)
	}
	// A failed who still kicks the user, and the error goes back so the caller tries
	// again.
	var se *StatusError
	if n, err := c.Kick(ctx, b, "temp@example.com"); !errors.As(err, &se) || n != 0 {
		t.Errorf("kick with who failing: %d %v", n, err)
	}
	// The rows count by routing key: final sigma is another account, though
	// strings.EqualFold would match it.
	if n, err := c.Who(ctx, b, "\u03bd\u03b9\u03ba\u03bf\u03c3@example.com"); err != nil || n != 1 {
		t.Errorf("who sigma: %d %v", n, err)
	}
	if n, err := c.Kick(ctx, b, "\u03bd\u03b9\u03ba\u03bf\u03c3@example.com"); err != nil || n != 1 {
		t.Errorf("kick sigma: %d %v", n, err)
	}
	// strings.ToLower makes 'i' of U+0130, so the key is ASCII and who still goes out
	// with a '*' for each 'i'.
	if n, err := c.Who(ctx, b, "ibrahim@example.com"); err != nil || n != 1 {
		t.Errorf("who ibrahim: %d %v", n, err)
	}
	if n, err := c.Kick(ctx, b, "ibrahim@example.com"); err != nil || n != 1 {
		t.Errorf("kick ibrahim: %d %v", n, err)
	}
	want := []string{"rj@example.com", "RJ@example.com", "\u00e9va@example.com", "\u00c9va@example.com", "temp@example.com",
		"\u03bd\u03b9\u03ba\u03bf\u03c3@example.com", "\u039d\u0399\u039a\u039f\u03a3@example.com", "ibrahim@example.com", "\u0130brahim@example.com"}
	if !slices.Equal(kicked, want) {
		t.Errorf("kicked %q, want %q", kicked, want)
	}
}

func TestWhoOneColumns(t *testing.T) {
	for _, c := range []struct {
		v    []string
		want int
		ok   bool
	}{
		{nil, 5, true},
		{[]string{"a@example.com", "imap", "10", "192.0.2.5", ""}, 5, true},
		{[]string{"a@example.com", "imap", "10", "192.0.2.5", "", "b@example.com", "pop3", "11", "", "198.51.100.1"}, 5, true},
		{[]string{"a@example.com", "imap", "10", "", "", "x", "b@example.com", "pop3", "11", "", "", "y"}, 6, true},
		{[]string{"a@example.com", "imap", "pid", "", ""}, 0, false},
		{[]string{"a@example.com", "imap", "10", "not-an-ip", ""}, 0, false},
	} {
		k, ok := whoOneColumns(c.v)
		if ok != c.ok || (ok && k != c.want) {
			t.Errorf("%q: %d %v, want %d %v", c.v, k, ok, c.want, c.ok)
		}
	}
}

// Run gives the values unescaped and a failed command as a reply. Each command gets a
// connection of its own, since the server's rows can trail the status line on a reused
// one.
func TestClientRunOwnConnections(t *testing.T) {
	f := &fakeBackend{addr: "127.0.0.22", password: "pw", tcp: func(line string) []string {
		switch line {
		case "\tbob@example.com\tmailbox list":
			return []string{"INBOX\t", "a\x01tb\t\n+\n"}
		case "\tbob@example.com\tpurge":
			return []string{"\x03\xfe\x00L\x04doveadm(bob@example.com): Error: no\n\x03\xfe\x00\x00\n-TEMPFAIL\n"}
		}
		return nil
	}}
	c, b := clientFor(t, f)
	r, err := c.Run(t.Context(), b, "bob@example.com", []string{"mailbox", "list"})
	if err != nil || !r.OK() || !reflect.DeepEqual(r.Values, []string{"INBOX", "a\tb"}) {
		t.Fatalf("run: %+v %v", r, err)
	}
	r, err = c.Run(t.Context(), b, "bob@example.com", []string{"purge"})
	if err != nil || r.OK() || r.Status != "-TEMPFAIL" || string(r.Log) != "\x04doveadm(bob@example.com): Error: no\n" {
		t.Fatalf("failed run: %+v %v", r, err)
	}
	f.mu.Lock()
	conns := f.conns
	f.mu.Unlock()
	if conns != 2 {
		t.Errorf("%d connections for two commands", conns)
	}
}

// A canceled context ends a command that waits on its backend.
func TestClientStopsWithTheContext(t *testing.T) {
	f := &fakeBackend{addr: "127.0.0.23", password: "pw", tcp: func(line string) []string {
		time.Sleep(3 * time.Second)
		return []string{"\n+\n"}
	}}
	c, b := clientFor(t, f)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Run(ctx, b, "bob@example.com", []string{"purge"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a canceled command: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the command took %s after its context ended", d)
	}
}

// abort ends a command even when the read that follows sets a new deadline, as the
// reads of a streaming reply do between two packets.
func TestAbortOutlastsTheNextReadDeadline(t *testing.T) {
	f := &fakeBackend{addr: "127.0.0.24", password: "pw", tcp: func(string) []string {
		time.Sleep(3 * time.Second)
		return []string{"\n+\n"}
	}}
	tcpPort, _ := startBackends(t, f)
	cfg := &Config{Secrets: func(netip.Addr, netip.Addr) Secrets { return Secrets{Password: "pw"} }, TCPPort: tcpPort, Connect: 2 * time.Second}
	bc, err := dialTCP(t.Context(), cfg, route.Backend{ID: "mail1", Address: f.addr})
	if err != nil {
		t.Fatal(err)
	}
	defer bc.close()
	if err := bc.send("\tbob@example.com\tpurge"); err != nil {
		t.Fatal(err)
	}
	bc.abort()
	start := time.Now()
	if _, err := bc.read(nil, nil); err == nil {
		t.Error("the aborted command got its reply")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("the aborted read took %s", d)
	}
}

func TestClientWithoutConfig(t *testing.T) {
	p := &Proxy{}
	if _, err := p.Client().Run(t.Context(), route.Backend{ID: "mail1", Address: "192.0.2.1"}, "", []string{"who"}); !errors.Is(err, ErrNoConfig) {
		t.Errorf("run without a config: %v", err)
	}
}

// A doveadm server process that served a command before sends the rows of who -1 and
// process status after the status line, and the status line in a packet of its own, as
// Dovecot 2.4.5 did with restart_request_count = 1000. The client and the TCP proxy's
// who read on past the status line.
func TestOutputAfterTheStatusInALaterPacket(t *testing.T) {
	f := &fakeBackend{addr: "127.0.0.21", password: "pw", tcp: func(line string) []string {
		switch {
		case strings.HasSuffix(line, "\twho\t-1"):
			return []string{"alice@example.com\timap\t13\t192.0.2.5\t\t", "\n+\n", "bob@example.com\timap\t15\t192.0.2.5\t\t"}
		case strings.HasSuffix(line, "\tprocess\tstatus\tanvil"):
			return []string{"\n+\n", "anvil\t42\t0\t1\t0\t1766300000\t0\t"}
		}
		return []string{"\n-NOTFOUND\n"}
	}}
	c, b := clientFor(t, f)
	ps, err := c.Processes(t.Context(), b)
	if want := []Process{{"alice@example.com", "imap", 13}, {"bob@example.com", "imap", 15}}; err != nil || !reflect.DeepEqual(ps, want) {
		t.Errorf("processes: %+v %v", ps, err)
	}
	if pid, err := c.AnvilPID(t.Context(), b); err != nil || pid != 42 {
		t.Errorf("anvil pid: %d %v", pid, err)
	}
	if r, err := c.Run(t.Context(), b, "", []string{"who", "-1"}); err != nil || len(r.Values) != 10 {
		t.Errorf("run: %+v %v", r, err)
	}

	g := &fakeBackend{addr: "127.0.0.2", password: "secret-2", tcp: f.tcp}
	h := &fakeBackend{addr: "127.0.0.3", password: "secret-3", tcp: f.tcp}
	tp := newTestProxy(t, testUsers, g, h)
	cl := tp.dial(t)
	cl.login(4)
	row := "alice@example.com\timap\t13\t192.0.2.5\t\tbob@example.com\timap\t15\t192.0.2.5\t\t"
	cl.send("\t\twho\t-1\n")
	cl.expect(hdr + row + row + "\n+\n")
}

// What follows a status line is read whole, past 64 KiB, up to maxBody, the bound of an
// answer. Past it the command fails rather than come back short: through the client,
// and through the TCP proxy for a user's command and for who.
func TestOutputAfterTheStatusUpToTheAnswerBound(t *testing.T) {
	rows := strings.Repeat("alice@example.com\timap\t13\t192.0.2.5\t\t", 3000)
	tcp := func(line string) []string {
		if strings.HasSuffix(line, "\twho\t-1") {
			return []string{"bob@example.com\timap\t15\t192.0.2.5\t\t", "\n+\n", rows}
		}
		return []string{"\n+\n" + rows}
	}
	f := &fakeBackend{addr: "127.0.0.21", password: "pw", tcp: tcp}
	c, b := clientFor(t, f)
	if ps, err := c.Processes(t.Context(), b); err != nil || len(ps) != 3001 || ps[0].User != "bob@example.com" || ps[3000].User != "alice@example.com" {
		t.Errorf("processes: %d rows, %v", len(ps), err)
	}
	setVar(t, &maxBody, int64(len(rows)-1))
	if ps, err := c.Processes(t.Context(), b); !errors.Is(err, errTrailingTooLarge) {
		t.Errorf("past the bound: %d rows, %v", len(ps), err)
	}

	g := &fakeBackend{addr: "127.0.0.2", password: "secret-2", tcp: tcp}
	h := &fakeBackend{addr: "127.0.0.3", password: "secret-3", tcp: tcp}
	tp := newTestProxy(t, testUsers, g, h)
	cl := tp.dial(t)
	cl.login(4)
	cl.send(mailboxListLine + "\n")
	cl.expect(hdr + "\n-TEMPFAIL\n")
	cl.send("\t\twho\t-1\n")
	cl.expect("\n-TEMPFAIL\n")
}

// A connection that ends while the output after a status line comes fails the command,
// so a cut list never passes for the whole one: through the client, and through the
// TCP proxy's who.
func TestOutputAfterTheStatusCutOff(t *testing.T) {
	tcp := func(line string) []string {
		return []string{"\n+\nalice@example.com\timap\t13\t192.0.2.5\t\t", "CLOSE"}
	}
	f := &fakeBackend{addr: "127.0.0.21", password: "pw", tcp: tcp}
	c, b := clientFor(t, f)
	if ps, err := c.Processes(t.Context(), b); err == nil {
		t.Errorf("processes: %d rows, no error", len(ps))
	}
	g := &fakeBackend{addr: "127.0.0.2", password: "secret-2", tcp: tcp}
	h := &fakeBackend{addr: "127.0.0.3", password: "secret-3", tcp: tcp}
	tp := newTestProxy(t, testUsers, g, h)
	cl := tp.dial(t)
	cl.login(4)
	cl.send("\t\twho\t-1\n")
	cl.expect(hdr + "\n-TEMPFAIL\n")
}

// The reads after a status line stop trailingLimit after it in all, whatever the backend
// still sends: log lines that never stop, output that comes in under the quiet time, or
// log lines in place of kick's count. The command fails as for too much output, through
// the client and through the TCP proxy's who, kick and per-user commands.
func TestOutputAfterTheStatusBoundedInTime(t *testing.T) {
	setVar(t, &trailingLimit, 600*time.Millisecond)
	const logLine = "\x03\xfe\x00Ldoveadm(127.0.0.1): Info: still running\n"
	// endless answers a command line that holds cmd with reply and then sends more every
	// 50 ms, for 5 s at most.
	endless := func(cmd, reply, more string) func(string, net.Conn) bool {
		return func(line string, c net.Conn) bool {
			if !strings.Contains(line, cmd) {
				return false
			}
			if _, err := io.WriteString(c, hdr+reply); err != nil {
				return true
			}
			for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
				if _, err := io.WriteString(c, more); err != nil {
					break
				}
			}
			return true
		}
	}
	plain := func(string) []string { return []string{"\n+\n"} }
	took := func(what string, start time.Time) {
		if d := time.Since(start); d < trailingLimit || d > trailingLimit+2*time.Second {
			t.Errorf("%s: failed after %v", what, d)
		}
	}
	for _, c := range []struct {
		name string
		raw  func(string, net.Conn) bool
		run  func(*Client, route.Backend) error
	}{
		{"log lines after who", endless("\twho\t-1", "\n+\n", logLine), func(c *Client, b route.Backend) error {
			_, err := c.Processes(t.Context(), b)
			return err
		}},
		{"output after who", endless("\twho\t-1", "\n+\n", toMain+"x"), func(c *Client, b route.Backend) error {
			_, err := c.Processes(t.Context(), b)
			return err
		}},
		{"log lines for kick's count", endless("\tkick\t", "\n+\n", logLine), func(c *Client, b route.Backend) error {
			_, err := c.KickAll(t.Context(), b)
			return err
		}},
	} {
		f := &fakeBackend{addr: "127.0.0.21", password: "pw", tcp: plain, raw: c.raw}
		cl, b := clientFor(t, f)
		start := time.Now()
		if err := c.run(cl, b); !errors.Is(err, errTrailingTooLarge) {
			t.Errorf("%s: %v", c.name, err)
		}
		took(c.name, start)
	}

	for _, c := range []struct{ name, line, cmd, reply string }{
		{"who", "\t\twho\t-1", "\twho\t-1", "\n+\n"},
		{"kick", "\t\tkick\t*", "\tkick\t", "\n+\n"},
		{"a user's command", mailboxListLine, "\tmailbox list\t", "\n+\nINBOX\t"},
	} {
		raw := endless(c.cmd, c.reply, logLine)
		g := &fakeBackend{addr: "127.0.0.2", password: "secret-2", tcp: plain, raw: raw}
		h := &fakeBackend{addr: "127.0.0.3", password: "secret-3", tcp: plain, raw: raw}
		tp := newTestProxy(t, testUsers, g, h)
		cl := tp.dial(t)
		cl.login(4)
		start := time.Now()
		cl.send(c.line + "\n")
		cl.expect(hdr + "\n-TEMPFAIL\n")
		took(c.name, start)
	}
}

// The output a client keeps before a status line has the bound of the output after it.
func TestOutputBeforeTheStatusBounded(t *testing.T) {
	rows := strings.Repeat("alice@example.com\timap\t13\t192.0.2.5\t\t", 300)
	f := &fakeBackend{addr: "127.0.0.21", password: "pw", tcp: func(string) []string { return []string{rows + "\n+\n"} }}
	c, b := clientFor(t, f)
	if ps, err := c.Processes(t.Context(), b); err != nil || len(ps) != 300 {
		t.Errorf("processes: %d rows, %v", len(ps), err)
	}
	setVar(t, &maxBody, int64(len(rows)-1))
	if ps, err := c.Processes(t.Context(), b); !errors.Is(err, errReplyTooLarge) {
		t.Errorf("past the bound: %d rows, %v", len(ps), err)
	}
}

// The log channel's bytes before a reply's status line, which read keeps for the caller,
// get the same bound as the output.
func TestLogsBeforeTheStatusBounded(t *testing.T) {
	logs := strings.Repeat("doveadm(alice@example.com): Info: a log line\n", 300)
	f := &fakeBackend{addr: "127.0.0.21", password: "pw", tcp: func(string) []string {
		return []string{"\x03\xfe\x00L" + logs + toMain + "\n+\n"}
	}}
	c, b := clientFor(t, f)
	if ps, err := c.Processes(t.Context(), b); err != nil || len(ps) != 0 {
		t.Errorf("processes: %d rows, %v", len(ps), err)
	}
	setVar(t, &maxBody, int64(len(logs)-1))
	if ps, err := c.Processes(t.Context(), b); !errors.Is(err, errReplyTooLarge) {
		t.Errorf("past the bound: %d rows, %v", len(ps), err)
	}
}

// Kick and Who refuse a name with '*' or '?', which doveadm takes as a mask of other
// users too, a name doveadm reads as an address or a network, and a name with a NUL,
// which doveadm reads only up to the NUL, before they connect; KickAll kicks every user.
// Any other name goes after "--", so one that starts with "-" is not read as an option.
// The names doveadm reads as networks are the ones Dovecot 2.4.5's doveadm kick refused
// next to a second network, the others the ones it took as users. A link-local address
// with an interface name, the empty one included, is refused whatever the interfaces:
// the kick took %lo%lo, % and %:x as users until lo had the alternative names lo%lo
// and "", and %net1 since no interface had that name. An address part of 255 bytes or
// more is never an address.
func TestClientKickWhoRefuseMaskNames(t *testing.T) {
	f := &fakeBackend{addr: "127.0.0.21", password: "pw", tcp: func(line string) []string {
		if strings.HasPrefix(line, "\t\tkick\t") {
			return []string{"\n+\n4\t"}
		}
		return []string{"\n+\n"}
	}}
	c, b := clientFor(t, f)
	// No documentation range is link-local, so these addresses are built from their bytes.
	v6 := func(b0, b1 byte) string { return netip.AddrFrom16([16]byte{0: b0, 1: b1, 15: 1}).String() }
	ll, mc, mc12 := v6(0xfe, 0x80), v6(0xff, 0x02), v6(0xff, 0x12)
	mapped := netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 169, 13: 254, 14: 1, 15: 1}).String()
	long := func(n int) string { return ll + "%lo:" + strings.Repeat("x", n-len(ll)-4) }
	refused := []string{"a*b@example.com", "a?b@example.com", "192.0.2.5", "192.0.2.0/24", "2001:db8::1", "[2001:db8::1]",
		"2001:db8::/32", "[2001:db8::1]/64", "192.514", "192.0.512", "0xc0000205", "192.0.2.08", "192.0.2.010",
		"192.0.2.5/32", "192.0.2.5/024", "2001:db8::1%5", "2001:db8::/0", "192.0.2.0/0", "192.0.2.5\x00x",
		"192.0.2.5/24\x00x", "123\x00x", "bob@example.com\x00x", "\x00", ll + "%lo", ll + "%net1", mc + "%lo",
		mc + "%net1", mc12 + "%lo", "[" + ll + "%net1]", ll + "%net1/64", ll + "%1x", ll + "%lo%lo", "2001:db8::1%01",
		ll + "%", ll + "%:x", long(254), "[" + long(254) + "]", long(254) + "/64"}
	for _, u := range refused {
		if _, err := c.Kick(t.Context(), b, u); !errors.Is(err, ErrMaskName) {
			t.Errorf("kick %q: %v", u, err)
		}
		if _, err := c.Who(t.Context(), b, u); !errors.Is(err, ErrMaskName) {
			t.Errorf("who %q: %v", u, err)
		}
	}
	if n := f.connCount(); n != 0 {
		t.Errorf("%d connections for refused names", n)
	}
	for u, want := range map[string]string{
		"a*b@example.com": "user a*b@example.com: doveadm would read its name as a mask, an address or a network",
		"192.0.2.5":       "user 192.0.2.5: doveadm would read its name as a mask, an address or a network",
	} {
		if _, err := c.Kick(t.Context(), b, u); errText(err) != want {
			t.Errorf("kick %s: %q, want %q", u, errText(err), want)
		}
	}
	if n, err := c.KickAll(t.Context(), b); err != nil || n != 4 {
		t.Errorf("kick all: %d %v", n, err)
	}
	taken := []string{"3221225989", "030000001005", "192.0.2.5/33", "192.0.2.5/", "192.0.2.5/+24", "/24", "192.0.2.4.5",
		" 192.0.2.4", "192.0.2.4 ", "2001:db8::1%lo", "-h192.0.2.1", "-1", "192.0.2.4/0x10", "1e5", "4294967296",
		"2001:db8::1%", ll + "%lo/200", "2001:db8::1%4294967296", "2001:db8:fe80::1%lo", "2001:db8:ff02::1%lo", mapped + "%lo",
		long(255), "[" + long(255) + "]", long(255) + "/64"}
	want := append(make([]string, 0, 1+3*len(taken)), "\t\tkick\t*")
	for _, u := range taken {
		if _, err := c.Kick(t.Context(), b, u); err != nil {
			t.Errorf("kick %q: %v", u, err)
		}
		if _, err := c.Who(t.Context(), b, u); err != nil {
			t.Errorf("who %q: %v", u, err)
		}
		want = append(want, "\t\twho\t--\t"+tabEscape(u), "\t\tkick\t--\t"+tabEscape(u), "\t\twho\t--\t"+tabEscape(u))
	}
	if got := f.got(); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Sync has the old backend run doveadm sync of the user with the new backend's ssl
// doveadm listener over tcps; a failed sync is its status, and no listener is an
// error before any command.
func TestClientSync(t *testing.T) {
	f := &fakeBackend{addr: "127.0.0.21", password: "pw", tcp: func(line string) []string {
		switch line {
		case "\talice@example.com\tsync\t-l\t30\ttcps:mail2.example.net:24245":
			return []string{"\n+\n"}
		case "\tbob@example.com\tsync\t-l\t30\ttcps:[2001:db8::12]:24245":
			return []string{"\n-TEMPFAIL\n"}
		}
		return []string{"\n-NOTFOUND\n"}
	}}
	c, b := clientFor(t, f)
	if err := c.Sync(t.Context(), b, route.Backend{ID: "mail2", Address: "192.0.2.12"}, "mail2.example.net:24245", "alice@example.com"); err != nil {
		t.Errorf("sync: %v", err)
	}
	var se *StatusError
	if err := c.Sync(t.Context(), b, route.Backend{ID: "mail3", Address: "2001:db8::12"}, "[2001:db8::12]:24245", "bob@example.com"); !errors.As(err, &se) || se.Status != "-TEMPFAIL" {
		t.Errorf("failed sync: %v", err)
	}
	if err := c.Sync(t.Context(), b, route.Backend{ID: "mail3", Address: "2001:db8::12"}, "", "bob@example.com"); !errors.Is(err, errNoListener) {
		t.Errorf("a sync with no listener: %v", err)
	}
	if got := f.got(); len(got) != 2 {
		t.Errorf("lines %q", got)
	}
}
