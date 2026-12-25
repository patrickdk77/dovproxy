package userdbtest

import (
	"bufio"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/userdb"
)

// exchange sends lines on a new connection and returns everything the server
// sent until it closed the connection or went quiet.
func exchange(t *testing.T, s *Server, lines ...string) string {
	t.Helper()
	c, err := new(net.Dialer).DialContext(t.Context(), "unix", s.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, strings.Join(lines, "\n")+"\n"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(bufio.NewReader(c))
	return string(b)
}

func TestServerReplies(t *testing.T) {
	s := NewServer(t, map[string]userdb.Reply{
		"Bob@Example.com":    {User: "bob@example.com", Fields: []userdb.Field{{Key: "uid", Value: "30001"}, {Key: "mail_path", Value: "~/a\tb"}}},
		"a\x01b@example.com": {User: "a\x01b@example.com"},
	})
	got := exchange(t, s, "VERSION\t1\t4", "USER\t7\tBob@Example.com\tservice=lmtp", "USER\t8\tbob@example.com\tprotocol=lmtp", "LIST\t9\tuser=B*", "LIST\t10", "USER\t11\ta\x011b@example.com\tprotocol=lmtp")
	_, rest, _ := strings.Cut(got, "\n")
	_, rest, _ = strings.Cut(rest, "\n")
	want := "USER\t7\tbob@example.com\tuid=30001\tmail_path=~/a\x01tb\nNOTFOUND\t8\nLIST\t9\tbob@example.com\nDONE\t9\t\nDONE\t10\t\nUSER\t11\ta\x011b@example.com\n"
	if !strings.HasPrefix(got, "VERSION\t1\t4\nSPID\t") || rest != want {
		t.Errorf("server sent %q", got)
	}
	s.Fail(true)
	got = exchange(t, s, "VERSION\t1\t4", "USER\t1\tBob@Example.com\tprotocol=lmtp", "LIST\t2\tuser=*")
	if !strings.HasSuffix(got, "\nFAIL\t1\nDONE\t2\tfail\n") {
		t.Errorf("Fail(true): server sent %q", got)
	}
	wantReqs := []string{"USER\t7\tBob@Example.com\tservice=lmtp", "USER\t8\tbob@example.com\tprotocol=lmtp", "LIST\t9\tuser=B*", "LIST\t10",
		"USER\t11\ta\x011b@example.com\tprotocol=lmtp",
		"USER\t1\tBob@Example.com\tprotocol=lmtp", "LIST\t2\tuser=*"}
	if r := s.Requests(); !slices.Equal(r, wantReqs) {
		t.Errorf("requests %q", r)
	}
}

// auth-master-connection.c closes the connection on each of these.
func TestServerClosesOnBrokenRequest(t *testing.T) {
	s := NewServer(t, map[string]userdb.Reply{"bob@example.com": {User: "bob@example.com"}})
	for name, lines := range map[string][]string{
		"no VERSION":            {"USER\t1\tbob@example.com\tprotocol=lmtp"},
		"major version 2":       {"VERSION\t2\t0", "USER\t1\tbob@example.com\tprotocol=lmtp"},
		"USER without protocol": {"VERSION\t1\t4", "USER\t1\tbob@example.com", "USER\t2\tbob@example.com\tprotocol=lmtp"},
		"USER without a name":   {"VERSION\t1\t4", "USER\t1", "USER\t2\tbob@example.com\tprotocol=lmtp"},
		"unknown command":       {"VERSION\t1\t4", "CPID\t1", "USER\t2\tbob@example.com\tprotocol=lmtp"},
		"line of 1024 bytes":    {"VERSION\t1\t4", "USER\t1\tbob@example.com\tprotocol=lmtp\tx=" + strings.Repeat("a", 1024-len("USER\t1\tbob@example.com\tprotocol=lmtp\tx=")), "USER\t2\tbob@example.com\tprotocol=lmtp"},
	} {
		if got := exchange(t, s, lines...); strings.Contains(got, "USER\t") {
			t.Errorf("%s: server answered %q", name, got)
		}
	}
	if got := exchange(t, s, "VERSION\t1\t4", "USER\t1\tbob@example.com\tprotocol=lmtp\tx="+strings.Repeat("a", 1023-len("USER\t1\tbob@example.com\tprotocol=lmtp\tx="))); !strings.Contains(got, "USER\t1\tbob@example.com") {
		t.Errorf("line of 1023 bytes: server sent %q", got)
	}
}

// REQUEST answers for the user Logins gives, FAIL for a login it does not know or
// without Logins, and closes on a cookie that is not 32 hex digits.
func TestServerAnswersRequest(t *testing.T) {
	s := NewServer(t, map[string]userdb.Reply{"bob@example.com": {User: "bob@example.com", Fields: []userdb.Field{{Key: "uid", Value: "30001"}}}})
	const cookie = "320f05513c7a46317f6d2576a9e1b1ef"
	if got := exchange(t, s, "VERSION\t1\t4", "REQUEST\t1\t9\t2\t"+cookie); !strings.HasSuffix(got, "\nFAIL\t1\n") {
		t.Errorf("without Logins: %q", got)
	}
	var seen []string
	s.Logins(func(pid, id, c string) (string, bool) {
		seen = append(seen, pid+" "+id+" "+c)
		switch id {
		case "2":
			return "bob@example.com", true
		case "3":
			return "nobody@example.com", true
		}
		return "", false
	})
	got := exchange(t, s, "VERSION\t1\t4", "REQUEST\t1\t9\t2\t"+cookie, "REQUEST\t2\t9\t3\t"+cookie, "REQUEST\t3\t9\t4\t"+cookie)
	if !strings.HasSuffix(got, "\nUSER\t1\tbob@example.com\tuid=30001\nNOTFOUND\t2\nFAIL\t3\n") {
		t.Errorf("server sent %q", got)
	}
	if !slices.Equal(seen, []string{"9 2 " + cookie, "9 3 " + cookie, "9 4 " + cookie}) {
		t.Errorf("Logins got %q", seen)
	}
	for _, c := range []string{"x", cookie[:30], cookie + "a", strings.Repeat("g", 32)} {
		if got := exchange(t, s, "VERSION\t1\t4", "REQUEST\t1\t9\t2\t"+c, "REQUEST\t2\t9\t2\t"+cookie); strings.Contains(got, "USER\t") {
			t.Errorf("cookie %q: %q", c, got)
		}
	}
}

func TestServerFailReason(t *testing.T) {
	s := NewServer(t, map[string]userdb.Reply{"bob@example.com": {User: "bob@example.com"}})
	s.FailReason("Account\tlocked")
	got := exchange(t, s, "VERSION\t1\t4", "USER\t1\tbob@example.com\tprotocol=imap", "LIST\t2\tuser=*")
	if !strings.HasSuffix(got, "\nFAIL\t1\treason=Account\x01tlocked\nDONE\t2\tfail\n") {
		t.Errorf("FailReason: server sent %q", got)
	}
	s.FailReason("")
	if got := exchange(t, s, "VERSION\t1\t4", "USER\t1\tbob@example.com\tprotocol=imap"); !strings.HasSuffix(got, "\nUSER\t1\tbob@example.com\n") {
		t.Errorf("FailReason(\"\"): server sent %q", got)
	}
}
