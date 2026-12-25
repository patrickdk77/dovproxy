package userdb_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"dovproxy/internal/userdb"
	"dovproxy/internal/userdb/userdbtest"
)

const hs = "VERSION\t1\t4\nSPID\t54\n"

type fake struct {
	path  string
	lines chan string
}

// serve reads the client's VERSION and request lines from each connection, then
// runs fn, which writes what the auth server sends.
func serve(t *testing.T, fn func(c net.Conn)) *fake {
	t.Helper()
	f := &fake{path: filepath.Join(t.TempDir(), "auth-userdb"), lines: make(chan string, 100)}
	ln, err := new(net.ListenConfig).Listen(t.Context(), "unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				for range 2 {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					f.lines <- strings.TrimSuffix(l, "\n")
				}
				fn(c)
			}()
		}
	}()
	return f
}

func write(t *testing.T, c net.Conn, s string) {
	if _, err := io.WriteString(c, s); err != nil && !errors.Is(err, syscall.EPIPE) && !errors.Is(err, syscall.ECONNRESET) {
		t.Error(err)
	}
}

func reply(t *testing.T, s string) func(net.Conn) {
	return func(c net.Conn) { write(t, c, s) }
}

func hang(t *testing.T) func(net.Conn) {
	return func(c net.Conn) {
		write(t, c, hs)
		<-t.Context().Done()
	}
}

func client(path string) *userdb.Client {
	return &userdb.Client{Path: path, Timeout: 5 * time.Second}
}

func lookup(t *testing.T, path, user string) (*userdb.Reply, error) {
	t.Helper()
	return client(path).Lookup(context.Background(), userdb.Request{User: user, Service: "lmtp"})
}

func TestLookupSendsRequest(t *testing.T) {
	bob := userdb.Reply{User: "bob@example.com", Fields: []userdb.Field{{Key: "mail_path", Value: "~/mdbox2/"}, {Key: "uid", Value: "30001"}, {Key: "gid", Value: "30001"}}}
	s := userdbtest.NewServer(t, map[string]userdb.Reply{"Bob@Example.com": bob, "bob@example.com": bob})
	c := client(s.Path)
	rep, err := c.Lookup(context.Background(), userdb.Request{
		User:       "Bob@Example.com",
		Service:    "lmtp",
		RemoteIP:   netip.MustParseAddr("2001:db8::7"),
		LocalIP:    netip.MustParseAddr("192.0.2.10"),
		RemotePort: 40000,
		LocalPort:  24,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.User != "bob@example.com" || !slices.Equal(rep.Fields, bob.Fields) {
		t.Errorf("reply %+v, want %+v", rep, bob)
	}
	if _, err := c.Lookup(context.Background(), userdb.Request{User: "nobody@example.com", Service: "lmtp"}); !errors.Is(err, userdb.ErrNotFound) {
		t.Errorf("missing user: %v", err)
	}
	want := []string{
		"USER\t1\tBob@Example.com\tprotocol=lmtp\tlip=192.0.2.10\tlport=24\trip=2001:db8::7\trport=40000",
		"USER\t1\tnobody@example.com\tprotocol=lmtp",
	}
	if got := s.Requests(); !slices.Equal(got, want) {
		t.Errorf("requests %q, want %q", got, want)
	}
}

func TestLookupSendsVersionFirst(t *testing.T) {
	f := serve(t, reply(t, hs+"NOTFOUND\t1\n"))
	if _, err := lookup(t, f.path, "bob@example.com"); !errors.Is(err, userdb.ErrNotFound) {
		t.Fatal(err)
	}
	if v := <-f.lines; v != "VERSION\t1\t4" {
		t.Errorf("first line %q", v)
	}
}

func TestLookupEscaping(t *testing.T) {
	f := serve(t, reply(t, hs+"USER\t1\ttab\x01tuser@example.com\tmail_path=/a\x01tb\x01nc\tnote=x\x011y\x01rz\x010\tanonymous\n"))
	rep, err := lookup(t, f.path, "a\x01b@example.com")
	if err != nil {
		t.Fatal(err)
	}
	<-f.lines
	if req := <-f.lines; req != "USER\t1\ta\x011b@example.com\tprotocol=lmtp" {
		t.Errorf("request %q", req)
	}
	want := []userdb.Field{{Key: "mail_path", Value: "/a\tb\nc"}, {Key: "note", Value: "x\x01y\rz\x00"}, {Key: "anonymous", Value: ""}}
	if rep.User != "tab\tuser@example.com" || !slices.Equal(rep.Fields, want) {
		t.Errorf("reply %q %q", rep.User, rep.Fields)
	}
}

// user_callback ends local_name with a tab and auth_fields_append starts each
// field with one, so the line holds an empty field.
func TestLookupRepeatedKeys(t *testing.T) {
	f := serve(t, reply(t, hs+"USER\t1\tbob@example.com\tlocal_name=mx.example.com\t\tuid=30001\tuid=30002\tgid=30001\n"))
	rep, err := lookup(t, f.path, "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := []userdb.Field{{Key: "local_name", Value: "mx.example.com"}, {Key: "uid", Value: "30001"}, {Key: "uid", Value: "30002"}, {Key: "gid", Value: "30001"}}
	if !slices.Equal(rep.Fields, want) {
		t.Errorf("fields %q, want %q", rep.Fields, want)
	}
	if v, ok := rep.Get("uid"); !ok || v != "30001" {
		t.Errorf("Get(uid) = %q, %v", v, ok)
	}
	if _, ok := rep.Get("home"); ok {
		t.Error("Get(home) found a field")
	}
}

func TestLookupNotFound(t *testing.T) {
	f := serve(t, reply(t, hs+"NOTFOUND\t1\n"))
	_, err := lookup(t, f.path, "nobody@example.com")
	if !errors.Is(err, userdb.ErrNotFound) || errors.Is(err, userdb.ErrTemp) {
		t.Errorf("NOTFOUND gave %v", err)
	}
}

func TestLookupFail(t *testing.T) {
	for _, tc := range []struct{ line, reason string }{
		{"FAIL\t1\treason=sql: connection refused\n", "sql: connection refused"},
		{"FAIL\t1\n", "lookup failed"},
	} {
		f := serve(t, reply(t, hs+tc.line))
		_, err := lookup(t, f.path, "bob@example.com")
		if !errors.Is(err, userdb.ErrTemp) || errors.Is(err, userdb.ErrNotFound) || !strings.Contains(err.Error(), tc.reason) {
			t.Errorf("%q gave %v", tc.line, err)
		}
	}
}

func TestLookupProtocolErrors(t *testing.T) {
	for _, tc := range []struct{ name, send string }{
		{"another ID", hs + "USER\t2\tbob@example.com\tuid=30001\n"},
		{"ID not a number", hs + "USER\tx\tbob@example.com\n"},
		{"no ID", hs + "NOTFOUND\n"},
		{"unknown reply", hs + "PASS\t1\tuser=bob@example.com\n"},
		{"no user name", hs + "USER\t1\n"},
		{"empty user name", hs + "USER\t1\t\tuid=30001\n"},
		{"empty line", hs + "\n"},
		{"major version 2", "VERSION\t2\t0\nSPID\t54\nUSER\t1\tbob@example.com\n"},
		{"no VERSION", "SPID\t54\nUSER\t1\tbob@example.com\n"},
		{"bad SPID", "VERSION\t1\t4\nSPID\tx\nUSER\t1\tbob@example.com\n"},
		{"closed before the handshake", ""},
		{"closed after the handshake", hs},
		{"closed in the middle of a line", hs + "USER\t1\tbob@exa"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := serve(t, reply(t, tc.send))
			rep, err := lookup(t, f.path, "bob@example.com")
			if !errors.Is(err, userdb.ErrTemp) {
				t.Errorf("got %+v, %v", rep, err)
			}
		})
	}
}

func TestLookupSkipsOtherHandshakeLines(t *testing.T) {
	f := serve(t, reply(t, "VERSION\t1\t5\nCOOKIE\tx\nSPID\t54\nUSER\t1\tbob@example.com\n"))
	if rep, err := lookup(t, f.path, "bob@example.com"); err != nil || rep.User != "bob@example.com" {
		t.Errorf("got %+v, %v", rep, err)
	}
}

func TestLookupAuthClientSocket(t *testing.T) {
	f := serve(t, reply(t, "VERSION\t1\t3\nMECH\tPLAIN\tplaintext\nSPID\t54\nCUID\t7\nCOOKIE\t320f05513c7a46317f6d2576a9e1b1ef\nDONE\n"))
	_, err := lookup(t, f.path, "bob@example.com")
	if !errors.Is(err, userdb.ErrTemp) || !strings.Contains(err.Error(), "auth client socket") {
		t.Errorf("got %v", err)
	}
}

func TestLookupLineLimit(t *testing.T) {
	prefix := "USER\t1\tbob@example.com\tx="
	for _, tc := range []struct {
		n  int
		ok bool
	}{{8191, true}, {8192, false}} {
		f := serve(t, reply(t, hs+prefix+strings.Repeat("a", tc.n-len(prefix))+"\n"))
		_, err := lookup(t, f.path, "bob@example.com")
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, userdb.ErrTemp)) {
			t.Errorf("line of %d bytes: %v", tc.n, err)
		}
	}
}

func TestLookupInvalidName(t *testing.T) {
	s := userdbtest.NewServer(t, nil)
	c := client(s.Path)
	for _, r := range []userdb.Request{
		{User: "bob\t@example.com", Service: "lmtp"},
		{User: "bob\r@example.com", Service: "lmtp"},
		{User: "bob\n@example.com", Service: "lmtp"},
		{User: "bob\x00@example.com", Service: "lmtp"},
		{User: "bob@example.com", Service: "lm\ttp"},
	} {
		if _, err := c.Lookup(context.Background(), r); !errors.Is(err, userdb.ErrNotFound) {
			t.Errorf("%q: %v", r.User, err)
		}
	}
	if reqs := s.Requests(); len(reqs) != 0 {
		t.Errorf("sent %q", reqs)
	}
}

func TestLookupTimeout(t *testing.T) {
	f := serve(t, hang(t))
	start := time.Now()
	_, err := (&userdb.Client{Path: f.path, Timeout: 200 * time.Millisecond}).Lookup(context.Background(), userdb.Request{User: "bob@example.com", Service: "lmtp"})
	if !errors.Is(err, userdb.ErrTemp) || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("got %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestLookupContext(t *testing.T) {
	f := serve(t, hang(t))
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	done := make(chan error, 1)
	go func() {
		_, err := (&userdb.Client{Path: f.path, Timeout: time.Minute}).Lookup(ctx, userdb.Request{User: "bob@example.com", Service: "lmtp"})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, userdb.ErrTemp) || !errors.Is(err, context.Canceled) {
			t.Errorf("got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Lookup ignored the canceled context")
	}
}

// connection_client_connect retries a refused unix connect for a second.
func TestLookupDialRetry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth-userdb")
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	s := userdbtest.NewServer(t, map[string]userdb.Reply{"bob@example.com": {User: "bob@example.com"}})
	time.AfterFunc(300*time.Millisecond, func() {
		if err := os.Rename(s.Path, path); err != nil {
			t.Error(err)
		}
	})
	if rep, err := lookup(t, path, "bob@example.com"); err != nil || rep.User != "bob@example.com" {
		t.Errorf("got %+v, %v", rep, err)
	}

	start := time.Now()
	if _, err := lookup(t, filepath.Join(dir, "missing"), "bob@example.com"); !errors.Is(err, userdb.ErrTemp) {
		t.Errorf("missing socket: %v", err)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("a missing socket took %s", d)
	}
}

func TestLookupServerFail(t *testing.T) {
	s := userdbtest.NewServer(t, map[string]userdb.Reply{"bob@example.com": {User: "bob@example.com"}})
	s.Fail(true)
	if _, err := lookup(t, s.Path, "bob@example.com"); !errors.Is(err, userdb.ErrTemp) {
		t.Errorf("Fail(true): %v", err)
	}
	s.Fail(false)
	if _, err := lookup(t, s.Path, "bob@example.com"); err != nil {
		t.Errorf("Fail(false): %v", err)
	}
}

// Forward fields go after the addresses as auth-master sends them: each value
// tab-escaped and joined with tabs, and the whole tab-escaped once more.
func TestLookupForwardFields(t *testing.T) {
	f := serve(t, reply(t, hs+"NOTFOUND\t1\n"))
	_, err := client(f.path).Lookup(context.Background(), userdb.Request{User: "bob@example.com", Service: "doveadm",
		RemotePort: 40000, ForwardFields: []string{"a=b", "tab\tvalue", ""}})
	if !errors.Is(err, userdb.ErrNotFound) {
		t.Fatal(err)
	}
	<-f.lines
	if req := <-f.lines; req != "USER\t1\tbob@example.com\tprotocol=doveadm\trport=40000\tforward_fields=a=b\x01ttab\x011tvalue\x01t" {
		t.Errorf("request %q", req)
	}
}
