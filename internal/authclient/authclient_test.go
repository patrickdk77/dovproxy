package authclient

import (
	"bufio"
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const handshake = "VERSION\t1\t4\n" +
	"MECH\tPLAIN\tplaintext\n" +
	"MECH\tLOGIN\tplaintext\n" +
	"MECH\tSCRAM-SHA-256\tmutual-auth\n" +
	"MECH\tDOVECOT-TOKEN\tprivate\n" +
	"MECH\tSCRAM-SHA-256-PLUS\tmutual-auth\tchannel-binding\n" +
	"SPID\t54\nCUID\t1\nCOOKIE\t320f05513c7a46317f6d2576a9e1b1ef\nDONE\n"

type fakeServer struct {
	t     *testing.T
	path  string
	ln    net.Listener
	lines chan string
	conns chan net.Conn
}

func newFake(t *testing.T, script func(r *bufio.Reader, c net.Conn, lines chan<- string)) *fakeServer {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth-client")
	ln, err := new(net.ListenConfig).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeServer{t: t, path: path, ln: ln, lines: make(chan string, 100), conns: make(chan net.Conn, 10)}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.conns <- c
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				for i := 0; i < 2; i++ {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					f.lines <- strings.TrimSuffix(l, "\n")
				}
				if _, err := c.Write([]byte(handshake)); err != nil {
					t.Error(err)
					return
				}
				script(r, c, f.lines)
			}()
		}
	}()
	return f
}

func next(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case l := <-ch:
		return l
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a client line")
		return ""
	}
}

func TestHandshake(t *testing.T) {
	f := newFake(t, func(r *bufio.Reader, c net.Conn, lines chan<- string) {})
	c := &Client{Path: f.path, Timeout: 5 * time.Second}
	hs, err := c.Probe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if v := next(t, f.lines); v != "VERSION\t1\t3" {
		t.Errorf("client sent %q, want VERSION 1 3", v)
	}
	if v := next(t, f.lines); !strings.HasPrefix(v, "CPID\t") {
		t.Errorf("client sent %q, want CPID", v)
	}
	if hs.Minor != 4 || hs.SPID != "54" || len(hs.Mechs) != 5 {
		t.Fatalf("handshake %+v", hs)
	}
	if !hs.Mechs[3].Has("private") || hs.Mechs[3].Name != "DOVECOT-TOKEN" {
		t.Errorf("private flag lost: %+v", hs.Mechs[3])
	}
	if !hs.Mechs[4].Has("channel-binding") || hs.Mechs[4].Has("private") {
		t.Errorf("flags %+v", hs.Mechs[4])
	}
}

func TestBadServerVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth-client")
	ln, err := new(net.ListenConfig).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if _, err := c.Write([]byte("VERSION\t2\t0\nDONE\n")); err != nil {
			t.Error(err)
		}
		time.Sleep(time.Second)
		_ = c.Close()
	}()
	c := &Client{Path: path, Timeout: 2 * time.Second}
	if _, err := c.Probe(context.Background()); err == nil {
		t.Fatal("major version 2 accepted")
	}
}

func TestAuthExchangeWithChannelBinding(t *testing.T) {
	f := newFake(t, func(r *bufio.Reader, c net.Conn, lines chan<- string) {
		l, _ := r.ReadString('\n')
		lines <- strings.TrimSuffix(l, "\n")
		id := strings.Split(l, "\t")[1]
		if _, err := c.Write([]byte("CONT\t" + id + "\tc2VydmVyLWZpcnN0\tchannel_binding=tls-exporter\n")); err != nil {
			t.Error(err)
			return
		}
		l, _ = r.ReadString('\n')
		lines <- strings.TrimSuffix(l, "\n")
		if _, err := c.Write([]byte("OK\t" + id + "\tuser=scram@example.com\toriginal_user=Scram@Example.COM\n")); err != nil {
			t.Error(err)
			return
		}
		_, _ = r.ReadString('\n')
	})
	c := &Client{Path: f.path, Timeout: 5 * time.Second}
	ir := "cD10bHMtZXhwb3J0ZXIsLG49c2NyYW0="
	params := []Param{KV("protocol", "imap"), KV("lip", "192.0.2.1"), KV("local_name", "a\tb"), Flag("secured"), KV("session", "s1")}
	req, rep, err := c.Start(context.Background(), "SCRAM-SHA-256-PLUS", params, &ir)
	if err != nil {
		t.Fatal(err)
	}
	next(t, f.lines)
	next(t, f.lines)
	auth := next(t, f.lines)
	want := "AUTH\t1\tSCRAM-SHA-256-PLUS\tprotocol=imap\tlip=192.0.2.1\tlocal_name=a\x01tb\tsecured\tsession=s1\tresp=" + ir
	if auth != want {
		t.Errorf("AUTH line\n got %q\nwant %q", auth, want)
	}
	if rep.Kind != "CONT" || rep.Data != "c2VydmVyLWZpcnN0" {
		t.Fatalf("reply %+v", rep)
	}
	if cb, _ := rep.Get("channel_binding"); cb != "tls-exporter" {
		t.Fatalf("channel_binding %q", cb)
	}
	rep, err = req.Continue(context.Background(), "Y2xpZW50LWZpbmFs", KV("channel_binding", "AAEC"))
	if err != nil {
		t.Fatal(err)
	}
	if cont := next(t, f.lines); cont != "CONT\t1\tY2xpZW50LWZpbmFs\tchannel_binding=AAEC" {
		t.Errorf("CONT line %q", cont)
	}
	if rep.Kind != "OK" {
		t.Fatalf("reply %+v", rep)
	}
	if u, _ := rep.Get("user"); u != "scram@example.com" {
		t.Errorf("user %q", u)
	}
}

func TestFailFieldsAndNoInitialResponse(t *testing.T) {
	f := newFake(t, func(r *bufio.Reader, c net.Conn, lines chan<- string) {
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			lines <- strings.TrimSuffix(l, "\n")
			f := strings.Split(strings.TrimSuffix(l, "\n"), "\t")
			if f[0] != "AUTH" {
				continue
			}
			switch f[2] {
			case "PLAIN":
				if _, err := c.Write([]byte("FAIL\t" + f[1] + "\tuser=alice@example.com\tcode=temp_fail\treason=line1\x01nline2\n")); err != nil {
					t.Error(err)
					return
				}
			case "LOGIN":
				if _, err := c.Write([]byte("OK\t" + f[1] + "\tuser=nologin@example.com\tnologin=yes\treason=Mailbox moved, use the new server\n")); err != nil {
					t.Error(err)
					return
				}
			}
		}
	})
	c := &Client{Path: f.path, Timeout: 5 * time.Second}
	_, rep, err := c.Start(context.Background(), "PLAIN", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	next(t, f.lines)
	next(t, f.lines)
	if l := next(t, f.lines); strings.Contains(l, "resp=") {
		t.Errorf("no initial response, but sent %q", l)
	}
	if rep.Kind != "FAIL" {
		t.Fatalf("%+v", rep)
	}
	if code, _ := rep.Get("code"); code != "temp_fail" {
		t.Errorf("code %q", code)
	}
	if reason, _ := rep.Get("reason"); reason != "line1\nline2" {
		t.Errorf("reason not unescaped: %q", reason)
	}
	empty := ""
	_, rep, err = c.Start(context.Background(), "LOGIN", nil, &empty)
	if err != nil {
		t.Fatal(err)
	}
	if l := next(t, f.lines); !strings.HasSuffix(l, "\tresp=") {
		t.Errorf("empty initial response sent as %q", l)
	}
	if rep.Kind != "OK" || !rep.Has("nologin") {
		t.Errorf("nologin lost: %+v", rep)
	}
	if reason, _ := rep.Get("reason"); reason != "Mailbox moved, use the new server" {
		t.Errorf("reason %q", reason)
	}
}

func TestServerGoneFailsRequestAndRedials(t *testing.T) {
	f := newFake(t, func(r *bufio.Reader, c net.Conn, lines chan<- string) {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		lines <- strings.TrimSuffix(l, "\n")
		if strings.Contains(l, "close-me") {
			if err := c.Close(); err != nil {
				t.Error(err)
			}
			return
		}
		id := strings.Split(l, "\t")[1]
		if _, err := c.Write([]byte("OK\t" + id + "\tuser=bob@example.com\n")); err != nil {
			t.Error(err)
			return
		}
		_, _ = r.ReadString('\n')
	})
	c := &Client{Path: f.path, Timeout: 5 * time.Second}
	_, _, err := c.Start(context.Background(), "PLAIN", []Param{Flag("close-me")}, nil)
	if err == nil {
		t.Fatal("request on a closed connection succeeded")
	}
	_, rep, err := c.Start(context.Background(), "PLAIN", nil, nil)
	if err != nil {
		t.Fatalf("did not redial after the server closed: %v", err)
	}
	if u, _ := rep.Get("user"); u != "bob@example.com" {
		t.Errorf("%+v", rep)
	}
	if got := len(f.conns); got != 2 {
		t.Errorf("%d connections, want 2", got)
	}
}

func TestTimeoutSendsCancel(t *testing.T) {
	f := newFake(t, func(r *bufio.Reader, c net.Conn, lines chan<- string) {
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			lines <- strings.TrimSuffix(l, "\n")
		}
	})
	c := &Client{Path: f.path, Timeout: 300 * time.Millisecond}
	start := time.Now()
	_, _, err := c.Start(context.Background(), "PLAIN", nil, nil)
	if err == nil {
		t.Fatal("no timeout")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("timeout took %v", d)
	}
	next(t, f.lines)
	next(t, f.lines)
	next(t, f.lines)
	if l := next(t, f.lines); l != "CANCEL\t1" {
		t.Errorf("after a timeout the client sent %q, want CANCEL", l)
	}
}

func TestEscape(t *testing.T) {
	if e := Escape("alice@example.com\x00.attacker.example"); e != "alice@example.com\x010.attacker.example" {
		t.Errorf("NUL escaped as %q; Dovecot's str_append_tabescaped_n writes \\001 0", e)
	}
	for _, s := range []string{"", "plain", "a\tb", "x\x01y", "line\r\nnext", "\x01\x01\t", "nul\x00here"} {
		e := Escape(s)
		if strings.ContainsAny(e, "\x00\t\r\n") {
			t.Errorf("Escape(%q) = %q still has a separator", s, e)
		}
		if u := Unescape(e); u != s {
			t.Errorf("round trip %q -> %q -> %q", s, e, u)
		}
	}
	if u := Unescape("ab\x01"); u != "ab" {
		t.Errorf("Unescape of a trailing \\x01 = %q, want %q", u, "ab")
	}
	if Unescape("a\x010b") != "a\x00b" {
		t.Error("\\0010 is not NUL")
	}
}

// A caller waits for a dial in progress with its own context.
func TestDialInProgressHonorsCallerContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth-client")
	ln, err := new(net.ListenConfig).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			accepted <- c
		}
	}()
	c := &Client{Path: path, Timeout: 3 * time.Second}
	go func() { _, _ = c.Mechs(context.Background()) }()
	select {
	case cn := <-accepted:
		defer func() { _ = cn.Close() }()
	case <-time.After(5 * time.Second):
		t.Fatal("no dial")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = c.Mechs(ctx)
	if d := time.Since(start); err == nil || d > time.Second {
		t.Errorf("second caller with a 200ms context returned after %v with %v; it waited on the stuck dial", d, err)
	}
	if len(accepted) != 0 {
		t.Error("the second caller opened its own connection instead of waiting for the dial in progress")
	}
}

func TestRepliesOutOfOrder(t *testing.T) {
	f := newFake(t, func(r *bufio.Reader, c net.Conn, lines chan<- string) {
		var ids []string
		for len(ids) < 2 {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			f := strings.Split(strings.TrimSuffix(l, "\n"), "\t")
			if f[0] == "AUTH" {
				ids = append(ids, f[1])
			}
		}
		if _, err := c.Write([]byte("OK\t" + ids[1] + "\tuser=second@example.com\n")); err != nil {
			t.Error(err)
			return
		}
		if _, err := c.Write([]byte("OK\t" + ids[0] + "\tuser=first@example.com\n")); err != nil {
			t.Error(err)
			return
		}
		_, _ = r.ReadString('\n')
	})
	c := &Client{Path: f.path, Timeout: 5 * time.Second}
	type res struct {
		user string
		err  error
	}
	first := make(chan res, 1)
	go func() {
		_, rep, err := c.Start(context.Background(), "PLAIN", []Param{KV("n", "first")}, nil)
		u, _ := rep.Get("user")
		first <- res{u, err}
	}()
	for {
		c.mu.Lock()
		cn := c.conn
		c.mu.Unlock()
		if cn != nil {
			cn.mu.Lock()
			n := len(cn.pending)
			cn.mu.Unlock()
			if n == 1 {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, rep, err := c.Start(context.Background(), "PLAIN", []Param{KV("n", "second")}, nil)
	if u, _ := rep.Get("user"); err != nil || u != "second@example.com" {
		t.Errorf("second request got %q %v", u, err)
	}
	if r := <-first; r.err != nil || r.user != "first@example.com" {
		t.Errorf("first request got %q %v", r.user, r.err)
	}
}

func TestClosedClientNeverDials(t *testing.T) {
	f := newFake(t, func(r *bufio.Reader, c net.Conn, lines chan<- string) {
		_, _ = r.ReadString('\n')
	})
	c := &Client{Path: f.path, Timeout: 2 * time.Second}
	if _, err := c.Mechs(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if _, err := c.Mechs(context.Background()); !errors.Is(err, ErrClosed) {
		t.Errorf("Mechs on a closed client: %v", err)
	}
	if _, _, err := c.Start(context.Background(), "PLAIN", nil, nil); !errors.Is(err, ErrClosed) {
		t.Errorf("Start on a closed client: %v", err)
	}
	if n := len(f.conns); n != 1 {
		t.Errorf("%d connections, want 1; a closed client dialed again", n)
	}
}
