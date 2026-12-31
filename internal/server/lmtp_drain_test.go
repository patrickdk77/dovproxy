package server

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/config"
	"dovproxy/internal/frontend"
	"dovproxy/internal/lmtp"
	"dovproxy/internal/metrics"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
)

type oneUser struct{}

func (oneUser) Lookup(context.Context, userdb.Request) (*userdb.Reply, error) {
	return &userdb.Reply{User: "alice@example.com"}, nil
}

// drainServer is a server with no drain delay or grace, a short wait for the BYEs, and
// one LMTP listener that runs handler.
func drainServer(t *testing.T, handler func(ctx context.Context, c *frontend.LMTPConn), backendPort int) (*Server, string) {
	t.Helper()
	old := byeWait
	byeWait = 200 * time.Millisecond
	t.Cleanup(func() { byeWait = old })
	cfg := config.Defaults()
	cfg.Drain.Delay, cfg.Drain.Grace = 0, 0
	s := &Server{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), cfg: &cfg, metrics: metrics.New(),
		bound: map[lnKey]*boundListener{}, sessions: map[*frontend.Session]struct{}{}}
	fc, err := BuildFrontendConfig(sampleSnapshot(t))
	if err != nil {
		t.Fatal(err)
	}
	fc.BackendPorts["lmtp"] = backendPort
	d := &frontend.Deps{Log: s.Log, Track: s.track, Metrics: s.metrics, LMTP: handler}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go frontend.Serve(ctx, d, fc, frontend.Listener{Proto: "lmtp", Name: "lmtp"}, c)
		}
	}()
	return s, ln.Addr().String()
}

// holdingBackend is an LMTP backend that answers the message only once release is
// closed, and closes got when it has the whole message.
func holdingBackend(t *testing.T, got, release chan struct{}) int {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		r := bufio.NewReader(c)
		if _, err = io.WriteString(c, "220 backend.example.com Dovecot ready.\r\n"); err != nil {
			return
		}
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch cmd := strings.ToUpper(strings.Fields(l)[0]); cmd {
			case "LHLO":
				if _, err = io.WriteString(c, "250-backend.example.com\r\n250 PIPELINING\r\n"); err != nil {
					return
				}
			case "MAIL":
				if _, err = io.WriteString(c, "250 2.1.0 OK\r\n"); err != nil {
					return
				}
			case "RCPT":
				if _, err = io.WriteString(c, "250 2.1.5 OK\r\n"); err != nil {
					return
				}
			case "DATA":
				if _, err = io.WriteString(c, "354 OK\r\n"); err != nil {
					return
				}
				for {
					l, err = r.ReadString('\n')
					if err != nil {
						return
					}
					if l == ".\r\n" {
						break
					}
				}
				close(got)
				<-release
				if _, err = io.WriteString(c, "250 2.0.0 <alice@example.com> backend Saved\r\n"); err != nil {
					return
				}
			case "QUIT":
				_, _ = io.WriteString(c, "221 2.0.0 Bye\r\n")
				return
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// A drain that lands while a backend holds its reply to the message waits past the wait
// for the BYEs: the client gets the reply, then the 421, and only then does the drain
// end.
func TestDrainWaitsForLMTPReplies(t *testing.T) {
	got, release := make(chan struct{}), make(chan struct{})
	port := holdingBackend(t, got, release)
	r := &route.Static{}
	r.Set(map[string]string{"alice@example.com": "b1"}, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	dial := func(ctx context.Context, _, a string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", a)
	}
	ld := &lmtp.Deps{Userdb: oneUser{}, Router: r, Dial: dial,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: metrics.New(), Hostname: "proxy.example.com"}
	s, addr := drainServer(t, func(ctx context.Context, c *frontend.LMTPConn) { lmtp.Serve(ctx, ld, c) }, port)
	cl, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cl.Close() }()
	noError(t, cl.SetDeadline(time.Now().Add(20*time.Second)))
	br := bufio.NewReader(cl)
	reply := func() string {
		var sb strings.Builder
		for {
			l, err := br.ReadString('\n')
			sb.WriteString(l)
			if err != nil {
				return sb.String() + "<" + err.Error() + ">"
			}
			if len(l) < 4 || l[3] != '-' {
				return sb.String()
			}
		}
	}
	reply()
	for _, c := range []string{"LHLO postfix.example", "MAIL FROM:<>", "RCPT TO:<alice@example.com>", "DATA"} {
		mustWriteString(t, cl, c+"\r\n")
		if g := reply(); !strings.HasPrefix(g, "250") && !strings.HasPrefix(g, "354") {
			t.Fatalf("%s: %q", c, g)
		}
	}
	mustWriteString(t, cl, "Subject: drain\r\n\r\nbody\r\n.\r\n")
	select {
	case <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("the backend got no message")
	}
	done := make(chan struct{})
	go func() {
		s.Drain()
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("the drain ended while the backend held its reply")
	case <-time.After(5 * byeWait):
	}
	close(release)
	want := []string{"250 2.0.0 <alice@example.com> backend Saved\r\n", "421 4.3.2 proxy.example.com Server shutting down\r\n"}
	for _, w := range want {
		if g := reply(); g != w {
			t.Errorf("got %q, want %q", g, w)
		}
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the drain did not end once the session was gone")
	}
	if n := s.SessionCount(); n != 0 {
		t.Errorf("%d sessions left after the drain", n)
	}
}

// A drain waits for a held session no longer than the time it holds until.
func TestDrainHoldIsBounded(t *testing.T) {
	hold := time.Second
	s, addr := drainServer(t, func(_ context.Context, c *frontend.LMTPConn) {
		c.SetBye(func() {})
		c.Hold(time.Now().Add(hold))
		_, _ = io.Copy(io.Discard, c.Conn())
	}, 0)
	cl, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cl.Close() }()
	for end := time.Now().Add(5 * time.Second); s.SessionCount() == 0 || heldAt(s).IsZero(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no held session")
		}
	}
	until := heldAt(s)
	done := make(chan struct{})
	go func() {
		s.Drain()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(hold + 5*time.Second):
		t.Fatal("the drain did not end at the held time")
	}
	if now := time.Now(); now.Before(until) {
		t.Errorf("the drain ended %v before the held time", until.Sub(now))
	}
	if n := s.SessionCount(); n != 1 {
		t.Errorf("%d sessions after the drain, want the held one", n)
	}
}

// heldAt is the held time of the server's one session.
func heldAt(s *Server) time.Time {
	s.smu.Lock()
	defer s.smu.Unlock()
	for sess := range s.sessions {
		return sess.HeldUntil()
	}
	return time.Time{}
}
