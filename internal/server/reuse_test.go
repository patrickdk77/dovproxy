package server

import (
	"bufio"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/frontend"
)

// plainLMTP serves LMTP, answers RSET, and sends quits a value at each QUIT.
func plainLMTP(t *testing.T, quits chan<- struct{}) int {
	t.Helper()
	port, _ := fakeBackendPort(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		if _, err := io.WriteString(c, "220 b1 Dovecot ready.\r\n"); err != nil {
			return
		}
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			reply := "250 2.0.0 OK\r\n"
			cmd, _, _ := strings.Cut(strings.TrimRight(strings.ToUpper(l), "\r\n"), " ")
			switch cmd {
			case "LHLO":
				reply = "250-b1\r\n250 PIPELINING\r\n"
			case "DATA":
				if _, err = io.WriteString(c, "354 OK\r\n"); err != nil {
					return
				}
				for l != ".\r\n" {
					if l, err = r.ReadString('\n'); err != nil {
						return
					}
				}
				reply = "250 2.0.0 <alice@example.com> Saved\r\n"
			case "QUIT":
				_, _ = io.WriteString(c, "221 2.0.0 Bye\r\n")
				quits <- struct{}{}
				return
			}
			if _, err = io.WriteString(c, reply); err != nil {
				return
			}
		}
	})
	return port
}

// reuseServer is a server that keeps LMTP sessions to b1, a backend that sends quits a
// value at each QUIT, for a minute, far longer than a test waits for a QUIT. deliver
// runs one transaction on a new client connection, then waits until b1 has a session
// kept, or with keep false, until b1 got QUIT.
func reuseServer(t *testing.T) (e *testEnv, deliver func(what string, keep bool), quits chan struct{}) {
	t.Helper()
	quits = make(chan struct{}, 8)
	port := plainLMTP(t, quits)
	e = newTestServer(t)
	e.addUserdb(t)
	data, err := os.ReadFile(e.s.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, e.s.ConfigPath, []byte(strings.Replace(string(data), "backend:\n", "backend:\n  reuse:\n    idle: 1m\n", 1)), 0o600)
	if err = e.setBackends(t, "b1", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	fc, err := BuildFrontendConfig(sampleSnapshot(t))
	if err != nil {
		t.Fatal(err)
	}
	fc.BackendPorts["lmtp"] = port
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go frontend.Serve(e.s.ctx, e.s.deps.Load(), fc, frontend.Listener{Proto: "lmtp", Name: "lmtp"}, c)
		}
	}()
	deliver = func(what string, keep bool) {
		t.Helper()
		cl, derr := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
		if derr != nil {
			t.Fatal(derr)
		}
		defer func() { _ = cl.Close() }()
		noError(t, cl.SetDeadline(time.Now().Add(10*time.Second)))
		br := bufio.NewReader(cl)
		reply := func() string {
			var sb strings.Builder
			for {
				l, rerr := br.ReadString('\n')
				sb.WriteString(l)
				if rerr != nil || len(l) < 4 || l[3] != '-' {
					return sb.String()
				}
			}
		}
		reply()
		for _, c := range []string{"LHLO postfix.example", "MAIL FROM:<>", "RCPT TO:<alice@example.com>", "DATA", "Subject: x\r\n\r\nbody\r\n."} {
			mustWriteString(t, cl, c+"\r\n")
			if g := reply(); !strings.HasPrefix(g, "250") && !strings.HasPrefix(g, "354") {
				t.Fatalf("%s, %s: %q", what, c, g)
			}
		}
		if !keep {
			select {
			case <-quits:
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: the session got no QUIT", what)
			}
			return
		}
		for end := time.Now().Add(5 * time.Second); e.s.lmtp.reuse.Len("b1") != 1; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: no session kept", what)
			}
		}
	}
	return e, deliver, quits
}

// A kept LMTP session to a backend ends with QUIT when the backend leaves up, as the
// table reports it or as this proxy finds it unreachable, when its storage stalls, on
// flush-cache, and when a reload changes backend.tls. The new backend.tls keeps b1 in
// plaintext, so b1 stays reachable and only the change of backend.tls ends the session.
func TestKeptLMTPSessionsEndOnBackendSignals(t *testing.T) {
	e, deliver, quits := reuseServer(t)
	ca := newBackendCA(t)
	for _, tc := range []struct {
		what   string
		signal func() error
	}{
		{"backend left up in the table", func() error { e.s.onFlush("b1", "backend"); return nil }},
		{"storage stalled", func() error { e.s.onFlush("b1", "storage"); return nil }},
		{"flush-cache", func() error { e.s.onFlush("b1", "flush"); return nil }},
		{"unreachable", func() error { e.s.setReach("b1", true); e.s.setReach("b1", false); return nil }},
		{"backend.tls reloaded", func() error { return e.setBackendTLS(t, "  tls:\n    ca_file: "+ca.file(t)+"\n    plaintext: [b1]\n") }},
	} {
		deliver(tc.what, true)
		if err := tc.signal(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-quits:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the kept session got no QUIT", tc.what)
		}
		if n := e.s.lmtp.reuse.Len("b1"); n != 0 {
			t.Fatalf("%s: %d sessions still kept", tc.what, n)
		}
	}
}

// Drain and Close end the kept LMTP sessions, and a transaction that ends during the
// drain gets QUIT.
func TestKeptLMTPSessionsEndAtDrainAndClose(t *testing.T) {
	for _, what := range []string{"drain", "Close"} {
		e, deliver, quits := reuseServer(t)
		deliver(what, true)
		if what == "drain" {
			e.s.mu.Lock()
			e.s.cfg.Drain.Delay, e.s.cfg.Drain.Grace = 0, 0
			e.s.mu.Unlock()
			e.s.Drain()
		} else {
			e.s.Close()
		}
		select {
		case <-quits:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the kept session got no QUIT", what)
		}
		if what == "drain" {
			deliver("a transaction during the drain", false)
		}
		if n := e.s.lmtp.reuse.Len("b1"); n != 0 {
			t.Fatalf("%s: %d sessions still kept", what, n)
		}
	}
}
