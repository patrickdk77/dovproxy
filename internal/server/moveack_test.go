package server

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/doveadm"
	"dovproxy/internal/frontend"
	"dovproxy/internal/porttest"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
	"dovproxy/internal/userdb/userdbtest"
)

// kickRecorder is the backends' doveadm for moves: a kick ends the user's sessions,
// and who then finds none. It counts each user's kicks.
type kickRecorder struct {
	mu    sync.Mutex
	kicks map[string]int
}

func (k *kickRecorder) Kick(_ context.Context, _ route.Backend, user string) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.kicks == nil {
		k.kicks = map[string]int{}
	}
	k.kicks[user]++
	return 0, nil
}

func (k *kickRecorder) Who(context.Context, route.Backend, string) (int, error) { return 0, nil }

func (k *kickRecorder) count(user string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.kicks[user]
}

// moveServer is a one-proxy cluster whose moves kick through k, with b1 and b2 up in
// one pool and alice on b1.
func moveServer(t *testing.T, authPath, userdbPath string, k *kickRecorder) *Server {
	t.Helper()
	edit, tlsLines := clusterTLS(t)
	s := clusterServerAdmin(t, authPath, userdbPath, tlsLines, slog.New(slog.NewTextHandler(io.Discard, nil)), k, edit)
	waitLease(t, s)
	poolBackends(t, s, "b1", "b2")
	probeUp(t, s, "b1", "b2")
	if _, err := s.cluster.Assign(t.Context(), "alice@example.com", "b1"); err != nil {
		t.Fatal(err)
	}
	return s
}

// moveWaitsFor moves alice to b2 while what is open for her on b1, and wants no kick of
// her for longer than the stop step's ack takes. Then end closes what, and the kick
// has to follow within the time given.
func moveWaitsFor(t *testing.T, s *Server, k *kickRecorder, what string, end func(), within time.Duration) {
	t.Helper()
	if _, err := s.cluster.MoveUser(t.Context(), "alice@example.com", "b2"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	if n := k.count("alice@example.com"); n != 0 {
		t.Fatalf("alice's move kicked her %d times while %s was open", n, what)
	}
	end()
	for deadline := time.Now().Add(within); k.count("alice@example.com") == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("alice's move did not kick her within %s after %s ended", within, what)
		}
	}
}

// holdingIMAP is an IMAP backend that answers each line with OK and holds its answer to
// the login's AUTHENTICATE until release is closed. It closes got when the AUTHENTICATE
// arrives.
func holdingIMAP(t *testing.T, got, release chan struct{}) int {
	t.Helper()
	ln := listenTwinPort(t)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				if _, err := io.WriteString(c, "* OK [CAPABILITY IMAP4rev1 SASL-IR ID] ready\r\n"); err != nil {
					return
				}
				r := bufio.NewReader(c)
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					tag, rest, _ := strings.Cut(l, " ")
					if strings.HasPrefix(rest, "AUTHENTICATE ") {
						close(got)
						<-release
					}
					if _, err := io.WriteString(c, tag+" OK done\r\n"); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// A login routed before a move's stop step, and still in its backend login when this
// proxy applies the stop, holds the proxy's ack until the login is over: the route check
// after it closes the session, and only then does the move kick.
func TestMoveWaitsForALoginInItsBackendLogin(t *testing.T) {
	authPath, _ := startFakes(t)
	got, release := make(chan struct{}), make(chan struct{})
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(holdingIMAP(t, got, release)))
	k := &kickRecorder{}
	s := moveServer(t, authPath, aliceUserdb(t), k)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		if c, aerr := ln.Accept(); aerr == nil {
			frontend.Serve(s.ctx, s.deps.Load(), s.fcfg.Load(), frontend.Listener{Proto: "imap", Name: "imap"}, c)
		}
	}()
	cl, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	noError(t, cl.SetDeadline(time.Now().Add(40*time.Second)))
	r := bufio.NewReader(cl)
	mustReadLine(t, r)
	mustWriteString(t, cl, "a LOGIN alice@example.com x\r\n")
	reply := make(chan string, 1)
	go func() {
		l, _ := r.ReadString('\n')
		reply <- l
	}()
	select {
	case <-got:
	case <-time.After(15 * time.Second):
		t.Fatal("the login never reached the backend's AUTHENTICATE")
	}
	var l string
	moveWaitsFor(t, s, k, "the backend login", func() {
		close(release)
		l = <-reply
	}, 10*time.Second)
	if l == "a OK [CAPABILITY IMAP4rev1 SASL-IR ID] done\r\n" {
		t.Errorf("the login that the move overtook went through: %q", l)
	}
}

// An LMTP transaction with a recipient routed to alice's backend holds this proxy's ack
// of her move until the transaction ends.
func TestMoveWaitsForAnOpenLMTPTransaction(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	k := &kickRecorder{}
	s := moveServer(t, authPath, aliceUserdb(t), k)
	fc, err := BuildFrontendConfig(sampleSnapshot(t))
	if err != nil {
		t.Fatal(err)
	}
	fc.BackendPorts["lmtp"] = holdingBackend(t, make(chan struct{}), make(chan struct{}))
	d := &frontend.Deps{Log: s.Log, Track: s.track, Metrics: s.metrics, LMTP: s.serveLMTP}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		if c, aerr := ln.Accept(); aerr == nil {
			frontend.Serve(s.ctx, d, fc, frontend.Listener{Proto: "lmtp", Name: "lmtp"}, c)
		}
	}()
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	noError(t, c.SetDeadline(time.Now().Add(30*time.Second)))
	r := bufio.NewReader(c)
	reply := func() string {
		t.Helper()
		var last string
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				t.Fatalf("LMTP reply: %q %v", l, err)
			}
			if len(l) < 4 || l[3] != '-' {
				return last + l
			}
			last += l
		}
	}
	reply()
	for _, cmd := range []string{"LHLO client.example", "MAIL FROM:<sender@example.com>", "RCPT TO:<alice@example.com>"} {
		mustWriteString(t, c, cmd+"\r\n")
		if l := reply(); !strings.HasPrefix(l, "250") {
			t.Fatalf("%s: %q", cmd, l)
		}
	}
	moveWaitsFor(t, s, k, "the LMTP transaction", func() {
		mustWriteString(t, c, "RSET\r\n")
		if l := reply(); !strings.HasPrefix(l, "250") {
			t.Fatalf("RSET: %q", l)
		}
	}, 5*time.Second)
}

// holdingDoveadm is a backend doveadm server on 127.0.0.1 that holds its answer to the
// first command until release is closed, and closes got when that command arrives.
func holdingDoveadm(t *testing.T, port int, pass string, got, release chan struct{}) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:"+strconv.Itoa(port))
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
		if l, _ := r.ReadString('\n'); l != "VERSION\tdoveadm-server\t1\t4\n" {
			return
		}
		if _, err := io.WriteString(c, "VERSION\tdoveadm-client\t1\t4\n-\n"); err != nil {
			return
		}
		if l, _ := r.ReadString('\n'); l != "PLAIN\t"+base64.StdEncoding.EncodeToString([]byte("\x00doveadm\x00"+pass))+"\n" {
			_, _ = io.WriteString(c, "-\n")
			return
		}
		if _, err := io.WriteString(c, "+\n"); err != nil {
			return
		}
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasSuffix(l, "OPTION\tlog-passthrough\n") {
				continue
			}
			close(got)
			<-release
			_, _ = io.WriteString(c, "\xff\xff\xff\xff\xff\x00\x02\x03\xfe\n+\n")
			return
		}
	}()
}

// A doveadm command the proxy runs for alice on her backend holds this proxy's ack of
// her move until the backend has answered it.
func TestMoveWaitsForAProxiedDoveadmCommand(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	dport := porttest.Free(t)
	t.Setenv(fakeEnv+"_DOVEADM", strconv.Itoa(dport))
	t.Setenv(fakeEnv+"_DOVEADMPASS", "pass")
	got, release := make(chan struct{}), make(chan struct{})
	holdingDoveadm(t, dport, "pass", got, release)
	k := &kickRecorder{}
	s := moveServer(t, authPath, aliceUserdb(t), k)
	done := make(chan []doveadm.Result, 1)
	go func() {
		var out []doveadm.Result
		err := s.doveadm.Client().Command(context.Background(), doveadm.Request{User: "alice@example.com", Args: []string{"mailbox", "list"}},
			func(r doveadm.Result) { out = append(out, r) })
		if err != nil {
			out = append(out, doveadm.Result{Error: err.Error()})
		}
		done <- out
	}()
	select {
	case <-got:
	case <-time.After(15 * time.Second):
		t.Fatal("the command never reached alice's backend")
	}
	var out []doveadm.Result
	moveWaitsFor(t, s, k, "the doveadm command", func() {
		close(release)
		out = <-done
	}, 5*time.Second)
	if len(out) != 1 || out[0].Status != "+" || out[0].Backend != "b1" {
		t.Errorf("the command's results: %+v", out)
	}
}

// lmtpConn is a client of an LMTP front end of a server.
type lmtpConn struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

// lmtpFrontEnd serves LMTP for s on a new listener with its backends' LMTP port at
// port, and gives a function that connects to it and reads the greeting.
func lmtpFrontEnd(t *testing.T, s *Server, port int) func() *lmtpConn {
	t.Helper()
	fc, err := BuildFrontendConfig(sampleSnapshot(t))
	if err != nil {
		t.Fatal(err)
	}
	fc.BackendPorts["lmtp"] = port
	d := &frontend.Deps{Log: s.Log, Track: s.track, Metrics: s.metrics, LMTP: s.serveLMTP}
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
			go frontend.Serve(s.ctx, d, fc, frontend.Listener{Proto: "lmtp", Name: "lmtp"}, c)
		}
	}()
	return func() *lmtpConn {
		c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		noError(t, c.SetDeadline(time.Now().Add(30*time.Second)))
		l := &lmtpConn{t: t, c: c, r: bufio.NewReader(c)}
		if g := l.reply(); !strings.HasPrefix(g, "220") {
			t.Fatalf("LMTP greeting: %q", g)
		}
		return l
	}
}

// reply reads one reply, all its lines.
func (l *lmtpConn) reply() string {
	var all string
	for {
		line, err := l.r.ReadString('\n')
		if err != nil {
			return all + line
		}
		if all += line; len(line) < 4 || line[3] != '-' {
			return all
		}
	}
}

// cmd sends line and gives the reply.
func (l *lmtpConn) cmd(line string) string {
	mustWriteString(l.t, l.c, line+"\r\n")
	return l.reply()
}

// toAlice starts a transaction for alice and wants each step accepted.
func (l *lmtpConn) toAlice() {
	l.t.Helper()
	for _, c := range []string{"LHLO client.example", "MAIL FROM:<sender@example.com>", "RCPT TO:<alice@example.com>"} {
		if r := l.cmd(c); !strings.HasPrefix(r, "250") {
			l.t.Fatalf("%s: %q", c, r)
		}
	}
}

// A login, an LMTP recipient and a doveadm command for alice that come while her move
// is in its stop step wait for the move without holding this proxy's ack: once the
// LMTP transaction that held the stop step ends, the move kicks her while the arrival
// still waits.
func TestArrivalsInTheStopStepLeaveTheAck(t *testing.T) {
	for _, c := range []struct {
		name   string
		arrive func(t *testing.T, s *Server, lmtp func() *lmtpConn) chan struct{}
	}{
		{"login", func(t *testing.T, s *Server, _ func() *lmtpConn) chan struct{} {
			ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			go func() {
				if c, aerr := ln.Accept(); aerr == nil {
					frontend.Serve(s.ctx, s.deps.Load(), s.fcfg.Load(), frontend.Listener{Proto: "imap", Name: "imap"}, c)
				}
			}()
			cl, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cl.Close() })
			noError(t, cl.SetDeadline(time.Now().Add(30*time.Second)))
			r := bufio.NewReader(cl)
			mustReadLine(t, r)
			mustWriteString(t, cl, "a LOGIN alice@example.com x\r\n")
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = r.ReadString('\n')
			}()
			return done
		}},
		{"lmtp", func(_ *testing.T, _ *Server, lmtp func() *lmtpConn) chan struct{} {
			l := lmtp()
			for _, c := range []string{"LHLO client.example", "MAIL FROM:<sender@example.com>"} {
				l.cmd(c)
			}
			mustWriteString(l.t, l.c, "RCPT TO:<alice@example.com>\r\n")
			done := make(chan struct{})
			go func() {
				defer close(done)
				l.reply()
			}()
			return done
		}},
		{"doveadm", func(_ *testing.T, s *Server, _ func() *lmtpConn) chan struct{} {
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = s.doveadm.Client().Command(context.Background(), doveadm.Request{User: "alice@example.com", Args: []string{"mailbox", "list"}},
					func(doveadm.Result) {})
			}()
			return done
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			authPath, port := startFakes(t)
			t.Setenv(fakeEnv, "1")
			t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
			t.Setenv(fakeEnv+"_DOVEADM", strconv.Itoa(porttest.Free(t)))
			t.Setenv(fakeEnv+"_DOVEADMPASS", "pass")
			udb := aliceMaster(userdbtest.NewServer(t, map[string]userdb.Reply{"alice@example.com": {User: "alice@example.com"}}))
			k := &kickRecorder{}
			s := moveServer(t, authPath, udb.Path, k)
			lmtp := lmtpFrontEnd(t, s, holdingBackend(t, make(chan struct{}), make(chan struct{})))
			open := lmtp()
			open.toAlice()
			if _, err := s.cluster.MoveUser(t.Context(), "alice@example.com", "b2"); err != nil {
				t.Fatal(err)
			}
			for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if u, _, _ := s.cluster.User(t.Context(), "alice@example.com"); u.State == "moving" {
					break
				}
				if time.Now().After(end) {
					t.Fatal("alice's move never reached its stop step")
				}
			}
			for _, r := range []route.Router{s.cluster, doveadmRouter{s}} {
				start := time.Now()
				if _, err := route.Now(r, "alice@example.com"); !errors.Is(err, route.ErrMoving) || time.Since(start) > time.Second {
					t.Fatalf("%T routes alice in her move's stop step now with %v after %s", r, err, time.Since(start))
				}
			}
			asked := len(udb.Requests())
			done := c.arrive(t, s, lmtp)
			for end := time.Now().Add(10 * time.Second); len(udb.Requests()) == asked; time.Sleep(20 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("the %s never looked alice up", c.name)
				}
			}
			time.Sleep(300 * time.Millisecond)
			if n := k.count("alice@example.com"); n != 0 {
				t.Fatalf("alice's move kicked her %d times while her LMTP transaction was open", n)
			}
			if r := open.cmd("RSET"); !strings.HasPrefix(r, "250") {
				t.Fatalf("RSET: %q", r)
			}
			ended := time.Now()
			for k.count("alice@example.com") == 0 {
				if time.Since(ended) > 2*time.Second {
					t.Fatalf("alice's move did not kick her within 2s after her LMTP transaction ended, with a %s waiting", c.name)
				}
				select {
				case <-done:
					t.Fatalf("the %s ended before the move kicked alice", c.name)
				case <-time.After(20 * time.Millisecond):
				}
			}
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				t.Fatalf("the %s never ended", c.name)
			}
		})
	}
}
