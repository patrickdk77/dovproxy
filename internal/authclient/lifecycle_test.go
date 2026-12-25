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

// An exchange in progress finishes on the client it started with after Close;
// new exchanges are refused.
func TestCloseLetsExchangeFinish(t *testing.T) {
	f := newFake(t, func(r *bufio.Reader, c net.Conn, lines chan<- string) {
		l, _ := r.ReadString('\n')
		id := strings.Split(l, "\t")[1]
		if _, err := c.Write([]byte("CONT\t" + id + "\tY2hhbGxlbmdl\n")); err != nil {
			t.Error(err)
			return
		}
		if _, err := r.ReadString('\n'); err != nil {
			t.Error(err)
			return
		}
		if _, err := c.Write([]byte("OK\t" + id + "\tuser=alice@example.com\n")); err != nil {
			t.Error(err)
			return
		}
		_, err := r.ReadString('\n')
		lines <- "closed: " + errors.Join(err).Error()
	})
	c := &Client{Path: f.path, Timeout: 5 * time.Second}
	req, rep, err := c.Start(context.Background(), "SCRAM-SHA-256", nil, nil)
	if err != nil || rep.Kind != "CONT" {
		t.Fatalf("%+v %v", rep, err)
	}
	c.Close()
	if _, _, err = c.Start(context.Background(), "PLAIN", nil, nil); !errors.Is(err, ErrClosed) {
		t.Errorf("Start after Close: %v", err)
	}
	rep, err = req.Continue(context.Background(), "cmVzcG9uc2U=")
	if err != nil || rep.Kind != "OK" {
		t.Errorf("exchange after Close: %+v %v", rep, err)
	}
	req.Done()
	next(t, f.lines)
	next(t, f.lines)
	if l := next(t, f.lines); !strings.HasPrefix(l, "closed: ") {
		t.Errorf("connection not closed after its last exchange: %q", l)
	}
}

// keptServer answers each AUTH with an OK that carries the AUTH line's fields after
// the mechanism, and reports the connection's end.
func keptServer(t *testing.T) *fakeServer {
	return newFake(t, func(r *bufio.Reader, c net.Conn, lines chan<- string) {
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				lines <- "closed"
				return
			}
			l = strings.TrimSuffix(l, "\n")
			lines <- l
			if f := strings.Split(l, "\t"); f[0] == "AUTH" {
				if _, err := c.Write([]byte(strings.Join(append([]string{"OK", f[1], "user=alice@example.com"}, f[3:]...), "\t") + "\n")); err != nil {
					t.Error(err)
					return
				}
			}
		}
	})
}

// After Close, the connection stays open while auth keeps a request it answered with
// OK for a master REQUEST, since auth drops those requests with the connection. Done,
// Drop or a Cancel after the OK ends it, as does auth's own timeout for such a request.
// An OK with proxy or nologin keeps nothing.
func TestCloseWaitsForKeptRequests(t *testing.T) {
	defer func(d time.Duration) { keptFor = d }(keptFor)
	start := func(t *testing.T, f *fakeServer, params ...Param) (*Client, *Request) {
		t.Helper()
		c := &Client{Path: f.path, Timeout: 5 * time.Second}
		req, rep, err := c.Start(context.Background(), "PLAIN", params, nil)
		if err != nil || rep.Kind != "OK" {
			t.Fatalf("%+v %v", rep, err)
		}
		next(t, f.lines)
		next(t, f.lines)
		next(t, f.lines)
		return c, req
	}
	open := func(t *testing.T, f *fakeServer) {
		t.Helper()
		select {
		case l := <-f.lines:
			t.Fatalf("the connection ended with a kept request: %q", l)
		case <-time.After(300 * time.Millisecond):
		}
	}
	closed := func(t *testing.T, f *fakeServer, want ...string) {
		t.Helper()
		for _, w := range append(want, "closed") {
			if l := next(t, f.lines); l != w {
				t.Fatalf("got %q, want %q", l, w)
			}
		}
	}
	t.Run("done", func(t *testing.T) {
		f := keptServer(t)
		c, req := start(t, f)
		c.Close()
		open(t, f)
		req.Done()
		closed(t, f)
	})
	t.Run("drop", func(t *testing.T) {
		f := keptServer(t)
		c, req := start(t, f)
		c.Close()
		open(t, f)
		req.Drop()
		closed(t, f, "CANCEL\t1")
	})
	t.Run("cancel after the OK", func(t *testing.T) {
		keptFor = time.Hour
		f := newFake(t, func(r *bufio.Reader, c net.Conn, lines chan<- string) {
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					lines <- "closed"
					return
				}
				l = strings.TrimSuffix(l, "\n")
				lines <- l
				switch f := strings.Split(l, "\t"); f[0] {
				case "AUTH":
					if _, err := c.Write([]byte("CONT\t" + f[1] + "\t\n")); err != nil {
						t.Error(err)
						return
					}
				case "CONT":
					if _, err := c.Write([]byte("OK\t" + f[1] + "\tuser=alice@example.com\n")); err != nil {
						t.Error(err)
						return
					}
				}
			}
		})
		c := &Client{Path: f.path, Timeout: 5 * time.Second}
		req, rep, err := c.Start(context.Background(), "PLAIN", nil, nil)
		if err != nil || rep.Kind != "CONT" {
			t.Fatalf("%+v %v", rep, err)
		}
		next(t, f.lines)
		next(t, f.lines)
		next(t, f.lines)
		// The OK arrives and is kept, and the waiter gives up before it takes the
		// reply, as when its timer or context fires at that moment.
		if err := req.cn.send("CONT\t1\tcmVzcG9uc2U="); err != nil {
			t.Fatal(err)
		}
		next(t, f.lines)
		waitKept := time.Now().Add(5 * time.Second)
		for {
			req.cn.mu.Lock()
			_, kept := req.cn.kept[1]
			req.cn.mu.Unlock()
			if kept {
				break
			}
			if time.Now().After(waitKept) {
				t.Fatal("the OK was not kept")
			}
			time.Sleep(10 * time.Millisecond)
		}
		c.Close()
		req.Cancel()
		closed(t, f, "CANCEL\t1")
	})
	t.Run("auth's timeout", func(t *testing.T) {
		keptFor = 500 * time.Millisecond
		f := keptServer(t)
		c, _ := start(t, f)
		c.Close()
		closed(t, f)
	})
	for _, p := range []Param{Flag("proxy"), Flag("nologin")} {
		t.Run(p.Key, func(t *testing.T) {
			keptFor = time.Hour
			f := keptServer(t)
			c, _ := start(t, f, p)
			c.Close()
			closed(t, f)
		})
	}
}

// SetTimeout applies to the open connection.
func TestSetTimeoutApplies(t *testing.T) {
	f := newFake(t, func(r *bufio.Reader, c net.Conn, lines chan<- string) {
		if _, err := r.ReadString('\n'); err != nil {
			t.Error(err)
		}
		time.Sleep(3 * time.Second)
	})
	c := &Client{Path: f.path, Timeout: 10 * time.Second}
	if _, err := c.Mechs(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.SetTimeout(200 * time.Millisecond)
	start := time.Now()
	if _, _, err := c.Start(context.Background(), "PLAIN", nil, nil); err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("Start with a 200ms timeout: %v after %v", err, time.Since(start))
	}
}

// A client that never connected reports ErrBroken; one that did keeps waiting
// and connects once the server is back.
func TestWaitConnected(t *testing.T) {
	c := &Client{Path: filepath.Join(t.TempDir(), "missing"), Timeout: time.Second}
	if err := c.WaitConnected(context.Background()); !errors.Is(err, ErrBroken) {
		t.Errorf("never connected: %v", err)
	}
	path := filepath.Join(t.TempDir(), "auth")
	serve := func() net.Listener {
		ln, err := new(net.ListenConfig).Listen(t.Context(), "unix", path)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				nc, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					r := bufio.NewReader(nc)
					defer func() { _ = nc.Close() }()
					for range 2 {
						if _, err := r.ReadString('\n'); err != nil {
							t.Error(err)
							return
						}
					}
					if _, err := nc.Write([]byte(handshake)); err != nil {
						t.Error(err)
						return
					}
					_, _ = r.ReadString('\n')
				}()
			}
		}()
		return ln
	}
	ln := serve()
	c = &Client{Path: path, Timeout: time.Second}
	if err := c.WaitConnected(context.Background()); err != nil || !c.Connected() {
		t.Fatalf("first connect: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	c.Close()
	c = &Client{Path: path, Timeout: time.Second}
	c.once = true
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := c.WaitConnected(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("connected once, server gone: %v", err)
	}
	ln = serve()
	defer func() { _ = ln.Close() }()
	start := time.Now()
	if err := c.WaitConnected(context.Background()); err != nil || time.Since(start) > reconnectWait+time.Second {
		t.Errorf("reconnect: %v after %v", err, time.Since(start))
	}
}
