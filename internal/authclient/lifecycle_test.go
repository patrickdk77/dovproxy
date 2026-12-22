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
		c.Write([]byte("CONT\t" + id + "\tY2hhbGxlbmdl\n"))
		r.ReadString('\n')
		c.Write([]byte("OK\t" + id + "\tuser=alice@example.com\n"))
		_, err := r.ReadString('\n')
		lines <- "closed: " + errors.Join(err).Error()
	})
	c := &Client{Path: f.path, Timeout: 5 * time.Second}
	req, rep, err := c.Start(context.Background(), "SCRAM-SHA-256", nil, nil)
	if err != nil || rep.Kind != "CONT" {
		t.Fatalf("%+v %v", rep, err)
	}
	c.Close()
	if _, _, err := c.Start(context.Background(), "PLAIN", nil, nil); !errors.Is(err, ErrClosed) {
		t.Errorf("Start after Close: %v", err)
	}
	rep, err = req.Continue(context.Background(), "cmVzcG9uc2U=")
	if err != nil || rep.Kind != "OK" {
		t.Errorf("exchange after Close: %+v %v", rep, err)
	}
	next(t, f.lines)
	next(t, f.lines)
	if l := next(t, f.lines); !strings.HasPrefix(l, "closed: ") {
		t.Errorf("connection not closed after its last exchange: %q", l)
	}
}

// SetTimeout applies to the open connection.
func TestSetTimeoutApplies(t *testing.T) {
	f := newFake(t, func(r *bufio.Reader, c net.Conn, lines chan<- string) {
		r.ReadString('\n')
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
		ln, err := net.Listen("unix", path)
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
					r.ReadString('\n')
					r.ReadString('\n')
					nc.Write([]byte(handshake))
					r.ReadString('\n')
					nc.Close()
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
	ln.Close()
	c.Close()
	c = &Client{Path: path, Timeout: time.Second}
	c.once = true
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := c.WaitConnected(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("connected once, server gone: %v", err)
	}
	ln = serve()
	defer ln.Close()
	start := time.Now()
	if err := c.WaitConnected(context.Background()); err != nil || time.Since(start) > reconnectWait+time.Second {
		t.Errorf("reconnect: %v after %v", err, time.Since(start))
	}
}
