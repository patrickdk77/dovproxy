package authclient

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// A client that a reload closes while its first dial runs reports ErrClosed
// when the dial fails, not a broken auth process, so a waiting session moves on to
// the current client.
func TestDialFailsAfterClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth-client")
	ln, err := new(net.ListenConfig).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				time.Sleep(300 * time.Millisecond)
				if err := c.Close(); err != nil {
					t.Error(err)
				}
			}()
		}
	}()
	c := &Client{Path: path, Timeout: 5 * time.Second}
	done := make(chan error, 1)
	go func() { done <- c.WaitConnected(context.Background()) }()
	time.Sleep(100 * time.Millisecond)
	c.Close()
	select {
	case err := <-done:
		if !errors.Is(err, ErrClosed) {
			t.Errorf("dial failed after Close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Error("WaitConnected did not return")
	}
}
