package server

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A readiness caller that hangs up leaves no canceled auth probe in the cache.
func TestCancelledReadyCallerLeavesAuthProbeClean(t *testing.T) {
	e := newTestServer(t)
	path := filepath.Join(t.TempDir(), "auth-client")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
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
				if _, err := c.Write([]byte("VERSION\t1\t3\nMECH\tPLAIN\tplaintext\nSPID\t1\nCUID\t1\nCOOKIE\t00\nDONE\n")); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	data, _ := os.ReadFile(e.s.ConfigPath)
	mustWriteFile(t, e.s.ConfigPath, []byte(strings.Replace(string(data), "dovecot:\n", "dovecot:\n  auth:\n    client_socket: "+path+"\n", 1)), 0o600)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_ = e.s.probeAuth(ctx)
	if err := e.s.probeAuth(t.Context()); err != nil {
		t.Errorf("the probe after a caller that hung up failed: %v", err)
	}
}
