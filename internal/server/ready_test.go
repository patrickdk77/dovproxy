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

// A readiness caller that hangs up leaves no cancelled auth probe in the cache.
func TestCancelledReadyCallerLeavesAuthProbeClean(t *testing.T) {
	e := newTestServer(t)
	path := filepath.Join(t.TempDir(), "auth-client")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				c.Write([]byte("VERSION\t1\t3\nMECH\tPLAIN\tplaintext\nSPID\t1\nCUID\t1\nCOOKIE\t00\nDONE\n"))
				io.Copy(io.Discard, c)
			}()
		}
	}()
	data, _ := os.ReadFile(e.s.ConfigPath)
	os.WriteFile(e.s.ConfigPath, []byte(strings.Replace(string(data), "dovecot:\n", "dovecot:\n  auth:\n    client_socket: "+path+"\n", 1)), 0o644)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	e.s.probeAuth(ctx)
	if err := e.s.probeAuth(t.Context()); err != nil {
		t.Errorf("the probe after a caller that hung up failed: %v", err)
	}
}
