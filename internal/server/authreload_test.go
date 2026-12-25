package server

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/frontend"
)

// The kept auth client takes the new timeout.
func TestKeptAuthClientTakesTimeout(t *testing.T) {
	e := newTestServer(t)
	before := e.s.currentAuth()
	data, _ := os.ReadFile(e.s.ConfigPath)
	mustWriteFile(t, e.s.ConfigPath, []byte(strings.Replace(string(data), "dovecot:\n", "dovecot:\n  auth:\n    timeout: 7s\n", 1)), 0o600)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if a := e.s.currentAuth(); a != before || a.ReplyTimeout() != 7*time.Second {
		t.Errorf("kept %v, timeout %v", a == before, a.ReplyTimeout())
	}
}

// A reload that makes a new auth client connects it before it serves anyone,
// as a login process keeps its auth connection across a reload.
func TestNewAuthClientConnectedAtReload(t *testing.T) {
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
	if a := e.s.currentAuth(); !a.Connected() {
		t.Error("the new auth client was not connected when the reload swapped it in")
	}
}

// An IPv6 address that does not bind stays wanted, fails readiness and is
// tried again; only "::" without IPv6 in the kernel is skipped.
func TestIPv6BindFailureStaysWanted(t *testing.T) {
	e := newTestServer(t)
	k := lnKey{"imap", "imap", "tcp6", "[2001:db8::5]:1143"}
	e.s.mu.Lock()
	e.s.want = map[lnKey]frontend.Listener{k: {Proto: "imap", Name: "imap"}}
	e.s.bindMissingLocked()
	_, kept := e.s.want[k]
	e.s.mu.Unlock()
	if !kept {
		t.Fatal("an IPv6 address that did not bind left the wanted listeners")
	}
	e.s.readyOnce.Store(true)
	why := strings.Join(e.s.Ready(t.Context()), "\n")
	if !strings.Contains(why, "listener imap [2001:db8::5]:1143 is not bound") {
		t.Errorf("readiness: %q", why)
	}
	if e.log.count("cannot bind listener") == 0 {
		t.Error("no error logged")
	}
}
