package authclient

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// loginSocket is a fake auth-client socket of type login: like
// auth_client_input_cpid, it closes a connection, after the handshake, whose CPID a
// live connection holds. It answers every AUTH with OK.
func loginSocket(t *testing.T) (string, chan string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth-client")
	ln, err := new(net.ListenConfig).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	lines := make(chan string, 100)
	var mu sync.Mutex
	live := map[string]bool{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				var cpid string
				for i := 0; i < 2; i++ {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					l = strings.TrimSuffix(l, "\n")
					lines <- l
					cpid, _ = strings.CutPrefix(l, "CPID\t")
				}
				if _, err := c.Write([]byte(handshake)); err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				taken := live[cpid]
				live[cpid] = true
				mu.Unlock()
				if taken {
					return
				}
				defer func() {
					mu.Lock()
					delete(live, cpid)
					mu.Unlock()
				}()
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					l = strings.TrimSuffix(l, "\n")
					lines <- l
					if f := strings.Split(l, "\t"); f[0] == "AUTH" {
						if _, err := c.Write([]byte("OK\t" + f[1] + "\tuser=bob@example.com\n")); err != nil {
							t.Error(err)
							return
						}
					}
				}
			}()
		}
	}()
	return path, lines
}

// Each connection sends a client PID of its own, and one auth refuses because a
// connection of another client holds it is followed by a connection with another.
func TestCPIDRetriedOnCollision(t *testing.T) {
	var mu sync.Mutex
	pids := []uint32{7, 7, 8}
	defer func(f func() uint32) { newCPID = f }(newCPID)
	newCPID = func() uint32 {
		mu.Lock()
		defer mu.Unlock()
		p := pids[0]
		if len(pids) > 1 {
			pids = pids[1:]
		}
		return p
	}
	path, _ := loginSocket(t)
	first := &Client{Path: path, Timeout: 2 * time.Second}
	if _, _, err := first.Start(context.Background(), "PLAIN", nil, nil); err != nil {
		t.Fatal(err)
	}
	second := &Client{Path: path, Timeout: 2 * time.Second}
	if _, _, err := second.Start(context.Background(), "PLAIN", nil, nil); err == nil {
		t.Fatal("a connection with a client PID in use got an answer")
	}
	req, rep, err := second.Start(context.Background(), "PLAIN", nil, nil)
	if err != nil || rep.Kind != "OK" {
		t.Fatalf("after the collision: %+v %v", rep, err)
	}
	if cpid, _, _, _ := req.Login(); cpid != 8 {
		t.Errorf("the new connection's client PID is %d, want 8", cpid)
	}
}

// The client PID is random, never 0, and differs between connections.
func TestCPIDPerConnection(t *testing.T) {
	path, lines := loginSocket(t)
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		c := &Client{Path: path, Timeout: 2 * time.Second}
		if _, err := c.Probe(context.Background()); err != nil {
			t.Fatal(err)
		}
		next(t, lines)
		cpid, ok := strings.CutPrefix(next(t, lines), "CPID\t")
		if n, err := strconv.ParseUint(cpid, 10, 32); !ok || err != nil || n == 0 {
			t.Fatalf("CPID line %q", cpid)
		}
		seen[cpid] = true
	}
	if len(seen) != 3 {
		t.Errorf("three connections sent the client PIDs %v", seen)
	}
}

// Login names the request a master REQUEST asks for, and Drop cancels it after OK.
func TestRequestLoginAndDrop(t *testing.T) {
	defer func(f func() uint32) { newCPID = f }(newCPID)
	newCPID = func() uint32 { return 3000000001 }
	path, lines := loginSocket(t)
	c := &Client{Path: path, Timeout: 2 * time.Second}
	req, rep, err := c.Start(context.Background(), "PLAIN", nil, nil)
	if err != nil || rep.Kind != "OK" {
		t.Fatalf("%+v %v", rep, err)
	}
	cpid, id, cookie, spid := req.Login()
	if cpid != 3000000001 || id != 1 || cookie != "320f05513c7a46317f6d2576a9e1b1ef" || spid != "54" {
		t.Errorf("Login() = %d %d %q %q", cpid, id, cookie, spid)
	}
	if l := next(t, lines); l != "VERSION\t1\t3" {
		t.Fatalf("%q", l)
	}
	if l := next(t, lines); l != "CPID\t3000000001" {
		t.Fatalf("%q", l)
	}
	next(t, lines)
	req.Cancel()
	req.Drop()
	if l := next(t, lines); l != "CANCEL\t1" {
		t.Errorf("after Drop the server got %q, want CANCEL", l)
	}
}
