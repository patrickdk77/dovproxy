package server

import (
	"os"
	"strings"
	"testing"
	"time"
)

// renameSwap writes backend.static and the routing file the way one ConfigMap update
// does: dovecot-0 becomes mail-a and the default follows it.
func (e *testEnv) renameSwap(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile(e.s.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, e.s.ConfigPath, []byte(strings.Replace(string(data), "- id: b1\n", "- id: mail-a\n", 1)), 0o600)
	mustWriteFile(t, e.routes, []byte("\"*\": mail-a\n"), 0o600)
}

// Backend.static and the routing file changed together apply together, from
// the watcher and from a SIGHUP, with no restart.
func TestRenameBackendWithDefaultRoute(t *testing.T) {
	for _, hup := range []bool{false, true} {
		e := newTestServer(t)
		mustWriteFile(t, e.routes, []byte("\"*\": b1\n"), 0o600)
		e.s.checkWatched()
		e.s.checkWatched()
		if b, err := e.s.router.Route("carol@example.net"); err != nil || b.ID != "b1" {
			t.Fatalf("setup: %v %v", b, err)
		}
		e.renameSwap(t)
		if hup {
			if err := e.s.Reload("SIGHUP"); err != nil {
				t.Errorf("hup=%v: %v", hup, err)
			}
		} else {
			e.s.checkWatched()
		}
		if b, _ := e.s.router.Route("carol@example.net"); b.ID != "b1" {
			t.Errorf("hup=%v: applied before the routing file's second read: %v", hup, b)
		}
		e.s.checkWatched()
		if b, err := e.s.router.Route("carol@example.net"); err != nil || b.ID != "mail-a" {
			t.Errorf("hup=%v: after the swap the default is %v %v, want mail-a", hup, b, err)
		}
		if n := e.log.count("reload failed"); n != 0 {
			t.Errorf("hup=%v: %d failed reloads", hup, n)
		}
	}
}

// SIGHUPs that arrive while a reload runs queue one more reload, not one each.
func TestSIGHUPsCoalesce(t *testing.T) {
	e := newTestServer(t)
	e.s.hup = make(chan struct{}, 1)
	e.s.cycleMu.Lock()
	go e.s.hupLoop()
	before := e.log.count("reloading")
	e.s.RequestReload()
	time.Sleep(200 * time.Millisecond)
	for i := 0; i < 4; i++ {
		e.s.RequestReload()
	}
	time.Sleep(200 * time.Millisecond)
	e.s.cycleMu.Unlock()
	deadline := time.Now().Add(10 * time.Second)
	for e.log.count("configuration loaded") < 3 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	if n := e.log.count("reloading") - before; n != 2 {
		t.Errorf("five SIGHUPs during a reload ran %d reloads, want 2", n)
	}
}
