package server

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// waitingAdminReload reports whether a goroutine waits in adminReload for cycleMu.
func waitingAdminReload() bool {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "(*Server).adminReload") && strings.Contains(g, "sync.(*Mutex).") {
			return true
		}
	}
	return false
}

// An admin reload that waits while the watcher's full reload runs skips its own when
// that reload's last doveconf -P -n run started after the request came and no watched
// file changed after that reload started, and gives that reload's result, a failure
// too. When a watched file changed, or the last run started before the request, it
// runs its own. With no reload running, it runs one.
func TestAdminReloadAfterAReloadOfTheSameFiles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		holdRun int
		touch   bool
		fail    bool
		reloads int
		skips   int
	}{
		{"no change after it started", 1, false, false, 1, 1},
		{"a change after it started", 1, true, false, 2, 0},
		{"its last dump started before the request", 3, false, false, 2, 0},
		{"it failed after the request", 1, false, true, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestServer(t)
			dir := t.TempDir()
			hold, fail := filepath.Join(dir, "hold"), filepath.Join(dir, "fail")
			mustAppend(t, e.conf, "# changed\n")
			t.Setenv(fakeEnv+"_HOLD", hold)
			t.Setenv(fakeEnv+"_HOLDRUN", strconv.Itoa(tc.holdRun))
			t.Setenv(fakeEnv+"_FAIL", fail)
			before, skips := e.log.count("configuration loaded"), e.log.count("skipped a reload")
			watched := make(chan error, 1)
			go func() { watched <- e.s.cycle(false, "a watched file changed") }()
			eventually(t, "the watcher's reload to reach the held run", func() bool {
				_, err := os.Stat(hold + ".started")
				return err == nil
			})
			if tc.touch {
				later := time.Now().Add(time.Second)
				if err := os.Chtimes(e.s.ConfigPath, later, later); err != nil {
					t.Fatal(err)
				}
			}
			res := make(chan error, 1)
			go func() { res <- e.s.adminReload("admin API") }()
			eventually(t, "the admin reload to wait", waitingAdminReload)
			if tc.fail {
				mustWriteFile(t, fail, nil, 0o600)
			}
			mustWriteFile(t, hold, nil, 0o600)
			err, werr := <-res, <-watched
			if tc.fail {
				if werr == nil || !errors.Is(err, werr) {
					t.Fatalf("the admin reload returned %v, want the watcher's reload's error %v", err, werr)
				}
			} else if err != nil || werr != nil {
				t.Fatalf("admin reload: %v; watcher's reload: %v", err, werr)
			}
			if n, s := e.log.count("configuration loaded")-before, e.log.count("skipped a reload")-skips; n != tc.reloads || s != tc.skips {
				t.Fatalf("%d full reloads and %d skips, want %d and %d", n, s, tc.reloads, tc.skips)
			}
			if err := os.Remove(fail); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if err := e.s.adminReload("admin API"); err != nil {
				t.Fatal(err)
			}
			if n := e.log.count("configuration loaded") - before; n != tc.reloads+1 {
				t.Fatalf("an admin reload with none running: %d full reloads in all, want %d", n, tc.reloads+1)
			}
		})
	}
}
