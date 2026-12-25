package porttest

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestPortsAreBelowTheEphemeralRange(t *testing.T) {
	low := Low(t)
	for range 20 {
		if p := Free(t); p < 1024 || p >= low {
			t.Fatalf("port %d, want one in [1024, %d)", p, low)
		}
	}
}

// Tests that run at the same time pick their ports before either binds one, so no
// port goes to two of them.
func TestNoPortIsHandedOutTwice(t *testing.T) {
	k := min(1000, (Low(t)-1024)/2)
	seen := map[int]bool{}
	for range k {
		p := Free(t)
		if seen[p] {
			t.Fatalf("port %d handed out twice in %d picks", p, len(seen)+1)
		}
		seen[p] = true
	}
}

const holdEnv = "DOVPROXY_TEST_HOLD_PORTS"

// A port that a test in another process holds goes to no test here. The other process
// is this test binary again: it picks its ports, prints them and holds them until its
// input closes.
func TestNoPortIsHandedOutTwiceAcrossProcesses(t *testing.T) {
	k := min(1000, (Low(t)-1024)/3)
	if os.Getenv(holdEnv) != "" {
		for range k {
			if _, err := os.Stdout.WriteString("port " + strconv.Itoa(Free(t)) + "\n"); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			t.Fatal(err)
		}
		return
	}
	cmd := exec.CommandContext(context.WithoutCancel(t.Context()), os.Args[0], "-test.run=^TestNoPortIsHandedOutTwiceAcrossProcesses$") // #nosec G204 G702 -- runs this test's own binary
	cmd.Env = append(os.Environ(), holdEnv+"=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := in.Close(); err != nil {
			t.Error(err)
		}
		if _, err := io.Copy(io.Discard, out); err != nil {
			t.Error(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Errorf("the other process: %v", err)
		}
	})
	held := map[int]bool{}
	for sc := bufio.NewScanner(out); len(held) < k && sc.Scan(); {
		if v, ok := strings.CutPrefix(sc.Text(), "port "); ok {
			p, _ := strconv.Atoi(v)
			held[p] = true
		}
	}
	if len(held) < k {
		t.Fatalf("the other process held %d ports, want %d", len(held), k)
	}
	for range k {
		if p := Free(t); held[p] {
			t.Fatalf("port %d is held by the other process", p)
		}
	}
}

func TestPortsAreFreeAgainWhenTheirTestEnds(t *testing.T) {
	held := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(taken)
	}
	before := held()
	var ports []int
	t.Run("picks", func(t *testing.T) {
		for range 10 {
			ports = append(ports, Free(t, "127.0.0.1", "127.0.0.2"))
		}
		if n := held(); n != before+10 {
			t.Fatalf("%d ports held during the test, want %d", n, before+10)
		}
	})
	if n := held(); n != before {
		t.Fatalf("%d ports held after the test ended, want %d", n, before)
	}
	for _, p := range ports {
		f, err := claim(lockDir(), p)
		if err != nil || f == nil {
			t.Fatalf("port %d still locked after its test ended: %v", p, err)
		}
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}
}

func TestLockDirMustBePrivate(t *testing.T) {
	base := t.TempDir()
	good := filepath.Join(base, "good")
	if err := os.Mkdir(good, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkDir(good); err != nil {
		t.Fatalf("a private directory: %v", err)
	}
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil { // #nosec G302 -- the test checks that this mode is refused
		t.Fatal(err)
	}
	if err := checkDir(open); err == nil {
		t.Fatal("a directory with mode 0777 passed")
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if err := checkDir(link); err == nil {
		t.Fatal("a symlink to a private directory passed")
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkDir(file); err == nil {
		t.Fatal("a regular file passed")
	}
}
