// Package porttest picks TCP ports for tests from below ip_local_port_range. The
// kernel hands out no port there for a bind to port 0 or for a connect, so a port a
// test picked and left unbound stays free until the test binds it. A test holds an
// flock on a file named for its port, in a directory under os.TempDir(), so tests in
// other processes pick other ports.
package porttest

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

var (
	mu    sync.Mutex
	taken = map[int]bool{}
)

// Low is the first port of ip_local_port_range.
func Low(t testing.TB) int {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		t.Fatalf("ip_local_port_range %q", b)
	}
	low, err := strconv.Atoi(f[0])
	if err != nil {
		t.Fatalf("ip_local_port_range %q: %v", b, err)
	}
	return low
}

// Free returns a port from 1024 up to below ip_local_port_range that is free on every
// host in hosts, 127.0.0.1 when there are none, and that no running test of this or
// another process holds. The test holds the port until it ends.
func Free(t testing.TB, hosts ...string) int {
	t.Helper()
	if len(hosts) == 0 {
		hosts = []string{"127.0.0.1"}
	}
	low := Low(t)
	n := low - 1024
	if n <= 0 {
		t.Fatalf("ip_local_port_range starts at %d, leaving no port from 1024 below it", low)
	}
	dir := lockDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkDir(dir); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	r, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		t.Fatal(err)
	}
	first := int(r.Int64())
	for i := range n {
		p := 1024 + (first+i)%n
		if taken[p] || !free(t.Context(), p, hosts) {
			continue
		}
		f, err := claim(dir, p)
		if err != nil {
			t.Fatal(err)
		}
		if f == nil {
			continue
		}
		taken[p] = true
		t.Cleanup(func() {
			mu.Lock()
			delete(taken, p)
			mu.Unlock()
			_ = f.Close()
		})
		return p
	}
	t.Fatalf("no free port from 1024 below %d", low)
	return 0
}

// lockDir holds the files whose locks claim ports.
func lockDir() string {
	return filepath.Join(os.TempDir(), fmt.Sprintf("dovproxy-ports-%d", os.Getuid()))
}

// checkDir refuses a lock directory that is a symlink, not a directory, owned by
// another user, or open to its group or others, so no other user can hold or remove
// the files that claim ports.
func checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is not owned by uid %d", dir, os.Getuid())
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s has mode %v; want no group or other permission", dir, fi.Mode().Perm())
	}
	return nil
}

// claim takes an exclusive flock on port's file in dir. It returns nil when another
// open file holds the lock. Nothing removes the file: a claim that removed it could
// leave two processes each holding the lock of a different file of that name.
func claim(dir string, port int) (*os.File, error) {
	f, err := os.OpenFile(filepath.Clean(filepath.Join(dir, strconv.Itoa(port))), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	sc, err := f.SyscallConn()
	if err == nil {
		cerr := sc.Control(func(fd uintptr) { err = syscall.Flock(int(fd), syscall.LOCK_EX|syscall.LOCK_NB) })
		if cerr != nil {
			err = cerr
		}
	}
	if err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, nil
		}
		return nil, fmt.Errorf("port %d: %w", port, err)
	}
	return f, nil
}

func free(ctx context.Context, port int, hosts []string) bool {
	var lns []net.Listener
	defer func() {
		for _, l := range lns {
			_ = l.Close()
		}
	}()
	var lc net.ListenConfig
	for _, h := range hosts {
		l, err := lc.Listen(ctx, "tcp", net.JoinHostPort(h, strconv.Itoa(port)))
		if err != nil {
			return false
		}
		lns = append(lns, l)
	}
	return true
}
