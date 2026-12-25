package server

import (
	"bufio"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/porttest"
)

func (e *testEnv) doveadmBound() string {
	e.s.mu.Lock()
	defer e.s.mu.Unlock()
	for k := range e.s.bound {
		if isDoveadm(k.proto) {
			return k.addr
		}
	}
	return ""
}

// doveadm.proxy turns the doveadm listeners and their doveconf runs on and off.
func TestDoveadmProxySwitch(t *testing.T) {
	port := porttest.Free(t)
	t.Setenv(fakeEnv+"_DOVEADM", strconv.Itoa(port))
	t.Setenv(fakeEnv+"_DOVEADMPASS", "pass")
	runs := filepath.Join(t.TempDir(), "runs")
	t.Setenv(fakeEnv+"_LOG", runs)
	e := newTestServer(t)
	if a := e.doveadmBound(); a != "" {
		t.Fatalf("doveadm.proxy off binds %s", a)
	}
	if b, _ := os.ReadFile(filepath.Clean(runs)); strings.Contains(string(b), "doveadm") {
		t.Errorf("doveadm.proxy off ran %q", b)
	}
	data, _ := os.ReadFile(e.s.ConfigPath)
	mustWriteFile(t, e.s.ConfigPath, append(data, "doveadm:\n  proxy: true\n"...), 0o600)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	want := "127.0.0.1:" + strconv.Itoa(port)
	if a := e.doveadmBound(); a != want {
		t.Fatalf("doveadm.proxy on binds %q, want %s", a, want)
	}
	c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(t.Context(), "tcp", want)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	noError(t, c.SetDeadline(time.Now().Add(5*time.Second)))
	mustWriteString(t, c, "VERSION\tdoveadm-server\t1\t4\n")
	r := bufio.NewReader(c)
	if l, _ := r.ReadString('\n'); l != "VERSION\tdoveadm-client\t1\t4\n" {
		t.Errorf("handshake %q", l)
	}
	if l, _ := r.ReadString('\n'); l != "-\n" {
		t.Errorf("handshake %q", l)
	}
	mustWriteFile(t, e.s.ConfigPath, data, 0o600)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if a := e.doveadmBound(); a != "" {
		t.Errorf("doveadm.proxy off again keeps %s", a)
	}
}

func TestDoveadmSecretThatDoesNotExpandFailsTheLoad(t *testing.T) {
	t.Setenv(fakeEnv+"_DOVEADM", strconv.Itoa(porttest.Free(t)))
	e := newTestServer(t)
	data, _ := os.ReadFile(e.s.ConfigPath)
	mustWriteFile(t, e.s.ConfigPath, append(data, "doveadm:\n  proxy: true\n"...), 0o600)
	t.Setenv(fakeEnv+"_DOVEADMPASS", "%{env:HOME}")
	err := e.s.Reload("test")
	if err == nil || !strings.Contains(err.Error(), "doveadm_password") {
		t.Errorf("reload: %v", err)
	}
	if a := e.doveadmBound(); a != "" {
		t.Errorf("a failed load bound %s", a)
	}
	t.Setenv(fakeEnv+"_DOVEADMPASS", "a%%{b}")
	e.elapse()
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if got := e.s.doveadm.Config().Secrets(netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1")).Password; got != "a%{b}" {
		t.Errorf("password %q", got)
	}
}
