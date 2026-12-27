package ossl

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const oomChild = "DOVPROXY_TEST_OOM_CHILD"

// When the client hello callback cannot copy the SNI name, the handshake fails
// with internal_error. The child process runs with a strndup that fails for oom.test.
func TestHelloCallbackOutOfMemory(t *testing.T) {
	name := []byte("oom.test")
	sni := append(be16(len(name)+3), 0)
	sni = append(sni, be16(len(name))...)
	sni = append(sni, name...)
	hello := rawHello([]uint16{0xc02b}, helloExt(0, sni), helloExt(10, []byte{0, 2, 0, 0x17}), helloExt(11, []byte{1, 0}),
		helloExt(13, []byte{0, 2, 4, 3}))
	run := func() string {
		cert, key := selfSigned(t)
		c, err := NewCtx(baseSettings(cert, key))
		if err != nil {
			t.Fatal(err)
		}
		p, err := NewProbe(c, "imap")
		if err != nil {
			t.Fatal(err)
		}
		defer p.Free()
		r, err := p.Feed(hello)
		return fmt.Sprintf("result %d %v [% x]", r, err, p.Output())
	}
	if os.Getenv(oomChild) != "" {
		fmt.Println(run())
		return
	}
	if got, want := run(), fmt.Sprintf("result %d <nil> []", ProbeName); got != want {
		t.Fatalf("control without the failing strndup: %s, want %s", got, want)
	}
	got, out, err := shimRun(t, "TestHelloCallbackOutOfMemory", oomChild, "testdata/oomshim/strndup.c")
	if err != nil || !strings.HasPrefix(got, fmt.Sprintf("result %d <nil> [", ProbeRefuse)) || !bytes.HasSuffix([]byte(got), []byte("02 02 50]")) {
		t.Fatalf("with strndup failing for the name: %q, %v\n%s", got, err, out)
	}
}

// shimRun runs this binary's test named test in a child process, with child set in its
// environment and the C file shim built and preloaded. It returns the child's last
// line that starts with "result ", its output and its error.
func shimRun(t *testing.T, test, child, shim string) (string, []byte, error) {
	t.Helper()
	so := filepath.Join(t.TempDir(), "oomshim.so")
	if out, err := exec.CommandContext(t.Context(), "gcc", "-shared", "-fPIC", "-o", so, shim).CombinedOutput(); err != nil { // #nosec G204 -- runs gcc to build the test's shim
		t.Fatalf("gcc: %v\n%s", err, out)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+test+"$") // #nosec G204 G702 -- runs this test's own binary
	cmd.Env = append(os.Environ(), child+"=1", "LD_PRELOAD="+so)
	out, err := cmd.CombinedOutput()
	got := ""
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "result ") {
			got = l
		}
	}
	return got, out, err
}
