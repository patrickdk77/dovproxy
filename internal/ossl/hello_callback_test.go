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
	sni := append([]byte{0, byte(len(name) + 3), 0, 0, byte(len(name))}, name...)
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
	so := filepath.Join(t.TempDir(), "oomshim.so")
	if out, err := exec.Command("gcc", "-shared", "-fPIC", "-o", so, "testdata/oomshim/strndup.c").CombinedOutput(); err != nil {
		t.Fatalf("gcc: %v\n%s", err, out)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelloCallbackOutOfMemory$")
	cmd.Env = append(os.Environ(), oomChild+"=1", "LD_PRELOAD="+so)
	out, err := cmd.CombinedOutput()
	got := ""
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "result ") {
			got = l
		}
	}
	if err != nil || !strings.HasPrefix(got, fmt.Sprintf("result %d <nil> [", ProbeRefuse)) || !bytes.HasSuffix([]byte(got), []byte("02 02 50]")) {
		t.Fatalf("with strndup failing for the name: %q, %v\n%s", got, err, out)
	}
}
