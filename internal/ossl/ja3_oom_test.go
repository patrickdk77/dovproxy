package ossl

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
)

const ja3OOMChild = "DOVPROXY_TEST_JA3_OOM_CHILD"

// When the JA3 string cannot grow, the handshake fails with internal_error, as when
// the SNI name cannot be copied. The child process runs with a realloc that fails for
// the JA3 buffer.
func TestJA3OutOfMemory(t *testing.T) {
	hello := rawHello([]uint16{0xc02b}, helloExt(10, []byte{0, 2, 0, 0x17}), helloExt(11, []byte{1, 0}),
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
	if os.Getenv(ja3OOMChild) != "" {
		fmt.Println(run())
		return
	}
	if got, want := run(), fmt.Sprintf("result %d <nil> []", ProbeName); got != want {
		t.Fatalf("control without the failing realloc: %s, want %s", got, want)
	}
	got, out, err := shimRun(t, "TestJA3OutOfMemory", ja3OOMChild, "testdata/oomshim/realloc.c")
	if err != nil || !strings.HasPrefix(got, fmt.Sprintf("result %d <nil> [", ProbeRefuse)) || !bytes.HasSuffix([]byte(got), []byte("02 02 50]")) {
		t.Fatalf("with realloc failing for the JA3 string: %q, %v\n%s", got, err, out)
	}
}
