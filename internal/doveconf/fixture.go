package doveconf

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
)

const fixtureMark = "=== "

type RecordRunner struct {
	Inner Runner
	mu    sync.Mutex
	out   map[string][]byte
}

func (r *RecordRunner) Run(ctx context.Context, args ...string) ([]byte, error) {
	return r.RunOpts(ctx, RunOpts{}, args...)
}

// optsKey marks a run that differs from Run's in a fixture key.
func optsKey(o RunOpts) string {
	k := ""
	if o.Raw {
		k += "[raw] "
	}
	return k
}

func (r *RecordRunner) RunOpts(ctx context.Context, o RunOpts, args ...string) ([]byte, error) {
	var b []byte
	var err error
	if or, ok := r.Inner.(OptsRunner); ok {
		b, err = or.RunOpts(ctx, o, args...)
	} else {
		b, err = r.Inner.Run(ctx, args...)
	}
	if err == nil {
		r.mu.Lock()
		if r.out == nil {
			r.out = map[string][]byte{}
		}
		r.out[optsKey(o)+strings.Join(args, " ")] = slices.Clone(b)
		r.mu.Unlock()
	}
	return b, err
}

func (r *RecordRunner) WriteFixture(w io.Writer) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	keys := make([]string, 0, len(r.out))
	for k := range r.out {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		b := withoutHostLines(r.out[k])
		if len(b) > 0 && b[len(b)-1] != '\n' {
			b = append(b, '\n')
		}
		if _, err := fmt.Fprintf(w, "%sdoveconf %s\n%s", fixtureMark, k, b); err != nil {
			return err
		}
	}
	return nil
}

func withoutHostLines(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for len(b) > 0 && b[0] == '#' {
		n := bytes.IndexByte(b, '\n') + 1
		if n == 0 {
			n = len(b)
		}
		if !bytes.HasPrefix(b, []byte("# OS:")) && !bytes.HasPrefix(b, []byte("# Hostname:")) {
			out = append(out, b[:n]...)
		}
		b = b[n:]
	}
	return append(out, b...)
}

type FixtureRunner struct {
	Out map[string][]byte
}

func ReadFixture(data []byte) (*FixtureRunner, error) {
	f := &FixtureRunner{Out: map[string][]byte{}}
	var key string
	var buf bytes.Buffer
	flush := func() {
		if key != "" {
			f.Out[key] = slices.Clone(buf.Bytes())
		}
		buf.Reset()
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if hdr, ok := strings.CutPrefix(line, fixtureMark); ok {
			flush()
			key = hdr
			continue
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	flush()
	// Older fixtures start with the interface list.
	delete(f.Out, "local-ips")
	return f, sc.Err()
}

func (f *FixtureRunner) Run(ctx context.Context, args ...string) ([]byte, error) {
	return f.RunOpts(ctx, RunOpts{}, args...)
}

func (f *FixtureRunner) RunOpts(_ context.Context, o RunOpts, args ...string) ([]byte, error) {
	k := "doveconf " + optsKey(o) + strings.Join(args, " ")
	b, ok := f.Out[k]
	if !ok {
		return nil, fmt.Errorf("no fixture output for %q", k)
	}
	return b, nil
}
