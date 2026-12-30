package cluster

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/admin"

	"github.com/hashicorp/raft"
	"github.com/valkey-io/valkey-go"
)

// valkeyKeys lists the keys of raw whose names start with prefix, sorted.
func valkeyKeys(t *testing.T, raw valkey.Client, prefix string) []string {
	t.Helper()
	pat := strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`, "]", `\]`).Replace(prefix) + "*"
	var keys []string
	var cursor uint64
	for {
		e, err := raw.Do(context.Background(), raw.B().Scan().Cursor(cursor).Match(pat).Count(1000).Build()).AsScanEntry()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, e.Elements...)
		if cursor = e.Cursor; cursor == 0 {
			break
		}
	}
	slices.Sort(keys)
	return keys
}

// A log entry comes back from its encoding as it went in: with Data of up to 1 KiB as
// it is and longer Data compressed, with extensions, and without a time. An unknown
// version or flag, and an entry cut short, are refused.
func TestValkeyEntryEncoding(t *testing.T) {
	at := time.Date(2026, 12, 1, 2, 3, 4, 5, time.UTC)
	big := []byte(strings.Repeat(`{"op":"import","backend":"b1","users":["alice@example.com"]}`, 40))
	for name, c := range map[string]struct {
		l          raft.Log
		compressed bool
	}{
		"small":      {raft.Log{Index: 1, Term: 1, Type: raft.LogCommand, Data: []byte("a"), AppendedAt: at}, false},
		"1 KiB":      {raft.Log{Index: 2, Term: 3, Type: raft.LogCommand, Data: bytes.Repeat([]byte("x"), entryCompressAbove), AppendedAt: at}, false},
		"above":      {raft.Log{Index: 2, Term: 3, Type: raft.LogCommand, Data: bytes.Repeat([]byte("x"), entryCompressAbove+1), AppendedAt: at}, true},
		"large":      {raft.Log{Index: 1 << 40, Term: 1 << 33, Type: raft.LogCommand, Data: big, AppendedAt: at}, true},
		"extensions": {raft.Log{Index: 9, Term: 2, Type: raft.LogCommand, Data: big, Extensions: []byte("ext"), AppendedAt: at}, true},
		"small ext":  {raft.Log{Index: 9, Term: 2, Type: raft.LogCommand, Data: []byte("b"), Extensions: []byte("ext"), AppendedAt: at}, false},
		"no time":    {raft.Log{Index: 1, Term: 1, Type: raft.LogConfiguration, Data: []byte("conf")}, false},
		"no data":    {raft.Log{Index: 4, Term: 1, Type: raft.LogNoop, AppendedAt: at}, false},
	} {
		b, err := encodeEntry(&c.l)
		if err != nil {
			t.Fatal(err)
		}
		if b[0] != entryVersion || (b[1]&entryCompressed != 0) != c.compressed {
			t.Errorf("%s: version %d, flags %#x", name, b[0], b[1])
		}
		if c.compressed && len(b) >= len(c.l.Data) {
			t.Errorf("%s: %d bytes for %d of data", name, len(b), len(c.l.Data))
		}
		var got raft.Log
		if err := decodeEntry(b, &got); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Index != c.l.Index || got.Term != c.l.Term || got.Type != c.l.Type || !bytes.Equal(got.Data, c.l.Data) ||
			!bytes.Equal(got.Extensions, c.l.Extensions) || !got.AppendedAt.Equal(c.l.AppendedAt) || got.AppendedAt.IsZero() != c.l.AppendedAt.IsZero() {
			t.Errorf("%s: %+v, want %+v", name, got, c.l)
		}
	}
	b, err := encodeEntry(&raft.Log{Index: 3, Term: 1, Type: raft.LogCommand, Data: []byte("abc"), AppendedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		b    []byte
		want string
	}{
		"version 2":    {append([]byte{2}, b[1:]...), "unknown entry version 2"},
		"version 0":    {append([]byte{0}, b[1:]...), "unknown entry version 0"},
		"unknown flag": {append([]byte{b[0], 0x80}, b[2:]...), "unknown entry flags"},
		"cut short":    {b[:len(b)-1], "bytes after its header"},
		"header only":  {b[:4], "entry header"},
		"empty":        {nil, "no entry"},
	} {
		var got raft.Log
		if err := decodeEntry(c.b, &got); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// A snapshot whose compressed stream is longer than 16 MiB spans chunk keys of at most
// 16 MiB each, and reads back whole.
func TestValkeySnapshotSpansChunks(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	s := newTestValkeyStore(t, valkeyConfig(addr, valkeyPrefix(t)), "p1")
	raw := rawValkey(t, addr)
	ctx := context.Background()
	data := make([]byte, valkeySnapChunk+valkeySnapChunk/4)
	_, _ = rand.Read(data)
	_, trans := raft.NewInmemTransport("")
	snaps := valkeySnapshots{s}
	sink, err := snaps.Create(raft.SnapshotVersionMax, 5, 2, raft.Configuration{}, 1, trans)
	if err != nil {
		t.Fatal(err)
	}
	for p := data; len(p) > 0; {
		n := min(1<<20, len(p))
		if _, err = sink.Write(p[:n]); err != nil {
			t.Fatal(err)
		}
		p = p[n:]
	}
	if err = sink.Close(); err != nil {
		t.Fatal(err)
	}
	var sizes []int64
	for i := range 4 {
		n, serr := raw.Do(ctx, raw.B().Strlen().Key(s.chunkKey(sink.ID(), i)).Build()).AsInt64()
		if serr != nil {
			t.Fatal(serr)
		}
		if n > 0 {
			sizes = append(sizes, n)
		}
	}
	if len(sizes) != 2 || sizes[0] != valkeySnapChunk || sizes[1] > valkeySnapChunk || sizes[0]+sizes[1] < int64(len(data)) {
		t.Fatalf("chunks of %v bytes for %d bytes of random data", sizes, len(data))
	}
	if n, herr := raw.Do(ctx, raw.B().Hget().Key(s.metaKey).Field("chunks").Build()).AsInt64(); herr != nil || n != 2 {
		t.Fatalf("snapmeta names %d chunks (%v)", n, herr)
	}
	meta, rc, err := snaps.Open(sink.ID())
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(got, data) || meta.Size != int64(len(data)) || meta.Index != 5 {
		t.Fatalf("read back %d bytes (%v), meta %+v, want %d bytes", len(got), err, meta, len(data))
	}
	if err = rc.Close(); err != nil {
		t.Fatal(err)
	}
}

// A snapshot cut off between its chunk writes and the switch leaves the one before
// readable, and a switch to it is refused while a chunk is missing. The next start
// deletes its chunks, and so does the next snapshot.
func TestValkeySnapshotCutOffBeforeTheSwitch(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	raw := rawValkey(t, addr)
	ctx := context.Background()
	s := newTestValkeyStore(t, v, "p1")
	if err := s.SetUint64(keyCurrentTerm, 1); err != nil {
		t.Fatal(err)
	}
	snap := func(st *valkeyStore, index uint64, data string) string {
		t.Helper()
		sink := &valkeySink{s: st, meta: raft.SnapshotMeta{Version: 1, ID: fmt.Sprintf("1-%d-1", index), Index: index, Term: 1}}
		if _, err := io.WriteString(sink, data); err != nil {
			t.Fatal(err)
		}
		if err := sink.Close(); err != nil {
			t.Fatal(err)
		}
		return sink.ID()
	}
	cutOff := func(st *valkeyStore, id string) {
		t.Helper()
		if err := st.write("chunk", []string{st.chunkKey(id, 0)}, []string{id, "0", "the first of two chunks"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	readable := func(st *valkeyStore, id, data string) {
		t.Helper()
		l, err := valkeySnapshots{st}.List()
		if err != nil || len(l) != 1 || l[0].ID != id {
			t.Fatalf("list %+v %v, want %s", l, err, id)
		}
		_, rc, err := valkeySnapshots{st}.Open(id)
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(rc); err != nil || string(b) != data {
			t.Fatalf("snapshot %s holds %q (%v), want %q", id, b, err, data)
		}
	}
	exists := func(keys ...string) int64 {
		t.Helper()
		n, err := raw.Do(ctx, raw.B().Exists().Key(keys...).Build()).AsInt64()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	first := snap(s, 5, "five")
	cutOff(s, "1-9-1")
	readable(s, first, "five")
	if err := s.putSnapshot(raft.SnapshotMeta{ID: "1-9-1", Index: 9, Term: 1}, 2); err == nil || !strings.Contains(err.Error(), "MISSING") {
		t.Fatalf("a switch to a snapshot that misses a chunk: %v", err)
	}
	readable(s, first, "five")
	again := newTestValkeyStore(t, v, "p1")
	if reset, err := again.open(); err != nil || reset {
		t.Fatalf("open: reset %v %v", reset, err)
	}
	if n := exists(again.chunkKey("1-9-1", 0)); n != 0 {
		t.Fatal("the start kept the chunk of a snapshot it never switched to")
	}
	if n, err := raw.Do(ctx, raw.B().Hexists().Key(again.metaKey).Field("pending").Build()).AsInt64(); err != nil || n != 0 {
		t.Fatalf("snapmeta still names the cut-off snapshot: %d %v", n, err)
	}
	readable(again, first, "five")
	cutOff(again, "1-12-1")
	second := snap(again, 14, "fourteen")
	if n := exists(again.chunkKey("1-12-1", 0), again.chunkKey(first, 0)); n != 0 {
		t.Fatalf("%d chunks of the cut-off and the replaced snapshot are left", n)
	}
	readable(again, second, "fourteen")
	want := []string{again.chunkKey(second, 0), again.fenceKey, again.metaKey, again.stableKey}
	slices.Sort(want)
	if got := valkeyKeys(t, raw, again.base); !slices.Equal(got, want) {
		t.Fatalf("keys %q, want %q", got, want)
	}
}

// At 500,000 users, an import in batches and then a snapshot leave no Valkey key of
// 30 MB or more, and the snapshot restores the table. The test logs the largest key,
// the compressed snapshot and the peak Go heap while the table is snapshotted and
// persisted.
func TestValkeyKeySizesAt500kUsers(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	s := newTestValkeyStore(t, valkeyConfig(addr, valkeyPrefix(t)), "p1")
	raw := rawValkey(t, addr)
	ctx := context.Background()
	const users = 500000
	domains := make([]string, 200)
	for i := range domains {
		domains[i] = fmt.Sprintf("dom%03d.example.com", i)
	}
	random := func(n int) []byte {
		b := make([]byte, n)
		_, _ = rand.Read(b)
		return b
	}
	word := func() string {
		b := random(3 + int(random(1)[0]%8))
		for i := range b {
			b[i] = 'a' + b[i]%26
		}
		return string(b)
	}
	f := fsmWith("b1")
	var idx uint64
	batch := make([]string, 0, admin.ImportBatch)
	commit := func() {
		b, err := json.Marshal(command{Op: opImport, Backend: "b1", Users: batch})
		if err != nil {
			t.Fatal(err)
		}
		idx++
		l := &raft.Log{Index: idx, Term: 1, Type: raft.LogCommand, Data: b, AppendedAt: time.Now()}
		if r := f.Apply(l).(*Result); r.Err != "" {
			t.Fatal(r.Err)
		}
		if err := s.StoreLogs([]*raft.Log{l}); err != nil {
			t.Fatal(err)
		}
		batch = batch[:0]
	}
	for range users {
		if batch = append(batch, word()+"."+word()+"@"+domains[int(binary.BigEndian.Uint16(random(2)))%len(domains)]); len(batch) == admin.ImportBatch {
			commit()
		}
	}
	if len(batch) > 0 {
		commit()
	}
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak atomic.Uint64
	stop, sampled := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(sampled)
		tk := time.NewTicker(10 * time.Millisecond)
		defer tk.Stop()
		for {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peak.Load() {
				peak.Store(m.HeapAlloc)
			}
			select {
			case <-stop:
				return
			case <-tk.C:
			}
		}
	}()
	start := time.Now()
	fs, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	_, trans := raft.NewInmemTransport("")
	sink, err := valkeySnapshots{s}.Create(raft.SnapshotVersionMax, idx, 1, raft.Configuration{}, 1, trans)
	if err != nil {
		t.Fatal(err)
	}
	if err = fs.Persist(sink); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	close(stop)
	<-sampled
	largest, largestSize, compressed, entry := "", int64(0), int64(0), int64(0)
	keys := valkeyKeys(t, raw, s.base)
	for _, k := range keys {
		n, merr := raw.Do(ctx, raw.B().MemoryUsage().Key(k).Samples(0).Build()).AsInt64()
		if merr != nil {
			t.Fatal(merr)
		}
		if n > largestSize {
			largest, largestSize = k, n
		}
		if strings.HasPrefix(k, s.base+"entry:") {
			entry = max(entry, n)
		}
		if strings.HasPrefix(k, s.base+"snap:") {
			l, lerr := raw.Do(ctx, raw.B().Strlen().Key(k).Build()).AsInt64()
			if lerr != nil {
				t.Fatal(lerr)
			}
			compressed += l
		}
	}
	entries, err := raw.Do(ctx, raw.B().Zcard().Key(s.base+"entries:0").Build()).AsInt64()
	if err != nil {
		t.Fatal(err)
	}
	meta, rc, err := valkeySnapshots{s}.Open(sink.ID())
	if err != nil {
		t.Fatal(err)
	}
	back := NewFSM()
	if err := back.Restore(rc); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d users in %d import entries; %d keys; largest %s at %d bytes, largest entry %d bytes (MEMORY USAGE)", f.Len(), entries, len(keys),
		strings.TrimPrefix(largest, s.base), largestSize, entry)
	t.Logf("snapshot %d bytes, %d compressed, in %s; Go heap %d bytes before, peak %d during Snapshot and Persist",
		meta.Size, compressed, took.Round(time.Millisecond), base.HeapAlloc, peak.Load())
	if largestSize >= 30_000_000 {
		t.Errorf("key %s takes %d bytes", largest, largestSize)
	}
	if back.Len() != f.Len() || f.Len() < users-users/100 {
		t.Errorf("the restored table holds %d users, the snapshotted one %d", back.Len(), f.Len())
	}
	if n := strconv.FormatUint(idx, 10); !slices.Contains(keys, s.base+"entry:"+n) {
		t.Errorf("no key of the last entry, %s", n)
	}
}
