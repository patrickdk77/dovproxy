package cluster

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/config"

	"github.com/hashicorp/raft"
	"github.com/valkey-io/valkey-go"
)

// The Valkey tests run against a real Valkey: valkeyEnv names a standalone one with one
// replica, valkeyClusterEnv a one-node Valkey cluster that holds every slot, and
// valkeyTLSEnv one that takes only TLS with a client certificate from ca.crt in the
// directory valkeyTLSDirEnv names, which holds client.crt, client.key and an unrelated
// CA, other.crt. A test whose variable is unset skips.
const (
	valkeyEnv        = "DOVPROXY_TEST_VALKEY"
	valkeyClusterEnv = "DOVPROXY_TEST_VALKEY_CLUSTER"
	valkeyTLSEnv     = "DOVPROXY_TEST_VALKEY_TLS"
	valkeyTLSDirEnv  = "DOVPROXY_TEST_VALKEY_TLS_DIR"
)

func valkeyAddr(t *testing.T, env string) string {
	t.Helper()
	a := os.Getenv(env)
	if a == "" {
		t.Skipf("%s names no Valkey", env)
	}
	return a
}

// valkeyPrefix is a key prefix no other test run uses.
func valkeyPrefix(t *testing.T) string {
	return "dovproxy-test:" + strings.ReplaceAll(t.Name(), "/", ":") + ":" + strconv.FormatInt(time.Now().UnixNano(), 36) + ":"
}

// testValkey is a test store's valkey block and cluster.raft.valkey.
type testValkey struct {
	config.Valkey
	config.RaftValkey
}

func valkeyConfig(addr, prefix string) testValkey {
	return testValkey{Valkey: config.Valkey{Addresses: []string{addr}, Timeout: config.RaftValkeyTimeout{Connect: 2 * time.Second, Command: 5 * time.Second}},
		RaftValkey: config.RaftValkey{Prefix: prefix, Wait: config.RaftValkeyWait{Timeout: time.Second}}}
}

// openTestValkeyStore makes a store on a client of its own, which closes with the
// store.
func openTestValkeyStore(id string, v testValkey, log *slog.Logger, stop <-chan struct{}) (*valkeyStore, error) {
	k, err := OpenValkey(v.Valkey, log)
	if err != nil {
		return nil, err
	}
	s := newValkeyStore(id, v.RaftValkey, k, log, stop)
	k.Close()
	return s, nil
}

func newTestValkeyStore(t *testing.T, v testValkey, id string) *valkeyStore {
	t.Helper()
	return newStoppingValkeyStore(t, v, id, nil)
}

// newStoppingValkeyStore makes a store whose repeated calls end once stop closes.
func newStoppingValkeyStore(t *testing.T, v testValkey, id string, stop <-chan struct{}) *valkeyStore {
	t.Helper()
	s, err := openTestValkeyStore(id, v, slog.New(slog.NewTextHandler(io.Discard, nil)), stop)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// stopAfter closes the channel it returns after d.
func stopAfter(t *testing.T, d time.Duration) <-chan struct{} {
	stop := make(chan struct{})
	tm := time.AfterFunc(d, func() { close(stop) })
	t.Cleanup(func() { tm.Stop() })
	return stop
}

func rawValkey(t *testing.T, addr string) valkey.Client {
	t.Helper()
	c, err := valkey.NewClient(valkey.ClientOption{InitAddress: []string{addr}, DisableCache: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func entry(index, term uint64, data string) *raft.Log {
	return &raft.Log{Index: index, Term: term, Type: raft.LogCommand, Data: []byte(data), AppendedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
}

func checkLogs(t *testing.T, s *valkeyStore, first, last uint64) {
	t.Helper()
	f, err := s.FirstIndex()
	if err != nil {
		t.Fatal(err)
	}
	l, err := s.LastIndex()
	if err != nil {
		t.Fatal(err)
	}
	if f != first || l != last {
		t.Fatalf("first %d last %d, want %d %d", f, l, first, last)
	}
}

func TestValkeyLogStore(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	s := newTestValkeyStore(t, valkeyConfig(addr, valkeyPrefix(t)), "p1")
	checkLogs(t, s, 0, 0)
	var got raft.Log
	if err := s.GetLog(1, &got); !errors.Is(err, raft.ErrLogNotFound) {
		t.Fatalf("get from an empty log: %v", err)
	}
	if err := s.StoreLogs([]*raft.Log{entry(1, 1, "a"), entry(2, 1, "b"), entry(3, 1, "c")}); err != nil {
		t.Fatal(err)
	}
	if err := s.StoreLog(entry(4, 2, "d")); err != nil {
		t.Fatal(err)
	}
	checkLogs(t, s, 1, 4)
	for _, want := range []*raft.Log{entry(1, 1, "a"), entry(4, 2, "d")} {
		if err := s.GetLog(want.Index, &got); err != nil {
			t.Fatal(err)
		}
		if got.Index != want.Index || got.Term != want.Term || got.Type != want.Type || string(got.Data) != string(want.Data) || !got.AppendedAt.Equal(want.AppendedAt) {
			t.Fatalf("entry %d: %+v, want %+v", want.Index, got, want)
		}
	}
	if err := s.StoreLogs([]*raft.Log{entry(3, 3, "c2"), entry(4, 3, "d2")}); err != nil {
		t.Fatal(err)
	}
	if err := s.GetLog(3, &got); err != nil || got.Term != 3 || string(got.Data) != "c2" {
		t.Fatalf("entry 3 after the rewrite: %+v %v", got, err)
	}
	raw := rawValkey(t, addr)
	if n, err := raw.Do(context.Background(), raw.B().Zcard().Key(s.base+"entries:0").Build()).AsInt64(); err != nil || n != 4 {
		t.Fatalf("%d members after rewriting two entries, want 4 (%v)", n, err)
	}
	if err := s.DeleteRange(1, 2); err != nil {
		t.Fatal(err)
	}
	checkLogs(t, s, 3, 4)
	if err := s.GetLog(2, &got); !errors.Is(err, raft.ErrLogNotFound) {
		t.Fatalf("get a deleted entry: %v", err)
	}
	if n, err := raw.Do(context.Background(), raw.B().Exists().Key(s.entryKey(1), s.entryKey(2)).Build()).AsInt64(); err != nil || n != 0 {
		t.Fatalf("%d keys of deleted entries (%v)", n, err)
	}
	if err := s.DeleteRange(4, 4); err != nil {
		t.Fatal(err)
	}
	checkLogs(t, s, 3, 3)
	if err := s.StoreLog(entry(maxScore, 3, "x")); err == nil {
		t.Fatal("stored an index a score cannot hold")
	}
}

// The index of the entries spreads over sets of 65,536 indexes each, which entrysets
// lists: writes, deletes and the first and last index reach across sets, a set and its
// number go once it is empty, the check counts the entries above the snapshot in every
// set, and a reset deletes them all.
func TestValkeyEntrySets(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	s := newTestValkeyStore(t, valkeyConfig(addr, valkeyPrefix(t)), "p1")
	raw := rawValkey(t, addr)
	ctx := context.Background()
	if err := s.SetUint64(keyCurrentTerm, 1); err != nil {
		t.Fatal(err)
	}
	sink := &valkeySink{s: s, meta: raft.SnapshotMeta{Version: 1, ID: "1-65533-1", Index: 65533, Term: 1}}
	if _, err := io.WriteString(sink, "the table"); err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	store := func(first, last uint64) {
		t.Helper()
		var logs []*raft.Log
		for i := first; i <= last; i++ {
			logs = append(logs, entry(i, 1, "a"))
		}
		if err := s.StoreLogs(logs); err != nil {
			t.Fatal(err)
		}
	}
	sets := func(want map[string][]string) {
		t.Helper()
		ns, err := raw.Do(ctx, raw.B().Zrange().Key(s.setsKey).Min("0").Max("-1").Build()).AsStrSlice()
		if err != nil {
			t.Fatal(err)
		}
		got := map[string][]string{}
		for _, n := range ns {
			if got[n], err = raw.Do(ctx, raw.B().Zrange().Key(s.base+"entries:"+n).Min("0").Max("-1").Build()).AsStrSlice(); err != nil {
				t.Fatal(err)
			}
		}
		if !maps.EqualFunc(got, want, slices.Equal) {
			t.Fatalf("index sets %v, want %v", got, want)
		}
		keys := valkeyKeys(t, raw, s.base+"entries:")
		if len(keys) != len(want) {
			t.Fatalf("index keys %q, want %d", keys, len(want))
		}
	}
	gap := func(want bool) {
		t.Helper()
		if got, _, err := s.check(); err != nil || got != want {
			t.Fatalf("gap %v (%v), want %v", got, err, want)
		}
	}
	store(65534, 65538)
	sets(map[string][]string{"0": {"65534", "65535"}, "1": {"65536", "65537", "65538"}})
	checkLogs(t, s, 65534, 65538)
	gap(false)
	if err := raw.Do(ctx, raw.B().Zrem().Key(s.base+"entries:1").Member("65537").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	gap(true)
	if err := raw.Do(ctx, raw.B().Zadd().Key(s.base+"entries:1").ScoreMember().ScoreMember(65537, "65537").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	gap(false)
	if err := s.DeleteRange(65534, 65535); err != nil {
		t.Fatal(err)
	}
	sets(map[string][]string{"1": {"65536", "65537", "65538"}})
	checkLogs(t, s, 65536, 65538)
	if n, err := raw.Do(ctx, raw.B().Exists().Key(s.entryKey(65534), s.entryKey(65535)).Build()).AsInt64(); err != nil || n != 0 {
		t.Fatalf("%d keys of deleted entries (%v)", n, err)
	}
	store(131070, 131073)
	sets(map[string][]string{"1": {"65536", "65537", "65538", "131070", "131071"}, "2": {"131072", "131073"}})
	checkLogs(t, s, 65536, 131073)
	var got raft.Log
	if err := s.GetLog(131072, &got); err != nil || got.Index != 131072 {
		t.Fatalf("entry 131072: %+v %v", got, err)
	}
	if err := s.DeleteRange(65537, 131073); err != nil {
		t.Fatal(err)
	}
	sets(map[string][]string{"1": {"65536"}})
	checkLogs(t, s, 65536, 65536)
	if err := s.write("reset", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	sets(map[string][]string{})
	checkLogs(t, s, 0, 0)
	if keys := valkeyKeys(t, raw, s.base); !slices.Equal(keys, []string{s.fenceKey}) {
		t.Fatalf("keys after a reset %q", keys)
	}
}

func TestValkeyStableStore(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	s := newTestValkeyStore(t, valkeyConfig(addr, valkeyPrefix(t)), "p1")
	if _, err := s.Get([]byte("LastVoteCand")); err == nil || err.Error() != "not found" {
		t.Fatalf("get a missing key: %v", err)
	}
	if _, err := s.GetUint64([]byte("CurrentTerm")); err == nil || err.Error() != "not found" {
		t.Fatalf("get a missing number: %v", err)
	}
	if has, err := raft.HasExistingState(s, s, valkeySnapshots{s}); err != nil || has {
		t.Fatalf("existing state of an empty store: %v %v", has, err)
	}
	if err := s.Set([]byte("LastVoteCand"), []byte("p2")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUint64([]byte("CurrentTerm"), 1<<40+7); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Get([]byte("LastVoteCand")); err != nil || string(v) != "p2" {
		t.Fatalf("get %q %v", v, err)
	}
	if v, err := s.GetUint64([]byte("CurrentTerm")); err != nil || v != 1<<40+7 {
		t.Fatalf("get number %d %v", v, err)
	}
	if has, err := raft.HasExistingState(s, s, valkeySnapshots{s}); err != nil || !has {
		t.Fatalf("existing state after a term: %v %v", has, err)
	}
	prefix, _, _ := strings.Cut(s.setsKey, "{")
	other := newTestValkeyStore(t, valkeyConfig(addr, prefix), "p2")
	if _, err := other.GetUint64([]byte("CurrentTerm")); err == nil {
		t.Fatal("another proxy's store sees p1's term")
	}
}

func TestValkeySnapshotStore(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	s := newTestValkeyStore(t, valkeyConfig(addr, valkeyPrefix(t)), "p1")
	snaps := valkeySnapshots{s}
	_, trans := raft.NewInmemTransport("")
	conf := raft.Configuration{Servers: []raft.Server{{Suffrage: raft.Voter, ID: "p1", Address: "192.0.2.21:7000"}}}
	if l, err := snaps.List(); err != nil || len(l) != 0 {
		t.Fatalf("list of an empty store: %v %v", l, err)
	}
	if _, err := snaps.Create(0, 5, 1, conf, 1, trans); err == nil {
		t.Fatal("created a version 0 snapshot")
	}
	write := func(index uint64, data string) raft.SnapshotSink {
		t.Helper()
		sink, err := snaps.Create(raft.SnapshotVersionMax, index, 2, conf, 1, trans)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(sink, data); err != nil {
			t.Fatal(err)
		}
		return sink
	}
	if err := write(5, "canceled").Cancel(); err != nil {
		t.Fatal(err)
	}
	if l, err := snaps.List(); err != nil || len(l) != 0 {
		t.Fatalf("a canceled snapshot is listed: %v %v", l, err)
	}
	first := write(5, "five")
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	half := write(8, "half")
	second := write(9, "nine")
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	if err := half.Cancel(); err != nil {
		t.Fatal(err)
	}
	l, err := snaps.List()
	if err != nil || len(l) != 1 || l[0].ID != second.ID() || l[0].Index != 9 || l[0].Term != 2 || l[0].Size != 4 ||
		l[0].ConfigurationIndex != 1 || len(l[0].Configuration.Servers) != 1 || l[0].Configuration.Servers[0] != conf.Servers[0] {
		t.Fatalf("list %+v %v", l, err)
	}
	meta, rc, err := snaps.Open(second.ID())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	if string(b) != "nine" || meta.Index != 9 {
		t.Fatalf("open: %+v %q", meta, b)
	}
	if _, _, err := snaps.Open(first.ID()); err == nil {
		t.Fatal("opened a replaced snapshot")
	}
}

// With wait.replicas set, a write succeeds once that many replicas have it and fails
// when fewer do.
func TestValkeyWaitForReplicas(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	v.Wait = config.RaftValkeyWait{Replicas: 1, Timeout: 2 * time.Second}
	one := newTestValkeyStore(t, v, "p1")
	if err := one.StoreLogs([]*raft.Log{entry(1, 1, "a")}); err != nil {
		t.Fatalf("a write one replica has: %v", err)
	}
	if err := one.SetUint64([]byte("CurrentTerm"), 1); err != nil {
		t.Fatalf("a stable write one replica has: %v", err)
	}
	v.Wait = config.RaftValkeyWait{Replicas: 2, Timeout: 300 * time.Millisecond}
	two := newStoppingValkeyStore(t, v, "p2", stopAfter(t, 3*time.Second))
	for name, write := range map[string]func() error{
		"log":      func() error { return two.StoreLogs([]*raft.Log{entry(1, 1, "a")}) },
		"delete":   func() error { return two.DeleteRange(1, 1) },
		"stable":   func() error { return two.SetUint64([]byte("CurrentTerm"), 1) },
		"snapshot": func() error { return (&valkeySink{s: two, meta: raft.SnapshotMeta{ID: "1-1-1"}}).Close() },
	} {
		if err := write(); err == nil || !strings.Contains(err.Error(), "1 of 2 replicas acknowledged the write within 300ms") {
			t.Errorf("%s write two replicas must have: %v", name, err)
		}
	}
}

// A store whose Valkey can't be reached repeats each read until it connects, and stops
// repeating once the node stops.
func TestValkeyConnectsLater(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig("127.0.0.1:1", valkeyPrefix(t))
	s := newTestValkeyStore(t, v, "p1")
	res := make(chan error, 1)
	go func() {
		has, err := raft.HasExistingState(s, s, valkeySnapshots{s})
		if err == nil && has {
			err = errors.New("state in an empty store")
		}
		res <- err
	}()
	select {
	case err := <-res:
		t.Fatalf("read state from no Valkey: %v", err)
	case <-time.After(3 * valkeyPause):
	}
	s.mu.Lock()
	s.opt.InitAddress = []string{addr}
	s.mu.Unlock()
	select {
	case err := <-res:
		if err != nil {
			t.Fatalf("state once Valkey answers: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no state 10s after Valkey answers")
	}
	stop := make(chan struct{})
	gone := newStoppingValkeyStore(t, v, "p1", stop)
	go func() {
		_, err := gone.LastIndex()
		res <- err
	}()
	time.Sleep(2 * valkeyPause)
	close(stop)
	select {
	case err := <-res:
		if err == nil {
			t.Fatal("a read from no Valkey succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the read kept repeating after the stop")
	}
}

// On a Valkey cluster the keys of a proxy share a slot, so its scripts and their WAIT
// go to one node, and a script reaches the entry and chunk keys it names itself.
func TestValkeyClusterMode(t *testing.T) {
	addr := valkeyAddr(t, valkeyClusterEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	s := newTestValkeyStore(t, v, "dovproxy-0")
	raw := rawValkey(t, addr)
	slot := func(k string) int64 {
		n, err := raw.Do(context.Background(), raw.B().ClusterKeyslot().Key(k).Build()).AsInt64()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if a, b, c, d, e, f := slot(s.setsKey), slot(s.stableKey), slot(s.metaKey), slot(s.fenceKey), slot(s.entryKey(7)), slot(s.chunkKey("1-2-3", 4)); a != b || b != c || c != d || d != e || e != f {
		t.Fatalf("slots %d %d %d %d %d %d", a, b, c, d, e, f)
	}
	if err := s.StoreLogs([]*raft.Log{entry(1, 1, "a"), entry(2, 1, "b"), entry(3, 1, "c")}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRange(1, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.StoreLogs([]*raft.Log{entry(3, 2, "d")}); err != nil {
		t.Fatal(err)
	}
	checkLogs(t, s, 2, 3)
	var got raft.Log
	if err := s.GetLog(3, &got); err != nil || got.Term != 2 {
		t.Fatalf("entry 3 after a rewrite: %+v %v", got, err)
	}
	if n, err := raw.Do(context.Background(), raw.B().Exists().Key(s.entryKey(1)).Build()).AsInt64(); err != nil || n != 0 {
		t.Fatalf("the key of a deleted entry: %d %v", n, err)
	}
	snaps := valkeySnapshots{s}
	for i, data := range []string{"first", "second"} {
		sink := &valkeySink{s: s, meta: raft.SnapshotMeta{ID: fmt.Sprintf("1-%d-1", i+2), Index: uint64(i + 2), Term: 1}}
		if _, err := io.WriteString(sink, data); err != nil {
			t.Fatal(err)
		}
		if err := sink.Close(); err != nil {
			t.Fatal(err)
		}
		_, rc, err := snaps.Open(sink.ID())
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(rc); err != nil || string(b) != data {
			t.Fatalf("snapshot %d: %q %v", i, b, err)
		}
	}
	if n, err := raw.Do(context.Background(), raw.B().Exists().Key(s.chunkKey("1-2-1", 0)).Build()).AsInt64(); err != nil || n != 0 {
		t.Fatalf("the chunk of a replaced snapshot: %d %v", n, err)
	}
	if err := s.SetUint64([]byte("CurrentTerm"), 3); err != nil {
		t.Fatal(err)
	}
	v.Wait = config.RaftValkeyWait{Replicas: 1, Timeout: 200 * time.Millisecond}
	w := newTestValkeyStore(t, v, "dovproxy-1")
	if err := w.StoreLogs([]*raft.Log{entry(3, 1, "c")}); err == nil || !strings.Contains(err.Error(), "0 of 1 replicas") {
		t.Fatalf("a write no replica has: %v", err)
	}
}

// The store reads the TLS files and the password file it names, each error naming its
// key, and reads the password again for each connection.
func TestValkeyStoreFiles(t *testing.T) {
	dir := t.TempDir()
	own, other := newCA(t, dir, "valkey"), newCA(t, dir, "other")
	pf := filepath.Join(dir, "valkey-pass")
	if err := os.WriteFile(pf, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v := valkeyConfig("192.0.2.31:6379", "p:")
	v.User, v.PasswordFile = "dovproxy", pf
	v.TLS = config.RaftValkeyTLS{CAFile: own.ca, CertFile: own.cert, KeyFile: own.key}
	s := newTestValkeyStore(t, v, "p1")
	if c := s.opt.TLSConfig; c == nil || c.RootCAs == nil || len(c.Certificates) != 1 || c.MinVersion != tls.VersionTLS12 || c.InsecureSkipVerify {
		t.Fatalf("tls config %+v", c)
	}
	for _, content := range []string{"first", "second"} {
		if err := os.WriteFile(pf, []byte(content+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := s.opt.AuthCredentialsFn(valkey.AuthCredentialsContext{})
		if err != nil || got.Username != "dovproxy" || got.Password != content {
			t.Fatalf("credentials after writing %q: %+v %v", content, got, err)
		}
	}
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("no certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		edit func(*config.Valkey)
		want string
	}{
		"no password file":  {func(v *config.Valkey) { v.PasswordFile = filepath.Join(dir, "none") }, "valkey.password_file:"},
		"no CA file":        {func(v *config.Valkey) { v.TLS.CAFile = filepath.Join(dir, "none") }, "valkey.tls.ca_file:"},
		"no CA in the file": {func(v *config.Valkey) { v.TLS.CAFile = empty }, "valkey.tls.ca_file: no certificate"},
		"key of another":    {func(v *config.Valkey) { v.TLS.KeyFile = other.key }, "valkey.tls:"},
	} {
		w := v.Valkey
		c.edit(&w)
		if _, err := OpenValkey(w, nil); err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// Over TLS the store checks the server against ca_file and presents its client
// certificate.
func TestValkeyTLS(t *testing.T) {
	addr := valkeyAddr(t, valkeyTLSEnv)
	dir := valkeyAddr(t, valkeyTLSDirEnv)
	f := func(n string) string { return filepath.Join(dir, n) }
	v := valkeyConfig(addr, valkeyPrefix(t))
	v.TLS = config.RaftValkeyTLS{CAFile: f("ca.crt"), CertFile: f("client.crt"), KeyFile: f("client.key")}
	s := newTestValkeyStore(t, v, "p1")
	if err := s.StoreLog(entry(1, 1, "a")); err != nil {
		t.Fatal(err)
	}
	checkLogs(t, s, 1, 1)
	for name, c := range map[string]config.RaftValkeyTLS{
		"no client certificate": {CAFile: f("ca.crt")},
		"another CA":            {CAFile: f("other.crt"), CertFile: f("client.crt"), KeyFile: f("client.key")},
	} {
		v.TLS = c
		if _, err := newStoppingValkeyStore(t, v, "p1", stopAfter(t, 2*time.Second)).LastIndex(); err == nil {
			t.Errorf("%s: read over TLS", name)
		}
	}
}
