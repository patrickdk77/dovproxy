package cluster

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/config"

	"github.com/hashicorp/raft"
	"github.com/valkey-io/valkey-go"
)

// valkeyMoveEnv names a Valkey cluster of two primaries as "<first>,<second>": the
// first holds every slot and has one replica, the second holds no slot and has none.
const valkeyMoveEnv = "DOVPROXY_TEST_VALKEY_MOVE"

func waitResult(t *testing.T, res <-chan error, limit time.Duration, what string) {
	t.Helper()
	select {
	case err := <-res:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-time.After(limit):
		t.Fatalf("%s: no answer within %s", what, limit)
	}
}

func noResult(t *testing.T, res <-chan error, d time.Duration, what string) {
	t.Helper()
	select {
	case err := <-res:
		t.Fatalf("%s returned while Valkey was gone: %v", what, err)
	case <-time.After(d):
	}
}

// StoreLogs drops every entry from its first index up, so a tail an earlier write left
// can't outlive a rewrite that ends below it.
func TestValkeyStoreLogsDropsTheTailAbove(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	s := newTestValkeyStore(t, valkeyConfig(addr, valkeyPrefix(t)), "p1")
	var logs []*raft.Log
	for i := uint64(1); i <= 6; i++ {
		logs = append(logs, entry(i, 1, "a"))
	}
	if err := s.StoreLogs(logs); err != nil {
		t.Fatal(err)
	}
	if err := s.StoreLogs([]*raft.Log{entry(3, 2, "b")}); err != nil {
		t.Fatal(err)
	}
	checkLogs(t, s, 1, 3)
	var got raft.Log
	if err := s.GetLog(4, &got); !errors.Is(err, raft.ErrLogNotFound) {
		t.Fatalf("entry 4 after a rewrite from 3: %+v %v", got, err)
	}
}

// A store that opens takes the keys over: the older store of the same proxy can't
// write from then on, neither log entries, deletes, stable values, snapshot chunks nor
// the switch to a snapshot whose chunks it wrote before. A write whose counter is not
// above the stored one, a snapshot older than the stored one, and a takeover from an
// owner the keys no longer have are refused.
func TestValkeyWritesAreFenced(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	raw := rawValkey(t, addr)
	old := newTestValkeyStore(t, v, "p1")
	if _, err := old.open(); err != nil {
		t.Fatal(err)
	}
	if err := old.StoreLogs([]*raft.Log{entry(1, 1, "a")}); err != nil {
		t.Fatal(err)
	}
	if err := old.SetUint64(keyCurrentTerm, 1); err != nil {
		t.Fatal(err)
	}
	chunks, cerr := old.putChunks("1-7-1", []byte("chunk"))
	if cerr != nil || chunks != 1 {
		t.Fatalf("chunks of the older store: %d %v", chunks, cerr)
	}
	cur := newTestValkeyStore(t, v, "p1")
	if _, err := cur.open(); err != nil {
		t.Fatal(err)
	}
	if err := old.StoreLogs([]*raft.Log{entry(2, 1, "b")}); !errors.Is(err, errFenced) {
		t.Fatalf("a log write of the older store: %v", err)
	}
	if n, err := raw.Do(context.Background(), raw.B().Exists().Key(old.entryKey(2)).Build()).AsInt64(); err != nil || n != 0 {
		t.Fatalf("a refused log write left its entry key: %d %v", n, err)
	}
	if err := old.DeleteRange(1, 1); !errors.Is(err, errFenced) {
		t.Fatalf("a delete of the older store: %v", err)
	}
	if err := old.SetUint64(keyCurrentTerm, 9); !errors.Is(err, errFenced) {
		t.Fatalf("a stable write of the older store: %v", err)
	}
	if _, err := old.putChunks("1-8-1", []byte("chunk")); !errors.Is(err, errFenced) {
		t.Fatalf("a chunk write of the older store: %v", err)
	}
	if err := old.putSnapshot(raft.SnapshotMeta{ID: "1-7-1", Index: 7, Term: 1}, chunks); !errors.Is(err, errFenced) {
		t.Fatalf("the older store's switch to its snapshot: %v", err)
	}
	if err := (&valkeySink{s: old, meta: raft.SnapshotMeta{ID: "1-8-1", Index: 8, Term: 1}}).Close(); !errors.Is(err, errFenced) {
		t.Fatalf("a snapshot of the older store: %v", err)
	}
	if l, err := (valkeySnapshots{cur}).List(); err != nil || len(l) != 0 {
		t.Fatalf("snapshots after the older store's were refused: %+v %v", l, err)
	}
	checkLogs(t, cur, 1, 1)
	if err := cur.StoreLogs([]*raft.Log{entry(2, 1, "c")}); err != nil {
		t.Fatal(err)
	}
	cur.wmu.Lock()
	_, err := cur.script([]string{"delete", cur.owner, strconv.FormatUint(cur.counter, 10), "1", "2"})
	cur.wmu.Unlock()
	if !errors.Is(err, errFenced) {
		t.Fatalf("a write with a counter that is not above the stored one: %v", err)
	}
	checkLogs(t, cur, 1, 2)
	snap := func(index uint64) error {
		return (&valkeySink{s: cur, meta: raft.SnapshotMeta{ID: fmt.Sprintf("1-%d-1", index), Index: index}}).Close()
	}
	if err := snap(9); err != nil {
		t.Fatal(err)
	}
	if err := snap(5); !errors.Is(err, errFenced) {
		t.Fatalf("a snapshot older than the stored one: %v", err)
	}
	if l, err := (valkeySnapshots{cur}).List(); err != nil || len(l) != 1 || l[0].Index != 9 {
		t.Fatalf("snapshots %+v %v", l, err)
	}
	if _, err := cur.script([]string{"own", "late", old.owner}); err == nil {
		t.Fatal("a takeover from an owner the keys no longer have")
	}
	if err := cur.StoreLogs([]*raft.Log{entry(3, 1, "d")}); err != nil {
		t.Fatalf("the owner's write after a refused takeover: %v", err)
	}
}

// While Valkey is gone, a tail truncation and the log write after it, a stable write
// and a read repeat until it is back. An ordinary log write and a head compaction fail
// at once.
func TestValkeyStoreRepeatsUntilValkeyAnswers(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	gate := newTCPGate(t, addr)
	s := newTestValkeyStore(t, valkeyConfig(gate.addr(), valkeyPrefix(t)), "p1")
	var logs []*raft.Log
	for i := uint64(1); i <= 5; i++ {
		logs = append(logs, entry(i, 1, "a"))
	}
	if err := s.StoreLogs(logs); err != nil {
		t.Fatal(err)
	}
	gate.set(true)
	if err := s.StoreLogs([]*raft.Log{entry(6, 1, "a")}); err == nil {
		t.Fatal("a log write with Valkey gone")
	}
	if err := s.DeleteRange(1, 2); err == nil {
		t.Fatal("a head compaction with Valkey gone")
	}
	res := make(chan error, 1)
	go func() {
		if err := s.DeleteRange(4, 5); err != nil {
			res <- err
			return
		}
		res <- s.StoreLogs([]*raft.Log{entry(4, 2, "b")})
	}()
	noResult(t, res, 4*valkeyPause, "the truncation")
	gate.set(false)
	waitResult(t, res, 10*time.Second, "the truncation and the write after it")
	checkLogs(t, s, 1, 4)
	var got raft.Log
	if err := s.GetLog(4, &got); err != nil || got.Term != 2 {
		t.Fatalf("entry 4: %+v %v", got, err)
	}
	for name, call := range map[string]func() error{
		"stable write": func() error { return s.SetUint64(keyCurrentTerm, 3) },
		"read":         func() error { return s.GetLog(1, &raft.Log{}) },
	} {
		gate.set(true)
		go func() { res <- call() }()
		noResult(t, res, 3*valkeyPause, name)
		gate.set(false)
		waitResult(t, res, 10*time.Second, name)
	}
}

// Valkey gone for a few seconds while every proxy routes new users: no proxy stops,
// and logins work again once Valkey is back.
func TestValkeyOutageUnderLoad(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	gate := newTCPGate(t, addr)
	prefix := valkeyPrefix(t)
	c := newTestCluster(t, 3)
	c.startStores(3, func(_ int, cl *config.Cluster) {
		v := valkeyConfig(gate.addr(), prefix)
		cl.Raft.Store, cl.Raft.DataDir, cl.Raft.Valkey, c.valkey = config.RaftStoreValkey, "", v.RaftValkey, v.Valkey
	})
	c.waitLeases(0, 1, 2)
	var wg sync.WaitGroup
	var routed atomic.Int64
	done := make(chan struct{})
	for i := range 3 {
		wg.Go(func() {
			for j := 0; ; j++ {
				select {
				case <-done:
					return
				case <-time.After(20 * time.Millisecond):
				}
				if _, err := c.nodes[i].Route(fmt.Sprintf("load%d-%d@example.com", i, j)); err == nil {
					routed.Add(1)
				}
			}
		})
	}
	time.Sleep(time.Second)
	gate.set(true)
	time.Sleep(5 * time.Second)
	during := routed.Load()
	gate.set(false)
	waitUntil(t, 60*time.Second, "routes through every proxy after the outage", func() bool { return routed.Load() > during+30 })
	close(done)
	wg.Wait()
	c.waitLeases(0, 1, 2)
	for i := range 3 {
		if _, err := c.nodes[i].Route(fmt.Sprintf("after%d@example.com", i)); err != nil {
			t.Fatalf("p%d after the outage: %v", i+1, err)
		}
		if r := c.nodes[i].raft(); r == nil || r.State() == raft.Shutdown {
			t.Fatalf("p%d's raft stopped", i+1)
		}
	}
}

// A store whose log misses an entry above its snapshot, or holds entries with no term,
// is deleted at open. One whose snapshot covers the missing entries, or whose log is
// whole and has its term, is kept.
func TestValkeyOpenResetsLostState(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	prefix := valkeyPrefix(t)
	v := valkeyConfig(addr, prefix)
	raw := rawValkey(t, addr)
	fill := func(id string, term bool, idx ...uint64) *valkeyStore {
		t.Helper()
		s := newTestValkeyStore(t, v, id)
		for _, i := range idx {
			if err := s.StoreLogs([]*raft.Log{entry(i, 1, "a")}); err != nil {
				t.Fatal(err)
			}
		}
		if term {
			if err := s.SetUint64(keyCurrentTerm, 1); err != nil {
				t.Fatal(err)
			}
		}
		return s
	}
	cases := []struct {
		id    string
		term  bool
		idx   []uint64
		snap  uint64
		reset bool
	}{
		{"gap", true, []uint64{1, 2, 4, 5}, 0, true},
		{"noterm", false, []uint64{1, 2}, 0, true},
		{"snapnoterm", false, nil, 3, true},
		{"covered", true, []uint64{1, 2, 4, 5}, 3, false},
		{"whole", true, []uint64{1, 2, 3}, 0, false},
	}
	for _, tc := range cases {
		s := fill(tc.id, tc.term, tc.idx...)
		if tc.snap > 0 {
			if err := (&valkeySink{s: s, meta: raft.SnapshotMeta{ID: "1-3-1", Index: tc.snap, Term: 1}}).Close(); err != nil {
				t.Fatal(err)
			}
		}
		again := newTestValkeyStore(t, v, tc.id)
		reset, err := again.open()
		if err != nil || reset != tc.reset {
			t.Fatalf("%s: reset %v %v, want %v", tc.id, reset, err, tc.reset)
		}
		keys := valkeyKeys(t, raw, again.base)
		if left := slices.DeleteFunc(slices.Clone(keys), func(k string) bool { return k == again.fenceKey }); (len(left) == 0) != tc.reset {
			t.Fatalf("%s: keys after the open: %q", tc.id, keys)
		}
		if has, err := raft.HasExistingState(again, again, valkeySnapshots{again}); err != nil || has == tc.reset {
			t.Fatalf("%s: existing state %v %v", tc.id, has, err)
		}
	}
}

// A proxy whose Valkey lost log entries and a term while it ran repairs both: a
// snapshot covers the entries, and the term is written again. It then restarts with its
// state and the table.
func TestValkeyLostWritesAreRepaired(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	prefix := valkeyPrefix(t)
	c := newTestCluster(t, 3)
	peers := c.peerList(3)
	for i := range 3 {
		cl := c.clusterConfig(i, peers, 3)
		v := valkeyConfig(addr, prefix)
		cl.Raft.Store, cl.Raft.DataDir, cl.Raft.Valkey, c.valkey = config.RaftStoreValkey, "", v.RaftValkey, v.Valkey
		c.start(i, cl, nil)
	}
	c.waitLeases(0, 1, 2)
	users := []string{"alice@example.com", "bob@example.com", "carol@example.com"}
	c.route(0, users...)
	f, _ := c.follower()
	raw := rawValkey(t, addr)
	key := func(k string) string { return fmt.Sprintf("%s{p%d}:%s", prefix, f+1, k) }
	if n, err := raw.Do(context.Background(), raw.B().Zremrangebyscore().Key(key("entries:0")).Min("3").Max("4").Build()).AsInt64(); err != nil || n != 2 {
		t.Fatalf("removed %d entries (%v)", n, err)
	}
	if n, err := raw.Do(context.Background(), raw.B().Del().Key(key("entry:3"), key("entry:4")).Build()).AsInt64(); err != nil || n != 2 {
		t.Fatalf("removed %d entry keys (%v)", n, err)
	}
	if err := raw.Do(context.Background(), raw.B().Hdel().Key(key("stable")).Field("CurrentTerm").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	mark := len(c.logs[f].String())
	waitUntil(t, 3*reconcileEvery, "the repair", func() bool {
		l := c.logSince(f, mark)
		return strings.Contains(l, "took a snapshot over the lost log entries") && strings.Contains(l, "key=CurrentTerm")
	})
	if n, err := raw.Do(context.Background(), raw.B().Hexists().Key(key("stable")).Field("CurrentTerm").Build()).AsInt64(); err != nil || n != 1 {
		t.Fatalf("CurrentTerm after the repair: %d %v", n, err)
	}
	mark = len(c.logs[f].String())
	c.stop(f)
	c.start(f, c.opts[f].Config, nil)
	waitUntil(t, 20*time.Second, "the restarted proxy to start raft", func() bool { return strings.Contains(c.logSince(f, mark), `msg="raft started"`) })
	if lg := c.logSince(f, mark); !startedWith(lg, true) {
		t.Fatalf("p%d after the restart:\n%s", f+1, lastLines(lg, 30))
	}
	c.waitLeases(0, 1, 2)
	c.sameTable(f, users)
}

// The store reads its CA and client certificate again for each connection: renewed
// files work without a restart.
func TestValkeyTLSFilesAreReadPerConnection(t *testing.T) {
	addr := valkeyAddr(t, valkeyTLSEnv)
	dir := valkeyAddr(t, valkeyTLSDirEnv)
	tmp := t.TempDir()
	newCA(t, tmp, "other")
	open := func(d string) *os.Root {
		t.Helper()
		r, err := os.OpenRoot(d)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		return r
	}
	in, from := open(tmp), open(dir)
	put := func(dst string, src *os.Root, name string) {
		t.Helper()
		b, err := src.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err = in.WriteFile(dst, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("ca.pem", in, "other-ca.pem")
	put("client.pem", in, "other-cert.pem")
	put("client.key", in, "other-key.pem")
	ca, cert, key := filepath.Join(tmp, "ca.pem"), filepath.Join(tmp, "client.pem"), filepath.Join(tmp, "client.key")
	v := valkeyConfig(addr, valkeyPrefix(t))
	v.TLS = config.RaftValkeyTLS{CAFile: ca, CertFile: cert, KeyFile: key}
	s := newTestValkeyStore(t, v, "p1")
	res := make(chan error, 1)
	go func() {
		_, err := s.LastIndex()
		res <- err
	}()
	noResult(t, res, 4*valkeyPause, "a read with another CA's files")
	put("ca.pem", from, "ca.crt")
	put("client.pem", from, "client.crt")
	put("client.key", from, "client.key")
	waitResult(t, res, 10*time.Second, "a read after the files were renewed")
}

// With wait.replicas set, a write that meets a redirect fails: the WAIT would count
// the replicas of the node that did not run it.
func TestValkeyWaitFailsOnARedirect(t *testing.T) {
	first, second, _ := strings.Cut(valkeyAddr(t, valkeyMoveEnv), ",")
	node := func(a string) valkey.Client {
		c, err := valkey.NewClient(valkey.ClientOption{InitAddress: []string{a}, DisableCache: true, ForceSingleClient: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	one, two := node(first), node(second)
	ctx := context.Background()
	id := "mv" + strconv.FormatInt(time.Now().UnixNano(), 36)
	v := valkeyConfig(first, valkeyPrefix(t))
	v.Wait = config.RaftValkeyWait{Replicas: 1, Timeout: 500 * time.Millisecond}
	s := newTestValkeyStore(t, v, id)
	if _, err := s.LastIndex(); err != nil {
		t.Fatal(err)
	}
	slot, err := one.Do(ctx, one.B().ClusterKeyslot().Key(s.setsKey).Build()).AsInt64()
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 2)
	for i, c := range []valkey.Client{one, two} {
		if ids[i], err = c.Do(ctx, c.B().ClusterMyid().Build()).ToString(); err != nil {
			t.Fatal(err)
		}
	}
	move := func(to string) {
		t.Helper()
		for _, c := range []valkey.Client{two, one} {
			if serr := c.Do(ctx, c.B().ClusterSetslot().Slot(slot).Node().NodeId(to).Build()).Error(); serr != nil {
				t.Fatal(serr)
			}
		}
	}
	move(ids[1])
	t.Cleanup(func() {
		_ = two.Do(ctx, two.B().Del().Key(s.keys()...).Build()).Error()
		move(ids[0])
	})
	err = s.StoreLogs([]*raft.Log{entry(2, 1, "a")})
	if err == nil {
		t.Fatal("a write with WAIT succeeded on a node with no replica, after a redirect")
	}
	if !strings.Contains(err.Error(), "MOVED") {
		t.Fatalf("the write after the slot moved: %v", err)
	}
}

// A store whose takeover Valkey lost, so that the fence names the process it replaced
// again, takes the keys back at its next write, and so it does after that process
// claimed a fence Valkey lost. The older process's writes fail from then on. A fence
// that names a process two runs back is not taken back.
func TestValkeyLostTakeoverIsTakenBack(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	raw := rawValkey(t, addr)
	ctx := context.Background()
	open := func() *valkeyStore {
		t.Helper()
		s := newTestValkeyStore(t, v, "p1")
		if _, err := s.open(); err != nil {
			t.Fatal(err)
		}
		return s
	}
	old := open()
	if err := old.StoreLogs([]*raft.Log{entry(1, 1, "a")}); err != nil {
		t.Fatal(err)
	}
	if err := old.SetUint64(keyCurrentTerm, 1); err != nil {
		t.Fatal(err)
	}
	saved, err := raw.Do(ctx, raw.B().Dump().Key(old.fenceKey).Build()).AsBytes()
	if err != nil {
		t.Fatal(err)
	}
	restore := func() {
		t.Helper()
		if err := raw.Do(ctx, raw.B().Restore().Key(old.fenceKey).Ttl(0).SerializedValue(string(saved)).Replace().Build()).Error(); err != nil {
			t.Fatal(err)
		}
	}
	cur := open()
	restore()
	if err := cur.StoreLogs([]*raft.Log{entry(2, 1, "b")}); err != nil {
		t.Fatalf("a write after Valkey lost the takeover: %v", err)
	}
	if err := old.StoreLogs([]*raft.Log{entry(3, 1, "c")}); !errors.Is(err, errFenced) {
		t.Fatalf("a write of the older store after the keys were taken back: %v", err)
	}
	if err := raw.Do(ctx, raw.B().Del().Key(old.fenceKey).Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if err := old.StoreLogs([]*raft.Log{entry(3, 1, "c")}); err != nil {
		t.Fatalf("the older store's write on a lost fence: %v", err)
	}
	if err := cur.StoreLogs([]*raft.Log{entry(3, 1, "d")}); err != nil {
		t.Fatalf("a write after the older store claimed the lost fence: %v", err)
	}
	if err := old.SetUint64(keyCurrentTerm, 2); !errors.Is(err, errFenced) {
		t.Fatalf("a stable write of the older store after the keys were taken back: %v", err)
	}
	checkLogs(t, cur, 1, 3)
	var got raft.Log
	if err := cur.GetLog(3, &got); err != nil || string(got.Data) != "d" {
		t.Fatalf("entry 3: %+v %v", got, err)
	}
	next := open()
	restore()
	if err := next.StoreLogs([]*raft.Log{entry(4, 1, "e")}); !errors.Is(err, errFenced) {
		t.Fatalf("a write that took the keys from a process two runs back: %v", err)
	}
}

// A takeover that Valkey ran but whose answer failed, as with wait.replicas set and no
// replica, still records the owner it replaced, so the take-back after Valkey lost the
// takeover works.
func TestValkeyTakeoverWithAFailedAnswerKeepsTheOwnerItReplaced(t *testing.T) {
	addr := valkeyAddr(t, valkeyClusterEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	raw := rawValkey(t, addr)
	ctx := context.Background()
	old := newTestValkeyStore(t, v, "p1")
	if _, err := old.open(); err != nil {
		t.Fatal(err)
	}
	if err := old.StoreLogs([]*raft.Log{entry(1, 1, "a")}); err != nil {
		t.Fatal(err)
	}
	if err := old.SetUint64(keyCurrentTerm, 1); err != nil {
		t.Fatal(err)
	}
	owner := func() string {
		t.Helper()
		o, err := raw.Do(ctx, raw.B().Hget().Key(old.fenceKey).Field("owner").Build()).ToString()
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	w := v
	w.Wait = config.RaftValkeyWait{Replicas: 1, Timeout: 100 * time.Millisecond}
	cur := newTestValkeyStore(t, w, "p1")
	if _, err := cur.open(); err == nil {
		t.Fatal("a takeover with no replica to wait for answered without an error")
	}
	if o := owner(); o != cur.owner {
		t.Fatalf("the fence names %q after the takeover, not %q", o, cur.owner)
	}
	if _, err := cur.open(); err != nil {
		t.Fatalf("the start loop's next try of open: %v", err)
	}
	if err := raw.Do(ctx, raw.B().Hset().Key(old.fenceKey).FieldValue().FieldValue("owner", old.owner).Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if err := cur.StoreLogs([]*raft.Log{entry(2, 1, "b")}); errors.Is(err, errFenced) {
		t.Fatalf("a write after Valkey lost the takeover failed as fenced: %v", err)
	}
	if o := owner(); o != cur.owner {
		t.Fatalf("the fence names %q after the write, not the store that took it back %q", o, cur.owner)
	}
}

// A process whose open failed after its takeover, as with wait.replicas set and no
// replica, never takes the keys on its next try from a newer process that opened in
// between. That try fails as fenced, and the fence keeps naming the newer process.
func TestValkeyOpenRetryNeverTakesFromANewerProcess(t *testing.T) {
	addr := valkeyAddr(t, valkeyClusterEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	raw := rawValkey(t, addr)
	ctx := context.Background()
	w := v
	w.Wait = config.RaftValkeyWait{Replicas: 1, Timeout: 100 * time.Millisecond}
	old := newTestValkeyStore(t, w, "p1")
	if _, err := old.open(); err == nil {
		t.Fatal("a takeover with no replica to wait for answered without an error")
	}
	cur := newTestValkeyStore(t, v, "p1")
	if _, err := cur.open(); err != nil {
		t.Fatal(err)
	}
	if _, err := old.open(); !errors.Is(err, errFenced) {
		t.Fatalf("the older process's next try of open: %v", err)
	}
	if o, err := raw.Do(ctx, raw.B().Hget().Key(cur.fenceKey).Field("owner").Build()).ToString(); err != nil || o != cur.owner {
		t.Fatalf("the fence names %q (%v), not the newer process %q", o, err, cur.owner)
	}
	if err := cur.StoreLogs([]*raft.Log{entry(1, 1, "a")}); err != nil {
		t.Fatalf("the newer process's write: %v", err)
	}
}

// A process whose open failed after its takeover takes the keys on its next try when
// Valkey has lost the fence since, rather than fail as fenced.
func TestValkeyOpenRetryTakesAFenceValkeyLost(t *testing.T) {
	addr := valkeyAddr(t, valkeyClusterEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	raw := rawValkey(t, addr)
	ctx := context.Background()
	first := newTestValkeyStore(t, v, "p1")
	if _, err := first.open(); err != nil {
		t.Fatal(err)
	}
	w := v
	w.Wait = config.RaftValkeyWait{Replicas: 1, Timeout: 100 * time.Millisecond}
	cur := newTestValkeyStore(t, w, "p1")
	if _, err := cur.open(); err == nil {
		t.Fatal("a takeover with no replica to wait for answered without an error")
	}
	if err := raw.Do(ctx, raw.B().Del().Key(cur.fenceKey).Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if _, err := cur.open(); errors.Is(err, errFenced) {
		t.Fatalf("the next try of open after Valkey lost the fence: %v", err)
	}
	if o, err := raw.Do(ctx, raw.B().Hget().Key(cur.fenceKey).Field("owner").Build()).ToString(); err != nil || o != cur.owner {
		t.Fatalf("the fence names %q (%v), not %q", o, err, cur.owner)
	}
}

// A takeover Valkey refused without running it, as a replica answers READONLY, counts
// as no try: the store records neither a takeover nor the owner it found.
func TestValkeyOpenRefusedByAReplicaRecordsNoTakeover(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	prefix := valkeyPrefix(t)
	raw := rawValkey(t, addr)
	ctx := context.Background()
	first := newTestValkeyStore(t, valkeyConfig(addr, prefix), "p1")
	if _, err := first.open(); err != nil {
		t.Fatal(err)
	}
	role, err := raw.Do(ctx, raw.B().Role().Build()).ToArray()
	if err != nil || len(role) != 3 {
		t.Fatalf("ROLE: %v %v", role, err)
	}
	rs, err := role[2].ToArray()
	if err != nil || len(rs) != 1 {
		t.Fatalf("the replicas in ROLE: %v %v", rs, err)
	}
	r, err := rs[0].AsStrSlice()
	if err != nil || len(r) < 2 {
		t.Fatalf("the replica in ROLE: %v %v", r, err)
	}
	at := net.JoinHostPort(r[0], r[1])
	replica, err := valkey.NewClient(valkey.ClientOption{InitAddress: []string{at}, DisableCache: true})
	if err != nil {
		t.Skipf("the replica ROLE lists at %s doesn't answer: %v", at, err)
	}
	replica.Close()
	waitUntil(t, 10*time.Second, "the replica to hold the fence", func() bool {
		n, err := raw.Do(ctx, raw.B().Wait().Numreplicas(1).Timeout(200).Build()).AsInt64()
		return err == nil && n == 1
	})
	cur := newTestValkeyStore(t, valkeyConfig(at, prefix), "p1")
	if _, err := cur.open(); err == nil {
		t.Fatal("a takeover sent to a replica answered without an error")
	}
	cur.wmu.Lock()
	sent, prev := cur.sent, cur.prev
	cur.wmu.Unlock()
	if sent || prev != "" {
		t.Fatalf("after a takeover the replica refused: sent %v, prev %q", sent, prev)
	}
}

// With wait.replicas set, a store whose takeover Valkey lost takes its keys back while
// no replica answers, so WAIT comes up short. The write waits until a replica holds
// it, as any write does then, rather than fail as fenced.
func TestValkeyTakeBackWaitsForAReplica(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	v.Wait = config.RaftValkeyWait{Replicas: 1, Timeout: 300 * time.Millisecond}
	raw := rawValkey(t, addr)
	ctx := context.Background()
	replicas := func() []valkey.ValkeyMessage {
		t.Helper()
		role, err := raw.Do(ctx, raw.B().Role().Build()).ToArray()
		if err != nil || len(role) != 3 {
			t.Fatalf("ROLE: %v %v", role, err)
		}
		rs, err := role[2].ToArray()
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	rs := replicas()
	if len(rs) != 1 {
		t.Fatalf("%d replicas, want 1", len(rs))
	}
	r, rerr := rs[0].AsStrSlice()
	if rerr != nil || len(r) < 2 {
		t.Fatalf("the replica in ROLE: %v %v", r, rerr)
	}
	replica, cerr := valkey.NewClient(valkey.ClientOption{InitAddress: []string{net.JoinHostPort(r[0], r[1])}, DisableCache: true})
	if cerr != nil {
		t.Skipf("the replica ROLE lists at %s doesn't answer: %v", net.JoinHostPort(r[0], r[1]), cerr)
	}
	t.Cleanup(replica.Close)
	host, p, _ := net.SplitHostPort(addr)
	port, perr := strconv.ParseInt(p, 10, 64)
	if perr != nil {
		t.Fatal(perr)
	}
	attach := func() error { return replica.Do(ctx, replica.B().Replicaof().Host(host).Port(port).Build()).Error() }
	t.Cleanup(func() {
		if err := attach(); err != nil {
			t.Errorf("the replica back to %s: %v", addr, err)
			return
		}
		waitUntil(t, 30*time.Second, "the replica to acknowledge again", func() bool {
			n, err := raw.Do(ctx, raw.B().Wait().Numreplicas(1).Timeout(200).Build()).AsInt64()
			return err == nil && n == 1
		})
	})
	open := func() *valkeyStore {
		t.Helper()
		s := newTestValkeyStore(t, v, "p1")
		if _, err := s.open(); err != nil {
			t.Fatal(err)
		}
		return s
	}
	old := open()
	if err := old.StoreLogs([]*raft.Log{entry(1, 1, "a")}); err != nil {
		t.Fatal(err)
	}
	if err := old.SetUint64(keyCurrentTerm, 1); err != nil {
		t.Fatal(err)
	}
	saved, err := raw.Do(ctx, raw.B().Dump().Key(old.fenceKey).Build()).AsBytes()
	if err != nil {
		t.Fatal(err)
	}
	cur := open()
	if err := raw.Do(ctx, raw.B().Restore().Key(old.fenceKey).Ttl(0).SerializedValue(string(saved)).Replace().Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if err := replica.Do(ctx, replica.B().Replicaof().No().One().Build()).Error(); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 10*time.Second, "the replica to leave", func() bool { return len(replicas()) == 0 })
	res := make(chan error, 1)
	go func() { res <- cur.SetUint64(keyCurrentTerm, 2) }()
	select {
	case err := <-res:
		t.Fatalf("the stable write returned while no replica answered: %v", err)
	case <-time.After(2 * time.Second):
	}
	if err := attach(); err != nil {
		t.Fatal(err)
	}
	waitResult(t, res, 30*time.Second, "the stable write once the replica is back")
	if o, err := raw.Do(ctx, raw.B().Hget().Key(cur.fenceKey).Field("owner").Build()).ToString(); err != nil || o != cur.owner {
		t.Fatalf("the fence names %q (%v), not the store that took it back %q", o, err, cur.owner)
	}
	if term, err := cur.GetUint64(keyCurrentTerm); err != nil || term != 2 {
		t.Fatalf("CurrentTerm %d %v, want 2", term, err)
	}
}

// A store that opens on the keys of an earlier process keeps the vote they hold, so
// its check writes the vote again when Valkey loses it later.
func TestValkeyVoteOfThePreviousRunIsWrittenAgain(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	raw := rawValkey(t, addr)
	old := newTestValkeyStore(t, v, "p1")
	if _, err := old.open(); err != nil {
		t.Fatal(err)
	}
	if err := old.StoreLogs([]*raft.Log{entry(1, 3, "a")}); err != nil {
		t.Fatal(err)
	}
	for _, set := range []func() error{
		func() error { return old.SetUint64(keyCurrentTerm, 3) },
		func() error { return old.SetUint64(keyLastVoteTerm, 3) },
		func() error { return old.Set([]byte("LastVoteCand"), []byte("p2")) },
	} {
		if err := set(); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	cur := newTestValkeyStore(t, v, "p1")
	if reset, err := cur.open(); err != nil || reset {
		t.Fatalf("open on the earlier process's keys: reset %v %v", reset, err)
	}
	if err := raw.Do(context.Background(), raw.B().Hdel().Key(cur.stableKey).Field("LastVoteTerm", "LastVoteCand").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if _, fixed, err := cur.check(); err != nil || strings.Join(fixed, " ") != "LastVoteCand LastVoteTerm" {
		t.Fatalf("the check after Valkey lost the vote wrote %v again: %v", fixed, err)
	}
	if term, err := cur.GetUint64(keyLastVoteTerm); err != nil || term != 3 {
		t.Fatalf("LastVoteTerm %d %v, want 3", term, err)
	}
	if cand, err := cur.Get([]byte("LastVoteCand")); err != nil || string(cand) != "p2" {
		t.Fatalf("LastVoteCand %q %v, want p2", cand, err)
	}
}

// The check reports a log that ends below the last entry the store wrote, as after
// Valkey lost the newest writes. It deletes the entries above that last one, which a
// write that failed for the store left in Valkey.
func TestValkeyCheckFindsALostTail(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	v := valkeyConfig(addr, valkeyPrefix(t))
	raw := rawValkey(t, addr)
	ctx := context.Background()
	fill := func(id string, last uint64) *valkeyStore {
		t.Helper()
		s := newTestValkeyStore(t, v, id)
		var logs []*raft.Log
		for i := uint64(1); i <= last; i++ {
			logs = append(logs, entry(i, 1, "a"))
		}
		if err := s.StoreLogs(logs); err != nil {
			t.Fatal(err)
		}
		if err := s.SetUint64(keyCurrentTerm, 1); err != nil {
			t.Fatal(err)
		}
		if gap, _, err := s.check(); err != nil || gap {
			t.Fatalf("%s, a whole log: gap %v %v", id, gap, err)
		}
		return s
	}
	lost := fill("p1", 6)
	if err := raw.Do(ctx, raw.B().Zremrangebyscore().Key(lost.base+"entries:0").Min("5").Max("6").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if err := raw.Do(ctx, raw.B().Del().Key(lost.entryKey(5), lost.entryKey(6)).Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if gap, _, err := lost.check(); err != nil || !gap {
		t.Fatalf("a log that lost its last two entries: gap %v %v", gap, err)
	}
	left := fill("p2", 4)
	for i := uint64(5); i <= 6; i++ {
		b, err := encodeEntry(entry(i, 2, "x"))
		if err != nil {
			t.Fatal(err)
		}
		if err := raw.Do(ctx, raw.B().Set().Key(left.entryKey(i)).Value(string(b)).Build()).Error(); err != nil {
			t.Fatal(err)
		}
		if err := raw.Do(ctx, raw.B().Zadd().Key(left.base+"entries:0").ScoreMember().ScoreMember(float64(i), strconv.FormatUint(i, 10)).Build()).Error(); err != nil {
			t.Fatal(err)
		}
	}
	if gap, _, err := left.check(); err != nil || gap {
		t.Fatalf("a log with entries above the store's last: gap %v %v", gap, err)
	}
	checkLogs(t, left, 1, 4)
	if n, err := raw.Do(ctx, raw.B().Exists().Key(left.entryKey(5), left.entryKey(6)).Build()).AsInt64(); err != nil || n != 0 {
		t.Fatalf("%d keys of the entries above the store's last (%v)", n, err)
	}
}

// Valkey loses the newest writes of a follower, and the takeover of its current
// process with them, as a Valkey restarted from an older save does. While nothing else
// is written, the follower takes its keys back and takes a snapshot over the lost
// entries. It then stores new entries, and restarts with its state and the table.
func TestValkeyLostNewestWritesAreRepaired(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	prefix := valkeyPrefix(t)
	c := newTestCluster(t, 3)
	peers := c.peerList(3)
	for i := range 3 {
		cl := c.clusterConfig(i, peers, 3)
		v := valkeyConfig(addr, prefix)
		cl.Raft.Store, cl.Raft.DataDir, cl.Raft.Valkey, c.valkey = config.RaftStoreValkey, "", v.RaftValkey, v.Valkey
		c.start(i, cl, nil)
	}
	c.waitLeases(0, 1, 2)
	users := []string{"alice@example.com", "bob@example.com"}
	c.route(0, users...)
	f, _ := c.follower()
	c.sameTable(f, users)
	raw := rawValkey(t, addr)
	ctx := context.Background()
	key := func(k string) string { return fmt.Sprintf("%s{p%d}:%s", prefix, f+1, k) }
	saved := map[string][]byte{}
	for _, k := range valkeyKeys(t, raw, key("")) {
		b, err := raw.Do(ctx, raw.B().Dump().Key(k).Build()).AsBytes()
		if valkey.IsValkeyNil(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		saved[k] = b
	}
	restart := func() {
		t.Helper()
		mark := len(c.logs[f].String())
		c.stop(f)
		c.start(f, c.opts[f].Config, nil)
		waitUntil(t, 20*time.Second, "the restarted proxy to start raft", func() bool { return strings.Contains(c.logSince(f, mark), `msg="raft started"`) })
		if lg := c.logSince(f, mark); !startedWith(lg, true) {
			t.Fatalf("p%d after the restart:\n%s", f+1, lastLines(lg, 30))
		}
		c.waitLeases(0, 1, 2)
	}
	restart()
	more := []string{"carol@example.com", "dave@example.com", "erin@example.com"}
	c.route(0, more...)
	users = append(users, more...)
	c.sameTable(f, users)
	cmds := valkey.Commands{raw.B().Multi().Build()}
	for _, k := range valkeyKeys(t, raw, key("")) {
		if _, ok := saved[k]; !ok {
			cmds = append(cmds, raw.B().Del().Key(k).Build())
		}
	}
	for k, b := range saved {
		cmds = append(cmds, raw.B().Restore().Key(k).Ttl(0).SerializedValue(string(b)).Replace().Build())
	}
	cmds = append(cmds, raw.B().Exec().Build())
	if err := raw.Dedicated(func(d valkey.DedicatedClient) error {
		for _, r := range d.DoMulti(ctx, cmds...) {
			if err := r.Error(); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	mark := len(c.logs[f].String())
	waitUntil(t, 2*reconcileEvery+5*time.Second, "the repair", func() bool {
		l := c.logSince(f, mark)
		return strings.Contains(l, "took them back") && strings.Contains(l, "took a snapshot over the lost log entries")
	})
	last := []string{"frank@example.com", "grace@example.com"}
	c.route(0, last...)
	users = append(users, last...)
	c.sameTable(f, users)
	if owner, err := raw.Do(ctx, raw.B().Hget().Key(key("fence")).Field("owner").Build()).ToString(); err != nil || owner != c.nodes[f].vk.owner {
		t.Fatalf("the fence names %q (%v), not the running process", owner, err)
	}
	waitUntil(t, 10*time.Second, "Valkey to hold the follower's last entry", func() bool {
		zs, err := raw.Do(ctx, raw.B().Zrange().Key(key("entries:0")).Start("-1").Stop("-1").Withscores().Build()).AsZScores()
		return err == nil && len(zs) == 1 && uint64(zs[0].Score) == c.nodes[f].raft().LastIndex()
	})
	restart()
	c.sameTable(f, users)
}

// A snapshot sink closed twice, as the FSM's Persist and then raft close it, writes
// the snapshot once.
func TestValkeySnapshotIsWrittenOnce(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	s := newTestValkeyStore(t, valkeyConfig(addr, valkeyPrefix(t)), "p1")
	raw := rawValkey(t, addr)
	counter := func() int64 {
		t.Helper()
		n, err := raw.Do(context.Background(), raw.B().Hget().Key(s.fenceKey).Field("counter").Build()).AsInt64()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	sink := &valkeySink{s: s, meta: raft.SnapshotMeta{ID: "1-5-1", Index: 5, Term: 1}}
	if _, err := sink.Write([]byte("table")); err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	n := counter()
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	if m := counter(); m != n {
		t.Fatalf("the second close wrote again: write counter %d, then %d", n, m)
	}
}

// A log write that starts at index 1, as the bootstrap entry or a follower's first
// entry does, repeats until Valkey takes it.
func TestValkeyFirstEntryRepeatsUntilValkeyAnswers(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	gate := newTCPGate(t, addr)
	s := newTestValkeyStore(t, valkeyConfig(gate.addr(), valkeyPrefix(t)), "p1")
	gate.set(true)
	res := make(chan error, 1)
	go func() { res <- s.StoreLogs([]*raft.Log{entry(1, 1, "a")}) }()
	noResult(t, res, 4*valkeyPause, "the first log write")
	gate.set(false)
	waitResult(t, res, 10*time.Second, "the first log write")
	checkLogs(t, s, 1, 1)
}

// A proxy that can't reach Valkey at start gives the reason in its lease, as status and
// readiness show it, and starts once Valkey answers.
func TestValkeyStartFailureIsShown(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	gate := newTCPGate(t, addr)
	gate.set(true)
	c := newTestCluster(t, 1)
	cl := c.clusterConfig(0, c.peerList(1), 1)
	v := valkeyConfig(gate.addr(), valkeyPrefix(t))
	cl.Raft.Store, cl.Raft.DataDir, cl.Raft.Valkey, c.valkey = config.RaftStoreValkey, "", v.RaftValkey, v.Valkey
	n := c.start(0, cl, nil)
	waitUntil(t, 10*time.Second, "the reason", func() bool {
		_, why := n.LeaseValid()
		return strings.Contains(why, "raft failed to start: valkey")
	})
	gate.set(false)
	c.waitLeases(0)
}
