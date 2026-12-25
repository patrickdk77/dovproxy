package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

type fsmLog struct {
	f   *FSM
	idx uint64
}

func (l *fsmLog) apply(t *testing.T, c command) *Result {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	l.idx++
	return l.f.Apply(&raft.Log{Index: l.idx, Type: raft.LogCommand, Data: b}).(*Result)
}

// fsmWith is a new FSM whose backend table has a row for each of ids.
func fsmWith(ids ...string) *FSM {
	f := NewFSM()
	f.backends = rowsOf(ids...)
	return f
}

func TestFSMAssignOnlyWhenAbsent(t *testing.T) {
	l := &fsmLog{f: fsmWith("b1", "b2")}
	r := l.apply(t, command{Op: opAssign, User: "Alice@Example.com", Backend: "b1"})
	if !r.Changed || r.Assignment != (Assignment{Backend: "b1", Epoch: 1, State: StateActive}) {
		t.Fatalf("first assign: %+v", r)
	}
	r = l.apply(t, command{Op: opAssign, User: "alice@example.com", Backend: "b2"})
	if r.Changed || r.Assignment.Backend != "b1" || r.Assignment.Epoch != 1 {
		t.Fatalf("an assign of an assigned user changed it: %+v", r)
	}
	if a, ok := l.f.Get("ALICE@example.com"); !ok || a.Backend != "b1" {
		t.Fatalf("get: %+v %v", a, ok)
	}
	if l.f.Gen() != 1 || l.f.Len() != 1 || l.f.Applied() != 2 {
		t.Fatalf("gen %d len %d applied %d", l.f.Gen(), l.f.Len(), l.f.Applied())
	}
}

// set assigns a user without an assignment and refuses one on another backend.
func TestFSMSetRefusesAMove(t *testing.T) {
	l := &fsmLog{f: fsmWith("b1", "b2")}
	var got [][]Change
	l.f.OnChange = func(c []Change) { got = append(got, c) }
	r := l.apply(t, command{Op: opSet, User: "bob@example.com", Backend: "b1"})
	if !r.Changed || r.Err != "" || r.Assignment != (Assignment{Backend: "b1", Epoch: 1, State: StateActive}) {
		t.Fatalf("set of a user without an assignment: %+v", r)
	}
	r = l.apply(t, command{Op: opSet, User: "Bob@example.com", Backend: "b2"})
	if r.Changed || !strings.Contains(r.Err, `"user move"`) || !strings.Contains(r.Err, "already assigned to b1") {
		t.Fatalf("set to another backend: %+v", r)
	}
	r = l.apply(t, command{Op: opSet, User: "bob@example.com", Backend: "b1"})
	if r.Changed || r.Err != "" || r.Assignment.Epoch != 1 {
		t.Fatalf("set to the same backend: %+v", r)
	}
	if a, _ := l.f.Get("bob@example.com"); a.Backend != "b1" || a.Epoch != 1 {
		t.Fatalf("bob: %+v", a)
	}
	if len(got) != 1 || got[0][0].Had {
		t.Fatalf("changes: %+v", got)
	}
	if c := l.f.Counts(); c["b1"] != 1 || c["b2"] != 0 {
		t.Fatalf("counts: %v", c)
	}
	if l.f.Gen() != 1 || l.f.Applied() != 3 {
		t.Fatalf("gen %d applied %d", l.f.Gen(), l.f.Applied())
	}
}

func TestFSMImportKeepsAssignments(t *testing.T) {
	l := &fsmLog{f: fsmWith("b1", "b2")}
	l.apply(t, command{Op: opAssign, User: "carol@example.net", Backend: "b2"})
	l.apply(t, command{Op: opAssign, User: "dave@example.com", Backend: "b1"})
	r := l.apply(t, command{Op: opImport, Backend: "b1", Users: []string{"Alice@example.com", "alice@example.com", "carol@example.net", "dave@example.com", "", "erin@example.com"}})
	if r.Assigned != 2 || r.Already != 3 || r.Elsewhere != 1 || !r.Changed {
		t.Fatalf("import: %+v", r)
	}
	if a, _ := l.f.Get("carol@example.net"); a.Backend != "b2" {
		t.Fatalf("import moved carol: %+v", a)
	}
	if got := l.f.Users("b1"); len(got) != 3 || got[0] != "alice@example.com" || got[2] != "erin@example.com" {
		t.Fatalf("users of b1: %v", got)
	}
	r = l.apply(t, command{Op: opImport, Backend: "b1", Users: []string{"alice@example.com"}})
	if r.Changed || l.f.Gen() != 3 {
		t.Fatalf("an import that adds nobody changed the table: %+v gen %d", r, l.f.Gen())
	}
}

func TestFSMTermAndBadCommands(t *testing.T) {
	l := &fsmLog{f: NewFSM()}
	if r := l.apply(t, command{Op: opTerm}); r.Err != "" || r.Changed {
		t.Fatalf("term: %+v", r)
	}
	for _, c := range []command{{Op: "drop", User: "a"}, {Op: opAssign, User: "a"}, {Op: opSet, Backend: "b1"}, {Op: opImport}} {
		if r := l.apply(t, c); r.Err == "" {
			t.Errorf("%+v: no error", c)
		}
	}
	l.idx++
	if r := l.f.Apply(&raft.Log{Index: l.idx, Data: []byte("{")}).(*Result); r.Err == "" {
		t.Error("bad JSON: no error")
	}
	if l.f.Applied() != l.idx || l.f.Gen() != 0 || l.f.Len() != 0 {
		t.Fatalf("applied %d of %d, gen %d, len %d", l.f.Applied(), l.idx, l.f.Gen(), l.f.Len())
	}
}

type bufSink struct {
	bytes.Buffer
	canceled bool
}

func (s *bufSink) ID() string    { return "test" }
func (s *bufSink) Cancel() error { s.canceled = true; return nil }
func (s *bufSink) Close() error  { return nil }

func TestFSMSnapshotRestore(t *testing.T) {
	l := &fsmLog{f: fsmWith("b1", "b2")}
	l.apply(t, command{Op: opSet, User: "alice@example.com", Backend: "b2"})
	l.apply(t, command{Op: opImport, Backend: "b1", Users: []string{"bob@example.com", "carol@example.net"}})
	l.apply(t, command{Op: opTerm})
	snap, err := l.f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	l.apply(t, command{Op: opAssign, User: "late@example.com", Backend: "b1"})
	var sink bufSink
	if err := snap.Persist(&sink); err != nil || sink.canceled {
		t.Fatal(err, sink.canceled)
	}
	f := fsmWith("b9")
	f.Apply(&raft.Log{Index: 1, Data: []byte(`{"op":"assign","user":"stale@example.com","backend":"b9"}`)})
	if _, ok := f.Get("stale@example.com"); !ok {
		t.Fatal("the entry the restore should drop was never assigned")
	}
	reset := 0
	f.OnReset = func() { reset++ }
	if err := f.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatal(err)
	}
	if reset != 1 || f.Applied() != 3 || f.Gen() != 2 || f.Len() != 3 {
		t.Fatalf("reset %d applied %d gen %d len %d", reset, f.Applied(), f.Gen(), f.Len())
	}
	if a, _ := f.Get("alice@example.com"); a != (Assignment{Backend: "b2", Epoch: 1, State: StateActive}) {
		t.Fatalf("alice: %+v", a)
	}
	if _, ok := f.Get("stale@example.com"); ok {
		t.Fatal("the restore kept an entry the snapshot does not have")
	}
	if _, ok := f.Get("late@example.com"); ok {
		t.Fatal("the snapshot has an entry applied after it was taken")
	}
	if c := f.Counts(); c["b1"] != 2 || c["b2"] != 1 || c["b9"] != 0 {
		t.Fatalf("counts after restore: %v", c)
	}
	if err := f.Restore(io.NopCloser(bytes.NewReader([]byte("not json")))); err == nil {
		t.Fatal("a broken snapshot restored")
	}
}

func TestWaitAppliedCountsConfigurationEntries(t *testing.T) {
	f := NewFSM()
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done <- f.WaitApplied(ctx, 7)
	}()
	time.Sleep(20 * time.Millisecond)
	f.Apply(&raft.Log{Index: 5, Data: []byte(`{"op":"term"}`)})
	select {
	case err := <-done:
		t.Fatalf("WaitApplied returned before index 7: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	f.StoreConfiguration(7, raft.Configuration{})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := f.WaitApplied(ctx, 8); err == nil {
		t.Fatal("WaitApplied for an index never applied returned nil")
	}
}

// The table keeps the largest lease TTL any term entry carried, through a snapshot.
func TestFSMKeepsTheLargestLeaseTTL(t *testing.T) {
	l := &fsmLog{f: NewFSM()}
	for _, ms := range []int64{10000, 20000, 5000, 0} {
		l.apply(t, command{Op: opTerm, TTLMillis: ms})
	}
	if got := l.f.MaxLeaseTTL(); got != 20*time.Second {
		t.Fatalf("MaxLeaseTTL %s after 10s, 20s, 5s and none", got)
	}
	if l.f.Gen() != 0 {
		t.Fatalf("term entries moved the generation to %d", l.f.Gen())
	}
	snap, err := l.f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var sink bufSink
	if err := snap.Persist(&sink); err != nil {
		t.Fatal(err)
	}
	f := NewFSM()
	if err := f.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatal(err)
	}
	if got := f.MaxLeaseTTL(); got != 20*time.Second {
		t.Fatalf("MaxLeaseTTL %s after a restore", got)
	}
}
