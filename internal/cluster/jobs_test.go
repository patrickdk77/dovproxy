package cluster

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"dovproxy/internal/jobstate"
)

// The jobs' run state is part of the table's snapshot.
func TestFSMJobsSnapshot(t *testing.T) {
	l := &fsmLog{f: NewFSM()}
	at := time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	res := l.apply(t, command{Op: opJob, Job: &jobstate.Op{Kind: jobstate.OpStart, Job: "purge", Trigger: jobstate.Scheduled, Slot: at, At: at}})
	if res.Job.Err != "" || res.Job.Run.ID != 1 {
		t.Fatalf("start: %+v", res.Job)
	}
	l.apply(t, command{Op: opJob, Job: &jobstate.Op{Kind: jobstate.OpChunk, Job: "purge", Run: 1, Cursor: "m"}})
	l.apply(t, command{Op: opJob, Job: &jobstate.Op{Kind: jobstate.OpBegin, Job: "purge", Run: 1, User: "alice@example.com"}})
	if res := l.apply(t, command{Op: opJob}); res.Err == "" {
		t.Error("a job command without an op")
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
	j := f.Jobs().Jobs["purge"]
	if j == nil || j.Current == nil || j.Current.Cursor != "m" || !j.LastSlot.Equal(at) {
		t.Fatalf("jobs after restore: %+v", j)
	}
	if _, ok := j.Current.Started["alice@example.com"]; !ok {
		t.Fatal("the restore lost a started user")
	}
	if err := f.Restore(io.NopCloser(bytes.NewReader([]byte(`{"index":1,"users":{}}`)))); err != nil {
		t.Fatal(err)
	}
	if len(f.Jobs().Jobs) != 0 {
		t.Fatal("a snapshot without jobs kept the old jobs")
	}
}

// A follower's manual start goes to the leader; only the leader commits job ops, and
// every proxy's table follows them.
func TestJobOpsGoThroughTheLeader(t *testing.T) {
	c := newTestCluster(t, 3)
	c.startStatic(3, 3)
	c.waitLeases(0, 1, 2)
	_, f := c.follower()
	ctx := t.Context()
	res, err := f.StartJob(ctx, "purge")
	if err != nil || res.Err != "" || res.Run.ID != 1 || res.Run.Trigger != jobstate.Manual {
		t.Fatalf("start: %+v %v", res, err)
	}
	if j := f.Jobs().Jobs["purge"]; j == nil || j.Current == nil || j.Current.ID != 1 {
		t.Fatalf("the follower does not show its own start: %+v", j)
	}
	if res, err := f.StartJob(ctx, "purge"); err != nil || !res.Busy {
		t.Fatalf("a second start: %+v %v", res, err)
	}
	if _, err := f.ApplyJob(ctx, jobstate.Op{Kind: jobstate.OpTake, Job: "purge", Run: 1}); !errors.Is(err, errNotLeader) {
		t.Fatalf("a follower committed a job op: %v", err)
	}
	l := c.leader()
	if err := l.Barrier(ctx); err != nil {
		t.Fatal(err)
	}
	// The table has applied everything the log committed, so a lease that waits for the
	// commit index is not held up by the barrier.
	if applied, commit := l.fsm.Applied(), l.raft().CommitIndex(); applied < commit {
		t.Fatalf("after the barrier the table applied %d of %d", applied, commit)
	}
	for _, op := range []jobstate.Op{
		{Kind: jobstate.OpTake, Job: "purge", Run: 1},
		{Kind: jobstate.OpChunk, Job: "purge", Run: 1, Cursor: "z"},
		{Kind: jobstate.OpFinish, Job: "purge", Run: 1, Results: []jobstate.UserResult{{User: "alice@example.com", OK: true}}},
		{Kind: jobstate.OpEnd, Job: "purge", Run: 1, At: time.Now()},
	} {
		if r, err := l.ApplyJob(ctx, op); err != nil || r.Err != "" {
			t.Fatalf("%s: %+v %v", op.Kind, r, err)
		}
	}
	for _, n := range c.nodes {
		waitUntil(t, 10*time.Second, "the ended run on every proxy", func() bool {
			j := n.Jobs().Jobs["purge"]
			return j != nil && j.Current == nil && len(j.History) == 1 && j.History[0].Done == 1
		})
	}
}

func TestFSMAllUsers(t *testing.T) {
	l := &fsmLog{f: fsmWith("b1", "b2")}
	l.apply(t, command{Op: opImport, Backend: "b1", Users: []string{"Carol@example.net", "alice@example.com"}})
	l.apply(t, command{Op: opAssign, User: "bob@example.com", Backend: "b2"})
	if got := l.f.AllUsers(); !slices.Equal(got, []string{"alice@example.com", "bob@example.com", "carol@example.net"}) {
		t.Errorf("all users: %v", got)
	}
}
