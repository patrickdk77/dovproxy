package jobstate

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)

func mustApply(t *testing.T, s *State, op Op) Result {
	t.Helper()
	r := s.Apply(op)
	if r.Err != "" {
		t.Fatalf("%+v: %s", op, r.Err)
	}
	return r
}

// A scheduled start happens once per slot; a second start while a run goes is busy,
// and the slot that comes meanwhile is skipped and counted.
func TestStartSkipAndSlots(t *testing.T) {
	s := &State{}
	r := mustApply(t, s, Op{Kind: OpStart, Job: "purge", Trigger: Scheduled, Slot: t0, At: t0.Add(time.Second)})
	if r.Run.ID != 1 || r.Run.Status != Running || !r.Run.Slot.Equal(t0) || s.Jobs["purge"].LastSlot != t0 {
		t.Fatalf("start: %+v", r.Run)
	}
	if r := s.Apply(Op{Kind: OpStart, Job: "purge", Trigger: Manual, At: t0}); !r.Busy || r.Err == "" {
		t.Errorf("start while running: %+v", r)
	}
	if r := s.Apply(Op{Kind: OpSkip, Job: "purge", Slot: t0, At: t0}); r.Err == "" {
		t.Error("a slot skipped after it started")
	}
	next := t0.Add(24 * time.Hour)
	mustApply(t, s, Op{Kind: OpSkip, Job: "purge", Slot: next, At: next})
	if j := s.Jobs["purge"]; len(j.History) != 0 || j.Skipped != 1 || j.LastSlot != next {
		t.Fatalf("skip: %+v", j)
	}
	mustApply(t, s, Op{Kind: OpTake, Job: "purge", Run: 1})
	mustApply(t, s, Op{Kind: OpEnd, Job: "purge", Run: 1, At: next.Add(time.Hour)})
	if r := s.Apply(Op{Kind: OpStart, Job: "purge", Trigger: Scheduled, Slot: next, At: next}); r.Err == "" {
		t.Error("a skipped slot started later")
	}
}

// Skipped starts are counted on the job, so they push no ended run out of the history.
func TestSkipsKeepTheHistory(t *testing.T) {
	s := &State{}
	mustApply(t, s, Op{Kind: OpStart, Job: "purge", Trigger: Manual, At: t0})
	mustApply(t, s, Op{Kind: OpTake, Job: "purge", Run: 1})
	mustApply(t, s, Op{Kind: OpEnd, Job: "purge", Run: 1, At: t0.Add(time.Minute)})
	mustApply(t, s, Op{Kind: OpStart, Job: "purge", Trigger: Manual, At: t0.Add(time.Hour)})
	for i := range HistoryLen + 5 {
		slot := t0.Add(time.Duration(i+2) * time.Hour)
		mustApply(t, s, Op{Kind: OpSkip, Job: "purge", Slot: slot, At: slot})
	}
	j := s.Jobs["purge"]
	if len(j.History) != 1 || j.History[0].ID != 1 || j.History[0].Status != OK || j.Skipped != HistoryLen+5 {
		t.Fatalf("history %+v, %d skipped", j.History, j.Skipped)
	}
	if c := s.Clone().Jobs["purge"]; c.Skipped != j.Skipped {
		t.Errorf("the clone has %d skipped", c.Skipped)
	}
}

// A user whose start was recorded when the runner stopped may not have run.
func TestInterruptedText(t *testing.T) {
	if Interrupted != "interrupted: the run stopped after the user's start was recorded" {
		t.Errorf("Interrupted is %q", Interrupted)
	}
}

// The cursor: users run chunk by chunk in key order, each started once. A new runner
// takes the run, the users that were running count as interrupted failures, and the
// rest of the chunk can still start.
func TestChunksBeginsAndTake(t *testing.T) {
	s := &State{}
	mustApply(t, s, Op{Kind: OpStart, Job: "j", Trigger: Manual, At: t0})
	mustApply(t, s, Op{Kind: OpTake, Job: "j", Run: 1})
	if got := s.Apply(Op{Kind: OpChunk, Job: "j", Run: 1, From: "a", Cursor: "c"}); got.Err == "" {
		t.Error("a chunk that does not follow the cursor")
	}
	r := mustApply(t, s, Op{Kind: OpChunk, Job: "j", Run: 1, From: "", Cursor: "c", Users: 5})
	if r.Run.Cursor != "c" || r.Run.Users != 5 {
		t.Fatalf("chunk: %+v", r.Run)
	}
	if got := s.Apply(Op{Kind: OpBegin, Job: "j", Run: 1, User: "d"}); got.Err == "" {
		t.Error("a user outside the chunk began")
	}
	for _, u := range []string{"a", "b"} {
		if got := mustApply(t, s, Op{Kind: OpBegin, Job: "j", Run: 1, User: u}); got.Already {
			t.Fatalf("%s already", u)
		}
	}
	if got := mustApply(t, s, Op{Kind: OpBegin, Job: "j", Run: 1, User: "a"}); !got.Already {
		t.Fatal("a user began twice")
	}
	mustApply(t, s, Op{Kind: OpFinish, Job: "j", Run: 1, Results: []UserResult{{User: "a", OK: true}}})
	if got := s.Apply(Op{Kind: OpChunk, Job: "j", Run: 1, From: "c", Cursor: "e"}); got.Err == "" {
		t.Error("the next chunk while b runs")
	}
	r = mustApply(t, s, Op{Kind: OpTake, Job: "j", Run: 1})
	if r.Run.Takes != 2 || r.Run.Failures != 1 || r.Run.Failed[0] != (Failure{"b", Interrupted}) || r.Run.Done != 1 {
		t.Fatalf("take: %+v", r.Run)
	}
	if got := mustApply(t, s, Op{Kind: OpBegin, Job: "j", Run: 1, User: "b"}); !got.Already {
		t.Fatal("an interrupted user began again")
	}
	if got := mustApply(t, s, Op{Kind: OpBegin, Job: "j", Run: 1, User: "c"}); got.Already {
		t.Fatal("c never began")
	}
	mustApply(t, s, Op{Kind: OpFinish, Job: "j", Run: 1, Results: []UserResult{{User: "c", Error: "doveadm -TEMPFAIL"}, {User: "c", OK: true}}})
	r = mustApply(t, s, Op{Kind: OpChunk, Job: "j", Run: 1, From: "c", Cursor: "e"})
	if r.Run.From != "c" || len(r.Run.Started) != 0 || r.Run.Failures != 2 || r.Run.Done != 1 {
		t.Fatalf("second chunk: %+v", r.Run)
	}
}

// Users being moved wait for the retry pass, which is the run's last chunk; one still
// moving there fails.
func TestMovingAndRetry(t *testing.T) {
	s := &State{}
	mustApply(t, s, Op{Kind: OpStart, Job: "j", Trigger: Manual, At: t0})
	mustApply(t, s, Op{Kind: OpChunk, Job: "j", Run: 1, From: "", Cursor: "z"})
	mustApply(t, s, Op{Kind: OpFinish, Job: "j", Run: 1, Results: []UserResult{{User: "m", Moving: true}, {User: "n", Moving: true}, {User: "a", OK: true}}})
	if got := s.Apply(Op{Kind: OpBegin, Job: "j", Run: 1, User: "m"}); !got.Already {
		t.Fatal("a moving user began in the main pass")
	}
	r := mustApply(t, s, Op{Kind: OpRetry, Job: "j", Run: 1})
	if !r.Run.Retry || !slices.Equal(r.Run.Moving, []string{"m", "n"}) || len(r.Run.Started) != 0 {
		t.Fatalf("retry: %+v", r.Run)
	}
	if got := s.Apply(Op{Kind: OpChunk, Job: "j", Run: 1, From: "z", Cursor: "zz"}); got.Err == "" {
		t.Error("a chunk in the retry pass")
	}
	if got := s.Apply(Op{Kind: OpBegin, Job: "j", Run: 1, User: "a"}); got.Err == "" {
		t.Error("a user that was not moving began in the retry pass")
	}
	mustApply(t, s, Op{Kind: OpBegin, Job: "j", Run: 1, User: "m"})
	mustApply(t, s, Op{Kind: OpFinish, Job: "j", Run: 1, Results: []UserResult{{User: "m", OK: true}, {User: "n", Moving: true}}})
	r = mustApply(t, s, Op{Kind: OpEnd, Job: "j", Run: 1, At: t0.Add(time.Minute)})
	if r.Run.Status != Failed || r.Run.Done != 2 || r.Run.Failures != 1 || !strings.Contains(r.Run.Failed[0].Error, "moved") {
		t.Fatalf("end: %+v", r.Run)
	}
	if s.Jobs["j"].Current != nil || len(s.Jobs["j"].History) != 1 {
		t.Fatalf("job after the end: %+v", s.Jobs["j"])
	}
}

// Ended runs go to the history, which keeps the newest HistoryLen; failed users past
// MaxFailed only count. The state survives JSON, as in a snapshot.
func TestHistoryAndSnapshot(t *testing.T) {
	s := &State{}
	for i := range HistoryLen + 3 {
		r := mustApply(t, s, Op{Kind: OpStart, Job: "j", Trigger: Manual, At: t0.Add(time.Duration(i) * time.Hour)})
		mustApply(t, s, Op{Kind: OpEnd, Job: "j", Run: r.Run.ID, At: t0.Add(time.Duration(i)*time.Hour + time.Minute)})
	}
	h := s.Jobs["j"].History
	if len(h) != HistoryLen || h[0].ID != 4 || h[len(h)-1].ID != HistoryLen+3 || h[0].Status != OK {
		t.Fatalf("history: %d runs, first %d", len(h), h[0].ID)
	}
	r := mustApply(t, s, Op{Kind: OpStart, Job: "j", Trigger: Manual, At: t0})
	mustApply(t, s, Op{Kind: OpChunk, Job: "j", Run: r.Run.ID, Cursor: "~"})
	res := make([]UserResult, 0, MaxFailed+5)
	for i := range MaxFailed + 5 {
		res = append(res, UserResult{User: "u" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676)), Error: "e"})
	}
	mustApply(t, s, Op{Kind: OpFinish, Job: "j", Run: r.Run.ID, Results: res})
	cur := s.Jobs["j"].Current
	if cur.Failures != MaxFailed+5 || len(cur.Failed) != MaxFailed {
		t.Fatalf("failures %d, named %d", cur.Failures, len(cur.Failed))
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var back State
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.LastID != s.LastID || back.Jobs["j"].Current.Failures != cur.Failures || len(back.Jobs["j"].History) != HistoryLen {
		t.Fatalf("state after JSON: %+v", back)
	}
	c := s.Clone()
	c.Jobs["j"].Current.Started["zz"] = true
	if _, ok := s.Jobs["j"].Current.Started["zz"]; ok {
		t.Fatal("Clone shares the started set")
	}
	if r := s.Apply(Op{Kind: OpBegin, Job: "j", Run: 99, User: "a"}); r.Err == "" {
		t.Error("an op for a run that is not going")
	}
}
