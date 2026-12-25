package replicate

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// The prune counts from the clock when the newest start_time read is later,
// as after the clock stepped back, so a command's own commit keeps its expected
// event and the command's event is taken.
func TestExpectationSurvivesClockStepBack(t *testing.T) {
	_, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	w.mu.Lock()
	w.sieveEvents = true
	w.mu.Unlock()
	w.putScript("b", "u", "x", "keep;", false)
	ahead := time.Now().Add(3 * time.Hour)
	line, _ := json.Marshal(map[string]any{"event": "imap_command_finished", "start_time": dovecotTime(ahead), "end_time": dovecotTime(ahead),
		"fields": map[string]any{"user": "v"}})
	if err := os.WriteFile(b.cfg.Events.File, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	r := b.build()
	r.pollEvents(map[string]bool{})
	if err := r.applySieve(context.Background(), "u", []sieveOp{{Op: "delete", Name: "x"}}); err != nil {
		t.Fatal(err)
	}
	r.pollEvents(map[string]bool{})
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.local["u"] != nil || len(r.expected) != 0 {
		t.Fatalf("entry %+v, %d expected events; the command's own commit pruned its expected event", r.local["u"], len(r.expected))
	}
}

// While the events carry no start_time no event can take an expected event,
// so the prune counts from the clock: one whose window ended two hours ago goes
// at the next commit, on disk too.
func TestExpectationsPrunedWithoutStartTime(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	then := time.Now().Add(-2 * time.Hour)
	s, err := openStore(b.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	x := &expectation{User: "u", Kind: markDelete, Start: then.Add(-expectMargin), End: then.Add(expectMargin)}
	err = s.commit(&batch{expect: map[string]*expectation{"k": x}})
	mustCloseStore(t, s)
	if err != nil {
		t.Fatal(err)
	}
	line, _ := json.Marshal(map[string]any{"event": "mail_user_session_finished",
		"fields": map[string]any{"user": "w", "reason_code": []string{"doveadm:cmd_sieve_delete"}}})
	mustWriteFile(t, b.cfg.Events.File, append(line, '\n'))
	r := b.build()
	r.mu.Lock()
	n := len(r.expected)
	r.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d expected events after the start, want 1: nothing is pruned before the reader read an event", n)
	}
	r.pollEvents(map[string]bool{})
	r.mu.Lock()
	ok := r.commitLocked("ttl")
	n = len(r.expected)
	r.mu.Unlock()
	l, err := r.st.load()
	if err != nil || !ok {
		t.Fatalf("commit %v, load %v", ok, err)
	}
	if n != 0 || len(l.expect) != 0 {
		t.Fatalf("%d expected events in memory and %d on disk; the one whose window ended two hours ago stayed", n, len(l.expect))
	}
}
