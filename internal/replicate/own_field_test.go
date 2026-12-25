package replicate

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"
)

const ownField = "dovproxy_replicate"

// A doveadm Sieve event is the replicator's own when it carries the configured
// field with the value yes, and only then.
func TestOwnFieldRead(t *testing.T) {
	ev := func(event, reason, value string) string {
		f := map[string]any{"user": "u", "reason_code": []string{reason}, "cmd_name": "DELETESCRIPT", "script_name": "s"}
		if value != "" {
			f[ownField] = value
		}
		line, _ := json.Marshal(map[string]any{"event": event, "start_time": dovecotTime(time.Now()), "fields": f})
		return string(line)
	}
	for _, c := range []struct {
		what, line, own string
		want            bool
	}{
		{"with the field", ev("mail_user_session_finished", "doveadm:cmd_sieve_delete", "yes"), ownField, true},
		{"with the field, none configured", ev("mail_user_session_finished", "doveadm:cmd_sieve_delete", "yes"), "", false},
		{"without the field", ev("mail_user_session_finished", "doveadm:cmd_sieve_delete", ""), ownField, false},
		{"with another value", ev("mail_user_session_finished", "doveadm:cmd_sieve_delete", "no"), ownField, false},
		{"another configured field", ev("mail_user_session_finished", "doveadm:cmd_sieve_delete", "yes"), "other", false},
		{"a doveadm command that is not Sieve", ev("mail_user_session_finished", "doveadm:cmd_save", "yes"), ownField, false},
		{"a ManageSieve command", ev("managesieve_command_finished", "", "yes"), ownField, false},
	} {
		if e := parseEvent([]byte(c.line), c.own); e.own != c.want || e.user != "u" {
			t.Errorf("%s: own %v, user %q; want %v", c.what, e.own, e.user, c.want)
		}
	}
}

// With own_field set, an admin's doveadm Sieve command of the same kind for the
// same user, inside the window of a command whose reply was lost, is someone
// else's: it gives a mark, and the expected event stays for the command's own
// event, which takes it when it comes.
func TestOwnFieldLeavesAdminEventsAlone(t *testing.T) {
	restoreAfterPair(t, &callTimeout)
	callTimeout = 300 * time.Millisecond
	_, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	b.cfg.Doveadm.OwnField = ownField
	w.mu.Lock()
	w.sieveEvents, w.holdEvents, w.ownField = true, true, ownField
	w.cmdHang["sieveDelete"] = true
	w.mu.Unlock()
	w.putScript("b", "u", "x", "keep;", false)
	r := b.build()
	if err := r.applySieve(context.Background(), "u", []sieveOp{{Op: "delete", Name: "x"}}); err == nil {
		t.Fatal("the call did not time out")
	}
	b.doveadmSieve("u", "delete")
	r.pollEvents(map[string]bool{})
	r.mu.Lock()
	var marks []sieveMark
	if e := r.local["u"]; e != nil {
		marks = slices.Clone(e.sieveBy)
	}
	n := len(r.expected)
	r.mu.Unlock()
	if !hasMark(marks, "b", markDelete, "") || n != 1 {
		t.Fatalf("after the admin's delete: marks %+v, %d expected events, want the admin's mark and 1; the admin's event was taken for the replicator's", marks, n)
	}
	releaseHeld(t, b, w)
	r.pollEvents(map[string]bool{})
	r.mu.Lock()
	defer r.mu.Unlock()
	var final []sieveMark
	if e := r.local["u"]; e != nil {
		final = e.sieveBy
	}
	if len(r.expected) != 0 || !slices.Equal(final, marks) {
		t.Fatalf("after the command's own event: %d expected events, marks %+v; want 0 and the admin's mark alone, %+v", len(r.expected), final, marks)
	}
}

// With own_field set, the command's own event takes its expected event whenever
// it started, here half an hour after the window ended, so a command Dovecot ran
// late after a lost reply leaves no mark.
func TestOwnFieldNeedsNoWindow(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	b.cfg.Doveadm.OwnField = ownField
	now := time.Now()
	s, err := openStore(b.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	x := &expectation{User: "u", Kind: markDelete, Start: now.Add(-90 * time.Minute), End: now.Add(-30 * time.Minute)}
	err = s.commit(&batch{expect: map[string]*expectation{"k": x}})
	mustCloseStore(t, s)
	if err != nil {
		t.Fatal(err)
	}
	line, _ := json.Marshal(map[string]any{"event": "mail_user_session_finished", "start_time": dovecotTime(now), "end_time": dovecotTime(now),
		"fields": map[string]any{"user": "u", "reason_code": []string{"doveadm:cmd_sieve_delete"}, ownField: "yes"}})
	if err := os.WriteFile(b.cfg.Events.File, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	r := b.build()
	r.pollEvents(map[string]bool{})
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.expected) != 0 || r.local["u"] != nil {
		t.Fatalf("%d expected events left, entry %+v; the own event after the window counted as a change", len(r.expected), r.local["u"])
	}
}

// With own_field set, the command's own event takes its expected event when it
// has no start_time. The reader still warns, and the prune then counts from the
// clock.
func TestOwnFieldEventWithoutStartTime(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	b.cfg.Doveadm.OwnField = ownField
	now := time.Now()
	s, err := openStore(b.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	open := &expectation{User: "u", Kind: markDelete, Start: now.Add(-time.Minute), End: now.Add(time.Hour)}
	old := &expectation{User: "v", Kind: markDelete, Start: now.Add(-3 * time.Hour), End: now.Add(-2 * time.Hour)}
	err = s.commit(&batch{expect: map[string]*expectation{"open": open, "old": old}})
	mustCloseStore(t, s)
	if err != nil {
		t.Fatal(err)
	}
	line, _ := json.Marshal(map[string]any{"event": "mail_user_session_finished",
		"fields": map[string]any{"user": "u", "reason_code": []string{"doveadm:cmd_sieve_delete"}, ownField: "yes"}})
	mustWriteFile(t, b.cfg.Events.File, append(line, '\n'))
	r := b.build()
	r.pollEvents(map[string]bool{})
	r.mu.Lock()
	_, kept := r.expected["open"]
	entry := r.local["u"]
	ok := r.commitLocked("ttl")
	n := len(r.expected)
	r.mu.Unlock()
	if kept || entry != nil {
		t.Fatalf("expected event kept %v, entry %+v; the own event without start_time was not taken", kept, entry)
	}
	if c, own := logCount(b, "has no start_time"), logCount(b, "pruned an hour after its window by the clock"); c != 1 || own != 1 {
		t.Fatalf("%d warnings about start_time, %d of them about the prune; want 1 and 1", c, own)
	}
	l, err := r.st.load()
	if err != nil || !ok {
		t.Fatalf("commit %v, load %v", ok, err)
	}
	if n != 0 || len(l.expect) != 0 {
		t.Fatalf("%d expected events in memory and %d on disk; the one whose window ended two hours ago stayed", n, len(l.expect))
	}
}
