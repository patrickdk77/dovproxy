package replicate

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// plantPeerGen stops both sides and gives b a record of a's database with a
// db_gen above a's, as when a lost a commit b saw. It returns a's database ID.
func plantPeerGen(t *testing.T, a, b *side) string {
	t.Helper()
	a.stop()
	b.stop()
	sa, err := openStore(a.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	id := sa.id
	mustCloseStore(t, sa)
	sb, err := openStore(b.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	err = sb.commit(&batch{peerGens: map[string]peerGen{id: {Gen: 1 << 40}}})
	mustCloseStore(t, sb)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func dbIDOf(s *side) string {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	return s.r.dbID
}

// A refused hello sends the reader back
// to nowhere, so this side's own Sieve event, taken once, is not read again as a
// change under the new ID.
func TestRefusedHelloReadsNothingTwice(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Hour, peerAck: true})
	w.mu.Lock()
	w.sieveEvents = true
	w.mu.Unlock()
	a.start()
	b.start()
	waitLinked(t, a, b)
	oldID := plantPeerGen(t, a, b)
	w.putScript("a", "u", "x", "keep;", false)
	a.start()
	if err := a.r.applySieve(context.Background(), "u", []sieveOp{{Op: "delete", Name: "x"}}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "a's own event read and taken", func() bool {
		return a.counter("dovproxy_replicate_events_total", nil) == 1 && expectedCount(a) == 0
	})
	b.start()
	waitLinked(t, a, b)
	if dbIDOf(a) == oldID {
		t.Fatal("a kept its ID")
	}
	time.Sleep(10 * pollEvery)
	if l, _, _ := a.state(); len(l) != 0 || a.counter("dovproxy_replicate_events_total", nil) != 1 {
		t.Fatalf("after the new ID a queued %v with marks %+v and read %v events; its own event was read again",
			l, marksOf(a, "u"), a.counter("dovproxy_replicate_events_total", nil))
	}
}

// A mark committed before a refused hello
// stays, under the new ID with its number.
func TestRollbackKeepsCommittedMarks(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 0, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	oldID := plantPeerGen(t, a, b)
	block := make(chan struct{})
	defer close(block)
	w.mu.Lock()
	w.block["u"] = block
	w.mu.Unlock()
	a.start()
	a.sieveCmd("u", "DELETESCRIPT", "z")
	var seq uint64
	waitUntil(t, 5*time.Second, "the mark committed under the old ID", func() bool {
		l, err := a.r.st.load()
		if err != nil {
			return false
		}
		for _, m := range l.local["u"].SieveBy {
			if m.DB == oldID {
				seq = m.Seq
				return true
			}
		}
		return false
	})
	b.start()
	waitLinked(t, a, b)
	newID := dbIDOf(a)
	if newID == oldID {
		t.Fatal("a kept its ID")
	}
	waitUntil(t, 5*time.Second, "the mark under the new ID", func() bool {
		return slices.ContainsFunc(marksOf(a, "u"), func(m sieveMark) bool { return m.DB == newID && m.Seq == seq && m.Name == "z" }) ||
			slices.ContainsFunc(marksOf(b, "u"), func(m sieveMark) bool { return m.DB == newID && m.Seq == seq && m.Name == "z" })
	})
}

// A database rolled back on the side that
// answers hellos is found by the hello, which carries the initiator's record of
// that database; the side takes a new ID before it decides and answers with it.
func TestReceiverRollbackTakesNewID(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 50 * time.Millisecond})
	a.start()
	b.start()
	waitLinked(t, a, b)
	b.stop()
	sb, err := openStore(b.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	oldID := sb.id
	err = sb.commit(&batch{local: map[string]*storedEntry{"v": {Queued: time.Now(), SieveBy: []sieveMark{{Side: "b", Kind: markDelete, Name: "z", DB: oldID, Seq: 3}}}}})
	backupGen := sb.gen.Load()
	mustCloseStore(t, sb)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(b.cfg.StateDir, "state.db")
	backup := filepath.Join(t.TempDir(), "state.db")
	copyFile(t, path, backup)
	b.start()
	waitLinked(t, a, b)
	for i := range 8 {
		b.change(w, fmt.Sprintf("g%d", i), "m")
		time.Sleep(3 * 50 * time.Millisecond)
	}
	idle(t, a, b)
	waitUntil(t, 5*time.Second, "a saw b's later commits", func() bool {
		a.r.mu.Lock()
		defer a.r.mu.Unlock()
		return a.r.peerGens[oldID].Gen > backupGen+8
	})
	b.stop()
	copyFile(t, backup, path)
	b.start()
	waitUntil(t, 10*time.Second, "b linked again with a new ID", func() bool { return b.linked() && dbIDOf(b) != oldID })
	a.r.mu.Lock()
	peerDB := a.r.peerDB
	a.r.mu.Unlock()
	if peerDB != dbIDOf(b) || !b.logHas("takes a new ID") || !b.logHas("dropped=1") {
		t.Fatalf("a has b's database as %s, b's is %s; logs:\n%s", peerDB, dbIDOf(b), b.log.String())
	}
}

// An expected event matches by the event's
// start_time, so an event the stats process exported after the call returned is
// still taken.
func TestExpectedEventMatchesStartTime(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	w.mu.Lock()
	w.sieveEvents, w.endLag = true, 5*time.Second
	w.mu.Unlock()
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	syncs := len(w.syncsOf(""))
	w.mu.Lock()
	delete(w.scripts[key("a", "u")], "x")
	w.mu.Unlock()
	a.sieveCmd("u", "DELETESCRIPT", "x")
	waitUntil(t, 5*time.Second, "x gone on b", func() bool { n, _ := w.scriptNames("b", "u"); return !slices.Contains(n, "x") })
	waitUntil(t, 5*time.Second, "b's event read", func() bool { return b.counter("dovproxy_replicate_events_total", nil) == 1 })
	time.Sleep(10 * quietFor)
	idle(t, a, b)
	if n := len(w.syncsOf("")) - syncs; n != 1 || expectedCount(b) != 0 {
		t.Fatalf("%d syncs for one replay, %d expected events left; b's event, exported late, counted", n, expectedCount(b))
	}
}

// After a timeout the window stays open, so the
// event of a command Dovecot ran only after the call gave up is still taken.
func TestExpectedEventOfSlowCommand(t *testing.T) {
	restoreAfterPair(t, &callTimeout)
	callTimeout = 300 * time.Millisecond
	_, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	w.mu.Lock()
	w.sieveEvents = true
	w.cmdDelay["sieveDelete"] = callTimeout + 2*expectMargin
	w.mu.Unlock()
	w.putScript("b", "u", "x", "keep;", false)
	r := b.build()
	if err := r.applySieve(context.Background(), "u", []sieveOp{{Op: "delete", Name: "x"}}); err == nil {
		t.Fatal("the call did not time out")
	}
	waitUntil(t, 5*time.Second, "the command's event written", func() bool {
		data, _ := os.ReadFile(b.cfg.Events.File)
		return strings.Contains(string(data), "cmd_sieve_delete")
	})
	r.pollEvents(map[string]bool{})
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.expected) != 0 || r.local["u"] != nil {
		t.Fatalf("%d expected events left, entry %+v; the slow command's event counted", len(r.expected), r.local["u"])
	}
}

// A window has a second of margin on each
// end, for a clock step between the command and its event.
func TestExpectedEventMargin(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	for _, early := range []bool{true, false} {
		before := time.Now()
		k, err := r.expectSieveEvent("u", markDelete)
		if err != nil {
			t.Fatal(err)
		}
		r.sieveCommandDone(k, nil)
		after := time.Now()
		at := after.Add(500 * time.Millisecond)
		if early {
			at = before.Add(-500 * time.Millisecond)
		}
		r.mu.Lock()
		ok := r.takeExpectedLocked("u", markDelete, at, false)
		r.mu.Unlock()
		if !ok {
			t.Errorf("an event half a second %s the call was not taken", map[bool]string{true: "before", false: "after"}[early])
		}
	}
}

// The prune counts in the time of the events read,
// so an expected event whose window ended two hours ago by the clock survives a
// start that comes before its event is read, and the event is taken.
func TestExpectedEventAfterLongStop(t *testing.T) {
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
	line, _ := json.Marshal(map[string]any{"event": "mail_user_session_finished", "start_time": dovecotTime(then), "end_time": dovecotTime(then),
		"fields": map[string]any{"user": "u", "reason_code": []string{"doveadm:cmd_sieve_delete"}}})
	if err := os.WriteFile(b.cfg.Events.File, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	r := b.build()
	r.pollEvents(map[string]bool{})
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.expected) != 0 || r.local["u"] != nil {
		t.Fatalf("%d expected events left, entry %+v; the start pruned the expected event before its event was read", len(r.expected), r.local["u"])
	}
}

// Each step of a rename chain takes a rename made
// after the step before, so a rename of y made before x reached y is not
// followed.
func TestRenameChainTakesLaterMarks(t *testing.T) {
	saved := sl("", "x", "hx", "y", "hy")
	a := sl("", "w", "hy", "v", "hx")
	b := sl("", "x", "hx", "y", "hy")
	marks := []sieveMark{{Side: "a", Kind: markRename, Name: "y", NewName: "w", Seq: 1}, {Side: "a", Kind: markRename, Name: "x", NewName: "y", Seq: 2},
		{Side: "a", Kind: markRename, Name: "y", NewName: "v", Seq: 3}}
	_, opsB, a2, b2 := planSieve(saved, a, b, marks, nil)
	want := []sieveOp{{Op: "rename", Name: "x", NewName: "v"}, {Op: "rename", Name: "y", NewName: "w"}}
	if !slices.Equal(opsB, want) || !b2.same(a2) {
		t.Fatalf("ops on b %+v, b after the plan %+v; want %+v and %+v", opsB, *b2, want, *a2)
	}
	// An observed rename, numbered 0, needs no order.
	marks = []sieveMark{{Side: "a", Kind: markRename, Name: "x", NewName: "t", Seq: 5}, {Side: "a", Kind: markRename, Name: "t", NewName: "v"}}
	if chain, _ := renameChain(marks, "x", a); !slices.Equal(chain, []string{"x", "t", "v"}) {
		t.Fatalf("chain %v", chain)
	}
}

// A swap of two saved names through one that
// is not saved replays on the other side in seq order through the same name, if
// the other side lacks it, and counts as nothing otherwise.
func TestSwapThroughTempName(t *testing.T) {
	saved := sl("x", "x", "hx", "y", "hy")
	a := sl("y", "x", "hy", "y", "hx")
	marks := []sieveMark{{Side: "a", Kind: markRename, Name: "x", NewName: "t", Seq: 1}, {Side: "a", Kind: markRename, Name: "y", NewName: "x", Seq: 2},
		{Side: "a", Kind: markRename, Name: "t", NewName: "y", Seq: 3}}
	opsA, opsB, a2, b2 := planSieve(saved, a, sl("x", "x", "hx", "y", "hy"), marks, nil)
	want := []sieveOp{{Op: "rename", Name: "x", NewName: "t"}, {Op: "rename", Name: "y", NewName: "x"}, {Op: "rename", Name: "t", NewName: "y"}}
	if len(opsA) != 0 || !slices.Equal(opsB, want) || !b2.same(a2) {
		t.Fatalf("ops on a %+v, on b %+v; b after the plan %+v, a %+v", opsA, opsB, *b2, *a2)
	}
	if _, opsB, _, _ := planSieve(saved, a, sl("x", "x", "hx", "y", "hy", "t", "ht"), marks, nil); len(opsB) != 0 {
		t.Fatalf("ops on b %+v with t there", opsB)
	}
	if _, opsB, _, _ := planSieve(saved, a, sl("x", "x", "hx2", "y", "hy"), marks, nil); len(opsB) != 0 {
		t.Fatalf("ops on b %+v with x changed there", opsB)
	}
}

// A SIGHUP while doveconf runs keeps the settings
// read before it from being stored.
func TestReloadDuringDoveconf(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	fakeDoveconf(t, r, map[string]string{"ssl_client_ca_file": b.cfg.TLS.CAFile})
	slow := filepath.Join(t.TempDir(), "doveconf")
	if err := os.WriteFile(slow, fmt.Appendf(nil, "#!/bin/sh\nsleep 0.3\nexec %s \"$@\"\n", r.cfg.Dovecot.Doveconf), 0o700); err != nil { // #nosec G306 -- the code under test runs this script
		t.Fatal(err)
	}
	r.cfg.Dovecot.Doveconf = slow
	done := make(chan error)
	go func() {
		_, err := r.dsyncSettings(context.Background())
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	r.Reload()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	r.probeMu.Lock()
	defer r.probeMu.Unlock()
	if r.dsyncConf != nil {
		t.Fatal("the settings read across a reload were stored")
	}
}

// Every Sieve list commit counts as one, a list older than the saved one
// included, and so does the open.
func TestCommitCountsEverySieveSave(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	if n := b.counter("dovproxy_replicate_commits_total", map[string]string{"reason": "open"}); n != 1 {
		t.Fatalf("%v open commits, want 1", n)
	}
	if _, err := r.saveSieve(map[string]*SieveList{"u": {Gen: 2}}, false); err != nil {
		t.Fatal(err)
	}
	n, err := r.saveSieve(map[string]*SieveList{"u": {Gen: 1}}, false)
	if err != nil || n != 0 {
		t.Fatalf("the older list: %d saved, %v", n, err)
	}
	if c := b.counter("dovproxy_replicate_commits_total", map[string]string{"reason": "sieve"}); c != 2 {
		t.Fatalf("%v sieve commits, want 2", c)
	}
}

// A handshake error after the verify callback refused the certificate
// carries the callback's error after a "+", as openssl_iostream_handle_error
// writes it.
func TestProbeErrorAddsCertificateError(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	other := t.TempDir()
	listenerCA(t, other, "rogue")
	dest := tlsListener(t, filepath.Join(other, "rogue.crt"), filepath.Join(other, "rogue.key"), func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS12
		c.MaxVersion, c.ClientAuth = tls.VersionTLS12, tls.RequireAnyClientCert // #nosec G402 -- the test needs a TLS 1.2 peer
	})
	r := b.build()
	fakeDoveconf(t, r, map[string]string{"ssl_client_ca_file": b.cfg.TLS.CAFile})
	r.dest = dest
	err := r.probeListener(context.Background())
	if err == nil || !strings.Contains(err.Error(), "SSL_connect() failed") || !strings.Contains(err.Error(), "+Received invalid SSL certificate") {
		t.Fatalf("got %v", err)
	}
}
