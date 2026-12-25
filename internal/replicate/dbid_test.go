package replicate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A new state.db gets a random ID, and so does one that is a copy of
// it, as a restore from a backup puts a new file in place; that drops its marks.
// A reopened file keeps its ID and its marks.
func TestStateDatabaseIdentity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.db")
	s, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !s.newID || s.id == "" {
		t.Fatalf("a new database: new %v id %q", s.newID, s.id)
	}
	id := s.id
	t0 := time.Unix(1000, 0).UTC()
	m := []sieveMark{{Side: "a", Kind: markDelete, Name: "x", DB: id, Seq: 1}}
	if err = s.commit(&batch{local: map[string]*storedEntry{"u": {Queued: t0, SieveBy: m}}, peer: map[string]*storedEntry{"p": {Queued: t0, SieveBy: m}}}); err != nil {
		t.Fatal(err)
	}
	mustCloseStore(t, s)
	marks := func(s *store) int {
		t.Helper()
		l, lerr := s.load()
		if lerr != nil {
			t.Fatal(lerr)
		}
		return len(l.local["u"].SieveBy) + len(l.peer["p"].SieveBy)
	}
	if s, err = openStore(dir); err != nil {
		t.Fatal(err)
	}
	if s.newID || s.id != id || marks(s) != 2 {
		t.Fatalf("reopened: new %v id %q (was %q), %d marks", s.newID, s.id, id, marks(s))
	}
	mustCloseStore(t, s)
	copyFile(t, path, path+".copy")
	mustRename(t, path+".copy", path)
	if s, err = openStore(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	if !s.newID || s.id == id || s.dropped != 2 || marks(s) != 0 {
		t.Fatalf("a copy: new %v id %q (was %q), dropped %d, %d marks left", s.newID, s.id, id, s.dropped, marks(s))
	}
	if !(dbFile{Ino: 5}).same(dbFile{Ino: 5, Birth: 7}) || (dbFile{Ino: 5, Birth: 6}).same(dbFile{Ino: 5, Birth: 7}) || (dbFile{Ino: 5}).same(dbFile{Ino: 6}) {
		t.Fatal("the file pair does not compare on the inode alone when a birth time is 0")
	}
}

// A hello drops the other side's marks from another database than the
// one the hello names, and this side's own marks from another database than its
// current one, from the hello's queues and from this side's own state.
func TestHelloDropsMarksOfOldDatabases(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	mk := func(side, db, name string) sieveMark {
		return sieveMark{Side: side, Kind: markDelete, Name: name, DB: db, Seq: 1}
	}
	oldA, newA, oldB, ownB := mk("a", "A1", "x"), mk("a", "A2", "y"), mk("b", "B0", "z"), mk("b", r.dbID, "w")
	now := time.Now()
	r.mu.Lock()
	r.local["l"] = &entry{user: "l", queued: now, first: now, last: now, sieveBy: []sieveMark{oldA, ownB}}
	r.copyOfPeer["c"] = &peerEntry{queued: now, sieveBy: []sieveMark{oldA, newA}}
	r.mu.Unlock()
	if c := postJSON(r.handleHello, "/v1/hello", helloReq{From: "a", To: "b", Inc: "P", Seq: 1, DB: "A2",
		Queue: []qItem{{User: "q", Queued: now, SieveBy: []sieveMark{oldA, newA, oldB, ownB}}},
		Copy:  []qItem{{User: "l", Queued: now, SieveBy: []sieveMark{oldB}}}}); c != 200 {
		t.Fatalf("hello: HTTP %d", c)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, c := range map[string]struct {
		got, want []sieveMark
	}{
		"own entry l":         {r.local["l"].sieveBy, []sieveMark{ownB}},
		"copy entry q":        {r.copyOfPeer["q"].sieveBy, unionMarks([]sieveMark{newA}, []sieveMark{ownB})},
		"entry c, the copy's": {r.local["c"].sieveBy, []sieveMark{newA}},
	} {
		if !marksEqual(c.got, c.want) {
			t.Errorf("%s: %+v, want %+v", name, c.got, c.want)
		}
	}
}

// Marks loaded at start never plan before the first hello, and a side
// that comes back with a new state database loses the marks its old one recorded.
// Here b's old database recorded a delete of y that a holds; b comes back without
// y and with an empty state directory, and dsync brings y back.
func TestOldDatabaseMarksNeverPlan(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	a.stop()
	b.stop()
	b.dv.setListener(false)
	sb, err := openStore(b.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	oldB := sb.id
	mustCloseStore(t, sb)
	sa, err := openStore(a.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := sa.commit(&batch{local: map[string]*storedEntry{"u": {Queued: time.Now(), SieveBy: []sieveMark{{Side: "b", Kind: markDelete, Name: "y", DB: oldB, Seq: 9}}}}}); err != nil {
		t.Fatal(err)
	}
	mustCloseStore(t, sa)
	mustRemoveAll(t, b.cfg.StateDir)
	w.mu.Lock()
	delete(w.scripts[key("b", "u")], "y")
	w.mu.Unlock()
	starts := logCount(a, `msg="sync start" side=a user=u`)
	a.start()
	time.Sleep(5 * probeEvery)
	if logCount(a, `msg="sync start" side=a user=u`) != starts {
		t.Fatal("a ran the loaded entry before the first hello")
	}
	b.dv.setListener(true)
	b.start()
	waitUntil(t, 10*time.Second, "settled", func() bool {
		la, pa, _ := a.state()
		lb, pb, _ := b.state()
		return a.linked() && b.linked() && len(la)+len(pa)+len(lb)+len(pb) == 0
	})
	for _, s := range []string{"a", "b"} {
		if n, _ := w.scriptNames(s, "u"); !slices.Equal(n, []string{"x", "y"}) {
			t.Fatalf("%s: %v; the old database's delete of y counted", s, n)
		}
	}
}

// A change recorded again while a sync runs, with the kind
// and name of one the sync planned with, replaces that mark by the state
// database's counter, so the sync's end leaves it for the next sync.
func TestSameChangeAgainSurvivesFinish(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "z", "stop;")
	idle(t, a, b)
	first, second := make(chan struct{}), make(chan struct{})
	var unblock sync.Once
	release := func() { unblock.Do(func() { close(first) }) }
	defer close(second)
	defer release()
	w.mu.Lock()
	w.block["u"] = first
	delete(w.scripts[key("a", "u")], "z")
	w.mu.Unlock()
	a.sieveCmd("u", "DELETESCRIPT", "z")
	waitUntil(t, 5*time.Second, "z deleted on b and dsync running", func() bool {
		n, _ := w.scriptNames("b", "u")
		w.mu.Lock()
		defer w.mu.Unlock()
		return !slices.Contains(n, "z") && w.running["u"] == 1
	})
	seqOf := func() uint64 {
		for _, m := range marksOf(a, "u") {
			if m.Side == "a" && m.Kind == markDelete && m.Name == "z" {
				return m.Seq
			}
		}
		return 0
	}
	used := seqOf()
	// The user uploads z again and deletes it again during the sync.
	a.sieveCmd("u", "PUTSCRIPT", "z")
	a.sieveCmd("u", "DELETESCRIPT", "z")
	waitUntil(t, 5*time.Second, "the second delete on the entry", func() bool { return seqOf() > used })
	done := func() float64 { return a.counter("dovproxy_replicate_syncs_total", nil) }
	n := done()
	w.mu.Lock()
	w.block["u"] = second
	w.mu.Unlock()
	release()
	waitUntil(t, 10*time.Second, "the sync done and the rerun running", func() bool {
		return done() > n && a.counter("dovproxy_replicate_syncs_running", nil) == 1
	})
	if seqOf() <= used {
		t.Fatalf("marks after the sync: %+v; the second delete of z is gone", marksOf(a, "u"))
	}
}

// A clear names the marks the sync used and survives a link
// loss. At the next hello the side whose outbox holds it drops those marks from
// what the hello brings in, and the other side takes them off its copy and its
// own entry when the clear arrives, and only them. u1's entry went at the sync's
// end, so b takes u1 with its copy's marks; u2's stayed for a rerun, and b's copy
// of it also holds a mark of b's that the hello hands to a.
func TestClearSurvivesLinkLoss(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	ra, rb := a.build(), b.build()
	srv, err := rb.listen(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	ctx := context.Background()
	ra.hello(ctx)
	if !ra.linkUp {
		t.Fatal("no link")
	}
	m1 := sieveMark{Side: "a", Kind: markDelete, Name: "z", DB: ra.dbID, Seq: 7}
	m2 := sieveMark{Side: "a", Kind: markDelete, Name: "z", DB: ra.dbID, Seq: 8}
	now := time.Now()
	rb.mu.Lock()
	rb.copyOfPeer["u1"] = &peerEntry{queued: now, sieveBy: []sieveMark{m1}}
	n := sieveMark{Side: "b", Kind: markDelete, Name: "q", DB: rb.dbID, Seq: 3}
	rb.copyOfPeer["u2"] = &peerEntry{queued: now, sieveBy: unionMarks([]sieveMark{m2}, []sieveMark{n})}
	rb.mu.Unlock()
	ra.mu.Lock()
	ra.local["u1"] = &entry{user: "u1", queued: now, first: now, last: now, acked: true, running: true, sieveBy: []sieveMark{m1}}
	ra.local["u2"] = &entry{user: "u2", queued: now, first: now, last: now, acked: true, running: true, rerun: true, rFirst: now, rLast: now, sieveBy: []sieveMark{m2}}
	ra.finishLocked("u1", now, syncResult{kind: resOK, listsAgree: true, used: []sieveMark{m1}})
	ra.finishLocked("u2", now, syncResult{kind: resOK, listsAgree: true, used: []sieveMark{m2}})
	ra.linkDownLocked("test", errors.New("cut"))
	ra.mu.Unlock()
	ra.hello(ctx)
	if !ra.linkUp {
		t.Fatal("no second hello")
	}
	ra.sendBatch(ctx)
	ra.mu.Lock()
	defer ra.mu.Unlock()
	rb.mu.Lock()
	defer rb.mu.Unlock()
	for name, c := range map[string]struct {
		got, want []sieveMark
	}{
		"u1 on b, which took it": {entryMarks(rb.local["u1"]), nil},
		"u1 in a's copy":         {peerMarks(ra.copyOfPeer["u1"]), nil},
		"u2 on a":                {entryMarks(ra.local["u2"]), []sieveMark{n}},
		"u2 in b's copy":         {peerMarks(rb.copyOfPeer["u2"]), []sieveMark{n}},
	} {
		if !marksEqual(c.got, c.want) {
			t.Errorf("%s: %+v, want %+v", name, c.got, c.want)
		}
	}
	if rb.local["u1"] == nil || ra.local["u2"] == nil || rb.copyOfPeer["u2"] == nil {
		t.Fatalf("queues after the hello: b has u1 %v, a has u2 %v, b's copy has u2 %v", rb.local["u1"] != nil, ra.local["u2"] != nil, rb.copyOfPeer["u2"] != nil)
	}
}

func entryMarks(e *entry) []sieveMark {
	if e == nil {
		return nil
	}
	return e.sieveBy
}

func peerMarks(p *peerEntry) []sieveMark {
	if p == nil {
		return nil
	}
	return p.sieveBy
}

// A clear in a batch that a hello overtook goes out again, keeps the
// other side's copy of a user this side has an entry for, and drops the marks it
// names from what the hello brought back.
func TestClearCrossingHelloGoesAgain(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	ra, rb := a.build(), b.build()
	srv, err := rb.listen(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	ctx := context.Background()
	ra.hello(ctx)
	m := sieveMark{Side: "a", Kind: markDelete, Name: "z", DB: ra.dbID, Seq: 7}
	now := time.Now()
	ra.mu.Lock()
	ra.local["u"] = &entry{user: "u", queued: now, first: now, last: now, acked: true, running: true, sieveBy: []sieveMark{m}}
	ra.finishLocked("u", now, syncResult{kind: resOK, listsAgree: true, used: []sieveMark{m}})
	ra.mu.Unlock()
	rb.mu.Lock()
	sent := make(chan struct{})
	go func() { ra.sendBatch(ctx); close(sent) }()
	waitUntil(t, 5*time.Second, "the batch out", func() bool {
		ra.mu.Lock()
		defer ra.mu.Unlock()
		return len(ra.outbox) == 0
	})
	// While b holds the batch, a new hello gives u to a with a new entry and
	// brings the used mark back from b's copy.
	ra.mu.Lock()
	ra.linkID = "Q/9"
	ra.applyFinalLocked([]assign{{User: "u", Owner: "a", Queued: now, SieveBy: []sieveMark{m}}}, time.Time{})
	ra.mu.Unlock()
	rb.mu.Unlock()
	<-sent
	ra.mu.Lock()
	defer ra.mu.Unlock()
	if got := entryMarks(ra.local["u"]); len(got) != 0 {
		t.Errorf("a's entry: %+v; the mark the overtaken clear names came back", got)
	}
	i := slices.IndexFunc(ra.outbox, func(it intent) bool { return it.kind == "clear" && it.user == "u" })
	if i < 0 || !ra.outbox[i].rerun {
		t.Fatalf("outbox %+v; want the clear again, keeping b's copy", ra.outbox)
	}
}

// A hello during a sync does not fail the sync's later calls
// to the other side; each takes the link as it is then.
func TestHelloDuringSyncKeepsGoing(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	var armed atomic.Bool
	armed.Store(true)
	w.setOnSieve(func(cmd, side, user string, _ map[string]any) {
		if cmd != "sieveList" || side != "b" || user != "u" || !armed.CompareAndSwap(true, false) {
			return
		}
		a.r.mu.Lock()
		old := a.r.linkID
		a.r.linkDownLocked("test", errors.New("cut"))
		a.r.mu.Unlock()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			a.r.mu.Lock()
			up := a.r.linkUp && a.r.linkID != old
			a.r.mu.Unlock()
			if up {
				return
			}
		}
	})
	a.change(w, "u", "m")
	waitUntil(t, 10*time.Second, "m on b", func() bool { return w.has("b", "u", "m") })
	idle(t, a, b)
	if armed.Load() {
		t.Fatal("no hello during the sync")
	}
	for _, res := range []string{"unreachable", "failed"} {
		if n := a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": res}); n != 0 {
			t.Fatalf("%v syncs counted %s", n, res)
		}
	}
}

// managesieveNoCmd writes a ManageSieve event as an exporter without cmd_name in
// its fields writes it.
func (s *side) managesieveNoCmd(user string) {
	s.t.Helper()
	f, err := os.OpenFile(s.cfg.Events.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err = fmt.Fprintf(f, `{"event":"managesieve_command_finished","fields":{"user":%q}}`+"\n", user); err != nil {
		s.t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		s.t.Fatal(err)
	}
}

// A ManageSieve event without cmd_name allows no delete,
// rename or activation change; it still queues the user, and the reader warns
// once that the field is missing.
func TestManageSieveEventWithoutCmdName(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, b, w, "u", "x", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	w.lose("a", "u")
	w.putScript("a", "u", "z", "discard;", false)
	a.managesieveNoCmd("u")
	a.managesieveNoCmd("u")
	waitUntil(t, 5*time.Second, "z on b", func() bool { n, _ := w.scriptNames("b", "u"); return slices.Contains(n, "z") })
	idle(t, a, b)
	for _, s := range []string{"a", "b"} {
		if n, act := w.scriptNames(s, "u"); !slices.Equal(n, []string{"x", "y", "z"}) || act != "x" {
			t.Fatalf("%s: %v active %q; want x, y and z with x active", s, n, act)
		}
	}
	if n := logCount(a, "has no cmd_name field"); n != 1 {
		t.Fatalf("%d warnings about cmd_name, want 1", n)
	}
}

// logTimes are the times of a's log lines that hold every part, in order.
func logTimes(s *side, parts ...string) []time.Time {
	var out []time.Time
	for _, l := range strings.Split(s.log.String(), "\n") {
		ok := strings.HasPrefix(l, "time=")
		for _, p := range parts {
			ok = ok && strings.Contains(l, p)
		}
		if !ok {
			continue
		}
		f, _, _ := strings.Cut(strings.TrimPrefix(l, "time="), " ")
		if at, err := time.Parse(time.RFC3339Nano, f); err == nil {
			out = append(out, at)
		}
	}
	return out
}

// A sync that saw mail during it and ends as raced runs again
// only after the debounce from its end, so the event of the change that raced it
// is read first.
func TestRacedSyncWithRerunWaits(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	block := make(chan struct{})
	w.mu.Lock()
	w.block["u"] = block
	w.mu.Unlock()
	a.change(w, "u", "m1")
	waitUntil(t, 5*time.Second, "dsync running", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.running["u"] == 1
	})
	a.change(w, "u", "m2")
	time.Sleep(3 * quietFor)
	var armed atomic.Bool
	armed.Store(true)
	w.setOnSieve(func(cmd, side, user string, _ map[string]any) {
		// After dsync, between b's list and its get of y, the user renames y on b.
		if cmd == "sieveList" && side == "b" && user == "u" && armed.CompareAndSwap(true, false) {
			w.mu.Lock()
			w.scripts[key("b", "u")]["y2"] = w.scripts[key("b", "u")]["y"]
			delete(w.scripts[key("b", "u")], "y")
			w.mu.Unlock()
			b.sieveCmd("u", "RENAMESCRIPT", "y", "y2")
		}
	})
	w.mu.Lock()
	delete(w.block, "u")
	w.mu.Unlock()
	close(block)
	waitUntil(t, 10*time.Second, "the raced sync and its rerun", func() bool {
		return len(logTimes(a, `msg="sync done"`, "user=u", "result=changed")) > 0 &&
			len(logTimes(a, `msg="sync start"`, "user=u")) >= 3
	})
	idle(t, a, b)
	done := logTimes(a, `msg="sync done"`, "user=u", "result=changed")[0]
	starts := logTimes(a, `msg="sync start"`, "user=u")
	i := slices.IndexFunc(starts, func(at time.Time) bool { return !at.Before(done) })
	if i < 0 {
		t.Fatal("no rerun after the raced sync")
	}
	if gap := starts[i].Sub(done); gap < quietFor/2 {
		t.Fatalf("the rerun started %s after the raced sync, before the debounce", gap)
	}
	for _, s := range []string{"a", "b"} {
		if n, _ := w.scriptNames(s, "u"); !slices.Equal(n, []string{"x", "y2"}) {
			t.Fatalf("%s: %v", s, n)
		}
	}
}

// The probe logs its first failure at warn, also when the
// worker never ran, and each new error text after it, not every repeat.
func TestProbeFailureLogged(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	b.dv.setListener(false)
	a.start()
	b.start()
	const line = `level=WARN msg="probe failed"`
	waitUntil(t, 5*time.Second, "the failed probe logged", func() bool { return logCount(a, line) == 1 })
	time.Sleep(5 * probeEvery)
	if n := logCount(a, line); n != 1 {
		t.Fatalf("%d warnings for one failure", n)
	}
	if !a.logHas("peer_doveadm_listener=") {
		t.Fatal("the warning does not name the listener")
	}
	b.dv.setListener(true)
	waitLinked(t, a, b)
	b.dv.setListener(false)
	waitUntil(t, 5*time.Second, "the next failure logged", func() bool { return logCount(a, line) == 2 })
	b.dv.setListener(true)
}

// The doveadm event of a Sieve command the replicator runs
// itself leaves no mark. Here a's sync replays a delete of x on b, and b loses y
// with no event before the rerun that b's event asks for; y comes back to b
// rather than being deleted on a.
func TestOwnSieveCommandsLeaveNoMark(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	w.mu.Lock()
	w.sieveEvents = true
	w.mu.Unlock()
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;", "z", "discard;")
	idle(t, a, b)
	var lists atomic.Int32
	w.setOnSieve(func(cmd, side, user string, _ map[string]any) {
		// b's third list is the first sync's read after dsync.
		if cmd == "sieveList" && side == "b" && user == "u" && lists.Add(1) == 3 {
			w.mu.Lock()
			delete(w.scripts[key("b", "u")], "y")
			w.mu.Unlock()
		}
	})
	w.mu.Lock()
	delete(w.scripts[key("a", "u")], "x")
	w.mu.Unlock()
	a.sieveCmd("u", "DELETESCRIPT", "x")
	waitUntil(t, 10*time.Second, "y gone on b and synced again", func() bool { return lists.Load() >= 4 })
	idle(t, a, b)
	for _, s := range []string{"a", "b"} {
		if n, _ := w.scriptNames(s, "u"); !slices.Equal(n, []string{"y", "z"}) {
			t.Fatalf("%s: %v; the replay's own event counted as a delete on b", s, n)
		}
	}
}

// An admin's doveadm Sieve command whose event starts
// after the window of this side's own command, margin included, marks the side
// as usual.
func TestAdminSieveCommandAfterWindowMarks(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	// a's sync replays a delete on b, whose doveadm event never comes.
	w.mu.Lock()
	delete(w.scripts[key("a", "u")], "x")
	w.mu.Unlock()
	a.sieveCmd("u", "DELETESCRIPT", "x")
	waitUntil(t, 5*time.Second, "x gone on b", func() bool { n, _ := w.scriptNames("b", "u"); return !slices.Contains(n, "x") })
	idle(t, a, b)
	block := make(chan struct{})
	defer close(block)
	w.mu.Lock()
	w.block["u"] = block
	w.mu.Unlock()
	time.Sleep(expectMargin + 200*time.Millisecond)
	b.doveadmSieve("u", "delete")
	waitUntil(t, 5*time.Second, "b's doveadm delete mark", func() bool {
		return hasMark(marksOf(a, "u"), "b", markDelete, "") || hasMark(marksOf(b, "u"), "b", markDelete, "")
	})
}

// A replayed delete that finds the script gone on the other side counts
// as changed, not as a failure.
func TestReplayOfGoneScriptCountsAsChanged(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	var armed atomic.Bool
	armed.Store(true)
	w.setOnSieve(func(cmd, side, user string, p map[string]any) {
		// After b's list was read for the plan, the user renames x on b.
		if cmd == "sieveGet" && side == "b" && user == "u" && p["scriptname"] == "y" && armed.CompareAndSwap(true, false) {
			w.mu.Lock()
			w.scripts[key("b", "u")]["x2"] = w.scripts[key("b", "u")]["x"]
			delete(w.scripts[key("b", "u")], "x")
			w.mu.Unlock()
			b.sieveCmd("u", "RENAMESCRIPT", "x", "x2")
		}
	})
	w.mu.Lock()
	delete(w.scripts[key("a", "u")], "x")
	w.mu.Unlock()
	a.sieveCmd("u", "DELETESCRIPT", "x")
	waitUntil(t, 10*time.Second, "a sync counted changed", func() bool {
		return a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "changed"}) > 0
	})
	idle(t, a, b)
	if armed.Load() {
		t.Fatal("the rename never ran")
	}
	if n := a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "failed"}); n != 0 {
		t.Fatalf("%v syncs failed", n)
	}
}
