package replicate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func peerMarkOf(s *side, db string) peerMark {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	return s.r.peerMarks[db]
}

func peerGenOf(s *side, db string) uint64 {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	return s.r.peerGens[db].Gen
}

func markBaseOf(s *side) uint64 {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	return s.r.markBase
}

// acceptedOf names the last hello s took.
func acceptedOf(s *side) string {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	return makeLinkID(s.r.acceptedInc, s.r.acceptedSeq)
}

// snapshotState is side s's state database, with s stopped, as a snapshot of its
// volume keeps it.
func snapshotState(t *testing.T, s *side) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(s.cfg.StateDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// rollBack writes snap back over s's state database in place, as a rollback of
// its volume does, and commits until db_gen is above gen, as a process after the
// rollback does that commits as often as the rollback took away.
func rollBack(t *testing.T, s *side, snap []byte, gen uint64) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.cfg.StateDir, "state.db"), snap, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := openStore(s.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.close() }()
	if st.newID {
		t.Fatal("the database written back in place got a new ID at open")
	}
	for st.gen.Load() <= gen {
		if err := st.commit(&batch{}); err != nil {
			t.Fatal(err)
		}
	}
}

// forgetGenSender takes the process off s's record of db_gen from db, as on a
// record saved before records named it, so only the mark numbers can find a
// rollback of db.
func forgetGenSender(s *side, db string) {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	g := s.r.peerGens[db]
	g.Inc = ""
	s.r.peerGens[db] = g
}

// markSentBy has from record a Sieve mark for user and waits until to holds a
// record of it.
func markSentBy(t *testing.T, from, to *side, user string) {
	t.Helper()
	db := dbIDOf(from)
	from.sieveCmd(user, "PUTSCRIPT", "x")
	waitUntil(t, 5*time.Second, to.name+"'s record of "+from.name+"'s mark", func() bool {
		return peerMarkOf(to, db).Seq > markBaseOf(from)
	})
}

// A process Q of b sends a mark, b's volume goes back to before Q, and a process
// P of b starts, numbering its marks from where Q did. a's hello names b's
// database with the mark Q sent, and P takes a new ID, though P's db_gen is above
// what a saw and a's record of it names no process.
func TestRepeatedMarkNumbersFoundByHello(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: 50 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	b.stop()
	snap := snapshotState(t, b)
	b.start()
	waitLinked(t, a, b)
	oldID := dbIDOf(b)
	markSentBy(t, b, a, "u")
	idle(t, a, b)
	b.stop()
	rollBack(t, b, snap, peerGenOf(a, oldID))
	forgetGenSender(a, oldID)
	b.start()
	waitUntil(t, 10*time.Second, "b linked again with a new ID", func() bool { return b.linked() && dbIDOf(b) != oldID })
	if !b.logHas("numbers its Sieve marks above") {
		t.Fatalf("b's log:\n%s", b.log.String())
	}
}

// When a's hello names another database of b than the one b answers with, a's
// record of the answer's mark numbers finds the repeated numbers, with its record
// of db_gen low and naming no process: a says hello again naming that database,
// and b takes a new ID.
func TestRepeatedMarkNumbersFoundByAnswer(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: 50 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	b.stop()
	snap := snapshotState(t, b)
	b.start()
	waitLinked(t, a, b)
	oldID := dbIDOf(b)
	markSentBy(t, b, a, "u")
	idle(t, a, b)
	a.stop()
	b.stop()
	rollBack(t, b, snap, 0)
	sa, err := openStore(a.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	err = sa.commit(&batch{peerDB: "an-older-database", peerGens: map[string]peerGen{oldID: {Gen: 1}}})
	mustCloseStore(t, sa)
	if err != nil {
		t.Fatal(err)
	}
	a.start()
	b.start()
	waitUntil(t, 10*time.Second, "b linked again with a new ID", func() bool { return b.linked() && dbIDOf(b) != oldID })
	if !a.logHas("saying hello again with that database") || !b.logHas("numbers its Sieve marks above") {
		t.Fatalf("a's log:\n%s\nb's log:\n%s", a.log.String(), b.log.String())
	}
}

// The same case on the side that says hello: b answers its hello with 412, and
// a takes a new ID; b's record of a's db_gen names no process.
func TestRepeatedMarkNumbersOnInitiator(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: 50 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	a.stop()
	snap := snapshotState(t, a)
	a.start()
	waitLinked(t, a, b)
	oldID := dbIDOf(a)
	markSentBy(t, a, b, "u")
	idle(t, a, b)
	a.stop()
	rollBack(t, a, snap, peerGenOf(b, oldID))
	forgetGenSender(b, oldID)
	a.start()
	waitUntil(t, 10*time.Second, "a linked again with a new ID", func() bool { return a.linked() && dbIDOf(a) != oldID })
	if !b.logHas("numbers its Sieve marks above") || !a.logHas("takes a new ID") {
		t.Fatalf("a's log:\n%s\nb's log:\n%s", a.log.String(), b.log.String())
	}
}

// Records from the process that says hello or answers are not compared, so once
// each side's marks crossed, a link loss, a 409 to a batch and a failed probe
// bring the link back with both IDs kept; so do plain restarts, whose marks
// start above every number before them.
func TestMarkRecordsPassSameProcess(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 50 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	idA, idB := dbIDOf(a), dbIDOf(b)
	markSentBy(t, a, b, "u")
	markSentBy(t, b, a, "v")
	idle(t, a, b)
	hello := func(what string, cause func()) {
		t.Helper()
		last := acceptedOf(b)
		cause()
		waitUntil(t, 10*time.Second, "a hello after "+what, func() bool { return acceptedOf(b) != last && a.linked() && b.linked() })
		if dbIDOf(a) != idA || dbIDOf(b) != idB || a.logHas("takes a new ID") || b.logHas("takes a new ID") || b.logHas("hello refused") ||
			a.logHas("saying hello again") {
			t.Fatalf("after %s: a's log:\n%s\nb's log:\n%s", what, a.log.String(), b.log.String())
		}
	}
	hello("a link loss", func() {
		a.r.mu.Lock()
		a.r.linkDownLocked("test", errors.New("link lost"))
		a.r.mu.Unlock()
	})
	hello("a 409 to a batch", func() {
		b.r.mu.Lock()
		b.r.linkID = "stale"
		b.r.mu.Unlock()
		a.change(w, "z", "m1")
	})
	idle(t, a, b)
	hello("a failed probe", func() {
		b.r.mu.Lock()
		b.r.linkID = "stale"
		b.r.mu.Unlock()
	})
	if !a.logHas("why=probe") {
		t.Fatalf("no link loss by the probe in a's log:\n%s", a.log.String())
	}
	if pa, pb := peerMarkOf(a, idB), peerMarkOf(b, idA); pa.Seq <= markBaseOf(b) || pb.Seq <= markBaseOf(a) {
		t.Fatalf("records %+v and %+v; each side's mark should be above the other's base", pa, pb)
	}
	hello("b's restart", func() {
		b.stop()
		b.start()
	})
	hello("a's restart", func() {
		a.stop()
		a.start()
	})
}

// A side records the other side's mark numbers from every way a mark crosses,
// not only from batch messages: from the hello's items, when a's process records
// a mark with the link down; from the hello answer's decisions, when b's does;
// and from a batch result, when b's mark is on an entry whose sync runs, so it
// goes to a only in the answer to a's queue message for the user.
func TestMarkRecordsFromEveryPath(t *testing.T) {
	t.Run("hello items", func(t *testing.T) {
		a, b, _ := newPair(t, pairOpts{ttl: 50 * time.Millisecond, peerAck: true})
		a.start()
		b.start()
		waitLinked(t, a, b)
		b.stop()
		a.sieveCmd("u", "PUTSCRIPT", "x")
		waitUntil(t, 5*time.Second, "a's mark", func() bool { return len(marksOf(a, "u")) == 1 })
		seq := marksOf(a, "u")[0].Seq
		b.start()
		waitLinked(t, a, b)
		if pm := peerMarkOf(b, dbIDOf(a)); pm.Seq != seq || pm.Inc != a.r.inc {
			t.Fatalf("b's record of a's marks %+v, want %d from %s", pm, seq, a.r.inc)
		}
	})
	t.Run("hello answer", func(t *testing.T) {
		a, b, _ := newPair(t, pairOpts{ttl: 50 * time.Millisecond, peerAck: true})
		a.start()
		b.start()
		waitLinked(t, a, b)
		a.stop()
		b.sieveCmd("u", "PUTSCRIPT", "x")
		waitUntil(t, 5*time.Second, "b's mark", func() bool { return len(marksOf(b, "u")) == 1 })
		seq := marksOf(b, "u")[0].Seq
		a.start()
		waitLinked(t, a, b)
		if pm := peerMarkOf(a, dbIDOf(b)); pm.Seq != seq || pm.Inc != b.r.inc {
			t.Fatalf("a's record of b's marks %+v, want %d from %s", pm, seq, b.r.inc)
		}
	})
	t.Run("batch result", func(t *testing.T) {
		a, b, w := newPair(t, pairOpts{ttl: 50 * time.Millisecond, peerAck: true})
		a.start()
		b.start()
		waitLinked(t, a, b)
		block := make(chan struct{})
		defer close(block)
		w.mu.Lock()
		w.block["u"] = block
		w.mu.Unlock()
		b.change(w, "u", "m1")
		waitUntil(t, 5*time.Second, "b's sync of u running", func() bool { return b.counter("dovproxy_replicate_syncs_running", nil) == 1 })
		b.sieveCmd("u", "PUTSCRIPT", "x")
		waitUntil(t, 5*time.Second, "b's mark", func() bool { return len(marksOf(b, "u")) == 1 })
		if pm := peerMarkOf(a, dbIDOf(b)); pm.Seq != 0 {
			t.Fatalf("a recorded %+v before its queue message", pm)
		}
		seq := marksOf(b, "u")[0].Seq
		a.change(w, "u", "m2")
		waitUntil(t, 5*time.Second, "a's record of b's mark", func() bool {
			pm := peerMarkOf(a, dbIDOf(b))
			return pm.Seq == seq && pm.Inc == b.r.inc
		})
	})
}
