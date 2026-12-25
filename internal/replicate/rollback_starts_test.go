package replicate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// putBack writes snap over s's state database in place, as a rollback of its
// volume does, and opens nothing, so db_gen stays where the snapshot had it.
func putBack(t *testing.T, s *side, snap []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.cfg.StateDir, "state.db"), snap, 0o600); err != nil {
		t.Fatal(err)
	}
}

// liveSnapshot is s's state database as a snapshot of its volume keeps it while
// the replicator runs, bbolt's copy of the last commit, and its db_gen.
func liveSnapshot(t *testing.T, s *side) ([]byte, uint64) {
	t.Helper()
	var buf bytes.Buffer
	var gen uint64
	err := s.r.st.db.View(func(tx *bolt.Tx) error {
		if err := json.Unmarshal(tx.Bucket(bucketMeta).Get(metaDBGen), &gen); err != nil {
			return err
		}
		_, err := tx.WriteTo(&buf)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), gen
}

// plantRecords stops s and rewrites its records of the other side's database db
// in its state database: a record with no process checks nothing by process.
func plantRecords(t *testing.T, s *side, db string, g peerGen, m peerMark) {
	t.Helper()
	s.stop()
	st, err := openStore(s.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	err = st.commit(&batch{peerGens: map[string]peerGen{db: g}, peerMarks: map[string]peerMark{db: m}})
	mustCloseStore(t, st)
	if err != nil {
		t.Fatal(err)
	}
}

func startsOf(s *side) []procStart {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	return slices.Clone(s.r.starts)
}

// A record from a listed start trips only against the starts after it; one from
// a process the list does not hold trips against every start; one with no
// process trips against none.
func TestRolledBackComparesLaterStarts(t *testing.T) {
	starts := []procStart{{Inc: "O", MarkBase: 100, OpenGen: 10}, {Inc: "Q", MarkBase: 200, OpenGen: 20}, {Inc: "P", MarkBase: 300, OpenGen: 30}}
	for _, c := range []struct {
		name string
		g    peerGen
		m    peerMark
		trip bool
	}{
		{"nothing", peerGen{}, peerMark{}, false},
		{"db_gen of the first start, below the next", peerGen{Gen: 20, Inc: "O"}, peerMark{}, false},
		{"db_gen of the first start, above the next", peerGen{Gen: 21, Inc: "O"}, peerMark{}, true},
		{"db_gen of a middle start, above an earlier start", peerGen{Gen: 25, Inc: "Q"}, peerMark{}, false},
		{"db_gen of a middle start, above the next", peerGen{Gen: 31, Inc: "Q"}, peerMark{}, true},
		{"db_gen of the last start", peerGen{Gen: 1 << 40, Inc: "P"}, peerMark{}, false},
		{"db_gen of an unlisted process, at the first start", peerGen{Gen: 10, Inc: "X"}, peerMark{}, false},
		{"db_gen of an unlisted process, above the first start", peerGen{Gen: 11, Inc: "X"}, peerMark{}, true},
		{"db_gen with no process", peerGen{Gen: 1 << 40}, peerMark{}, false},
		{"mark of the first start, below the next", peerGen{}, peerMark{Seq: 199, Inc: "O"}, false},
		{"mark of the first start, at the next", peerGen{}, peerMark{Seq: 200, Inc: "O"}, true},
		{"mark of a middle start, above an earlier base", peerGen{}, peerMark{Seq: 250, Inc: "Q"}, false},
		{"mark of the last start", peerGen{}, peerMark{Seq: 1 << 40, Inc: "P"}, false},
		{"mark of an unlisted process, below the first base", peerGen{}, peerMark{Seq: 99, Inc: "X"}, false},
		{"mark of an unlisted process, at the first base", peerGen{}, peerMark{Seq: 100, Inc: "X"}, true},
		{"mark with no process", peerGen{}, peerMark{Seq: 1 << 40}, false},
	} {
		if got := rolledBack(starts, c.g, c.m) != ""; got != c.trip {
			t.Errorf("%s: tripped %v, want %v: %q", c.name, got, c.trip, rolledBack(starts, c.g, c.m))
		}
	}
	if got := rolledBack(nil, peerGen{Gen: 1 << 40, Inc: "X"}, peerMark{Seq: 1 << 40, Inc: "X"}); got != "" {
		t.Errorf("no starts: %q", got)
	}
}

// A process lists its start, and the start stays listed until a hello passes
// both ways, on the side that says hello and on the side that answers it. A
// SIGKILL right after one passed, within the ttl, leaves the list on disk
// untrimmed, with the start of the process the other side heard from last; the
// next process's hello passes, since that start's numbers are compared only with
// the starts after it.
func TestStartsKeptUntilHelloPasses(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: time.Minute, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	if s := startsOf(a); len(s) != 1 || s[0].Inc != a.r.inc || s[0].MarkBase != markBaseOf(a) {
		t.Fatalf("a's starts %+v", s)
	}
	idA := dbIDOf(a)
	first := a.r.inc
	a.stop()
	a.start()
	waitLinked(t, a, b)
	if s := startsOf(a); len(s) != 1 || s[0].Inc == first {
		t.Fatalf("a's starts after a hello passed: %+v", s)
	}
	if g := peerGenOfInc(b, idA); g.Inc != a.r.inc {
		t.Fatalf("b's record of a's db_gen %+v, want it from %s", g, a.r.inc)
	}
	a.crash()
	a.start()
	if s := startsOf(a); len(s) != 3 || s[0].Inc != first {
		t.Fatalf("a's starts after a crash: %+v", s)
	}
	waitLinked(t, a, b)
	if dbIDOf(a) != idA || b.logHas("was rolled back") || a.logHas("takes a new ID") {
		t.Fatalf("a's log:\n%s\nb's log:\n%s", a.log.String(), b.log.String())
	}
	b.stop()
	b.start()
	waitLinked(t, a, b)
	waitUntil(t, 5*time.Second, "b's starts trimmed after a's first call on the link", func() bool {
		s := startsOf(b)
		return len(s) == 1 && s[0].Inc == b.r.inc
	})
}

// Once a hello passed, the shorter list commits within one ttl, with peer_ack
// on and the link up. So a process killed each time a while after its hello
// passed leaves the next one a list of two starts, not one more start each time.
func TestTrimmedStartsSaved(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: 50 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	waitUntil(t, 5*time.Second, "a's first sweep", func() bool { return a.logHas("msg=sweep") })
	for i := 1; i <= 3; i++ {
		waitUntil(t, 5*time.Second, "a's one start on disk", func() bool { return len(startsOnDisk(t, a)) == 1 })
		a.crash()
		a.start()
		if s := startsOf(a); len(s) != 2 {
			t.Fatalf("after crash %d a lists %d starts, want 2: %+v", i, len(s), s)
		}
		waitLinked(t, a, b)
	}
}

// startsOnDisk is the list of starts in s's state database.
func startsOnDisk(t *testing.T, s *side) []procStart {
	t.Helper()
	var starts []procStart
	err := s.r.st.db.View(func(tx *bolt.Tx) error {
		if v := tx.Bucket(bucketMeta).Get(metaStarts); v != nil {
			return json.Unmarshal(v, &starts)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return starts
}

func peerGenOfInc(s *side, db string) peerGen {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	return s.r.peerGens[db]
}

// The volume of b goes back to a snapshot taken while process O ran, and the
// rollback takes away a commit of O that a saw, and O's nameless delete mark,
// which cost no commit. No process start is lost, so no mark number repeats,
// and the next process's commits before its first hello bring db_gen past a's
// record. a's record names O, and O's start comes before the next process's,
// which opened the database below that db_gen.
func TestRollbackOfRunningProcessFound(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 50 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	idle(t, a, b)
	oldID := dbIDOf(b)
	snap, snapGen := liveSnapshot(t, b)
	b.r.mu.Lock()
	b.r.dFiles = true
	b.r.commitLocked("ttl")
	b.r.mu.Unlock()
	w.mu.Lock()
	w.exitFor["u"] = 65
	w.mu.Unlock()
	b.doveadmSieve("u", "delete")
	waitUntil(t, 5*time.Second, "b's mark and db_gen on a", func() bool {
		a.r.mu.Lock()
		defer a.r.mu.Unlock()
		p := a.r.copyOfPeer["u"]
		return p != nil && len(p.sieveBy) == 1 && a.r.peerGens[oldID].Gen > snapGen
	})
	b.stop()
	if g := peerGenOfInc(a, oldID); g.Gen > snapGen+2 {
		t.Fatalf("a saw db_gen %d, %d above the snapshot; the case needs at most 2", g.Gen, g.Gen-snapGen)
	}
	putBack(t, b, snap)
	b.start()
	waitUntil(t, 10*time.Second, "both linked again with a new ID", func() bool { return a.linked() && b.linked() && dbIDOf(b) != oldID })
	if !b.logHas("opened it at db_gen") {
		t.Fatalf("b's log:\n%s", b.log.String())
	}
	a.r.mu.Lock()
	defer a.r.mu.Unlock()
	if p := a.r.copyOfPeer["u"]; p != nil && slices.ContainsFunc(p.sieveBy, func(m sieveMark) bool { return m.DB == oldID }) {
		t.Fatalf("a still holds b's mark of the rolled-back database: %+v", p.sieveBy)
	}
}

// The volume of b goes back to before process Q started, after Q's mark and
// db_gen reached a. The link stays down while the next process P runs, records a
// mark with Q's number and commits past the db_gen a saw, and P restarts before
// a's first hello. The process after P numbers its marks above Q's and opened
// the database above a's record, but every start since the last hello that
// passed is listed, so the hello finds it: by the mark number alone, and by
// db_gen alone.
func TestRollbackFoundAfterRestartBeforeHello(t *testing.T) {
	for _, by := range []string{"mark", "db_gen"} {
		t.Run(by, func(t *testing.T) {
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
			g, m := peerGenOfInc(a, oldID), peerMarkOf(a, oldID)
			if g.Inc != b.r.inc || m.Inc != b.r.inc {
				t.Fatalf("a's records %+v %+v, want both from %s", g, m, b.r.inc)
			}
			a.stop()
			b.stop()
			putBack(t, b, snap)
			b.start()
			b.sieveCmd("v", "PUTSCRIPT", "y")
			waitUntil(t, 5*time.Second, "P's mark", func() bool { return len(marksOf(b, "v")) == 1 })
			if markBaseOf(b) > m.Seq {
				t.Fatalf("P numbers its marks above %d, above Q's %d", markBaseOf(b), m.Seq)
			}
			for b.r.st.gen.Load() <= g.Gen+1 {
				b.r.mu.Lock()
				b.r.dFiles = true
				b.r.commitLocked("ttl")
				b.r.mu.Unlock()
			}
			b.stop()
			b.start()
			if len(startsOf(b)) < 3 {
				t.Fatalf("b's starts %+v", startsOf(b))
			}
			if markBaseOf(b) <= m.Seq || b.r.st.openGen < g.Gen {
				t.Fatalf("the process after P starts its marks above %d and opened at db_gen %d; the case needs both at or above Q's %d and %d",
					markBaseOf(b), b.r.st.openGen, m.Seq, g.Gen)
			}
			want := "numbers its Sieve marks above"
			if by == "mark" {
				g.Inc = ""
			} else {
				m.Inc = ""
				want = "opened it at db_gen"
			}
			plantRecords(t, a, oldID, g, m)
			a.start()
			waitUntil(t, 10*time.Second, "b linked again with a new ID", func() bool { return b.linked() && dbIDOf(b) != oldID })
			if !b.logHas(want) {
				t.Fatalf("b's log:\n%s", b.log.String())
			}
		})
	}
}

// a's peer_db names a newer database of b, and b answers with an older one,
// below the db_gen a saw from it. a compares the answer's db_gen with its record
// before it takes the answer, says hello again naming that database, and b
// takes a new ID.
func TestAnswerBelowRecordedGenFound(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: 50 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	idle(t, a, b)
	oldID := dbIDOf(b)
	b.stop()
	a.stop()
	sa, err := openStore(a.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	err = sa.commit(&batch{peerDB: "a-newer-database", peerGens: map[string]peerGen{oldID: {Gen: 1 << 40}}})
	mustCloseStore(t, sa)
	if err != nil {
		t.Fatal(err)
	}
	a.start()
	b.start()
	waitUntil(t, 10*time.Second, "b linked again with a new ID", func() bool { return b.linked() && dbIDOf(b) != oldID })
	if !a.logHas("saying hello again with that database") || !a.logHas("seen before") || !b.logHas("the peer saw db_gen") {
		t.Fatalf("a's log:\n%s\nb's log:\n%s", a.log.String(), b.log.String())
	}
}

// A start that would list more than maxStarts process starts takes a new ID
// instead and lists only its own start, in the same commit; the start that
// reaches the limit is listed as usual.
func TestStartListBounded(t *testing.T) {
	a, _, _ := newPair(t, pairOpts{ttl: time.Second})
	open := func(planted int) *Replicator {
		t.Helper()
		st, err := openStore(a.cfg.StateDir)
		if err != nil {
			t.Fatal(err)
		}
		starts := make([]procStart, planted)
		for i := range starts {
			starts[i] = procStart{Inc: fmt.Sprintf("P%d", i), MarkBase: uint64(i+1) << 32, OpenGen: uint64(2 * i)}
		}
		err = st.commit(&batch{starts: starts, startsSet: true})
		mustCloseStore(t, st)
		if err != nil {
			t.Fatal(err)
		}
		r, err := New(a.cfg, slog.New(slog.NewTextHandler(a.log, nil)))
		if err != nil {
			t.Fatal(err)
		}
		closeAll(r.files)
		mustCloseStore(t, r.st)
		return r
	}
	r := open(maxStarts - 1)
	if len(r.starts) != maxStarts || r.starts[maxStarts-1].Inc != r.inc || a.logHas("process starts") {
		t.Fatalf("%d starts listed, the last %+v:\n%s", len(r.starts), r.starts[len(r.starts)-1], a.log.String())
	}
	id := r.dbID
	r = open(maxStarts)
	if r.dbID == id || len(r.starts) != 1 || r.starts[0].Inc != r.inc || !a.logHas("lists 1000 process starts") {
		t.Fatalf("ID %s, was %s; starts %+v:\n%s", r.dbID, id, r.starts, a.log.String())
	}
	st, err := openStore(a.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	l, err := st.load()
	mustCloseStore(t, st)
	if err != nil {
		t.Fatal(err)
	}
	if st.id != r.dbID || len(l.starts) != 1 || l.starts[0].Inc != r.inc {
		t.Fatalf("on disk: ID %s, starts %+v; want %s and %s alone", st.id, l.starts, r.dbID, r.inc)
	}
}

// The side that says hello shortens its list as soon as the answer passes its
// checks, also when the other side makes no call on the link yet, as while its
// first sweep fails.
func TestStartsTrimmedAtHelloAnswer(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 50 * time.Millisecond, peerAck: true})
	a.start()
	waitUntil(t, 5*time.Second, "a's first sweep", func() bool { return a.logHas("msg=sweep") })
	a.stop()
	a.start()
	if s := startsOf(a); len(s) != 2 {
		t.Fatalf("a's starts %+v", s)
	}
	w.mu.Lock()
	w.cmdStatus["user"] = http.StatusInternalServerError
	w.mu.Unlock()
	b.start()
	waitUntil(t, 5*time.Second, "a's starts trimmed", func() bool {
		s := startsOf(a)
		return len(s) == 1 && s[0].Inc == a.r.inc
	})
	if b.logHas("msg=sweep") {
		t.Fatalf("b's first sweep ended; the case needs it failing:\n%s", b.log.String())
	}
	w.mu.Lock()
	delete(w.cmdStatus, "user")
	w.mu.Unlock()
	waitLinked(t, a, b)
}
