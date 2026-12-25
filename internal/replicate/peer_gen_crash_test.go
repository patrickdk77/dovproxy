package replicate

import (
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// A side's record of the other side's db_gen goes to disk as soon as it rises,
// so a SIGKILL right after cannot lose it: the other side's volume then goes
// back to before the process that sent it, and the hello after the restarts
// finds that. With the side that says hello killed, the other side takes a new
// ID; with the side that answers killed, it answers 412 and the side that says
// hello takes a new ID.
func TestPeerGenRecordSurvivesCrash(t *testing.T) {
	for _, c := range []struct{ name, killed string }{{"side saying hello killed", "a"}, {"side answering killed", "b"}} {
		t.Run(c.name, func(t *testing.T) {
			a, b, _ := newPair(t, pairOpts{ttl: time.Hour, peerAck: true})
			a.start()
			b.start()
			waitLinked(t, a, b)
			idle(t, a, b)
			killed := map[string]*side{"a": a, "b": b}[c.killed]
			back := killed.other
			back.stop()
			snap := snapshotState(t, back)
			back.start()
			waitLinked(t, a, b)
			oldID := dbIDOf(back)
			if g := peerGenOfInc(killed, oldID); g.Inc != back.r.inc {
				t.Fatalf("%s's record of %s's db_gen %+v, want it from %s", killed.name, back.name, g, back.r.inc)
			}
			killed.crash()
			back.stop()
			putBack(t, back, snap)
			back.start()
			killed.start()
			waitUntil(t, 10*time.Second, back.name+" linked again with a new ID", func() bool { return a.linked() && b.linked() && dbIDOf(back) != oldID })
			if !b.logHas("opened it at db_gen") {
				t.Fatalf("a's log:\n%s\nb's log:\n%s", a.log.String(), b.log.String())
			}
		})
	}
}

// When the commit of a raised record fails, the record stays in memory and goes
// to disk with the next commit.
func TestPeerGenSavedAfterFailedCommit(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Hour, peerAck: true})
	r := b.build()
	path := filepath.Join(b.cfg.StateDir, "state.db")
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.st.db.Close(); err != nil {
		t.Fatal(err)
	}
	r.notePeerGenLocked("a-db", 7, "a-process")
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	r.st.db = db
	if !r.commitLocked("ttl") {
		t.Fatal("the commit after the failed one failed")
	}
	l, err := r.st.load()
	if err != nil {
		t.Fatal(err)
	}
	if g := l.peerGens["a-db"]; g != (peerGen{Gen: 7, Inc: "a-process"}) {
		t.Fatalf("record on disk %+v", g)
	}
}

// The commit of a new peer_db counts under a reason of its own.
func TestPeerDBCommitCounted(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: 50 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	for _, s := range []*side{a, b} {
		if n, c := s.counter("dovproxy_replicate_commits_total", map[string]string{"reason": "peer_db"}),
			s.counter("dovproxy_replicate_commits_total", map[string]string{"reason": "change"}); n != 1 || c != 0 {
			t.Errorf("%s: %v commits for peer_db and %v for change", s.name, n, c)
		}
	}
}

// A peer_gen record saved as a plain number, as databases written before the
// records named their process hold it, loads with no process.
func TestPeerGenPlainNumberLoads(t *testing.T) {
	s, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	err = s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketGens).Put([]byte("a-db"), []byte("12")) })
	if err != nil {
		t.Fatal(err)
	}
	l, err := s.load()
	if err != nil {
		t.Fatal(err)
	}
	if g := l.peerGens["a-db"]; g != (peerGen{Gen: 12}) {
		t.Fatalf("record loaded as %+v", g)
	}
}
