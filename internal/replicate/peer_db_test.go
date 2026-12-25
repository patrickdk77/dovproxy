package replicate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// The initiator keeps the other side's database ID on disk, so after both
// sides stop, the other side's database goes back to a backup in place and both
// start again, its first hello still names that database with the db_gen it saw,
// and the other side takes a new ID.
func TestRollbackFoundAfterBothRestart(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 50 * time.Millisecond})
	a.start()
	b.start()
	waitLinked(t, a, b)
	b.stop()
	sb, err := openStore(b.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	oldID, backupGen := sb.id, sb.gen.Load()
	mustCloseStore(t, sb)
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
	a.stop()
	b.stop()
	copyFile(t, backup, path)
	a.start()
	b.start()
	waitUntil(t, 10*time.Second, "b linked again with a new ID", func() bool { return b.linked() && dbIDOf(b) != oldID })
	if !b.logHas("takes a new ID") {
		t.Fatalf("b's log:\n%s", b.log.String())
	}
}

// When the new ID a hello calls for cannot be saved, the answer is HTTP 500 and
// the old ID and marks stay in memory, so the next hello finds the rollback
// again, and the answer names a new ID only once it is on disk.
func TestNewIDNotSavedKeepsOldID(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	r.mu.Lock()
	oldID := r.dbID
	marks := []sieveMark{{Side: "b", Kind: markDelete, Name: "x", DB: oldID, Seq: r.markBase + 1}, {Side: "b", Kind: markDelete, Name: "y", DB: oldID, Seq: 3}}
	e := newEntry("u", time.Now())
	e.sieveBy = slices.Clone(marks)
	r.local["u"] = e
	gen := r.st.gen.Load()
	r.mu.Unlock()
	hello := func(seq uint64) *httptest.ResponseRecorder {
		body, _ := json.Marshal(helloReq{From: "a", To: "b", Inc: "a-process", DB: "a-db", Gen: 1, PeerDB: oldID, PeerGen: gen + 100, Seq: seq})
		rec := httptest.NewRecorder()
		r.handleHello(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/hello", bytes.NewReader(body)))
		return rec
	}
	path := filepath.Join(b.cfg.StateDir, "state.db")
	r.mu.Lock()
	cerr := r.st.db.Close()
	r.mu.Unlock()
	if cerr != nil {
		t.Fatal(cerr)
	}
	if rec := hello(1); rec.Code != http.StatusInternalServerError {
		t.Fatalf("HTTP %d with the state database closed", rec.Code)
	}
	r.mu.Lock()
	id, got := r.dbID, slices.Clone(r.local["u"].sieveBy)
	r.mu.Unlock()
	if id != oldID || !slices.Equal(got, marks) {
		t.Fatalf("after the failed commit the ID is %s, was %s, and the marks are %+v, were %+v", id, oldID, got, marks)
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.st.db = db
	r.mu.Unlock()
	rec := hello(2)
	var out helloResp
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var stored string
	if err = db.View(func(tx *bolt.Tx) error {
		stored = string(tx.Bucket(bucketMeta).Get(metaDBID))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	got = slices.Clone(r.local["u"].sieveBy)
	r.mu.Unlock()
	if out.DB == oldID || out.DB != stored || len(got) != 1 || got[0].DB != out.DB || got[0].Seq != marks[0].Seq {
		t.Fatalf("answered with %s, %s on disk, was %s; marks %+v", out.DB, stored, oldID, got)
	}
}

// When the new ID a 412 calls for cannot be saved, the side that said hello keeps
// the old ID and marks in memory, so its next hello still names the database
// the other side refused, and a new ID goes out only once it is on disk.
func TestNewIDAfterRefusedHelloNotSavedKeepsOldID(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	oldID := plantPeerGen(t, a, b)
	b.start()
	r := a.build()
	r.mu.Lock()
	marks := []sieveMark{{Side: "a", Kind: markDelete, Name: "x", DB: oldID, Seq: r.markBase + 1}, {Side: "a", Kind: markDelete, Name: "y", DB: oldID, Seq: 3}}
	e := newEntry("u", time.Now())
	e.sieveBy = slices.Clone(marks)
	r.local["u"] = e
	cerr := r.st.db.Close()
	r.mu.Unlock()
	if cerr != nil {
		t.Fatal(cerr)
	}
	r.hello(context.Background())
	r.mu.Lock()
	id, got := r.dbID, slices.Clone(r.local["u"].sieveBy)
	r.mu.Unlock()
	if id != oldID || !slices.Equal(got, marks) {
		t.Fatalf("after the failed commit the ID is %s, was %s, and the marks are %+v, were %+v", id, oldID, got, marks)
	}
	db, err := bolt.Open(filepath.Join(a.cfg.StateDir, "state.db"), 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.st.db = db
	r.mu.Unlock()
	r.hello(context.Background())
	var stored string
	if err = db.View(func(tx *bolt.Tx) error {
		stored = string(tx.Bucket(bucketMeta).Get(metaDBID))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	id, got = r.dbID, slices.Clone(r.local["u"].sieveBy)
	r.mu.Unlock()
	if id == oldID || id != stored || len(got) != 1 || got[0].DB != id || got[0].Seq != marks[0].Seq {
		t.Fatalf("the ID is %s, %s on disk, was %s; marks %+v", id, stored, oldID, got)
	}
}

// a holds a mark of b's database X on its own entry while its peer_db names a
// newer database Y, as a SIGKILL between the commit of a new peer_db and the
// commit of the entries leaves it, and a's record of X shows X rolled back. b
// answers the hello naming Y with X, so a says hello again naming X and b takes a
// new ID. The hello naming Y carries no mark of X, so b never takes a's copy of
// the mark onto its own state, where the new ID would keep it as b's own; the
// user's sync waits, so no clear takes the mark away first.
func TestHelloCarriesOnlyPeerDBMarks(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 50 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	idle(t, a, b)
	oldID := dbIDOf(b)
	a.stop()
	b.stop()
	const seq = 1 << 62
	planted := sieveMark{Side: "b", Kind: markDelete, DB: oldID, Seq: seq}
	sa, err := openStore(a.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	err = sa.commit(&batch{peerDB: "a-newer-database", peerMarks: map[string]peerMark{oldID: {Seq: seq, Inc: "a-process-gone"}},
		local: map[string]*storedEntry{"u": {Queued: time.Now(), SieveBy: []sieveMark{planted}}}})
	mustCloseStore(t, sa)
	if err != nil {
		t.Fatal(err)
	}
	block := make(chan struct{})
	defer close(block)
	w.mu.Lock()
	w.block["u"] = block
	w.mu.Unlock()
	a.start()
	b.start()
	waitUntil(t, 10*time.Second, "both linked again with a new ID", func() bool { return a.linked() && b.linked() && dbIDOf(b) != oldID })
	if !a.logHas("saying hello again with that database") || !b.logHas("numbers its Sieve marks above") {
		t.Fatalf("a's log:\n%s\nb's log:\n%s", a.log.String(), b.log.String())
	}
	b.r.mu.Lock()
	defer b.r.mu.Unlock()
	for u, e := range b.r.local {
		if slices.ContainsFunc(e.sieveBy, func(m sieveMark) bool { return m.Seq == seq }) {
			t.Errorf("b's entry for %s holds a's copy of the mark: %+v", u, e.sieveBy)
		}
	}
	for u, p := range b.r.copyOfPeer {
		if slices.ContainsFunc(p.sieveBy, func(m sieveMark) bool { return m.Seq == seq }) {
			t.Errorf("b's copy of %s holds a's copy of the mark: %+v", u, p.sieveBy)
		}
	}
}

// A clear in the outbox of the side that says hello names b's mark of b's
// database X, while that side's peer_db names a newer database Y, and its record
// of X shows X rolled back. b's process gave the same number to a different mark
// of its own. The hello naming Y carries no remove of X, so b answers with X
// still holding its mark, and once the hello naming X gives b a new ID, b holds
// the mark under that ID.
func TestHelloRemovesOnlyPeerDBMarks(t *testing.T) {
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
	rb.mu.Lock()
	oldID := rb.dbID
	rb.eventLocked("u", time.Now(), &sieveMark{Kind: markDelete})
	mine := rb.local["u"].sieveBy[0]
	rb.mu.Unlock()
	ra.mu.Lock()
	ra.linkDownLocked("test", errors.New("cut"))
	ra.outbox = append(ra.outbox, intent{kind: "clear", user: "u", synced: time.Now(), removes: []sieveMark{mine}})
	ra.setPeerDBLocked("a-newer-database")
	ra.peerMarks[oldID] = peerMark{Seq: mine.Seq, Inc: "a-process-gone"}
	ra.mu.Unlock()
	ra.hello(ctx)
	if ra.linkUp || ra.peerDB != oldID {
		t.Fatalf("link up %v, peer_db %s; the answer with %s was not found rolled back", ra.linkUp, ra.peerDB, oldID)
	}
	ra.hello(ctx)
	if !ra.linkUp {
		t.Fatal("no link after the hello naming the old database")
	}
	rb.mu.Lock()
	defer rb.mu.Unlock()
	want := mine
	want.DB = rb.dbID
	if rb.dbID == oldID || rb.local["u"] == nil || !slices.Contains(rb.local["u"].sieveBy, want) {
		t.Fatalf("b's ID %s, was %s; b's marks on u %+v, want %+v", rb.dbID, oldID, rb.local["u"], want)
	}
}
