package replicate

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	bucketLocal  = []byte("local")
	bucketPeer   = []byte("peer")
	bucketSynced = []byte("synced")
	bucketSieve  = []byte("sieve")
	bucketMeta   = []byte("meta")
	bucketExpect = []byte("expect")
	bucketGens   = []byte("peer_gen")
	bucketMarks  = []byte("peer_mark")

	metaEvents         = []byte("events")
	metaLastSweep      = []byte("last_sweep")
	metaStale          = []byte("not_synced")
	metaSieveReady     = []byte("sieve_ready")
	metaFirstSweepDone = []byte("first_sweep_done")
	metaDBID           = []byte("db_id")
	metaDBFile         = []byte("db_file")
	metaMarkSeq        = []byte("mark_seq")
	metaDBGen          = []byte("db_gen")
	metaPeerDB         = []byte("peer_db")
	metaStarts         = []byte("starts")
)

// store is the state database. bbolt fsyncs every commit; it never runs with
// NoSync. id is the database's random ID, which every Sieve mark it records
// carries; dropped counts the marks openStore dropped when it gave the database a
// new ID. gen is db_gen, the number of the last commit: every commit adds one,
// except putPeerGen's; openGen is db_gen as openStore found it, before its own
// commit. wmu keeps the commits and their numbers in one order.
type store struct {
	db      *bolt.DB
	id      string
	newID   bool
	dropped int
	gen     atomic.Uint64
	openGen uint64
	wmu     sync.Mutex
}

// dbFile is state.db's inode and statx birth time when it was last opened. A
// file with another pair is a copy, or one restored from a backup.
type dbFile struct {
	Ino   uint64 `json:"ino"`
	Birth int64  `json:"birth,omitempty"`
}

// same compares the inode, and the birth times when both are known.
func (f dbFile) same(o dbFile) bool { return f.Ino == o.Ino && sameBirth(f.Birth, o.Birth) }

// peerMark is the highest Sieve mark number taken from one of the other side's
// state databases, and the incarnation of the other side's process that sent it.
type peerMark struct {
	Seq uint64 `json:"seq"`
	Inc string `json:"inc"`
}

// peerGen is the highest db_gen seen from one of the other side's state
// databases, and the incarnation of the other side's process that sent it. A
// record saved as a plain number, before records named their process, loads with
// no process.
type peerGen struct {
	Gen uint64 `json:"gen"`
	Inc string `json:"inc,omitempty"`
}

func (g *peerGen) UnmarshalJSON(data []byte) error {
	if err := json.Unmarshal(data, &g.Gen); err == nil {
		g.Inc = ""
		return nil
	}
	type plain peerGen
	return json.Unmarshal(data, (*plain)(g))
}

// procStart is one start of a replicator process on a state database: its
// incarnation, the number its Sieve marks start above, and db_gen when it opened
// the database. The database lists its starts in order, from the start that
// last passed a hello both ways.
type procStart struct {
	Inc      string `json:"inc"`
	MarkBase uint64 `json:"mark_base"`
	OpenGen  uint64 `json:"open_gen"`
}

// rolledBack says how the other side's records of one of this side's state
// databases show it rolled back, or "" when they do not. g and m are the highest
// db_gen and mark number the other side took from the database, each with the
// process that sent it, and starts are the database's listed starts. A process
// opens the database at a db_gen no lower than any an earlier process sent, and
// numbers its marks above every number an earlier process gave. So a record
// trips against a start after the one that sent it, or against any start when
// the sender is not listed, since a listed start comes after every process the
// list no longer holds.
func rolledBack(starts []procStart, g peerGen, m peerMark) string {
	if s, ok := laterStart(starts, g.Inc, func(s procStart) bool { return g.Gen > s.OpenGen }); ok {
		return fmt.Sprintf("process %s opened it at db_gen %d, and process %s sent db_gen %d", s.Inc, s.OpenGen, g.Inc, g.Gen)
	}
	if s, ok := laterStart(starts, m.Inc, func(s procStart) bool { return s.MarkBase != 0 && s.MarkBase <= m.Seq }); ok {
		return fmt.Sprintf("process %s numbers its Sieve marks above %d, and process %s sent mark %d", s.Inc, s.MarkBase, m.Inc, m.Seq)
	}
	return ""
}

// laterStart is the first start in starts that trips, of those after the start
// of process inc, or of all of them when inc is not listed. A record with no
// process checks nothing.
func laterStart(starts []procStart, inc string, trips func(procStart) bool) (procStart, bool) {
	if inc == "" {
		return procStart{}, false
	}
	i := slices.IndexFunc(starts, func(s procStart) bool { return s.Inc == inc })
	for _, s := range starts[i+1:] {
		if trips(s) {
			return s, true
		}
	}
	return procStart{}, false
}

// storedEntry is a queue entry, in the local queue or in the copy of the other
// side's queue.
type storedEntry struct {
	Queued   time.Time   `json:"queued"`
	Priority bool        `json:"priority,omitempty"`
	SieveBy  []sieveMark `json:"sieve_by,omitempty"`
}

// openStore opens state.db in dir. A new database gets a new random ID, and so
// does one whose file is not the one it was last opened as; that one's Sieve
// marks are dropped, since they may predate changes the other side already
// handled.
func openStore(dir string) (*store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "state.db")
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("state database: %w", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("state database: %w", err)
	}
	_, ino := fileID(fi)
	file := dbFile{Ino: ino, Birth: pathBirth(path)}
	s := &store{db: db}
	if err := s.update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketLocal, bucketPeer, bucketSynced, bucketSieve, bucketMeta, bucketExpect, bucketGens, bucketMarks} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		m := tx.Bucket(bucketMeta)
		if v := m.Get(metaDBGen); v != nil {
			var gen uint64
			if err := json.Unmarshal(v, &gen); err != nil {
				return fmt.Errorf("meta db_gen: %w", err)
			}
			s.gen.Store(gen)
			s.openGen = gen
		}
		var was dbFile
		known := m.Get(metaDBFile) != nil && json.Unmarshal(m.Get(metaDBFile), &was) == nil
		s.id = string(m.Get(metaDBID))
		if s.id == "" || !known || !was.same(file) {
			s.id, s.newID = rand.Text(), true
			if err := m.Put(metaDBID, []byte(s.id)); err != nil {
				return err
			}
			for _, name := range [][]byte{bucketLocal, bucketPeer} {
				n, err := dropMarks(tx.Bucket(name), name)
				if err != nil {
					return err
				}
				s.dropped += n
			}
		}
		if !known || was != file {
			return put(m, string(metaDBFile), file)
		}
		return nil
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("state database: %w", err)
	}
	return s, nil
}

// dropMarks takes every Sieve mark off the entries in bk, the bucket named name,
// and says how many.
func dropMarks(bk *bolt.Bucket, name []byte) (int, error) {
	n := 0
	changed := map[string]storedEntry{}
	err := bk.ForEach(func(k, v []byte) error {
		var e storedEntry
		if err := json.Unmarshal(v, &e); err != nil {
			return fmt.Errorf("bucket %s key %q: %w", name, k, err)
		}
		if len(e.SieveBy) > 0 {
			n += len(e.SieveBy)
			e.SieveBy = nil
			changed[string(k)] = e
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for k, e := range changed {
		if err := put(bk, k, e); err != nil {
			return 0, err
		}
	}
	return n, nil
}

func (s *store) close() error { return s.db.Close() }

// update runs fn in one write transaction, one commit, which also stores db_gen
// one higher.
func (s *store) update(fn func(tx *bolt.Tx) error) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	var next uint64
	err := s.db.Update(func(tx *bolt.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		next = s.gen.Load() + 1
		return put(tx.Bucket(bucketMeta), string(metaDBGen), next)
	})
	if err == nil {
		s.gen.Store(next)
	}
	return err
}

// loaded is the state database read at start.
type loaded struct {
	local, peer    map[string]storedEntry
	synced         map[string]time.Time
	files          []fileRec
	lastSweep      time.Time
	stale          int
	sieveReady     bool
	firstSweepDone bool
	markSeq        uint64
	expect         map[string]expectation
	peerGens       map[string]peerGen
	peerMarks      map[string]peerMark
	peerDB         string
	starts         []procStart
}

func (s *store) load() (*loaded, error) {
	l := &loaded{local: map[string]storedEntry{}, peer: map[string]storedEntry{}, synced: map[string]time.Time{},
		expect: map[string]expectation{}, peerGens: map[string]peerGen{}, peerMarks: map[string]peerMark{}}
	err := s.db.View(func(tx *bolt.Tx) error {
		for _, q := range []struct {
			b []byte
			m map[string]storedEntry
		}{{bucketLocal, l.local}, {bucketPeer, l.peer}} {
			err := tx.Bucket(q.b).ForEach(func(k, v []byte) error {
				var e storedEntry
				if err := json.Unmarshal(v, &e); err != nil {
					return fmt.Errorf("bucket %s key %q: %w", q.b, k, err)
				}
				q.m[string(k)] = e
				return nil
			})
			if err != nil {
				return err
			}
		}
		err := tx.Bucket(bucketSynced).ForEach(func(k, v []byte) error {
			var t time.Time
			if err := json.Unmarshal(v, &t); err != nil {
				return fmt.Errorf("bucket synced key %q: %w", k, err)
			}
			l.synced[string(k)] = t
			return nil
		})
		if err != nil {
			return err
		}
		if bk := tx.Bucket(bucketExpect); bk != nil {
			err := bk.ForEach(func(k, v []byte) error {
				var x expectation
				if err := json.Unmarshal(v, &x); err != nil {
					return fmt.Errorf("bucket expect key %q: %w", k, err)
				}
				l.expect[string(k)] = x
				return nil
			})
			if err != nil {
				return err
			}
		}
		if bk := tx.Bucket(bucketGens); bk != nil {
			err := bk.ForEach(func(k, v []byte) error {
				var g peerGen
				if err := json.Unmarshal(v, &g); err != nil {
					return fmt.Errorf("bucket peer_gen key %q: %w", k, err)
				}
				l.peerGens[string(k)] = g
				return nil
			})
			if err != nil {
				return err
			}
		}
		if bk := tx.Bucket(bucketMarks); bk != nil {
			err := bk.ForEach(func(k, v []byte) error {
				var pm peerMark
				if err := json.Unmarshal(v, &pm); err != nil {
					return fmt.Errorf("bucket peer_mark key %q: %w", k, err)
				}
				l.peerMarks[string(k)] = pm
				return nil
			})
			if err != nil {
				return err
			}
		}
		m := tx.Bucket(bucketMeta)
		if v := m.Get(metaEvents); v != nil {
			if err := json.Unmarshal(v, &l.files); err != nil {
				return fmt.Errorf("meta events: %w", err)
			}
		}
		if v := m.Get(metaLastSweep); v != nil {
			if err := json.Unmarshal(v, &l.lastSweep); err != nil {
				return fmt.Errorf("meta last_sweep: %w", err)
			}
		}
		if v := m.Get(metaStale); v != nil {
			if err := json.Unmarshal(v, &l.stale); err != nil {
				return fmt.Errorf("meta not_synced: %w", err)
			}
		}
		if v := m.Get(metaMarkSeq); v != nil {
			if err := json.Unmarshal(v, &l.markSeq); err != nil {
				return fmt.Errorf("meta mark_seq: %w", err)
			}
		}
		if v := m.Get(metaStarts); v != nil {
			if err := json.Unmarshal(v, &l.starts); err != nil {
				return fmt.Errorf("meta starts: %w", err)
			}
		}
		l.sieveReady = m.Get(metaSieveReady) != nil
		l.firstSweepDone = m.Get(metaFirstSweepDone) != nil
		l.peerDB = string(m.Get(metaPeerDB))
		return nil
	})
	return l, err
}

// batch is one commit of the batched state. A nil map value deletes the key.
type batch struct {
	local, peer    map[string]*storedEntry
	synced         map[string]*time.Time
	files          []fileRec
	filesSet       bool
	lastSweep      *time.Time
	stale          int
	firstSweepDone bool
	// markSeq, when set, is the number the last Sieve mark recorded got.
	markSeq uint64
	// expect holds expected events by key, a nil value deleting one; peerGens the
	// highest db_gen seen from each of the other side's databases, and peerMarks
	// the highest mark number taken from each; dbID, when set, is a new ID for
	// this database, and peerDB the other side's current one. starts, with
	// startsSet, are the database's listed process starts.
	expect    map[string]*expectation
	peerGens  map[string]peerGen
	peerMarks map[string]peerMark
	dbID      string
	peerDB    string
	starts    []procStart
	startsSet bool
}

func put(bk *bolt.Bucket, k string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return bk.Put([]byte(k), data)
}

func (s *store) commit(b *batch) error {
	return s.update(func(tx *bolt.Tx) error {
		for _, q := range []struct {
			b []byte
			m map[string]*storedEntry
		}{{bucketLocal, b.local}, {bucketPeer, b.peer}} {
			bk := tx.Bucket(q.b)
			for k, v := range q.m {
				var err error
				if v == nil {
					err = bk.Delete([]byte(k))
				} else {
					err = put(bk, k, v)
				}
				if err != nil {
					return err
				}
			}
		}
		bk := tx.Bucket(bucketSynced)
		for k, v := range b.synced {
			var err error
			if v == nil {
				err = bk.Delete([]byte(k))
			} else {
				err = put(bk, k, v)
			}
			if err != nil {
				return err
			}
		}
		m := tx.Bucket(bucketMeta)
		if b.filesSet {
			if err := put(m, string(metaEvents), b.files); err != nil {
				return err
			}
		}
		if b.lastSweep != nil {
			if err := put(m, string(metaLastSweep), b.lastSweep); err != nil {
				return err
			}
			if err := put(m, string(metaStale), b.stale); err != nil {
				return err
			}
		}
		if b.firstSweepDone {
			if err := m.Put(metaFirstSweepDone, []byte("1")); err != nil {
				return err
			}
		}
		if b.markSeq != 0 {
			if err := put(m, string(metaMarkSeq), b.markSeq); err != nil {
				return err
			}
		}
		bk = tx.Bucket(bucketExpect)
		for k, v := range b.expect {
			var err error
			if v == nil {
				err = bk.Delete([]byte(k))
			} else {
				err = put(bk, k, v)
			}
			if err != nil {
				return err
			}
		}
		bk = tx.Bucket(bucketGens)
		for k, v := range b.peerGens {
			if err := put(bk, k, v); err != nil {
				return err
			}
		}
		bk = tx.Bucket(bucketMarks)
		for k, v := range b.peerMarks {
			if err := put(bk, k, v); err != nil {
				return err
			}
		}
		if b.dbID != "" {
			if err := m.Put(metaDBID, []byte(b.dbID)); err != nil {
				return err
			}
		}
		if b.peerDB != "" {
			if err := m.Put(metaPeerDB, []byte(b.peerDB)); err != nil {
				return err
			}
		}
		if b.startsSet {
			if err := put(m, string(metaStarts), b.starts); err != nil {
				return err
			}
		}
		return nil
	})
}

// putPeerGen saves the record of db_gen seen from the other side's database db
// in a transaction of its own, which leaves db_gen as it is: a commit on one
// side costs the other side this one, and nothing comes back.
func (s *store) putPeerGen(db string, g peerGen) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return s.db.Update(func(tx *bolt.Tx) error { return put(tx.Bucket(bucketGens), db, g) })
}

// putSieve saves lists in their own commit, outside the batch. A list replaces
// the saved one only if its Gen is not lower. An empty list is saved too, with
// its Gen, so an older list cannot replace it.
func (s *store) putSieve(lists map[string]*SieveList, setReady bool) (changed int, err error) {
	err = s.update(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bucketSieve)
		for u, l := range lists {
			if v := bk.Get([]byte(u)); v != nil {
				var old SieveList
				if json.Unmarshal(v, &old) == nil && old.Gen > l.Gen {
					continue
				}
			}
			changed++
			if perr := put(bk, u, l); perr != nil {
				return perr
			}
		}
		if setReady {
			return tx.Bucket(bucketMeta).Put(metaSieveReady, []byte("1"))
		}
		return nil
	})
	return changed, err
}

func (s *store) sieve(user string) (*SieveList, error) {
	var l *SieveList
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketSieve).Get([]byte(user))
		if v == nil {
			return nil
		}
		l = &SieveList{}
		return json.Unmarshal(v, l)
	})
	return l, err
}

func (s *store) allSieve() (map[string]*SieveList, error) {
	m := map[string]*SieveList{}
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketSieve).ForEach(func(k, v []byte) error {
			l := &SieveList{}
			if err := json.Unmarshal(v, l); err != nil {
				return fmt.Errorf("bucket sieve key %q: %w", k, err)
			}
			m[string(k)] = l
			return nil
		})
	})
	return m, err
}

// Dump is the state database as a lab test reads it.
type Dump struct {
	Local, Peer    map[string]storedEntry
	Synced         map[string]time.Time
	Sieve          map[string]*SieveList
	Files          []fileRec
	LastSweep      time.Time
	NotSynced      int
	SieveReady     bool
	FirstSweepDone bool
}

// ReadDump opens a copy of a state database read-only.
func ReadDump(path string) (*Dump, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true, Timeout: 5 * time.Second})
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	s := &store{db: db}
	l, err := s.load()
	if err != nil {
		return nil, err
	}
	sv, err := s.allSieve()
	if err != nil {
		return nil, err
	}
	return &Dump{Local: l.local, Peer: l.peer, Synced: l.synced, Sieve: sv, Files: l.files,
		LastSweep: l.lastSweep, NotSynced: l.stale, SieveReady: l.sieveReady, FirstSweepDone: l.firstSweepDone}, nil
}
