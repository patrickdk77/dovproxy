// Package replicate is "dovproxy replicate": it keeps the two sides of a mirror
// in sync with doveadm sync, driven by the local Dovecot's change events, with a
// queue on disk that each side shares with the other.
package replicate

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dovproxy/internal/config"
)

// Replicator is one side of a mirror.
type Replicator struct {
	cfg  config.Replicate
	log  *slog.Logger
	dv   *Doveadm
	st   *store
	tf   *linkFiles
	peer *peerClient
	m    *metrics
	inc  string
	// dest is the sync destination, tcp:host:port or tcps:host:port.
	dest string
	// held reports whether a Dovecot process holds a rotated event file open.
	held func(name string, dev, ino uint64) (bool, error)
	// baseDir is Dovecot's base_dir, once doveconf has told it.
	baseDir string
	// dsyncConf is how dsync checks the other side's certificate, once doveconf
	// has told it; probeGen counts the reloads that cleared it. probeMu guards
	// both.
	probeMu   sync.Mutex
	dsyncConf *dsyncTLS
	probeGen  uint64
	// crash makes Run end as a crash would: no shutdown commit, no flush of the
	// outbox, no wait for running syncs. Tests set it.
	crash atomic.Bool
	// testListener, which tests set, is the link's listener, open before Run.
	testListener net.Listener
	// linkClosing sets the closing mark of the link's listener, which listen made.
	linkClosing func()

	mu sync.Mutex
	// dbID is this side's state database ID and peerDB the other side's, from its
	// latest hello or hello answer. markSeq is the number the last Sieve mark this
	// side recorded got, and markBase its value after the jump at start, so the
	// marks this process recorded number above markBase. dMarkSeq says markSeq
	// changed since the last commit, dDBID that dbID did, and dPeerDB that peerDB
	// did.
	dbID, peerDB string
	markSeq      uint64
	markBase     uint64
	dMarkSeq     bool
	dDBID        bool
	dPeerDB      bool
	// peerGens is the highest db_gen seen from each of the other side's state
	// databases, with the process that sent it; a raise commits at once, and
	// dPeerGens names the ones whose commit failed. peerMarks is the highest mark
	// number taken from each of them, with the process that sent it; dPeerMarks
	// names the ones not yet committed. starts are this database's process starts
	// since the last hello that passed both ways, this process's last; dStarts
	// says they changed since the last commit.
	peerGens   map[string]peerGen
	dPeerGens  map[string]bool
	peerMarks  map[string]peerMark
	dPeerMarks map[string]bool
	starts     []procStart
	dStarts    bool
	// expected are the doveadm events of this side's own Sieve commands, by key;
	// dExpect names the ones changed since the last commit. lastEvent is the
	// newest start_time of the events the reader read.
	expected  map[string]*expectation
	dExpect   map[string]bool
	lastEvent time.Time
	// missingWarned names the ManageSieve fields whose absence was logged, and
	// noTimeWarned is set once a doveadm Sieve event without start_time was.
	missingWarned map[string]bool
	noTimeWarned  bool
	// ownMissing holds the users whose last Sieve replay here failed because
	// their userdb lookup through doveadm.url lacked the own field. A user leaves
	// at a lookup that has the field or does not find the user, or at a sync of
	// the user here that does not fail.
	ownMissing map[string]bool
	// refused holds the users whose names hold * or ?, with the places each
	// name came from that the log has named.
	refused map[string]map[string]bool
	// The queue state. local is this side's queue, copyOfPeer the copy of the
	// other side's.
	local      map[string]*entry
	copyOfPeer map[string]*peerEntry
	synced     map[string]time.Time
	files      []*evFile
	seq        int
	lastSweep  time.Time
	sieveReady bool
	firstSweep bool // the first sweep of an empty database has yet to run
	stale      int  // users not synced within sweep.max_age at the last sweep

	// The batch: what changed since the last commit.
	dLocal, dPeer, dSynced map[string]bool
	dFiles, dSweep         bool
	dFirstSweep            bool
	ttlGen                 int
	ttlArmed               bool
	// dead is set when a crash stops Run; nothing commits after it.
	dead bool

	// The link. linkID names the hello the link came up with: the initiator's
	// process ID and the hello's number. Every batch, probe and Sieve call
	// carries it.
	linkUp   bool
	linkID   string
	peerInc  string
	lastSeen string
	outbox   []intent
	helloing chan struct{}
	// helloSeq numbers this process's hellos; acceptedInc and acceptedSeq are
	// the last hello this side took.
	helloSeq    uint64
	acceptedInc string
	acceptedSeq uint64
	// replacedIncs are peer processes a hello from a newer one replaced; their
	// hellos are refused.
	replacedIncs []string
	helloErr     string

	// The probe. localChecked says the probe loop has checked the local doveadm.
	localOK, peerOK, peerTCPOK bool
	localChecked               bool
	probeNeeded                bool

	running  int
	stopping bool

	workSig, outSig, probeSig chan struct{}
}

// intent is a message waiting to go to the other side. removes, on a clear, are
// the marks the sync used and took off the entry.
type intent struct {
	kind    string // queue, clear, sieve
	user    string
	synced  time.Time
	rerun   bool
	forget  bool
	queued  time.Time
	sieveBy []sieveMark
	removes []sieveMark
	sieve   *SieveList
}

const (
	kindQueue = "queue"
	kindClear = "clear"
	kindSieve = "sieve"
)

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// New opens the state database and the event files.
func New(cfg config.Replicate, log *slog.Logger) (*Replicator, error) {
	dv := &Doveadm{URL: cfg.Doveadm.URL, HTTP: &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: cfg.Sync.Parallel + 4}}}
	if cfg.Doveadm.APIKeyFile != "" {
		k, err := config.ReadSecret(cfg.Doveadm.APIKeyFile)
		if err != nil {
			return nil, fmt.Errorf("replicate.doveadm.api_key_file: %w", err)
		}
		dv.APIKey, dv.SecretFile = k, cfg.Doveadm.APIKeyFile
	} else {
		p, err := config.ReadSecret(cfg.Doveadm.PasswordFile)
		if err != nil {
			return nil, fmt.Errorf("replicate.doveadm.password_file: %w", err)
		}
		dv.Password, dv.SecretFile = p, cfg.Doveadm.PasswordFile
	}
	tf, err := newLinkFiles(cfg.TLS, log)
	if err != nil {
		return nil, err
	}
	scheme, addr := cfg.Peer.DoveadmDest()
	r := &Replicator{
		cfg: cfg, log: log, dv: dv, tf: tf, inc: rand.Text(), dest: scheme + ":" + addr,
		expected: map[string]*expectation{}, dExpect: map[string]bool{}, missingWarned: map[string]bool{}, ownMissing: map[string]bool{}, refused: map[string]map[string]bool{},
		peerGens: map[string]peerGen{}, dPeerGens: map[string]bool{}, dPeerMarks: map[string]bool{},
		local: map[string]*entry{}, copyOfPeer: map[string]*peerEntry{}, synced: map[string]time.Time{},
		dLocal: map[string]bool{}, dPeer: map[string]bool{}, dSynced: map[string]bool{},
		workSig: make(chan struct{}, 1), outSig: make(chan struct{}, 1), probeSig: make(chan struct{}, 1),
	}
	r.held = func(name string, dev, ino uint64) (bool, error) { return r.heldByDovecot("/proc", name, dev, ino) }
	host, _, err := net.SplitHostPort(cfg.Peer.Address)
	if err != nil {
		host = cfg.Peer.Address
	}
	r.peer = newPeerClient(cfg.Peer.Address, tf.clientConfig(host))
	r.m = newMetrics(r)
	st, err := openStore(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	r.st = st
	r.m.commits.WithLabelValues("open").Inc()
	if st.newID {
		log.Info("the state database has a new ID; its Sieve marks are dropped", "db", st.id, "dropped", st.dropped)
	}
	l, err := st.load()
	if err != nil {
		_ = st.close()
		return nil, fmt.Errorf("state database: %w", err)
	}
	// A crash loses the numbers given since the last commit, so the counter jumps
	// at each start: no number given after a crash repeats one given before it.
	r.dbID, r.markSeq, r.dMarkSeq = st.id, l.markSeq+markSeqJump, true
	r.markBase = r.markSeq
	start := procStart{Inc: r.inc, MarkBase: r.markBase, OpenGen: st.openGen}
	full := len(l.starts) >= maxStarts
	l.starts = append(l.starts, start)
	r.starts, r.dStarts = l.starts, true
	if full {
		r.starts = []procStart{start}
	}
	r.peerDB = l.peerDB
	for k, x := range l.expect {
		r.expected[k] = &x
	}
	r.peerGens, r.peerMarks = l.peerGens, l.peerMarks
	now := time.Now()
	for u, e := range l.local {
		en := newEntry(u, e.Queued)
		en.priority, en.sieveBy = e.Priority, e.SieveBy
		en.first, en.last = now, now
		r.local[u] = en
	}
	for u, e := range l.peer {
		r.copyOfPeer[u] = &peerEntry{queued: e.Queued, priority: e.Priority, sieveBy: e.SieveBy}
	}
	r.synced = l.synced
	r.lastSweep = l.lastSweep
	r.stale = l.stale
	r.sieveReady = l.sieveReady
	r.firstSweep = !l.firstSweepDone
	if !r.lastSweep.IsZero() {
		r.m.lastSweep.Set(float64(r.lastSweep.UnixNano()) / 1e9)
		r.m.notSynced.Set(float64(r.stale))
	}
	if _, err = os.Stat(filepath.Dir(cfg.Events.File)); errors.Is(err, fs.ErrNotExist) {
		log.Warn("the event file's directory does not exist; no event can be read until it does", "file", cfg.Events.File)
	}
	files, seq, notes, err := openEvents(cfg.Events.File, l.files)
	if err != nil {
		_ = st.close()
		return nil, fmt.Errorf("event file: %w", err)
	}
	for _, n := range notes {
		log.Warn(n)
	}
	r.files, r.seq = files, seq
	r.dFiles = true
	r.mu.Lock()
	var ok bool
	if full {
		ok, _ = r.newDBIDLocked(fmt.Sprintf("the state database lists %d process starts since a hello last passed both ways", maxStarts))
	} else {
		ok = r.commitLocked("start")
	}
	r.mu.Unlock()
	if !ok {
		closeAll(files)
		_ = st.close()
		return nil, errors.New("state database: the commit at start failed")
	}
	log.Info("state loaded", "queue", len(r.local), "peer_queue", len(r.copyOfPeer), "synced", len(r.synced),
		"sieve_ready", r.sieveReady, "first_sweep", r.firstSweep, "event_files", len(files))
	return r, nil
}

// Reload reads the link's certificate, key and CA files and the doveadm secret
// file again, as SIGHUP asks, and asks doveconf again how dsync checks
// certificates.
func (r *Replicator) Reload() {
	err := r.tf.load(true)
	r.dv.reloadSecret()
	r.probeMu.Lock()
	r.dsyncConf = nil
	r.probeGen++
	r.probeMu.Unlock()
	r.peer.http.CloseIdleConnections()
	if err != nil {
		r.log.Error("reload: the link's TLS files", "err", err)
		return
	}
	r.log.Info("reloaded the link's TLS files and the doveadm secret")
}

// heldByDovecot is the open-file check: a rotated file is free only when the
// Dovecot master is visible in procDir and no process there holds the file.
func (r *Replicator) heldByDovecot(procDir, name string, dev, ino uint64) (bool, error) {
	if r.baseDir == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := exec.CommandContext(ctx, r.cfg.Dovecot.Doveconf, "-c", r.cfg.Dovecot.Config, "-h", "base_dir").Output() // #nosec G204 -- runs the doveconf named in the operator's config, without a shell
		cancel()
		dir := strings.TrimSpace(string(out))
		if err != nil {
			return true, fmt.Errorf("doveconf -h base_dir: %w", err)
		}
		if dir == "" {
			return true, errors.New("doveconf -h base_dir printed nothing")
		}
		r.baseDir = dir
	}
	if err := masterRunning(procDir, r.baseDir); err != nil {
		return true, err
	}
	return heldOpen(procDir, name, dev, ino)
}

// initiator is the side with the lower ID: it starts every hello.
func (r *Replicator) initiator() bool { return r.cfg.ID < r.cfg.Peer.ID }

func (r *Replicator) lowerID() string {
	if r.initiator() {
		return r.cfg.ID
	}
	return r.cfg.Peer.ID
}

// changedLocked arms the commit timer for a change that the other side does not
// hold. A change it holds, or has acked, waits for the next commit.
func (r *Replicator) changedLocked(held bool) {
	if held && r.cfg.Fsync.PeerAck {
		return
	}
	if r.cfg.Fsync.TTL == 0 {
		r.commitLocked("change")
		return
	}
	r.armLocked(r.cfg.Fsync.TTL)
}

func (r *Replicator) armLocked(d time.Duration) {
	if r.ttlArmed {
		return
	}
	r.ttlArmed = true
	gen := r.ttlGen
	time.AfterFunc(d, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.ttlArmed && r.ttlGen == gen {
			r.commitLocked("ttl")
		}
	})
}

// held is whether a change made now is one the other side holds or will ack:
// true while the link is up.
func (r *Replicator) heldLocked() bool { return r.linkUp }

func (r *Replicator) dirtyLocked() bool {
	return len(r.dLocal) > 0 || len(r.dPeer) > 0 || len(r.dSynced) > 0 || r.dFiles || r.dSweep || r.dFirstSweep || r.dMarkSeq ||
		len(r.dExpect) > 0 || len(r.dPeerGens) > 0 || len(r.dPeerMarks) > 0 || r.dDBID || r.dPeerDB || r.dStarts
}

// markSeqJump is how far mark_seq moves on at each start.
const markSeqJump = 1 << 32

// maxStarts bounds the process starts a state database lists. A start that
// would list more takes a new database ID, which needs only its own.
const maxStarts = 1000

// expectKeep is how long an expected event stays in the state database after
// its window ended, counted from the newest start_time the reader read, or from
// the clock when that is earlier. Before the reader read a start_time nothing
// is pruned, unless the events carry none, when the clock counts.
const expectKeep = time.Hour

// commitLocked writes the batch in one transaction and reports whether the
// state on disk is now current.
func (r *Replicator) commitLocked(reason string) bool {
	if r.dead {
		return false
	}
	r.ttlArmed = false
	r.ttlGen++
	if !r.lastEvent.IsZero() || r.noTimeWarned {
		cut := time.Now()
		if !r.lastEvent.IsZero() && r.lastEvent.Before(cut) {
			cut = r.lastEvent
		}
		cut = cut.Add(-expectKeep)
		for k, x := range r.expected {
			if x.End.Before(cut) {
				delete(r.expected, k)
				r.dExpect[k] = true
			}
		}
	}
	if !r.dirtyLocked() {
		return true
	}
	b := &batch{local: map[string]*storedEntry{}, peer: map[string]*storedEntry{}, synced: map[string]*time.Time{},
		expect: map[string]*expectation{}, peerGens: map[string]peerGen{}, peerMarks: map[string]peerMark{}}
	for u := range r.dLocal {
		if e := r.local[u]; e != nil {
			b.local[u] = &storedEntry{Queued: e.queued, Priority: e.priority, SieveBy: e.sieveBy}
		} else {
			b.local[u] = nil
		}
	}
	for u := range r.dPeer {
		if p := r.copyOfPeer[u]; p != nil {
			b.peer[u] = &storedEntry{Queued: p.queued, Priority: p.priority, SieveBy: p.sieveBy}
		} else {
			b.peer[u] = nil
		}
	}
	for u := range r.dSynced {
		if t, ok := r.synced[u]; ok {
			b.synced[u] = &t
		} else {
			b.synced[u] = nil
		}
	}
	if r.dFiles {
		b.filesSet = true
		for _, ef := range r.files {
			b.files = append(b.files, ef.rec)
		}
	}
	if r.dSweep {
		t := r.lastSweep
		b.lastSweep, b.stale = &t, r.stale
	}
	b.firstSweepDone = r.dFirstSweep
	if r.dMarkSeq {
		b.markSeq = r.markSeq
	}
	for k := range r.dExpect {
		if x := r.expected[k]; x != nil {
			c := *x
			b.expect[k] = &c
		} else {
			b.expect[k] = nil
		}
	}
	for db := range r.dPeerGens {
		b.peerGens[db] = r.peerGens[db]
	}
	for db := range r.dPeerMarks {
		b.peerMarks[db] = r.peerMarks[db]
	}
	if r.dDBID {
		b.dbID = r.dbID
	}
	if r.dPeerDB {
		b.peerDB = r.peerDB
	}
	if r.dStarts {
		b.starts, b.startsSet = slices.Clone(r.starts), true
	}
	if err := r.st.commit(b); err != nil {
		r.log.Error("state database commit failed; retrying", "reason", reason, "err", err)
		r.m.commitErrors.Inc()
		d := r.cfg.Fsync.TTL
		if d == 0 {
			d = time.Second
		}
		r.armLocked(d)
		return false
	}
	r.m.commits.WithLabelValues(reason).Inc()
	if b.dbID != "" {
		r.st.id = b.dbID
	}
	clear(r.dLocal)
	clear(r.dPeer)
	clear(r.dSynced)
	clear(r.dExpect)
	clear(r.dPeerGens)
	clear(r.dPeerMarks)
	r.dFiles, r.dSweep, r.dFirstSweep, r.dMarkSeq, r.dDBID, r.dPeerDB, r.dStarts = false, false, false, false, false, false, false
	return true
}

// saveSieve commits changed sieve lists at once, outside the batch, and says
// how many it saved: a list older than the saved one is not.
func (r *Replicator) saveSieve(lists map[string]*SieveList, setReady bool) (int, error) {
	n, err := r.st.putSieve(lists, setReady)
	if err != nil {
		r.m.commitErrors.Inc()
		return 0, err
	}
	r.m.commits.WithLabelValues("sieve").Inc()
	return n, nil
}

func (r *Replicator) enqueueLocked(it intent) {
	if r.dead {
		return
	}
	r.outbox = append(r.outbox, it)
	signal(r.outSig)
}

// eventLocked handles a change event for user; sieve is the Sieve change it
// made, if any. A user the other side holds gets an entry here as well: its queue
// message tells the other side of the event, and the entry goes once the other
// side answers that it keeps the user. With the link down the user also stays in
// the copy, as a user with changes stuck on the other side, and the next hello
// settles who keeps it.
func (r *Replicator) eventLocked(user string, t time.Time, sieve *sieveMark) {
	var mark []sieveMark
	if sieve != nil {
		r.markSeq++
		r.dMarkSeq = true
		m := *sieve
		m.Side, m.DB, m.Seq = r.cfg.ID, r.dbID, r.markSeq
		mark = []sieveMark{m}
	}
	if e := r.local[user]; e != nil {
		e.event(t)
		if marks := unionMarks(e.sieveBy, mark); !marksEqual(marks, e.sieveBy) {
			// The other side's copy lacks this mark, so it is not held there.
			e.sieveBy = marks
			r.dLocal[user] = true
			r.changedLocked(false)
		}
		signal(r.workSig)
		return
	}
	e := newEntry(user, t)
	e.sieveBy = mark
	r.local[user] = e
	r.dLocal[user] = true
	if r.linkUp {
		r.enqueueLocked(intent{kind: kindQueue, user: user})
	}
	r.changedLocked(r.heldLocked())
	signal(r.workSig)
}

// linkDownLocked marks the other side as gone. Changes it acked but this side has
// not committed go to disk at once, and later changes start the ttl.
func (r *Replicator) linkDownLocked(why string, err error) {
	if !r.linkUp {
		return
	}
	r.linkUp, r.linkID = false, ""
	r.m.linkUp.Set(0)
	r.log.Warn("link to peer down", "why", why, "err", err)
	r.dropOutboxLocked()
	if r.dirtyLocked() {
		r.commitLocked("peer_down")
	}
	for _, e := range r.local {
		e.acked = false
	}
	signal(r.workSig)
}

// dropOutboxLocked keeps only the sieve lists and the clears: a hello carries the
// queues and the sync times, but not the lists, nor the marks a sync used.
func (r *Replicator) dropOutboxLocked() {
	kept := r.outbox[:0]
	for _, it := range r.outbox {
		if it.kind == kindSieve || it.kind == kindClear {
			kept = append(kept, it)
		}
	}
	r.outbox = kept
}

// outboxRemovesLocked are the marks the clears still in the outbox name.
func (r *Replicator) outboxRemovesLocked() []sieveMark {
	var done []sieveMark
	for _, it := range r.outbox {
		if it.kind == kindClear {
			done = append(done, it.removes...)
		}
	}
	return done
}

// keepMarksLocked drops the marks that no longer count: the other side's marks
// from another state database than the one its latest hello named, this side's
// own from another database than its current one, and with outbox set the marks
// a clear still in the outbox names.
func (r *Replicator) keepMarksLocked(marks []sieveMark, outbox bool) []sieveMark {
	var done []sieveMark
	if outbox {
		done = r.outboxRemovesLocked()
	}
	return r.keepMarksDoneLocked(marks, done)
}

// keepMarksDoneLocked is keepMarksLocked with done the marks that clears name.
func (r *Replicator) keepMarksDoneLocked(marks, done []sieveMark) []sieveMark {
	if len(marks) == 0 {
		return marks
	}
	out := slices.DeleteFunc(slices.Clone(marks), func(m sieveMark) bool {
		switch {
		case m.Side == r.cfg.ID && m.DB != r.dbID:
			return true
		case m.Side == r.cfg.Peer.ID && m.DB != r.peerDB:
			return true
		case m.Side != r.cfg.ID && m.Side != r.cfg.Peer.ID:
			return true
		}
		return slices.ContainsFunc(done, m.same)
	})
	if len(out) == 0 {
		return nil
	}
	return out
}

// keepStateMarksLocked applies keepMarksLocked to the marks on this side's queue
// entries and on its copy of the other side's queue, as a hello settles them.
// extra are more marks to drop: the ones the other side's outbox clears name.
func (r *Replicator) keepStateMarksLocked(extra []sieveMark) {
	done := append(r.outboxRemovesLocked(), extra...)
	for u, e := range r.local {
		if m := r.keepMarksDoneLocked(e.sieveBy, done); !marksEqual(m, e.sieveBy) {
			e.sieveBy = m
			r.dLocal[u] = true
		}
	}
	for u, p := range r.copyOfPeer {
		if m := r.keepMarksDoneLocked(p.sieveBy, done); !marksEqual(m, p.sieveBy) {
			p.sieveBy = m
			r.dPeer[u] = true
		}
	}
}

// notePeerGenLocked records gen, a db_gen the other side's database db sent from
// its process inc, if it is the highest seen from that database, and commits the
// record at once, so a crash cannot lose it. That commit adds nothing to db_gen.
// When it fails, the next commit writes the record.
func (r *Replicator) notePeerGenLocked(db string, gen uint64, inc string) {
	if db == "" || gen <= r.peerGens[db].Gen {
		return
	}
	r.peerGens[db] = peerGen{Gen: gen, Inc: inc}
	if r.dead {
		r.dPeerGens[db] = true
		return
	}
	if err := r.st.putPeerGen(db, r.peerGens[db]); err != nil {
		r.log.Error("saving the peer's db_gen failed; the next commit saves it", "db", db, "err", err)
		r.m.commitErrors.Inc()
		r.dPeerGens[db] = true
		r.armLocked(cmp.Or(r.cfg.Fsync.TTL, time.Second))
		return
	}
	r.m.commits.WithLabelValues("peer_gen").Inc()
}

// trimStartsLocked keeps only this process's start, once a hello passed both
// ways: the other side checked every start before it. The shorter list commits
// within one ttl, so a process that keeps crashing after its hellos pass does
// not grow the list on disk toward maxStarts.
func (r *Replicator) trimStartsLocked() {
	if len(r.starts) > 1 {
		r.starts, r.dStarts = slices.Clone(r.starts[len(r.starts)-1:]), true
		r.changedLocked(false)
	}
}

// notePeerMarksLocked records, for each of the other side's state databases, the
// highest number among the other side's marks in marks, which the other side's
// process inc sent. It goes to disk with the next commit, the one that also
// writes the entries these marks are on.
func (r *Replicator) notePeerMarksLocked(marks []sieveMark, inc string) {
	for _, m := range marks {
		if m.Side != r.cfg.Peer.ID || m.DB == "" || m.Seq <= r.peerMarks[m.DB].Seq {
			continue
		}
		r.peerMarks[m.DB] = peerMark{Seq: m.Seq, Inc: inc}
		r.dPeerMarks[m.DB] = true
	}
}

// newDBIDLocked gives this side's state database a new ID once a hello showed
// that the database was rolled back; why says how. The marks this process
// recorded, numbered above markBase, take the new ID and keep their numbers.
// Every other mark goes, as with a new ID at open. It reports whether the new ID
// is on disk, and returns undo, which puts the old ID and marks back in memory.
func (r *Replicator) newDBIDLocked(why string) (ok bool, undo func()) {
	old, oldPending := r.dbID, r.dDBID
	oldLocal, oldPeer := map[string][]sieveMark{}, map[string][]sieveMark{}
	undo = func() {
		r.dbID, r.dDBID = old, oldPending
		for u, m := range oldLocal {
			if e := r.local[u]; e != nil {
				e.sieveBy = m
			}
		}
		for u, m := range oldPeer {
			if p := r.copyOfPeer[u]; p != nil {
				p.sieveBy = m
			}
		}
		r.log.Warn("the new state database ID was not saved; keeping the old one", "db", old)
	}
	r.dbID, r.dDBID = rand.Text(), true
	kept, dropped := 0, 0
	keep := func(marks []sieveMark) []sieveMark {
		var out []sieveMark
		for _, m := range marks {
			if m.Side == r.cfg.ID && m.DB == old && m.Seq > r.markBase {
				m.DB = r.dbID
				out = append(out, m)
				continue
			}
			dropped++
		}
		kept += len(out)
		return out
	}
	for u, e := range r.local {
		if len(e.sieveBy) > 0 {
			oldLocal[u] = e.sieveBy
			e.sieveBy = keep(e.sieveBy)
			r.dLocal[u] = true
		}
	}
	for u, p := range r.copyOfPeer {
		if len(p.sieveBy) > 0 {
			oldPeer[u] = p.sieveBy
			p.sieveBy = keep(p.sieveBy)
			r.dPeer[u] = true
		}
	}
	r.log.Warn(why+"; it takes a new ID, keeps the Sieve marks this process recorded and drops the others",
		"old_db", old, "db", r.dbID, "kept", kept, "dropped", dropped)
	return r.commitLocked("new_db"), undo
}

// setPeerDBLocked records db as the other side's current state database, from
// its hello or hello answer. A new one commits at once, so a restart's first
// hello names it.
func (r *Replicator) setPeerDBLocked(db string) {
	if db == r.peerDB {
		return
	}
	r.peerDB, r.dPeerDB = db, true
	r.commitLocked("peer_db")
}

func (r *Replicator) readyLocked() bool {
	return r.linkUp && r.sieveReady && r.localOK && r.peerOK && r.peerTCPOK && !r.probeNeeded && !r.stopping
}

// shutdownGrace is how long a stop waits for running syncs before it cancels
// them. Tests shorten it.
var shutdownGrace = 20 * time.Second

// Run runs the replicator until ctx ends, then drains it.
func (r *Replicator) Run(ctx context.Context) (err error) {
	defer func() {
		if cerr := r.st.close(); err == nil {
			err = cerr
		}
	}()
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		closeAll(r.files)
	}()
	srv, err := r.listen(ctx)
	if err != nil {
		return err
	}
	msrv, err := r.serveMetrics(ctx)
	if err != nil {
		r.linkClosing()
		_ = srv.Close()
		return err
	}
	if r.firstSweep {
		r.firstSweepAtStart(ctx)
	}
	work, cancelWork := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var syncs sync.WaitGroup
	loops := []func(context.Context){r.readLoop, r.senderLoop, r.probeLoop, r.sweepLoop}
	for _, f := range loops {
		wg.Add(1)
		go func() { defer wg.Done(); f(ctx) }()
	}
	wg.Add(1)
	go func() { defer wg.Done(); r.dispatchLoop(ctx, work, &syncs) }()
	<-ctx.Done()
	if r.crash.Load() {
		r.mu.Lock()
		r.dead, r.stopping = true, true
		r.mu.Unlock()
		cancelWork()
		r.linkClosing()
		_ = srv.Close()
		if msrv != nil {
			_ = msrv.Close()
		}
		wg.Wait()
		r.log.Info("crashed")
		return nil
	}
	r.log.Info("stopping; waiting for running syncs")
	r.mu.Lock()
	r.stopping = true
	r.mu.Unlock()
	done := make(chan struct{})
	go func() { syncs.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(shutdownGrace):
		r.log.Warn("syncs still running at shutdown; canceling them", "after", shutdownGrace)
		cancelWork()
		<-done
	}
	wg.Wait()
	cancelWork()
	r.flushOutbox()
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	r.linkClosing()
	_ = srv.Shutdown(shut)
	if msrv != nil {
		_ = msrv.Shutdown(shut)
	}
	cancel()
	r.mu.Lock()
	r.commitLocked("shutdown")
	r.mu.Unlock()
	r.log.Info("stopped")
	return nil
}
