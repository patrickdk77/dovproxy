package replicate

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"dovproxy/internal/doveconf"
)

var probeEvery = 2 * time.Second

// maxChangedRuns is how many syncs in a row that end as changed run again at
// once; after that the user backs off as after a failure.
const maxChangedRuns = 3

type resultKind string

const (
	resOK      resultKind = "ok"
	resChanged resultKind = "changed"
	resNoUser  resultKind = "unknown_user"
	resOutage  resultKind = "unreachable"
	resFailed  resultKind = "failed"
)

type syncResult struct {
	kind         resultKind
	err          error
	sieve        *SieveList
	sieveChanged bool
	// listsAgree is set when both sides' Sieve lists matched after the sync, so
	// the saved list is current. again asks for one more sync because they did
	// not, or could not be read.
	listsAgree bool
	again      bool
	// noSync is set when the sync ended before dsync ran, so it saves no sync
	// time.
	noSync bool
	// raced is set when a script changed while the sync read it. The change's own
	// event comes after the reader's poll, so the sync runs again after the
	// debounce, not at once.
	raced bool
	// used are the Sieve marks the sync planned with. They leave the entry when
	// both sides' lists agree after the sync.
	used []sieveMark
}

// failKind sorts a failed step: user unknown on one side, a script that changed
// while it was read, an outage of the local doveadm, of the other side's doveadm
// listener or of the link, or a failure of this user's sync. Exit 75 is an
// outage only when the probe of the other side's listener fails right after it,
// and a dropped doveadm call only when a ping of the API gets no answer either.
func (r *Replicator) failKind(ctx context.Context, err error) resultKind {
	var ue *UnreachableError
	var pe *peerError
	var sg *scriptGoneError
	switch {
	case errors.As(err, &sg):
		return resChanged
	case exitCode(err) == exitNoUser:
		return resNoUser
	case exitCode(err) == exitTempFail:
		if r.probeListener(ctx) != nil {
			return resOutage
		}
		return resFailed
	case errors.As(err, &ue):
		if r.dv.Ping(ctx) != nil {
			return resOutage
		}
		return resFailed
	case errors.As(err, &pe), errors.Is(err, errNeedHello):
		return resOutage
	}
	return resFailed
}

func (r *Replicator) backoff(n int) time.Duration {
	d := r.cfg.Sync.Backoff.Min
	for i := 1; i < n && d < r.cfg.Sync.Backoff.Max; i++ {
		d *= 2
	}
	return min(d, r.cfg.Sync.Backoff.Max)
}

// dispatchLoop starts the due syncs while the worker is not paused. A user's
// entry runs only once the other side has acked it, so the two sides never sync
// one user at once. Entries taken over from a side that went down run first.
func (r *Replicator) dispatchLoop(ctx, work context.Context, syncs *sync.WaitGroup) {
	for {
		r.mu.Lock()
		var starts []string
		var next time.Time
		now := time.Now()
		if r.readyLocked() {
			var due []*entry
			for _, e := range r.local {
				if !e.acked || e.running {
					continue
				}
				if r.refuseLocked(e.user, "queue") {
					delete(r.local, e.user)
					r.dLocal[e.user] = true
					r.enqueueLocked(intent{kind: kindClear, user: e.user})
					r.changedLocked(r.heldLocked())
					continue
				}
				if d := e.due(); !d.After(now) {
					due = append(due, e)
				} else if next.IsZero() || d.Before(next) {
					next = d
				}
			}
			slices.SortFunc(due, func(a, b *entry) int {
				if a.priority != b.priority {
					if a.priority {
						return -1
					}
					return 1
				}
				if c := a.due().Compare(b.due()); c != 0 {
					return c
				}
				return cmp.Compare(a.user, b.user)
			})
			for _, e := range due {
				if r.running >= r.cfg.Sync.Parallel {
					break
				}
				e.running, e.rerun = true, false
				r.running++
				syncs.Add(1)
				starts = append(starts, e.user)
			}
		}
		r.mu.Unlock()
		for _, u := range starts {
			r.log.Info("sync start", "user", u)
			go func() {
				defer syncs.Done()
				r.syncUser(work, u)
			}()
		}
		wait := probeEvery
		if !next.IsZero() {
			wait = min(wait, time.Until(next))
		}
		select {
		case <-ctx.Done():
			return
		case <-r.workSig:
		case <-time.After(wait):
		}
	}
}

// syncUser runs one sync. A sync canceled at shutdown leaves the entry as it
// was, for the next start.
func (r *Replicator) syncUser(ctx context.Context, user string) {
	t0 := time.Now()
	res := r.syncOnce(ctx, user, t0)
	took := time.Since(t0)
	if ctx.Err() != nil && res.err != nil {
		r.log.Warn("sync canceled at shutdown; the next start syncs the user again", "user", user, "took", took, "err", res.err)
		r.mu.Lock()
		if e := r.local[user]; e != nil {
			e.running = false
			r.dLocal[user] = true
		}
		r.running--
		r.mu.Unlock()
		return
	}
	r.m.syncs.WithLabelValues(string(res.kind)).Inc()
	r.m.syncSeconds.Observe(took.Seconds())
	switch {
	case res.err != nil && res.kind != resChanged:
		r.log.Warn("sync done", "user", user, "result", res.kind, "took", took, "err", res.err)
	case res.err != nil:
		r.log.Info("sync done", "user", user, "result", res.kind, "took", took, "err", res.err)
	default:
		r.log.Info("sync done", "user", user, "result", res.kind, "took", took)
	}
	r.mu.Lock()
	r.finishLocked(user, t0, res)
	r.running--
	r.mu.Unlock()
	signal(r.workSig)
}

// marksNow are the Sieve marks on user's entry now.
func (r *Replicator) marksNow(user string) []sieveMark {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.local[user]; e != nil {
		return slices.Clone(e.sieveBy)
	}
	return nil
}

// peerDBNow is the other side's state database ID from its latest hello.
func (r *Replicator) peerDBNow() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.peerDB
}

// syncOnce replays the Sieve changes dsync would undo, runs the full sync, and
// reads the scripts it leaves. Each call to the other side carries the link as
// it is then, since a hello during the sync changes it.
func (r *Replicator) syncOnce(ctx context.Context, user string, t0 time.Time) syncResult {
	var used []sieveMark
	fail := func(step string, err error) syncResult {
		var sg *scriptGoneError
		return syncResult{kind: r.failKind(ctx, err), err: fmt.Errorf("%s: %w", step, err), noSync: true, raced: errors.As(err, &sg), used: used}
	}
	saved, serr := r.st.sieve(user)
	if serr != nil {
		return syncResult{kind: resFailed, err: fmt.Errorf("saved sieve list: %w", serr)}
	}
	theirs, theirSaved, perr := r.peer.sieveList(ctx, r.currentLink(), user)
	if perr != nil && exitCode(perr) != exitNoUser {
		return fail("sieve list on the peer", perr)
	}
	// The other side may hold a newer list than this one: one it saved after a
	// sync and had not sent when it stopped.
	if theirSaved != nil && (saved == nil || theirSaved.Gen > saved.Gen) {
		if _, err := r.saveSieve(map[string]*SieveList{user: theirSaved}, false); err != nil {
			return syncResult{kind: resFailed, err: fmt.Errorf("saving the peer's sieve list: %w", err)}
		}
		saved = theirSaved
	}
	// seen are the changes on the other side that the sync saw itself, between
	// two reads of its list.
	var seen []sieveMark
	if !saved.empty() && perr == nil {
		mine, err := readSieve(ctx, r.dv, user)
		if err != nil && exitCode(err) != exitNoUser {
			return fail("sieve list here", err)
		}
		if err == nil {
			for round := 0; ; round++ {
				marks := r.marksNow(user)
				for _, m := range marks {
					if !slices.ContainsFunc(used, m.same) {
						used = append(used, m)
					}
				}
				all := unionMarks(marks, seen)
				here, there, mineAfter, theirsAfter := planSieve(saved, mine, theirs, marksBy(all, r.cfg.ID), marksBy(all, r.cfg.Peer.ID))
				if len(there) > 0 {
					r.log.Info("sieve replay on the peer", "user", user, "ops", fmt.Sprint(there))
					if err := r.peer.sieveApply(ctx, r.currentLink(), user, there); err != nil {
						return fail("sieve replay on the peer", err)
					}
				}
				if len(here) > 0 {
					r.log.Info("sieve replay here", "user", user, "ops", fmt.Sprint(here))
					if err := r.applySieve(ctx, user, here); err != nil {
						return fail("sieve replay here", err)
					}
					for _, op := range here {
						r.m.sieveOps.WithLabelValues(op.Op).Inc()
					}
				}
				// A Sieve change on the other side since its list was read would come
				// back with dsync, which carries no delete.
				cur, _, err := r.peer.sieveList(ctx, r.currentLink(), user)
				if err != nil {
					if exitCode(err) == exitNoUser {
						break
					}
					return fail("sieve list on the peer", err)
				}
				if cur.same(theirsAfter) {
					break
				}
				if round == 2 {
					r.log.Warn("sieve scripts on the peer keep changing; running the sync", "user", user)
					break
				}
				r.log.Info("sieve scripts changed on the peer during the sync; planning again", "user", user)
				seen = unionMarks(seen, observedMarks(r.cfg.Peer.ID, r.peerDBNow(), theirsAfter, cur))
				mine, theirs = mineAfter, cur
			}
		}
	}
	kind := resOK
	if err := r.dv.Sync(ctx, user, r.dest); err != nil {
		switch {
		case exitCode(err) == exitChanged:
			kind = resChanged
		case exitCode(err) == exitNoUser:
			res := syncResult{kind: resNoUser, err: fmt.Errorf("sync: %w", err), used: used}
			cleared := &SieveList{Gen: saved.next(), Time: t0}
			n, serr := r.saveSieve(map[string]*SieveList{user: cleared}, false)
			if serr != nil {
				r.log.Error("clearing the saved sieve list failed", "user", user, "err", serr)
			}
			res.sieve, res.sieveChanged = cleared, n > 0
			return res
		default:
			return syncResult{kind: r.failKind(ctx, err), err: fmt.Errorf("sync: %w", err), used: used}
		}
	}
	res := syncResult{kind: kind, used: used}
	var sg *scriptGoneError
	after, err := readSieve(ctx, r.dv, user)
	if errors.As(err, &sg) {
		res.kind, res.raced, res.err = resChanged, true, fmt.Errorf("sieve list here after the sync: %w", err)
		return res
	}
	if err != nil {
		r.log.Warn("sieve list after the sync failed; keeping the saved one and syncing again", "user", user, "err", err)
		res.again = true
		return res
	}
	theirs, _, err = r.peer.sieveList(ctx, r.currentLink(), user)
	if errors.As(err, &sg) {
		res.kind, res.raced, res.err = resChanged, true, fmt.Errorf("sieve list on the peer after the sync: %w", err)
		return res
	}
	if err != nil {
		r.log.Warn("the peer's sieve list after the sync failed; keeping the saved one and syncing again", "user", user, "err", err)
		res.again = true
		return res
	}
	if !theirs.same(after) {
		// dsync leaves a side whose scripts went with no event without the
		// activation; the side that recorded no activation change gets it back.
		now := unionMarks(r.marksNow(user), seen)
		if ops := restoreOp(saved, after, theirs, marksBy(now, r.cfg.ID)); len(ops) > 0 {
			if err = r.applySieve(ctx, user, ops); err != nil {
				res = fail("sieve activation restore here", err)
				res.noSync = false
				return res
			}
			r.log.Info("sieve activation restored here", "user", user, "ops", fmt.Sprint(ops))
			for _, op := range ops {
				r.m.sieveOps.WithLabelValues(op.Op).Inc()
			}
		} else if ops := restoreOp(saved, theirs, after, marksBy(now, r.cfg.Peer.ID)); len(ops) > 0 {
			if err = r.peer.sieveApply(ctx, r.currentLink(), user, ops); err != nil {
				res = fail("sieve activation restore on the peer", err)
				res.noSync = false
				return res
			}
			r.log.Info("sieve activation restored on the peer", "user", user, "ops", fmt.Sprint(ops))
		}
	}
	if !theirs.same(after) {
		r.log.Warn("sieve scripts differ after the sync; keeping the saved list and syncing again", "user", user, "here", fmt.Sprint(*after), "peer", fmt.Sprint(*theirs))
		res.again = true
		return res
	}
	res.listsAgree = true
	if after.same(saved) {
		return res
	}
	after.Gen, after.Time = saved.next(), t0
	n, err := r.saveSieve(map[string]*SieveList{user: after}, false)
	if err != nil {
		r.log.Error("saving the sieve list failed", "user", user, "err", err)
		return syncResult{kind: resFailed, err: fmt.Errorf("saving the sieve list: %w", err), used: used}
	}
	if n == 0 {
		r.log.Warn("sieve list not saved: the saved one is newer", "user", user, "gen", after.Gen)
		return res
	}
	res.sieve, res.sieveChanged = after, true
	return res
}

// finishLocked records a sync's result. When both sides' Sieve lists agreed
// after it, the marks it planned with leave the entry; marks recorded since stay.
func (r *Replicator) finishLocked(user string, t0 time.Time, res syncResult) {
	e := r.local[user]
	if e == nil {
		return
	}
	e.running = false
	rerun := e.rerun
	if res.kind != resChanged {
		e.changedRuns = 0
	}
	fold := func() {
		if rerun {
			if e.first.IsZero() || e.rFirst.Before(e.first) {
				e.first = e.rFirst
			}
			if e.rLast.After(e.last) {
				e.last = e.rLast
			}
			e.rerun = false
		}
	}
	// again keeps the entry for one more sync; rerun for the events of the sync.
	// After a script race the entry waits the debounce from now at least, so the
	// event of the change that caused it is read first.
	keep := func(again, atOnce bool) {
		now := time.Now()
		switch {
		case rerun:
			e.first, e.last, e.queued = e.rFirst, e.rLast, e.rFirst
			if res.raced {
				e.first = now
				if now.After(e.last) {
					e.last = now
				}
			}
		case atOnce:
			e.first, e.last, e.queued = now.Add(-quietFor), now.Add(-quietFor), now
		default:
			e.first, e.last, e.queued = now, now, now
		}
		e.rerun, e.again = false, again
		e.failures, e.nextTry, e.outage, e.priority = 0, time.Time{}, false, false
		r.dLocal[user] = true
	}
	now := time.Now()
	switch res.kind {
	case resOK, resChanged:
		synced := t0
		if res.noSync {
			synced = time.Time{}
		} else if t0.After(r.synced[user]) {
			r.synced[user] = t0
			r.dSynced[user] = true
		}
		r.ownLeaveLocked(user, ownGoSynced)
		if res.sieveChanged {
			r.enqueueLocked(intent{kind: kindSieve, user: user, sieve: res.sieve})
		}
		var removes []sieveMark
		if res.listsAgree {
			removes = res.used
			if marks := removeMarks(e.sieveBy, res.used); !marksEqual(marks, e.sieveBy) {
				e.sieveBy = marks
				r.dLocal[user] = true
			}
		}
		again := res.again && !e.again
		if res.again && e.again {
			r.log.Warn("sieve lists still differ after one more sync; keeping the saved list", "user", user)
		}
		changed := res.kind == resChanged
		if changed {
			e.changedRuns++
		}
		if rerun || again || changed {
			keep(again, changed && !res.raced && e.changedRuns <= maxChangedRuns)
			if changed && e.changedRuns > maxChangedRuns {
				if e.changedRuns == maxChangedRuns+1 {
					r.log.Warn("syncs keep ending as changed; backing off", "user", user, "in_a_row", e.changedRuns)
				}
				e.nextTry = now.Add(r.backoff(e.changedRuns - maxChangedRuns))
			}
			r.enqueueLocked(intent{kind: kindClear, user: user, synced: synced, rerun: true, queued: e.queued, sieveBy: e.sieveBy, removes: removes})
		} else {
			delete(r.local, user)
			r.dLocal[user] = true
			r.enqueueLocked(intent{kind: kindClear, user: user, synced: synced, removes: removes})
		}
		r.changedLocked(r.heldLocked())
	case resNoUser:
		r.ownLeaveLocked(user, ownGoNoUser)
		if _, ok := r.synced[user]; ok {
			delete(r.synced, user)
			r.dSynced[user] = true
		}
		if res.sieveChanged {
			r.enqueueLocked(intent{kind: kindSieve, user: user, sieve: res.sieve})
		}
		if rerun {
			keep(false, false)
			r.enqueueLocked(intent{kind: kindClear, user: user, synced: t0, forget: true, rerun: true, queued: e.queued, sieveBy: e.sieveBy})
		} else {
			delete(r.local, user)
			r.dLocal[user] = true
			r.enqueueLocked(intent{kind: kindClear, user: user, synced: t0, forget: true})
		}
		r.changedLocked(r.heldLocked())
	case resOutage:
		fold()
		e.failures++
		e.outage = true
		e.nextTry = now.Add(r.backoff(e.failures))
		r.probeNeeded = true
		signal(r.probeSig)
	default:
		fold()
		e.failures++
		e.outage = false
		e.nextTry = now.Add(r.backoff(e.failures))
	}
}

// probeDoveadm checks the other side's doveadm listener the way dsync starts on
// it: TLS for tcps:, then the doveadm VERSION line and the server's reply. It
// closes before the login, which Dovecot does not log. For tcps: the TLS client
// is OpenSSL's, set up from conf as dsync's is, and it checks the listener's
// certificate when conf says dsync does.
func probeDoveadm(ctx context.Context, dest string, conf *dsyncTLS) error {
	scheme, addr, _ := strings.Cut(dest, ":")
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		if err = c.SetDeadline(dl); err != nil {
			return err
		}
	}
	var rw io.ReadWriter = c
	if scheme == "tcps" {
		if VerifyListenerCert == nil || conf == nil {
			return errors.New("no OpenSSL TLS client is linked in")
		}
		set := conf.set
		set.Host = dsyncHost(addr)
		var tc TLSClient
		if tc, err = VerifyListenerCert(set); err != nil {
			return err
		}
		defer tc.Free()
		t := &tlsConn{c: tc, conn: c, buf: make([]byte, 16<<10)}
		if err = t.handshake(); err != nil {
			return err
		}
		defer func() {
			tc.Shutdown()
			_ = t.flush()
		}()
		rw = t
	}
	if _, err = io.WriteString(rw, "VERSION\tdoveadm-server\t1\t4\n"); err != nil {
		return err
	}
	line, err := bufio.NewReader(rw).ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "VERSION\tdoveadm-client\t1\t") {
		return fmt.Errorf("doveadm listener %s answered %q", addr, strings.TrimSpace(line))
	}
	return nil
}

// TLSClient is a TLS client on memory buffers: the probe moves the bytes
// between it and the socket. Feed gives it what the socket read and Output takes
// what it wrote for the socket. Handshake reports done once the handshake and
// Dovecot's checks after it passed; until then it wants more bytes. Read and
// Write return 0 with no error when the client wants more bytes, and Read
// returns io.EOF when the server closed the TLS session.
type TLSClient interface {
	Feed(p []byte) error
	Output() []byte
	Handshake() (done bool, err error)
	Write(p []byte) (int, error)
	Read(p []byte) (int, error)
	Shutdown()
	Free()
}

// tlsConn runs a TLSClient over conn, within conn's deadline.
type tlsConn struct {
	c    TLSClient
	conn net.Conn
	buf  []byte
}

func (t *tlsConn) flush() error {
	if out := t.c.Output(); len(out) > 0 {
		_, err := t.conn.Write(out)
		return err
	}
	return nil
}

func (t *tlsConn) fill() error {
	n, err := t.conn.Read(t.buf)
	if n > 0 {
		return t.c.Feed(t.buf[:n])
	}
	if errors.Is(err, io.EOF) {
		return connClosedError{}
	}
	return err
}

type connClosedError struct{}

func (connClosedError) Error() string { return "Connection closed" }

func (t *tlsConn) handshake() error {
	for {
		done, err := t.c.Handshake()
		if ferr := t.flush(); err == nil {
			err = ferr
		}
		if err != nil || done {
			return err
		}
		if err := t.fill(); err != nil {
			return err
		}
	}
}

func (t *tlsConn) Write(p []byte) (int, error) {
	for {
		n, err := t.c.Write(p)
		if ferr := t.flush(); err == nil {
			err = ferr
		}
		if err != nil || n > 0 {
			return n, err
		}
		if err := t.fill(); err != nil {
			return 0, err
		}
	}
}

func (t *tlsConn) Read(p []byte) (int, error) {
	for {
		n, err := t.c.Read(p)
		if ferr := t.flush(); err == nil {
			err = ferr
		}
		if err != nil || n > 0 {
			return n, err
		}
		if err := t.fill(); err != nil {
			return 0, err
		}
	}
}

// dsyncHost is the host name dsync checks the listener's certificate against:
// the destination up to its last colon, as dsync_connect_tcp takes it.
func dsyncHost(addr string) string {
	if i := strings.LastIndexByte(addr, ':'); i >= 0 {
		return addr[:i]
	}
	return addr
}

// probeLoop checks the local doveadm, the other side's doveadm listener and the
// other replicator every probeEvery, and at once after a sync that looked like
// an outage. The worker runs only while all three answer. The first failed probe,
// and each new error text after it, is logged.
func (r *Replicator) probeLoop(ctx context.Context) {
	tick := time.NewTicker(probeEvery)
	defer tick.Stop()
	wasReady := false
	lastErr := ""
	for ctx.Err() == nil {
		localErr := r.dv.Ping(ctx)
		tcpErr := r.probeListener(ctx)
		answered := r.probePeer(ctx)
		r.mu.Lock()
		r.localOK, r.peerTCPOK, r.localChecked = localErr == nil, tcpErr == nil, true
		r.probeNeeded = false
		ready := r.readyLocked()
		var parts []string
		if localErr != nil {
			parts = append(parts, "local doveadm: "+errKey(localErr))
		}
		if tcpErr != nil {
			parts = append(parts, "peer doveadm listener: "+errKey(tcpErr))
		}
		peerDown := r.linkUp && answered && !r.peerOK
		if peerDown {
			parts = append(parts, "peer doveadm: down")
		}
		if probeErr := strings.Join(parts, "; "); probeErr == "" {
			lastErr = ""
		} else if probeErr != lastErr {
			lastErr = probeErr
			r.log.Warn("probe failed", "local_doveadm", localErr, "peer_doveadm_listener", tcpErr, "peer_doveadm", !peerDown)
		} else {
			r.log.Debug("probe failed", "err", probeErr)
		}
		if ready && !wasReady {
			for _, e := range r.local {
				if e.outage {
					e.failures, e.nextTry, e.outage = 0, time.Time{}, false
				}
			}
			r.log.Info("worker running", "queue", len(r.local))
		} else if !ready && wasReady {
			r.log.Warn("worker paused", "link", r.linkUp, "sieve_ready", r.sieveReady, "local_doveadm", localErr, "peer_doveadm_listener", tcpErr, "peer_doveadm", r.peerOK)
		}
		wasReady = ready
		r.mu.Unlock()
		signal(r.workSig)
		select {
		case <-ctx.Done():
		case <-tick.C:
		case <-r.probeSig:
		}
	}
}

// errKey is err's text with a net.OpError in it cut to its Op and Err, so two
// errors that differ only in their addresses, such as a new local port at each
// try, have one key.
func errKey(err error) string {
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Err != nil {
		return strings.Replace(err.Error(), oe.Error(), oe.Op+": "+oe.Err.Error(), 1)
	}
	return err.Error()
}

// dsyncTLS is how dsync sets up TLS to the other side's doveadm listener, from
// Dovecot's ssl_client settings; caFile, certFile and keyFile are the files the
// settings name, read again at each probe.
type dsyncTLS struct {
	set                       ListenerTLS
	caFile, certFile, keyFile string
}

// ListenerTLS is Dovecot's TLS client setup for dsync's connection to a doveadm
// listener: whether it requires a valid certificate, the CA file's content and
// the CA directory, the client certificate, key and key password, the protocol,
// cipher, curve and hash settings, ssl_options parsed into Compression and
// Tickets, ssl_crypto_device, and the host the certificate must match.
type ListenerTLS struct {
	Verify                                bool
	CA, CADir                             string
	Cert, Key, KeyPassword                string
	MinProtocol, CipherList, CipherSuites string
	CurveList, CertHashAlgo               string
	Compression, Tickets                  bool
	CryptoDevice                          string
	Host                                  string
}

// VerifyListenerCert makes the TLS client the probe drives for a tcps: listener:
// OpenSSL set up as Dovecot sets up dsync's client, which checks the listener's
// certificate as dsync does. dovproxy replicate sets it to ossl's client. The
// package does not link OpenSSL itself, so the lab tests that read its state
// database build on a host without OpenSSL 3.5.
var VerifyListenerCert func(set ListenerTLS) (TLSClient, error)

// settings reads the files d names into a copy of its setup.
func (d *dsyncTLS) settings() (*dsyncTLS, error) {
	c := *d
	for _, f := range []struct {
		key, path string
		to        *string
	}{{"ssl_client_ca_file", d.caFile, &c.set.CA}, {"ssl_client_cert_file", d.certFile, &c.set.Cert}, {"ssl_client_key_file", d.keyFile, &c.set.Key}} {
		if f.path == "" {
			continue
		}
		data, err := os.ReadFile(f.path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.key, err)
		}
		*f.to = string(data)
	}
	return &c, nil
}

// probeListener probes the other side's doveadm listener. For tcps: it sets up
// TLS as dsync would, with the settings dsync reads.
func (r *Replicator) probeListener(ctx context.Context) error {
	var conf *dsyncTLS
	if strings.HasPrefix(r.dest, "tcps:") {
		d, err := r.dsyncSettings(ctx)
		if err == nil {
			conf, err = d.settings()
		}
		if err != nil {
			return err
		}
	}
	return probeDoveadm(ctx, r.dest, conf)
}

// dsyncKeys are the settings dsync's TLS client takes from Dovecot's config.
var dsyncKeys = []string{"ssl_client_require_valid_cert", "ssl_client_ca_file", "ssl_client_ca_dir", "ssl_client_cert_file",
	"ssl_client_key_file", "ssl_client_key_password", "ssl_cipher_list", "ssl_min_protocol", "ssl_cipher_suites", "ssl_curve_list",
	"ssl_options", "ssl_peer_certificate_fingerprint_hash", "ssl_crypto_device"}

// dsyncSettings asks doveconf once how dsync sets up TLS to the other side.
// dsync runs in the doveadm process, so a setting inside protocol doveadm { }
// applies to it. Dovecot's client takes a setting from an ssl_client { } block
// first, an empty one included, then one set outside the block, then the
// block's default, then the default. doveconf -N prints every setting that was
// set, the block with the ssl_client_ settings' prefix cut off, and -d the
// defaults, where ssl_cipher_list's ssl_client default is "". The -N output
// settles a heredoc doveconf printed ambiguously as the proxy's loader does. A
// Reload while doveconf runs keeps the result from being stored.
func (r *Replicator) dsyncSettings(ctx context.Context) (*dsyncTLS, error) {
	r.probeMu.Lock()
	conf, gen := r.dsyncConf, r.probeGen
	r.probeMu.Unlock()
	if conf != nil {
		return conf, nil
	}
	dc := doveconf.ExecRunner{Path: r.cfg.Dovecot.Doveconf, Config: r.cfg.Dovecot.Config, Timeout: 10 * time.Second}
	run := func(settle bool, args ...string) (*doveconf.Block, error) {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(cctx, r.cfg.Dovecot.Doveconf, append([]string{"-c", r.cfg.Dovecot.Config}, args...)...).Output() // #nosec G204 -- runs the doveconf named in the operator's config, without a shell
		if err == nil {
			var b *doveconf.Block
			if settle {
				b, err = doveconf.SettleHeredocs(ctx, dc, doveconf.RunOpts{Raw: true}, out, []string{"-f", "protocol=doveadm"})
			} else {
				b, err = doveconf.Parse(out)
			}
			if err == nil {
				return b, nil
			}
		}
		return nil, fmt.Errorf("doveconf %s: %w", strings.Join(args, " "), err)
	}
	set, err := run(true, "-N", "-P", "-f", "protocol=doveadm")
	if err != nil {
		return nil, err
	}
	defs, err := run(false, append([]string{"-d", "-P", "-f", "protocol=doveadm", "ssl_client/"}, dsyncKeys...)...)
	if err != nil {
		return nil, err
	}
	vals := map[string]string{}
	for _, key := range dsyncKeys {
	levels:
		for _, b := range []*doveconf.Block{set, defs} {
			if c := b.Child("ssl_client", ""); c != nil {
				for _, k := range []string{key, strings.TrimPrefix(key, "ssl_client_")} {
					if v, ok := c.Get(k); ok {
						vals[key] = v
						break levels
					}
				}
			}
			if v, ok := b.Get(key); ok {
				vals[key] = v
				break
			}
		}
	}
	conf = &dsyncTLS{caFile: vals["ssl_client_ca_file"], certFile: vals["ssl_client_cert_file"], keyFile: vals["ssl_client_key_file"],
		set: ListenerTLS{Verify: vals["ssl_client_require_valid_cert"] == boolYes, CADir: vals["ssl_client_ca_dir"],
			KeyPassword: vals["ssl_client_key_password"], MinProtocol: vals["ssl_min_protocol"], CipherList: vals["ssl_cipher_list"],
			CipherSuites: vals["ssl_cipher_suites"], CurveList: vals["ssl_curve_list"], CertHashAlgo: vals["ssl_peer_certificate_fingerprint_hash"],
			CryptoDevice: vals["ssl_crypto_device"], Tickets: true}}
	// ssl_options as ssl_settings_check reads it; doveconf refuses an unknown flag.
	for _, opt := range strings.FieldsFunc(vals["ssl_options"], func(c rune) bool { return c == ' ' || c == ',' }) {
		switch strings.ToLower(opt) {
		case "compression":
			conf.set.Compression = true
		case "no_ticket":
			conf.set.Tickets = false
		}
	}
	r.probeMu.Lock()
	if r.probeGen == gen {
		r.dsyncConf = conf
	}
	r.probeMu.Unlock()
	return conf, nil
}
