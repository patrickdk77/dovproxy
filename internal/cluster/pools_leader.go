package cluster

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"dovproxy/internal/config"
	"dovproxy/internal/route"
)

// Syncer copies a user's mail from one backend to another for a move between pools:
// the old backend runs doveadm sync of the user to listener, the new backend's ssl
// doveadm listener.
type Syncer interface {
	Sync(ctx context.Context, from, to route.Backend, listener, user string) error
}

var errNoSyncer = errors.New("no doveadm client to copy mail between pools")

type noSyncer struct{}

func (noSyncer) Sync(context.Context, route.Backend, route.Backend, string, string) error {
	return errNoSyncer
}

func (n *Node) syncer() Syncer {
	if n.o.Syncer == nil {
		return noSyncer{}
	}
	return n.o.Syncer
}

// Failover targets, the values of the failover moves metric's target label.
const (
	targetPool   = "pool"
	targetMirror = "mirror"
)

// Move sync results, the values of the move syncs metric's result label.
const (
	syncOK     = "ok"
	syncFailed = "failed"
)

// leaderPools is what the leader keeps in memory for the pools: when each replicator
// last reported, since when an agent's reports leave out a backend it saw before, the
// moves whose copy is done, by the index of their copy step, what stops each running
// copy, and the agents each queued move waits for. claims serializes a replicator's
// report with the expiry of its claim.
type leaderPools struct {
	replicas map[string]time.Time
	unseen   map[[2]string]time.Time
	copied   map[string]uint64
	stops    map[string]context.CancelFunc
	waits    map[string]string
	claims   sync.Mutex
	// beforeStale, when set, runs before expireClaims commits a claim stale.
	beforeStale func(side string)
}

// listed is when, by this leader's clock, the agent listed the check files it last
// reported.
func (r *agentRecord) listed() time.Time { return r.renewed.Add(-r.report.Storage.SeesAge) }

// recordSees commits the check files a backend's agent reports seeing, in a listing
// taken at listed, when a storage check passed and the list changed. A backend the
// agent saw before stays in the list until its own agent has passed a storage check
// whose listing came after the first report that left it out, and the agent has
// listed the files again since then: until then it may be down, and a down backend
// stays in its pool.
func (n *Node) recordSees(ctx context.Context, ls *leaderState, id string, rep StorageReport, listed, now time.Time) {
	if rep.State != StorageReportOK {
		return
	}
	sees := normalizeIDs(rep.Sees, id)
	old, had := n.fsm.sees(id)
	if had {
		sees = n.keepUnseen(ls, id, old, sees, listed, now)
	}
	if had && slices.Equal(old, sees) {
		return
	}
	if _, _, err := n.apply(ctx, command{Op: opPoolSees, P: &poolCmd{ID: id, Sees: sees, At: now}}); err != nil {
		n.log.Warn("could not record the backend's storage pool", "backend", id, "err", err)
		return
	}
	n.log.Info("backend's fence agent reports the check files it sees", "backend", id, "sees", sees)
}

// keepUnseen returns sees, listed at listed, with each backend of old that it leaves
// out and that has not shown itself alive in a place the listing should have seen. A
// backend that left the table or was removed is not kept.
func (n *Node) keepUnseen(ls *leaderState, id string, old, sees []string, listed, now time.Time) []string {
	inTable := map[string]bool{}
	for _, b := range old {
		r, ok := n.fsm.Backend(b)
		inTable[b] = ok && r.Admin != AdminRemoved
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if ls.pools.unseen == nil {
		ls.pools.unseen = map[[2]string]time.Time{}
	}
	for k := range ls.pools.unseen {
		if k[0] == id && (slices.Contains(sees, k[1]) || !slices.Contains(old, k[1])) {
			delete(ls.pools.unseen, k)
		}
	}
	out := slices.Clone(sees)
	for _, b := range old {
		if slices.Contains(sees, b) || !inTable[b] {
			continue
		}
		k := [2]string{id, b}
		first, ok := ls.pools.unseen[k]
		if !ok {
			first = now
			ls.pools.unseen[k] = now
		}
		if rec := ls.agents[b]; rec != nil && rec.report.Storage.State == StorageReportOK && rec.listed().After(first) && !listed.Before(rec.listed()) {
			delete(ls.pools.unseen, k)
			continue
		}
		out = append(out, b)
	}
	slices.Sort(out)
	return out
}

// poolMembers returns the rows of the backends in id's pool, or id's row alone when
// it is in no pool.
func poolMembers(rows []BackendRow, v *PoolView, id string) []BackendRow {
	p, ok := v.PoolOf(id)
	var out []BackendRow
	for _, r := range rows {
		if (ok && slices.Contains(p.Backends, r.ID)) || r.ID == id {
			out = append(out, r)
		}
	}
	return out
}

// storageFails reports whether a backend's storage check fails. Its state counts only
// while its fence lease is valid; after that it is no longer current.
func storageFails(r BackendRow) bool { return r.Storage == StorageFailing && r.Lease == LeaseValid }

// poolStalled reports whether every backend in id's pool whose fence lease is valid
// fails its storage check, and there is one.
func (n *Node) poolStalled(rows []BackendRow, id string) bool {
	return poolStalledIn(rows, n.fsm.PoolView(), id)
}

func poolStalledIn(rows []BackendRow, v *PoolView, id string) bool {
	live := 0
	for _, r := range poolMembers(rows, v, id) {
		if r.Lease != LeaseValid {
			continue
		}
		if !storageFails(r) {
			return false
		}
		live++
	}
	return live > 0
}

// failoverStalled reports whether the storage-wide stall rule holds a dead backend's
// failover: every backend in its pool whose fence lease is valid fails its storage
// check. Until a fence agent has reported, every backend counts as mounting the same
// volume, so the rule looks at them all.
func (n *Node) failoverStalled(rows []BackendRow, id string) bool {
	if n.fsm.PoolView().reported {
		return n.poolStalled(rows, id)
	}
	live := 0
	for _, r := range rows {
		if r.Lease != LeaseValid {
			continue
		}
		if !storageFails(r) {
			return false
		}
		live++
	}
	return live > 0
}

// stalledBackends lists the backends of each pool in which a backend fails its
// storage check, a backend in no pool counting as a pool of its own. A move from or
// to one of them pauses; moves between other pools go on. Until a fence agent has
// reported, every backend counts as mounting the same volume, so one failing check
// lists them all.
func (n *Node) stalledBackends(rows []BackendRow) map[string]bool {
	v := n.fsm.PoolView()
	out := map[string]bool{}
	for _, r := range rows {
		if !storageFails(r) {
			continue
		}
		members := poolMembers(rows, v, r.ID)
		if !v.reported {
			members = rows
		}
		for _, p := range members {
			out[p.ID] = true
		}
	}
	return out
}

// mirroredStall reports whether id's pool has a mirror and its storage stalls. Then
// confirm-dead on the backend moves its users to the mirror pool.
func (n *Node) mirroredStall(rows []BackendRow, id string) bool {
	return mirroredStallIn(rows, n.fsm.PoolView(), id)
}

func mirroredStallIn(rows []BackendRow, v *PoolView, id string) bool {
	p, ok := v.PoolOf(id)
	return ok && p.Mirror != "" && poolStalledIn(rows, v, id)
}

// stallFailover reports whether a queued move may start during a storage stall: a
// failover of a backend confirmed dead in a stalled pool that has a mirror.
func (n *Node) stallFailover(rows []BackendRow, m Move) bool {
	return m.Reason == ReasonFailover && confirmedDead(rows, m.From) && n.mirroredStall(rows, m.From)
}

// confirmedDead reports whether backend id is confirmed dead.
func confirmedDead(rows []BackendRow, id string) bool {
	i := slices.IndexFunc(rows, func(r BackendRow) bool { return r.ID == id })
	return i >= 0 && rows[i].Dead
}

// drainingMates are the up and draining backends of rows in group, other than except,
// that pass their storage check and are in a pool.
func drainingMates(rows []BackendRow, group, except string) []Candidate {
	var out []Candidate
	for _, r := range rows {
		if r.Health == HealthUp && r.Admin == AdminDraining && r.Group == group && r.ID != except && r.Storage != StorageFailing && r.Pool != "" {
			out = append(out, Candidate{ID: r.ID, Weight: r.Weight})
		}
	}
	return out
}

// failoverCandidates are the backends of group that a dead backend's users move to:
// the other up and active backends of its pool, then the up and draining ones, or,
// when none of them can take the users, those of its mirror pool. A backend in no pool
// has none. Until a fence agent has reported, every backend counts as mounting the
// same volume, so every backend is in the dead backend's pool.
func (n *Node) failoverCandidates(rows []BackendRow, dead BackendRow, group string) ([]Candidate, string) {
	v := n.fsm.PoolView()
	p, ok := v.PoolOf(dead.ID)
	if !ok {
		return nil, ""
	}
	mates := poolMembers(rows, v, dead.ID)
	if !v.reported {
		mates = rows
	}
	if c := candidates(mates, group, dead.ID); len(c) > 0 {
		return c, targetPool
	}
	if c := drainingMates(mates, group, dead.ID); len(c) > 0 {
		return c, targetPool
	}
	if p.Mirror == "" {
		return nil, ""
	}
	if c := candidates(poolMembers(rows, v, p.Mirror), group, dead.ID); len(c) > 0 {
		return c, targetMirror
	}
	return nil, ""
}

// failoverReaches reports whether failover off the dead backend may move a user to
// backend id, and with which target label: id shares dead's pool, or is in the pool's
// mirror pool.
func (n *Node) failoverReaches(rows []BackendRow, dead BackendRow, id string) (string, bool) {
	v := n.fsm.PoolView()
	p, ok := v.PoolOf(dead.ID)
	switch {
	case !ok:
		return "", false
	case !v.reported || v.SamePool(dead.ID, id):
		return targetPool, true
	case p.Mirror != "" && slices.ContainsFunc(poolMembers(rows, v, p.Mirror), func(r BackendRow) bool { return r.ID == id }):
		return targetMirror, true
	}
	return "", false
}

// betweenPools reports whether a move copies the user's mail: it is not a failover's,
// a fence agent has reported, and its backends are not in one pool. Until an agent
// reports, every backend counts as mounting the same volume. An admin's move off a
// backend confirmed dead to its pool's mirror copies nothing either: the mirror holds
// the user's mail, as for a failover there.
func (n *Node) betweenPools(m Move) bool {
	r, _ := n.fsm.Backend(m.From)
	return copiesMail(n.fsm.PoolView(), m, r.Dead)
}

// copyListener gives the error a move of reason from backend from to backend to is
// refused with when it copies the user's mail and the new backend has no ssl doveadm
// listener to copy it to, nil otherwise.
func (n *Node) copyListener(from, to, reason string) error {
	v := n.fsm.PoolView()
	r, _ := n.fsm.Backend(from)
	if !copiesMail(v, Move{From: from, To: to, Reason: reason}, r.Dead) {
		return nil
	}
	_, err := n.sslListener(to)
	return err
}

// sslListener gives the host:port of backend id's ssl doveadm listener, as its fence
// agent last reported it.
func (n *Node) sslListener(id string) (string, error) {
	r, _ := n.fsm.Backend(id)
	addr, ok := config.SSLListener(r.Listener)
	if !ok {
		return "", fmt.Errorf("backend %s has no ssl doveadm listener; a move from another pool copies the mail with tcps: to the listener the backend's fence agent reports from fence.doveadm.listener", id)
	}
	return addr, nil
}

func copiesMail(v *PoolView, m Move, fromDead bool) bool {
	if m.Reason == ReasonFailover || !v.reported || v.SamePool(m.From, m.To) {
		return false
	}
	return m.Reason != ReasonAdmin || !fromDead || !toMirror(v, m)
}

// toMirror reports whether m goes to the mirror pool of its old backend's pool.
func toMirror(v *PoolView, m Move) bool {
	p, ok := v.PoolOf(m.From)
	t, okTo := v.PoolOf(m.To)
	return ok && okTo && p.Mirror != "" && t.Name == p.Mirror
}

// awaitedAgents lists the old and new backend of m whose fence agents have not
// reported while another agent has. The move waits in the queue until they report,
// because their pools are not known.
func awaitedAgents(v *PoolView, m Move) []string {
	var out []string
	for _, id := range []string{m.From, m.To} {
		if slices.Contains(v.Unpooled, id) && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// noteAgentWaits logs each queued move that starts to wait for a fence agent's first
// report, once per move and set of agents.
func (n *Node) noteAgentWaits(ls *leaderState, moves []Move) {
	v := n.fsm.PoolView()
	waits := map[string]string{}
	var start []Move
	ls.mu.Lock()
	for _, m := range moves {
		ids := awaitedAgents(v, m)
		if m.Step != StepQueued || len(ids) == 0 {
			continue
		}
		key := strings.Join(ids, ",")
		if ls.pools.waits[m.User] != key {
			start = append(start, m)
		}
		waits[m.User] = key
	}
	ls.pools.waits = waits
	ls.mu.Unlock()
	for _, m := range start {
		n.log.Info("move waits in the queue until the fence agent of its old or new backend reports", "user", m.User, "from", m.From, "to", m.To,
			"reason", m.Reason, "waits_for", awaitedAgents(v, m))
	}
}

// cancelDeadCopies cancels each move between pools that is queued or at its copy step
// and whose copy needs an old backend that is confirmed dead, whoever asked for it,
// and stops its copy, so failover can take the user. An admin's move to the mirror at
// its copy step goes back to the queue instead, since it needs no copy now. It runs
// before failovers are queued.
func (n *Node) cancelDeadCopies(ctx context.Context, ls *leaderState, now time.Time) {
	rows := n.fsm.BackendRows()
	for _, m := range n.fsm.Moves() {
		if !confirmedDead(rows, m.From) {
			continue
		}
		switch {
		case m.Step == StepCopy:
			ls.mu.Lock()
			if stop := ls.pools.stops[m.User]; stop != nil {
				stop()
			}
			delete(ls.pools.copied, m.User)
			ls.mu.Unlock()
			if _, err := n.commitM(ctx, opMoveUncopy, m.User, moveCmd{At: now, NotBefore: now}); err != nil {
				continue
			}
			if m.Reason == ReasonAdmin && toMirror(n.fsm.PoolView(), m) {
				continue
			}
		case m.Step == StepQueued && n.copiesFromDead(m.From, m.To, m.Reason):
		default:
			continue
		}
		if _, err := n.commitM(ctx, opMoveCancel, m.User, moveCmd{At: now}); err != nil {
			continue
		}
		n.m.moveResult(moveCancelled)
		n.log.Warn("move between pools canceled: its copy needs the old backend, which is confirmed dead; failover takes the user when the pool or its mirror has a backend for it",
			"user", m.User, "from", m.From, "to", m.To, "reason", m.Reason, "step", m.Step)
	}
}

// copiesFromDead reports whether a move for reason from backend from to backend to
// copies the user's mail from a backend that is confirmed dead: both are in pools, and
// the move copies the mail. Such a move is canceled, and failover can take the user.
func (n *Node) copiesFromDead(from, to, reason string) bool {
	r, ok := n.fsm.Backend(from)
	if !ok || !r.Dead {
		return false
	}
	v := n.fsm.PoolView()
	_, okFrom := v.PoolOf(from)
	_, okTo := v.PoolOf(to)
	return okFrom && okTo && copiesMail(v, Move{From: from, To: to, Reason: reason}, true)
}

// copied reports whether the copy of m, at its copy step, is done.
func (n *Node) copied(ls *leaderState, m Move) bool {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	idx, ok := ls.pools.copied[m.User]
	return ok && idx == m.Index
}

// afterCopy starts step 1 of a move whose copy is done when free, and reports whether
// it did and whether the move left the copy step. While the move is stalled or the
// new backend can take no moves, the move goes back in the queue instead.
func (n *Node) afterCopy(ctx context.Context, ls *leaderState, m Move, stalled, free bool, now time.Time) (started, left bool) {
	if r, ok := n.fsm.Backend(m.To); stalled || !usableTarget(r, ok) {
		return false, n.uncopy(ctx, ls, m, now, "a move between pools cannot start after its copy; the user stays and the move runs again later",
			fmt.Errorf("a backend in the pool of %s or %s fails its storage check, or the new backend %s can take no moves", m.From, m.To, m.To))
	}
	if !free || !n.startMove(ctx, m, now) {
		return false, false
	}
	ls.mu.Lock()
	delete(ls.pools.copied, m.User)
	ls.mu.Unlock()
	return true, true
}

// uncopy puts a move at its copy step back in the queue for moves.retry_after.
func (n *Node) uncopy(ctx context.Context, ls *leaderState, m Move, now time.Time, msg string, err error) bool {
	retry := now.Add(n.settings().Moves.RetryAfter)
	if _, cerr := n.commitM(ctx, opMoveUncopy, m.User, moveCmd{At: now, NotBefore: retry}); cerr != nil {
		return false
	}
	ls.mu.Lock()
	delete(ls.pools.copied, m.User)
	ls.mu.Unlock()
	n.m.moveResult(moveRolledBack)
	n.log.Warn(msg, "user", m.User, "from", m.From, "to", m.To, "err", err, "retry_at", retry)
	return true
}

// startCopy commits the copy step of a move between pools, which holds one of the
// moves.max_parallel copy slots, and starts its worker.
func (n *Node) startCopy(ctx context.Context, ls *leaderState, m Move, now time.Time) bool {
	if _, err := n.commitM(ctx, opMoveCopy, m.User, moveCmd{At: now, Deadline: now.Add(n.settings().Moves.Deadline.Copy)}); err != nil {
		n.log.Warn("could not start a move's copy", "user", m.User, "err", err)
		return false
	}
	n.log.Info("move between pools: copying the user's mail first", "user", m.User, "from", m.From, "to", m.To, "reason", m.Reason)
	n.copyWorker(ctx, ls, m.User)
	return true
}

// copyWorker runs the copy step for user in its own goroutine, once. cancelDeadCopies
// can stop it.
func (n *Node) copyWorker(ctx context.Context, ls *leaderState, user string) {
	ls.mu.Lock()
	if ls.workers[user] {
		ls.mu.Unlock()
		return
	}
	ls.workers[user] = true
	ctx, stop := context.WithCancel(ctx)
	if ls.pools.stops == nil {
		ls.pools.stops = map[string]context.CancelFunc{}
	}
	ls.pools.stops[user] = stop
	ls.mu.Unlock()
	if ls.wg != nil {
		ls.wg.Add(1)
	}
	go func() {
		if ls.wg != nil {
			defer ls.wg.Done()
		}
		defer func() {
			ls.mu.Lock()
			delete(ls.workers, user)
			delete(ls.pools.stops, user)
			ls.mu.Unlock()
			stop()
		}()
		n.copyStep(ctx, ls, user)
	}()
}

// syncWorker runs the final sync of a move a former leader started, in its own
// goroutine, once.
func (n *Node) syncWorker(ctx context.Context, ls *leaderState, user string) {
	ls.mu.Lock()
	if ls.workers[user] {
		ls.mu.Unlock()
		return
	}
	ls.workers[user] = true
	ls.mu.Unlock()
	if ls.wg != nil {
		ls.wg.Add(1)
	}
	go func() {
		if ls.wg != nil {
			defer ls.wg.Done()
		}
		defer func() {
			ls.mu.Lock()
			delete(ls.workers, user)
			ls.mu.Unlock()
		}()
		if m, ok := n.fsm.Move(user); ok && m.Step == StepSync {
			n.finalSync(ctx, ls, m)
		}
	}()
}

// copyStep syncs the user's mail to the new backend while the user keeps working, and
// notes the copy done, so runMoves starts step 1 once a slot is free. A failed sync,
// or one past moves.deadline.copy, puts the move back in the queue for
// moves.retry_after.
func (n *Node) copyStep(ctx context.Context, ls *leaderState, user string) {
	m, ok := n.fsm.Move(user)
	if !ok || m.Step != StepCopy || n.copied(ls, m) {
		return
	}
	err := n.syncMove(ctx, ls, m)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		n.uncopy(ctx, ls, m, time.Now(), "the copy of a move between pools failed; the user stays and the move runs again later", err)
		return
	}
	ls.mu.Lock()
	if ls.pools.copied == nil {
		ls.pools.copied = map[string]uint64{}
	}
	ls.pools.copied[user] = m.Index
	ls.mu.Unlock()
}

// syncMove runs one sync of the move's user from the old backend to the new one by
// the step's deadline, once the new backend's fence agent knows the step, and for the
// final sync the old backend's too, so their fences let the sync reach the user's
// mail.
func (n *Node) syncMove(ctx context.Context, ls *leaderState, m Move) error {
	from, ok := n.fsm.Backend(m.From)
	to, ok2 := n.fsm.Backend(m.To)
	if !ok || !ok2 {
		n.m.moveSync(syncFailed)
		return errors.New("a backend of the move left the table")
	}
	sctx, cancel := context.WithDeadline(ctx, m.Deadline)
	defer cancel()
	agents := []string{m.To}
	if m.Step == StepSync {
		agents = append(agents, m.From)
	}
	for _, id := range agents {
		for !n.agentAcked(ls, id, m.Index, time.Now()) {
			select {
			case <-sctx.Done():
				if ctx.Err() != nil {
					return ctx.Err()
				}
				n.m.moveSync(syncFailed)
				return fmt.Errorf("the fence agent of %s did not learn of the sync in time", id)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	listener, err := n.sslListener(m.To)
	if err != nil {
		n.m.moveSync(syncFailed)
		return err
	}
	start := time.Now()
	err = n.syncer().Sync(sctx, backendOf(from), backendOf(to), listener, m.User)
	if err == nil && sctx.Err() != nil {
		err = sctx.Err()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		n.m.moveSync(syncFailed)
		return err
	}
	n.m.moveSync(syncOK)
	n.log.Info("synced the user's mail to the new backend", "user", m.User, "from", m.From, "to", m.To,
		"took", time.Since(start).Round(time.Millisecond).String())
	return nil
}

// activateMoved ends step 2. A move between pools first commits its final sync, with
// moves.deadline.kick of its own, and runs it.
func (n *Node) activateMoved(ctx context.Context, ls *leaderState, m Move) {
	if !n.betweenPools(m) {
		if n.activate(ctx, m, time.Now()) {
			n.m.moveStep(StepKick, time.Since(m.StepStart))
		}
		return
	}
	now := time.Now()
	if _, err := n.commitM(ctx, opMoveSync, m.User, moveCmd{At: now, Deadline: now.Add(n.settings().Moves.Deadline.Kick)}); err != nil {
		n.log.Warn("could not start a move's final sync", "user", m.User, "err", err)
		return
	}
	n.m.moveStep(StepKick, time.Since(m.StepStart))
	if cur, ok := n.fsm.Move(m.User); ok && cur.Step == StepSync {
		n.finalSync(ctx, ls, cur)
	}
}

// finalSync runs the final sync of a move between pools and activates the user on the
// new backend; a failed sync rolls the move back.
func (n *Node) finalSync(ctx context.Context, ls *leaderState, m Move) {
	if err := n.syncMove(ctx, ls, m); err != nil {
		if ctx.Err() == nil {
			n.rollback(ctx, m, time.Now(), "the final sync of a move between pools failed: "+err.Error())
		}
		return
	}
	n.activate(ctx, m, time.Now())
}

// expireClaims marks stale each replicator claim whose replicator has not reported for
// three report intervals, once the fence agent of one of its backends has renewed
// since, or none of its backends is in the table. A replicator that falls silent
// together with its backends' agents went down with its storage server, and its claim
// keeps the mirror the server's users fail over to. A new leader counts from when it
// took over.
func (n *Node) expireClaims(ctx context.Context, ls *leaderState, now time.Time) {
	for _, side := range n.fsm.liveClaims() {
		n.expireClaim(ctx, ls, side, now)
	}
}

// expireClaim marks one claim stale when expireClaims calls for it. It holds the claims
// lock from reading the last report to the commit, so a report that lands in between
// sees the claim stale and commits it again.
func (n *Node) expireClaim(ctx context.Context, ls *leaderState, side string, now time.Time) {
	ls.pools.claims.Lock()
	defer ls.pools.claims.Unlock()
	ls.mu.Lock()
	last, ok := ls.pools.replicas[side]
	ls.mu.Unlock()
	if !ok {
		last = ls.since
	}
	silent := last.Add(3 * ReplicaReportEvery)
	if !now.After(silent) {
		return
	}
	cl, ok := n.fsm.claim(side)
	if !ok || !n.sideOutlived(ls, cl.Backends, silent) {
		return
	}
	if ls.pools.beforeStale != nil {
		ls.pools.beforeStale(side)
	}
	if _, _, err := n.apply(ctx, command{Op: opPoolStale, P: &poolCmd{ID: side, At: last}}); err != nil {
		n.log.Warn("could not mark a replicator's claim stale", "side", side, "err", err)
		return
	}
	n.log.Warn("replicator stopped reporting; its claim makes no mirror", "side", side, "last_report", last)
}

// PoolTarget is a pool that holds a user's mail and the backend there to run a command
// that works on one pool's copy, such as purge.
type PoolTarget struct {
	Pool string
	// Backend is the zero Backend when no backend of a mirror pool is up.
	Backend route.Backend
}

// PoolTargets lists, for each user the table assigns, one backend in each pool that
// holds the user's mail: the user's own backend, then, when its pool has a mirror,
// the up backend of the mirror pool that rendezvous hashing picks. Users without an
// assignment are left out.
func (n *Node) PoolTargets(users []string) map[string][]PoolTarget {
	rows := n.fsm.BackendRows()
	v := n.fsm.PoolView()
	byID := map[string]BackendRow{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	out := map[string][]PoolTarget{}
	for _, u := range users {
		key := route.NormalizeUser(u)
		a, ok := n.fsm.Get(key)
		if !ok {
			continue
		}
		own := PoolTarget{Backend: route.Backend{ID: a.Backend}}
		if r, ok := byID[a.Backend]; ok {
			own.Backend = backendOf(r)
		}
		p, inPool := v.PoolOf(a.Backend)
		own.Pool = p.Name
		ts := []PoolTarget{own}
		if inPool && p.Mirror != "" {
			t := PoolTarget{Pool: p.Mirror}
			var cands []Candidate
			for _, r := range poolMembers(rows, v, p.Mirror) {
				if r.Health == HealthUp && r.Storage != StorageFailing && r.Admin != AdminMaintenance && r.Admin != AdminRemoved {
					cands = append(cands, Candidate{ID: r.ID, Weight: r.Weight})
				}
			}
			if id, ok := Pick(key, cands); ok {
				t.Backend = backendOf(byID[id])
			}
			ts = append(ts, t)
		}
		out[key] = ts
	}
	return out
}

// sideOutlived reports whether a replicator's side is still there after it fell silent
// at silent: one of its backends' fence agents renewed after that, or none of its
// backends is in the table.
func (n *Node) sideOutlived(ls *leaderState, backends []string, silent time.Time) bool {
	var known []string
	for _, b := range backends {
		if _, ok := n.fsm.Backend(b); ok {
			known = append(known, b)
		}
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	for _, b := range known {
		if rec := ls.agents[b]; rec != nil && rec.renewed.After(silent) {
			return true
		}
	}
	return len(known) == 0
}
