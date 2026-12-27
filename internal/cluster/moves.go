package cluster

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"
)

// Why a move runs.
const (
	ReasonAdmin     = "admin"
	ReasonWant      = "want"
	ReasonDrain     = "drain"
	ReasonFlush     = "flush"
	ReasonRebalance = "rebalance"
	ReasonFailover  = "failover"
)

// Move results, the values of the moves metric's result label.
const (
	moveDone       = "done"
	moveRolledBack = "rolled_back"
	moveCancelled  = "canceled"
)

const whoPoll = 500 * time.Millisecond

func (n *Node) commitM(ctx context.Context, op, user string, m moveCmd) (*Result, error) {
	res, _, err := n.apply(ctx, command{Op: op, User: user, M: &m})
	return res, err
}

// queueMoves commits reqs as queued moves; users that already move or sit on the
// target are skipped. It returns how many it queued.
func (n *Node) queueMoves(ctx context.Context, reqs []MoveRequest, now time.Time) (int, error) {
	total, _, err := n.queueReqs(ctx, reqs, now, false)
	return total, err
}

// queueReqs is queueMoves; with replace, a request takes the place of a user's move
// that has not started, and it also returns how many moves it replaced.
func (n *Node) queueReqs(ctx context.Context, reqs []MoveRequest, now time.Time, replace bool) (int, int, error) {
	return n.queueBatches(ctx, reqs, now, replace, nil)
}

// queueBatches is queueReqs that runs before, when it isn't nil, ahead of each batch.
func (n *Node) queueBatches(ctx context.Context, reqs []MoveRequest, now time.Time, replace bool, before func()) (int, int, error) {
	total, replaced := 0, 0
	for len(reqs) > 0 {
		if before != nil {
			before()
		}
		batch := reqs[:min(importBatch, len(reqs))]
		reqs = reqs[len(batch):]
		res, _, err := n.apply(ctx, command{Op: opMoveQueue, M: &moveCmd{Queue: batch, At: now, Replace: replace}})
		if err != nil {
			return total, replaced, err
		}
		total, replaced = total+res.Queued, replaced+res.Replaced
	}
	if total > 0 {
		n.log.Info("moves queued", "count", total, "replacing", replaced)
	}
	return total, replaced, nil
}

// recordAck notes that proxy has stopped routing user at epoch.
func (ls *leaderState) recordAck(proxy, user string, epoch uint64) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	m := ls.acks[user]
	if m == nil {
		m = map[string]uint64{}
		ls.acks[user] = m
	}
	if epoch > m[proxy] {
		m[proxy] = epoch
	}
}

// proxiesAcked reports whether every proxy with a valid lease acked user at epoch. A
// proxy whose lease ran out counts as acked: it routes nobody.
func (n *Node) proxiesAcked(ls *leaderState, user string, epoch uint64, now time.Time) bool {
	n.lmu.Lock()
	leases := make(map[string]time.Time, len(n.leases))
	for id, l := range n.leases {
		leases[id] = l.until
	}
	n.lmu.Unlock()
	ls.mu.Lock()
	defer ls.mu.Unlock()
	for id, until := range leases {
		if !now.Before(until) {
			continue
		}
		if ls.acks[user][id] < epoch {
			return false
		}
	}
	return true
}

// agentAcked reports whether backend's fence agent has a copy at index or later. An
// agent with no lease answers no to every user, so it counts as acked.
func (n *Node) agentAcked(ls *leaderState, backend string, index uint64, now time.Time) bool {
	r, ok := n.fsm.Backend(backend)
	if !ok || r.Lease == LeaseNone {
		return true
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	rec := ls.agents[backend]
	if rec == nil || !now.Before(rec.until) {
		return true
	}
	return rec.index >= index
}

// waitAgent waits, for at most half a TTL, until backend's fence agent has a copy at
// index, so a first login after an assignment finds the agent knowing it.
func (n *Node) waitAgent(ctx context.Context, backend string, index uint64) {
	ls := n.ls.Load()
	if ls == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, n.ttl()/2)
	defer cancel()
	for !n.agentAcked(ls, backend, index, time.Now()) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// usableTarget reports whether a queued move may start toward the backend.
func usableTarget(r BackendRow, ok bool) bool {
	return ok && r.Present && r.Health == HealthUp && r.Admin != AdminMaintenance && r.Admin != AdminRemoved && r.Storage != StorageFailing && r.Pool != ""
}

// runMoves advances every move one step where it can, and starts queued moves: first
// the moves off a dead backend that copy no mail, by when they were queued, then the
// other failovers, then the rest by when they may start. Copies between pools and the
// other running moves each count against moves.max_parallel on their own, so a failover
// never waits for a copy. A new leader first waits out the longest lease an earlier
// leader can have granted. A queued move waits while a backend in the pool of its old
// or new backend fails its storage check, unless it is a failover that confirm-dead
// started from a stalled pool to its mirror, and, once a fence agent has reported,
// while the agent of its old or new backend has not. A queued move is canceled when
// its user left the old backend, when it is a failover whose old backend is no longer
// confirmed dead, when its target left the configuration, when it kicks a user whose
// name doveadm kick and who refuse, or, for a drain, flush, rebalance or failover, when
// the user's database fields rule out its target. A done copy goes back to the queue
// once moves.deadline.copy has passed. A move whose copy needs an old backend confirmed
// dead neither copies nor starts; the next pass cancels it. A start applies only to the
// move it read.
func (n *Node) runMoves(ctx context.Context, ls *leaderState, now time.Time) {
	if !ls.settled(now) {
		return
	}
	st := n.settings()
	moves := n.fsm.Moves()
	n.noteAgentWaits(ls, moves)
	copying, others := 0, 0
	for _, m := range moves {
		if m.Step == StepCopy && n.copied(ls, m) && now.After(m.Deadline) &&
			n.uncopy(ctx, ls, m, now, "a move between pools did not start step 1 by moves.deadline.copy after its copy; the user stays and the move runs again later",
				fmt.Errorf("the copy step's deadline %s passed", m.Deadline.UTC().Format(time.RFC3339))) {
			continue
		}
		switch {
		case m.Step == StepCopy:
			copying++
		case m.Running():
			others++
		}
		switch m.Step {
		case StepCopy:
			if from, _ := n.fsm.Backend(m.From); !n.copied(ls, m) && !from.Dead {
				n.copyWorker(ctx, ls, m.User)
			}
		case StepSync:
			n.syncWorker(ctx, ls, m.User)
		case StepStop:
			if n.proxiesAcked(ls, m.User, m.Epoch, now) && n.agentAcked(ls, m.From, m.Index, now) {
				if n.sourceDead(m) {
					if n.activate(ctx, m, now) {
						n.m.moveStep(StepStop, now.Sub(m.StepStart))
					}
				} else if _, err := n.commitM(ctx, opMoveKick, m.User, moveCmd{At: now, Deadline: now.Add(st.Moves.Deadline.Kick)}); err == nil {
					n.m.moveStep(StepStop, now.Sub(m.StepStart))
					n.startKick(ctx, ls, m.User)
				}
			} else if now.After(m.Deadline) {
				n.rollback(ctx, m, now, "not every proxy and fence agent acked in time")
			}
		case StepKick:
			n.startKick(ctx, ls, m.User)
		case StepActivate:
			if n.agentAcked(ls, m.To, m.Index, now) || now.After(m.Deadline) {
				if _, err := n.commitM(ctx, opMoveDone, m.User, moveCmd{At: now}); err == nil {
					n.m.moveStep(StepActivate, now.Sub(m.StepStart))
					n.m.moveResult(moveDone)
					ls.mu.Lock()
					delete(ls.acks, m.User)
					ls.mu.Unlock()
					n.log.Info("user moved", "user", m.User, "from", m.From, "to", m.To, "reason", m.Reason, "took", now.Sub(m.Created).Round(time.Millisecond).String())
				}
			}
		}
	}
	rows := n.fsm.BackendRows()
	view := n.fsm.PoolView()
	stalled := n.stalledBackends(rows)
	next := slices.DeleteFunc(moves, func(m Move) bool {
		if m.Step == StepCopy {
			return !n.copied(ls, m)
		}
		return m.Running() || now.Before(m.NotBefore) && !n.sourceDead(m) || (stalled[m.From] || stalled[m.To]) && !n.stallFailover(rows, m)
	})
	order := make(map[string]time.Time, len(next))
	rank := make(map[string]int, len(next))
	for _, m := range next {
		switch {
		case n.sourceDead(m):
			order[m.User], rank[m.User] = m.Created, 0
		case m.Reason == ReasonFailover:
			order[m.User], rank[m.User] = m.NotBefore, 1
		default:
			order[m.User], rank[m.User] = m.NotBefore, 2
		}
	}
	slices.SortFunc(next, func(a, b Move) int {
		return cmp.Or(cmp.Compare(rank[a.User], rank[b.User]), order[a.User].Compare(order[b.User]), cmp.Compare(a.User, b.User))
	})
	limit := st.Moves.MaxParallel
	canceled := 0
	for _, m := range next {
		if copying >= limit && others >= limit {
			break
		}
		if confirmedDead(rows, m.From) && (m.Step == StepCopy || n.copiesFromDead(m.From, m.To, m.Reason)) {
			continue
		}
		if m.Step == StepCopy {
			started, left := n.afterCopy(ctx, ls, m, stalled[m.From] || stalled[m.To], others < limit, now)
			if left {
				copying--
			}
			if started {
				others++
			}
			continue
		}
		a, ok := n.fsm.Get(m.User)
		if !ok || a.Backend != m.From {
			n.cancelMove(ctx, m, now)
			continue
		}
		if m.Reason == ReasonFailover && !confirmedDead(rows, m.From) {
			if n.cancelMove(ctx, m, now) {
				canceled++
			}
			continue
		}
		t, known := n.fsm.Backend(m.To)
		if !known || !t.Present {
			if n.cancelMove(ctx, m, now) {
				n.log.Info("a queued move was canceled; its target left the configuration", "user", m.User, "from", m.From, "to", m.To, "reason", m.Reason)
			}
			continue
		}
		if (bulkReason(m.Reason) || m.Reason == ReasonFailover) && n.fieldsRuleOut(m.User, t) {
			n.cancelMove(ctx, m, now)
			continue
		}
		if len(awaitedAgents(view, m)) > 0 {
			continue
		}
		if !usableTarget(t, known) {
			continue
		}
		if err := n.refusedName(m.User); err != nil && !n.fsm.SkipsKick(m) && !n.sourceDead(m) {
			if n.cancelMove(ctx, m, now) {
				n.log.Warn("a queued move was canceled; doveadm kick and who cannot name its user", "user", m.User, "from", m.From, "to", m.To, "reason", m.Reason, "err", err)
			}
			continue
		}
		if n.betweenPools(m) {
			if copying < limit && n.startCopy(ctx, ls, m, now) {
				copying++
			}
			continue
		}
		if others < limit && n.startMove(ctx, m, now) {
			others++
		}
	}
	if canceled > 0 {
		n.log.Info("queued failovers canceled; their old backend is no longer confirmed dead", "count", canceled)
	}
}

// startMove commits step 1 of a queued move, or of one whose copy is done, and only of
// the move it read.
func (n *Node) startMove(ctx context.Context, m Move, now time.Time) bool {
	if _, err := n.commitM(ctx, opMoveStart, m.User, moveCmd{At: now, Deadline: now.Add(n.settings().Moves.Deadline.Stop), Created: m.Created}); err != nil {
		n.log.Warn("could not start a move", "user", m.User, "err", err)
		return false
	}
	n.log.Info("move started", "user", m.User, "from", m.From, "to", m.To, "reason", m.Reason)
	return true
}

// cancelMove cancels the queued move m, and only m: a move that took its place stays.
// It reports whether the cancel went through.
func (n *Node) cancelMove(ctx context.Context, m Move, now time.Time) bool {
	if _, err := n.commitM(ctx, opMoveCancel, m.User, moveCmd{At: now, Created: m.Created}); err != nil {
		return false
	}
	n.m.moveResult(moveCancelled)
	return true
}

// bulkReason reports whether a move comes from a drain, flush or rebalance.
func bulkReason(reason string) bool {
	return reason == ReasonDrain || reason == ReasonFlush || reason == ReasonRebalance
}

// fieldsRuleOut reports whether user's database fields, as RouteWant last saw them,
// rule out backend t: they pin the user to another backend, or put it in another group.
func (n *Node) fieldsRuleOut(user string, t BackendRow) bool {
	w, ok := n.fsm.wantOf(user)
	switch {
	case !ok:
		return false
	case w.Backend != "":
		return w.Backend != t.ID
	}
	return w.Group != t.Group
}

// sourceDead reports whether m skips the kick and its retry wait: it copies no mail,
// and its old backend is down with a dead mark, or m is a failover off a backend
// confirmed dead in a stalled pool that has a mirror.
func (n *Node) sourceDead(m Move) bool { return n.fsm.SkipsKick(m) }

func (n *Node) activate(ctx context.Context, m Move, now time.Time) bool {
	if _, err := n.commitM(ctx, opMoveActivate, m.User, moveCmd{At: now, Deadline: now.Add(n.settings().Moves.Deadline.Activate)}); err != nil {
		n.log.Warn("could not activate a move", "user", m.User, "err", err)
		return false
	}
	return true
}

func (n *Node) rollback(ctx context.Context, m Move, now time.Time, why string) {
	retry := now.Add(n.settings().Moves.RetryAfter)
	if _, err := n.commitM(ctx, opMoveRollback, m.User, moveCmd{At: now, NotBefore: retry}); err != nil {
		return
	}
	n.m.moveResult(moveRolledBack)
	n.log.Warn("move rolled back; the user stays on the old backend and the move runs again later", "user", m.User,
		"from", m.From, "to", m.To, "step", m.Step, "why", why, "retry_at", retry)
}

// startKick runs step 2 for user in its own goroutine: kick the user on the old
// backend, then poll who until no process is left, and activate. Past the deadline
// the move rolls back.
func (n *Node) startKick(ctx context.Context, ls *leaderState, user string) {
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
		n.kickStep(ctx, ls, user)
	}()
}

func (n *Node) kickStep(ctx context.Context, ls *leaderState, user string) {
	kicked := false
	for {
		m, ok := n.fsm.Move(user)
		if !ok || m.Step != StepKick {
			return
		}
		now := time.Now()
		r, ok := n.fsm.Backend(m.From)
		if n.sourceDead(m) {
			if ctx.Err() == nil && n.activate(ctx, m, now) {
				n.m.moveStep(StepKick, time.Since(m.StepStart))
			}
			return
		}
		if ok && r.Dead && r.Health == HealthDown {
			if ctx.Err() == nil {
				n.rollback(ctx, m, now, deadCopyReason(m.From))
			}
			return
		}
		if now.After(m.Deadline) {
			n.rollback(ctx, m, now, "the user's processes on the old backend did not end in time")
			return
		}
		if !ok {
			n.rollback(ctx, m, now, "the old backend left the table")
			return
		}
		cctx, cancel := context.WithTimeout(ctx, max(time.Until(m.Deadline), time.Millisecond))
		if !kicked {
			c, err := n.admin().Kick(cctx, backendOf(r), user)
			if err != nil {
				n.log.Warn("kick failed; trying again", "user", user, "backend", r.ID, "err", err)
			} else {
				kicked = true
				n.log.Info("kicked the user on the old backend", "user", user, "backend", r.ID, "kicked", c)
			}
		}
		left := -1
		if kicked {
			var err error
			if left, err = n.admin().Who(cctx, backendOf(r), user); err != nil {
				left = -1
			}
		}
		cancel()
		if left == 0 {
			if ctx.Err() == nil {
				n.activateMoved(ctx, ls, m)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(whoPoll):
		}
	}
}

// skippedMove is a user a bulk move leaves where it is, and why.
type skippedMove struct {
	User   string `json:"user"`
	From   string `json:"from"`
	Reason string `json:"reason"`
}

// deadCopyReason says why a move whose copy needs backend id, confirmed dead, is not
// queued.
func deadCopyReason(id string) string {
	return fmt.Sprintf("the move needs a copy from backend %s, which is confirmed dead", id)
}

// planMoves lists the moves that put each user of the given backends, or of every
// backend when ids is empty, where rendezvous hashing over the up and active backends
// of the backend's group puts them. It leaves out, and lists, the users that already
// have a move, those no backend of the group can take, those whose database fields, as
// RouteWant last saw them, pin them elsewhere or put them in another group, those
// whose move would need a copy from their backend while it is confirmed dead, and
// those whose move would copy their mail to a backend with no ssl doveadm listener.
func (n *Node) planMoves(ids []string, reason string) ([]MoveRequest, []skippedMove) {
	rows := n.fsm.BackendRows()
	byID := map[string]BackendRow{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	if len(ids) == 0 {
		for _, r := range rows {
			ids = append(ids, r.ID)
		}
	}
	moves := map[string]Move{}
	for _, m := range n.fsm.Moves() {
		moves[m.User] = m
	}
	var out []MoveRequest
	var skipped []skippedMove
	for _, id := range ids {
		r, ok := byID[id]
		if !ok {
			continue
		}
		cands := candidates(rows, r.Group, "")
		for _, u := range n.fsm.Users(id) {
			to, ok := Pick(u, cands)
			if ok && to == id {
				continue
			}
			w, known := n.fsm.wantOf(u)
			why := ""
			switch m, busy := moves[u]; {
			case busy:
				why = fmt.Sprintf("its move to %s is %s", m.To, m.Step)
			case !ok:
				why = fmt.Sprintf("no up and active backend in group %q can take it", r.Group)
			case known && w.Backend != "" && w.Backend != to:
				why = "its database fields pin it to " + w.Backend
			case known && w.Backend == "" && w.Group != r.Group:
				why = fmt.Sprintf("its database fields put it in group %q", w.Group)
			case n.copiesFromDead(id, to, reason):
				why = deadCopyReason(id)
			default:
				if err := n.copyListener(id, to, reason); err != nil {
					why = err.Error()
				}
			}
			if why != "" {
				skipped = append(skipped, skippedMove{User: u, From: id, Reason: why})
				continue
			}
			out = append(out, MoveRequest{User: u, To: to, Reason: reason})
		}
	}
	slices.SortFunc(out, func(a, b MoveRequest) int { return cmp.Compare(a.User, b.User) })
	slices.SortFunc(skipped, func(a, b skippedMove) int { return cmp.Compare(a.User, b.User) })
	return out, skipped
}
