package cluster

import (
	"context"
	"fmt"
	"strings"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/route"
)

var _ admin.ClusterOps = (*Node)(nil)

type backendOpReq struct {
	Op      string  `json:"op"`
	ID      string  `json:"id"`
	Address string  `json:"address,omitempty"`
	Group   string  `json:"group,omitempty"`
	Weight  float64 `json:"weight,omitempty"`
	Flush   bool    `json:"flush,omitempty"`
}

type movesResp struct {
	Moves   []MoveRequest `json:"moves"`
	Skipped []skippedMove `json:"skipped,omitempty"`
	Queued  int           `json:"queued"`
	Note    string        `json:"note,omitempty"`
	Index   uint64        `json:"index"`
}

type kickReq struct {
	User string `json:"user"`
}

type kickResp struct {
	Kicked int    `json:"kicked"`
	Error  string `json:"error,omitempty"`
	Index  uint64 `json:"index"`
}

type rebalanceReq struct {
	DryRun bool `json:"dry_run"`
}

type moveResp struct {
	Move  Move   `json:"move"`
	Index uint64 `json:"index"`
}

// applyIdx commits c and returns the index, for answers a follower waits on.
func (n *Node) applyIdx(ctx context.Context, c command) (uint64, error) {
	_, idx, err := n.apply(ctx, c)
	return idx, err
}

func (n *Node) leaderBackendOp(ctx context.Context, req backendOpReq, before func()) (movesResp, error) {
	if req.ID == "" || strings.ContainsAny(req.ID, " \t\r\n/") {
		return movesResp{}, badRequest(fmt.Sprintf("backend id %q is empty or has white space or a slash", req.ID))
	}
	now := time.Now()
	row, known := n.fsm.Backend(req.ID)
	if !known && req.Op != "add" {
		return movesResp{}, notFound(fmt.Sprintf("backend %q is not in the table", req.ID))
	}
	b := backendCmd{ID: req.ID, At: now}
	var op string
	switch req.Op {
	case "add":
		if req.Address == "" || strings.ContainsAny(req.Address, " /[]") {
			return movesResp{}, badRequest(fmt.Sprintf("address %q is not a host or IP", req.Address))
		}
		if req.Weight < 0 {
			return movesResp{}, badRequest("weight must not be negative")
		}
		op, b.Address, b.Group, b.Weight = opBackendAdd, req.Address, req.Group, req.Weight
	case "remove":
		op = opBackendRemove
	case adminOpDrain:
		op, b.Value = opBackendAdmin, AdminDraining
	case "maintenance":
		op, b.Value = opBackendAdmin, AdminMaintenance
	case "activate":
		op, b.Value = opBackendAdmin, AdminActive
	case "weight":
		op, b.Weight = opBackendWeight, req.Weight
	case "confirm-dead":
		stall := n.mirroredStall(n.fsm.BackendRows(), req.ID)
		switch {
		case row.Health != HealthDown && !stall:
			return movesResp{}, badRequest(fmt.Sprintf("backend %s is %s; only a down backend, or one of a pool with a mirror whose storage is stalled, can be confirmed dead", req.ID, row.Health))
		case row.Lease == LeaseNone && !stall:
			return movesResp{}, badRequest(fmt.Sprintf("backend %s has no fence agent, so its users cannot fail over", req.ID))
		case row.Lease == LeaseValid && !stall:
			return movesResp{}, badRequest(fmt.Sprintf("backend %s's fence agent still holds its lease; it is not dead", req.ID))
		case row.Admin == AdminMaintenance || row.Admin == AdminRemoved:
			return movesResp{}, badRequest(fmt.Sprintf("backend %s is %s, and a backend in maintenance or removed never fails over", req.ID, row.Admin))
		}
		op, b.Value = opBackendDead, "manual"
	case "flush-cache":
		op = opFlushCache
	case "flush":
		return n.leaderPlan(ctx, []string{req.ID}, ReasonFlush, false, before)
	default:
		return movesResp{}, badRequest(fmt.Sprintf("unknown backend command %q", req.Op))
	}
	res, idx, err := n.apply(ctx, command{Op: op, B: &b})
	if err != nil {
		return movesResp{}, err
	}
	n.log.Info("backend changed by admin request", "backend", req.ID, "command", req.Op)
	for range res.Canceled {
		n.m.moveResult(moveCancelled)
	}
	if req.Op == adminOpDrain && req.Flush {
		return n.leaderPlan(ctx, []string{req.ID}, ReasonDrain, false, before)
	}
	out := movesResp{Index: idx}
	if req.Op == "confirm-dead" {
		out.Note = n.deadNote(row, now)
	}
	return out, nil
}

// deadNote says what holds back the users of a backend just confirmed dead, or "" when
// they move at the leader's next look.
func (n *Node) deadNote(r BackendRow, now time.Time) string {
	rows := n.fsm.BackendRows()
	var why []string
	stall := n.mirroredStall(rows, r.ID)
	if at := r.LeaseSince.Add(2 * n.ttl()); !stall && now.Before(at) {
		why = append(why, "its users move once its fence lease has been expired for two lease TTLs, at "+at.UTC().Format(time.RFC3339))
	}
	if !stall && n.failoverStalled(rows, r.ID) {
		why = append(why, "its users wait while the storage check fails on every backend that shares its storage")
	}
	if c, _ := n.failoverCandidates(rows, r, r.Group); len(c) == 0 {
		why = append(why, fmt.Sprintf("its users whose database fields send them nowhere else wait until a backend in group %q of its storage pool or the pool's mirror can take them", r.Group))
	}
	byID := map[string]BackendRow{}
	for _, b := range rows {
		byID[b.ID] = b
	}
	groups := map[string]failoverDest{}
	pinned, waiting := 0, 0
	for _, u := range n.fsm.Users(r.ID) {
		if m, busy := n.fsm.Move(u); busy && n.failoverKeeps(m, byID) {
			continue
		}
		switch d := n.failoverDest(byID, rows, groups, r, u); {
		case d.pin == r.ID:
			pinned++
		case len(d.cands) == 0 && (d.pin != "" || d.group != r.Group):
			waiting++
		}
	}
	switch {
	case pinned == 1:
		why = append(why, "1 user whose database fields pin them to it stays")
	case pinned > 1:
		why = append(why, fmt.Sprintf("%d users whose database fields pin them to it stay", pinned))
	}
	switch {
	case waiting == 1:
		why = append(why, "1 user waits for the backend or group their database fields send them to")
	case waiting > 1:
		why = append(why, fmt.Sprintf("%d users wait for the backend or group their database fields send them to", waiting))
	}
	if len(why) == 0 {
		return ""
	}
	return r.ID + " is confirmed dead; " + strings.Join(why, "; ")
}

// leaderPlan plans the moves for the backends in ids, or every backend, and queues
// them unless dryRun. before, when it isn't nil, runs ahead of each batch.
func (n *Node) leaderPlan(ctx context.Context, ids []string, reason string, dryRun bool, before func()) (movesResp, error) {
	plan, skipped := n.planMoves(ids, reason)
	out := movesResp{Moves: plan, Skipped: skipped, Index: n.fsm.Applied()}
	if dryRun || len(plan) == 0 {
		return out, nil
	}
	q, _, err := n.queueBatches(ctx, plan, time.Now(), false, before)
	out.Queued, out.Index = q, n.fsm.Applied()
	return out, err
}

func (n *Node) leaderRebalance(ctx context.Context, req rebalanceReq, before func()) (movesResp, error) {
	return n.leaderPlan(ctx, nil, ReasonRebalance, req.DryRun, before)
}

func (n *Node) leaderMove(ctx context.Context, req MoveRequest) (moveResp, error) {
	user := route.NormalizeUser(strings.TrimSpace(req.User))
	if user == "" || req.To == "" {
		return moveResp{}, badRequest("a move needs a user and a backend")
	}
	if req.Reason == "" {
		req.Reason = ReasonAdmin
	}
	a, ok := n.fsm.Get(user)
	if !ok {
		return moveResp{}, notFound(fmt.Sprintf("user %s has no assignment", user))
	}
	m, busy := n.fsm.Move(user)
	if err := runningElsewhere(m, busy, req); err != nil {
		return moveResp{}, err
	}
	if busy && (m.Running() || m.To == req.To && (m.Reason == ReasonAdmin || req.Reason != ReasonAdmin)) {
		return moveResp{Move: m, Index: n.fsm.Applied()}, nil
	}
	if a.Backend == req.To {
		return moveResp{}, badRequest(fmt.Sprintf("user %s is on backend %s already", user, req.To))
	}
	r, known := n.fsm.Backend(req.To)
	switch {
	case !known:
		return moveResp{}, notFound(fmt.Sprintf("backend %q is not in the table", req.To))
	case !r.Present:
		return moveResp{}, badRequest(fmt.Sprintf("backend %s left the configuration and takes no new users", req.To))
	case r.Health != HealthUp || r.Storage == StorageFailing:
		return moveResp{}, badRequest(fmt.Sprintf("backend %s is %s with storage %s", req.To, r.Health, r.Storage))
	case r.Admin != AdminActive && (req.Reason != ReasonWant || r.Admin != AdminDraining):
		return moveResp{}, badRequest(fmt.Sprintf("backend %s is %s", req.To, r.Admin))
	case r.Pool == "":
		return moveResp{}, badRequest(fmt.Sprintf("backend %s is in no storage pool yet; its fence agent has not reported", req.To))
	case n.copiesFromDead(a.Backend, req.To, req.Reason):
		return moveResp{}, badRequest(deadCopyReason(a.Backend))
	}
	if err := n.copyListener(a.Backend, req.To, req.Reason); err != nil {
		return moveResp{}, badRequest(err.Error())
	}
	if err := n.refusedName(user); err != nil {
		return moveResp{}, badRequest(err.Error())
	}
	req.User, req.Replaces = user, time.Time{}
	if busy && m.To == req.To {
		req.Replaces = m.Created
	}
	res, _, err := n.apply(ctx, command{Op: opMoveQueue, M: &moveCmd{Queue: []MoveRequest{req}, At: time.Now(), Replace: true}})
	if err != nil {
		return moveResp{}, err
	}
	if res.Replaced > 0 {
		n.m.moveResult(moveCancelled)
		n.log.Info("a queued move was replaced", "user", user, "to", req.To, "reason", req.Reason)
	} else if res.Queued > 0 {
		n.log.Info("moves queued", "count", res.Queued)
	}
	m, busy = n.fsm.Move(user)
	if res.Queued == 0 {
		if err := runningElsewhere(m, busy, req); err != nil {
			return moveResp{}, err
		}
		if !busy || m.To != req.To || !m.Running() && m.Reason != ReasonAdmin && req.Reason == ReasonAdmin {
			return moveResp{}, admin.Conflict("the user's queued move changed; run the move again")
		}
	}
	return moveResp{Move: m, Index: n.fsm.Applied()}, nil
}

// runningElsewhere is the conflict an admin's move of a user gets while the user's
// move to another backend runs.
func runningElsewhere(m Move, busy bool, req MoveRequest) error {
	if busy && m.Running() && m.To != req.To && req.Reason == ReasonAdmin {
		return admin.Conflict("the user's move to %s is already running; run the move again once it finishes", m.To)
	}
	return nil
}

// adminKickTimeout bounds the doveadm kick of a user kick.
const adminKickTimeout = 10 * time.Second

func (n *Node) leaderKick(ctx context.Context, user string) (kickResp, error) {
	if user == "" {
		return kickResp{}, badRequest("no user")
	}
	idx, err := n.applyIdx(ctx, command{Op: opKick, User: user})
	if err != nil {
		return kickResp{}, err
	}
	out := kickResp{Index: idx}
	a, ok := n.fsm.Get(user)
	if !ok {
		return out, nil
	}
	r, ok := n.fsm.Backend(a.Backend)
	if !ok {
		return out, nil
	}
	kctx, cancel := context.WithTimeout(ctx, adminKickTimeout)
	defer cancel()
	c, err := n.admin().Kick(kctx, backendOf(r), user)
	out.Kicked = c
	if err != nil {
		out.Error = err.Error()
	}
	n.log.Info("kicked a user by admin request", "user", user, "backend", r.ID, "kicked", c, "err", out.Error)
	return out, nil
}

func backendInfo(r BackendRow, users int) admin.BackendInfo {
	return admin.BackendInfo{ID: r.ID, Address: r.Address, Group: r.Group, Weight: r.Weight, Source: r.Source, Present: r.Present,
		Admin: r.Admin, Health: r.Health, HealthSince: r.HealthSince, Lease: r.Lease, LeaseSince: r.LeaseSince,
		Storage: r.Storage, StorageSince: r.StorageSince, Dead: r.Dead, DeadBy: r.DeadBy, Users: users}
}

func moveInfo(m Move) admin.MoveInfo {
	return admin.MoveInfo{User: m.User, From: m.From, To: m.To, Reason: m.Reason, Step: m.Step, Epoch: m.Epoch,
		Created: m.Created, Deadline: m.Deadline, NotBefore: m.NotBefore, Tries: m.Tries}
}

func (n *Node) Backends(context.Context) ([]admin.BackendInfo, error) {
	counts := n.fsm.Counts()
	rows := n.fsm.BackendRows()
	out := make([]admin.BackendInfo, 0, len(rows))
	for _, r := range rows {
		out = append(out, backendInfo(r, counts[r.ID]))
	}
	return out, nil
}

func movesResult(resp movesResp, dryRun bool) admin.MovesResult {
	out := admin.MovesResult{Moves: []admin.PlannedMove{}, Queued: resp.Queued, DryRun: dryRun, Note: resp.Note}
	for _, m := range resp.Moves {
		out.Moves = append(out.Moves, admin.PlannedMove{User: m.User, From: "", To: m.To})
	}
	for _, s := range resp.Skipped {
		out.Skipped = append(out.Skipped, admin.SkippedMove{User: s.User, From: s.From, Reason: s.Reason})
	}
	return out
}

const adminOpDrain = "drain"

func (n *Node) BackendOp(ctx context.Context, op, id string, req admin.BackendRequest) (admin.MovesResult, error) {
	r := backendOpReq{Op: op, ID: strings.TrimSpace(id), Address: req.Address, Group: req.Group, Weight: req.Weight, Flush: req.Flush}
	var resp movesResp
	var answer time.Duration
	if op == "flush" || op == adminOpDrain && req.Flush {
		answer = noAnswerLimit
	}
	err := n.onLeader(ctx, "/v1/backend", r, &resp, false, answer, func() error {
		var err error
		resp, err = n.leaderBackendOp(ctx, r, nil)
		return err
	})
	if err != nil {
		return admin.MovesResult{}, unavailable(err)
	}
	out := n.planned(resp, false)
	return out, n.waitIndex(ctx, resp.Index)
}

// planned fills in each planned move's current backend.
func (n *Node) planned(resp movesResp, dryRun bool) admin.MovesResult {
	out := movesResult(resp, dryRun)
	for i := range out.Moves {
		if a, ok := n.fsm.Get(out.Moves[i].User); ok {
			out.Moves[i].From = a.Backend
		}
	}
	return out
}

func (n *Node) MoveUser(ctx context.Context, user, backend string) (admin.MoveInfo, error) {
	req := MoveRequest{User: user, To: strings.TrimSpace(backend), Reason: ReasonAdmin}
	var resp moveResp
	err := n.onLeader(ctx, "/v1/move", req, &resp, false, 0, func() error {
		var err error
		resp, err = n.leaderMove(ctx, req)
		return err
	})
	if err != nil {
		return admin.MoveInfo{}, unavailable(err)
	}
	return moveInfo(resp.Move), n.waitIndex(ctx, resp.Index)
}

func (n *Node) KickUser(ctx context.Context, user string) (admin.KickResult, error) {
	key := route.NormalizeUser(strings.TrimSpace(user))
	var resp kickResp
	err := n.onLeader(ctx, "/v1/kick", kickReq{User: key}, &resp, false, adminKickTimeout+2*n.ttl(), func() error {
		var err error
		resp, err = n.leaderKick(ctx, key)
		return err
	})
	if err != nil {
		return admin.KickResult{}, unavailable(err)
	}
	return admin.KickResult{User: key, Kicked: resp.Kicked, Error: resp.Error}, n.waitIndex(ctx, resp.Index)
}

func (n *Node) Rebalance(ctx context.Context, dryRun bool) (admin.MovesResult, error) {
	var resp movesResp
	req := rebalanceReq{DryRun: dryRun}
	err := n.onLeader(ctx, "/v1/rebalance", req, &resp, false, noAnswerLimit, func() error {
		var err error
		resp, err = n.leaderRebalance(ctx, req, nil)
		return err
	})
	if err != nil {
		return admin.MovesResult{}, unavailable(err)
	}
	out := n.planned(resp, dryRun)
	return out, n.waitIndex(ctx, resp.Index)
}
