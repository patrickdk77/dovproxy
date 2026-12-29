package cluster

import (
	"context"
	"net/http"
	"net/netip"
	"time"

	"dovproxy/internal/bans"

	"github.com/hashicorp/raft"
)

// banPruneEvery is how often, in command time, the table drops ended bans and
// known-good pairs.
const banPruneEvery = time.Minute

// banOp is a ban command: Ban for a ban, Target and Kinds for an unban, Good for a
// known-good pair with MaxPerUser, bans.known_good.max_per_user of the proxy that sent
// it. At is the command's time on the leader's clock, which decides what has ended.
type banOp struct {
	Ban        *bans.Ban  `json:"ban,omitempty"`
	Target     string     `json:"target,omitempty"`
	Kinds      []string   `json:"kinds,omitempty"`
	Good       *bans.Good `json:"good,omitempty"`
	MaxPerUser int        `json:"max_per_user,omitempty"`
	At         time.Time  `json:"at"`
}

func (f *FSM) applyBan(c command) (*Result, []Change, []fsmSignal) {
	o := c.Ban
	if o == nil {
		return fail("%s needs a ban op", c.Op)
	}
	switch c.Op {
	case opBan:
		if o.Ban == nil || o.Ban.Kind == "" || o.Ban.Target == "" {
			return fail("ban needs a kind and a target")
		}
		if o.At.Sub(f.bansPruned) >= banPruneEvery {
			f.bans.Prune(o.At)
			f.bansPruned = o.At
		}
		return &Result{Changed: f.bans.Add(*o.Ban, o.At)}, nil, nil
	case opUnban:
		if o.Target == "" || len(o.Kinds) == 0 {
			return fail("unban needs a target and kinds")
		}
		n := f.bans.Remove(o.Target, o.At, o.Kinds...)
		return &Result{Removed: n, Changed: n > 0}, nil, nil
	}
	if o.Good == nil || o.Good.User == "" || o.Good.Range == "" {
		return fail("good needs a user and a range")
	}
	if o.At.Sub(f.goodPruned) >= banPruneEvery {
		f.good.Prune(o.At)
		f.goodPruned = o.At
	}
	return &Result{Changed: f.good.Add(*o.Good, o.At, o.MaxPerUser)}, nil, nil
}

func (f *FSM) banList() []bans.Ban {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.bans.List()
}

func (f *FSM) banned(kind, target string, now time.Time) (bans.Ban, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.bans.Get(kind, target, now)
}

func (f *FSM) rangeBanned(a netip.Addr, now time.Time) (bans.Ban, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.bans.Range(a, now)
}

func (f *FSM) goodSeen(user, rng string, now time.Time) (time.Time, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.good.Seen(user, rng, now)
}

func (f *FSM) goodAny(rng string, since, now time.Time) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.good.Any(rng, since, now)
}

var (
	_ bans.Table     = (*Node)(nil)
	_ bans.GoodStore = (*Node)(nil)
)

type banReq struct {
	Op string `json:"op"`
	B  banOp  `json:"b"`
}

type banResp struct {
	Changed bool   `json:"changed"`
	Removed int    `json:"removed"`
	Index   uint64 `json:"index"`
}

// commitBanOp commits a ban command on the leader, from here or through the leader's
// RPC listener, and returns once the local table has it.
func (n *Node) commitBanOp(ctx context.Context, op string, o banOp) (banResp, error) {
	var resp banResp
	err := n.onLeader(ctx, "/v1/ban", banReq{Op: op, B: o}, &resp, false, 0, func() error {
		var err error
		resp, err = n.leaderBanOp(ctx, op, o)
		return err
	})
	if err != nil {
		return banResp{}, unavailable(err)
	}
	if err := n.waitIndex(ctx, resp.Index); err != nil {
		return banResp{}, err
	}
	return resp, nil
}

// leaderBanOp commits a ban command with the leader's clock as its time.
func (n *Node) leaderBanOp(ctx context.Context, op string, o banOp) (banResp, error) {
	switch op {
	case opBan, opUnban, opGood:
	default:
		return banResp{}, badRequest("unknown ban op " + op)
	}
	o.At = time.Now()
	res, idx, err := n.apply(ctx, command{Op: op, Ban: &o})
	if err != nil {
		return banResp{}, err
	}
	return banResp{Changed: res.Changed, Removed: res.Removed, Index: idx}, nil
}

func (n *Node) banRPC(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/ban", func(w http.ResponseWriter, r *http.Request) {
		var req banReq
		n.serve(w, r, &req, func() (any, error) {
			if !n.isLeader() {
				return nil, errNotLeader
			}
			return n.leaderBanOp(context.WithoutCancel(r.Context()), req.Op, req.B)
		})
	})
}

// CommitBan commits b through the leader and reports whether it started a ban.
func (n *Node) CommitBan(ctx context.Context, b bans.Ban) (bool, error) {
	r, err := n.commitBanOp(ctx, opBan, banOp{Ban: &b, At: b.Start})
	return r.Changed, err
}

// RemoveBans removes target's bans of kinds through the leader.
func (n *Node) RemoveBans(ctx context.Context, target string, at time.Time, kinds ...string) (int, error) {
	r, err := n.commitBanOp(ctx, opUnban, banOp{Target: target, Kinds: kinds, At: at})
	return r.Removed, err
}

// Bans lists the bans in the local table.
func (n *Node) Bans() []bans.Ban { return n.fsm.banList() }

// Banned is the ban of kind and target in the local table that holds at now.
func (n *Node) Banned(kind, target string, now time.Time) (bans.Ban, bool) {
	return n.fsm.banned(kind, target, now)
}

// RangeBanned is an ip or driveby ban in the local table that holds at now on a range
// that holds a.
func (n *Node) RangeBanned(a netip.Addr, now time.Time) (bans.Ban, bool) {
	return n.fsm.rangeBanned(a, now)
}

// GoodSeen is when the local table last saw user log in from rng, for a pair kept at
// now.
func (n *Node) GoodSeen(_ context.Context, user, rng string, now time.Time) (time.Time, bool, error) {
	t, ok := n.fsm.goodSeen(user, rng, now)
	return t, ok, nil
}

// GoodAny reports whether the local table saw any user log in from rng after since, in
// a pair kept at now.
func (n *Node) GoodAny(_ context.Context, rng string, since, now time.Time) (bool, error) {
	return n.fsm.goodAny(rng, since, now), nil
}

// MarkGood commits a known-good pair through the leader; every table then keeps at
// most maxPerUser pairs of the user, when it is above 0.
func (n *Node) MarkGood(ctx context.Context, g bans.Good, maxPerUser int) error {
	_, err := n.commitBanOp(ctx, opGood, banOp{Good: &g, MaxPerUser: maxPerUser, At: g.Seen})
	return err
}

// NotifyStarts sends fn each ban the table starts, on the leader that committed it.
func (n *Node) NotifyStarts(fn func(bans.Ban)) { n.banStarted.Store(&fn) }

// banStart passes a ban the FSM started to the NotifyStarts function on the leader of
// the term its entry came from. A replayed entry of an earlier term reports nothing.
func (n *Node) banStart(b bans.Ban, term uint64) {
	fn := n.banStarted.Load()
	r := n.raft()
	if fn == nil || r == nil || r.State() != raft.Leader || r.CurrentTerm() != term {
		return
	}
	(*fn)(b)
}
