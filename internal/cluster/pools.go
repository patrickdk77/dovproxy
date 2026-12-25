package cluster

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A storage pool is a set of backends that mount the same mail volume. Two backends
// share a pool when each one's fence agent sees the other's storage check file, and a
// pool is a connected set under that relation. Two pools are mirrors when two
// replicators name each other as peers and the backends each lists are in one pool.

const (
	opPoolSees   = "pool_sees"
	opPoolClaim  = "pool_claim"
	opPoolStale  = "pool_stale"
	opMoveCopy   = "move_copy"
	opMoveUncopy = "move_uncopy"
	opMoveSync   = "move_sync"
)

// Steps of a move between pools. StepCopy copies the user's mail to the new backend
// before step 1, while the user keeps working. StepSync is the final sync after step
// 2, before the user is active on the new backend.
const (
	StepCopy = "copy"
	StepSync = "sync"
)

// Replicator claim states.
const (
	ClaimMirror      = "mirror"
	ClaimOneSided    = "one_sided"
	ClaimConflicting = "conflicting"
	ClaimStale       = "stale"
)

type poolCmd struct {
	ID    string        `json:"id,omitempty"`
	Sees  []string      `json:"sees,omitempty"`
	Claim *ReplicaClaim `json:"claim,omitempty"`
	At    time.Time     `json:"at,omitzero"`
}

// seesRecord is the list of other backends' check files a backend's fence agent last
// reported.
type seesRecord struct {
	Sees  []string  `json:"sees,omitempty"`
	Since time.Time `json:"since,omitzero"`
}

// ReplicaClaim is a replicator's report: its side, the backends on its storage and the
// side it syncs with. Since is when the leader took the claim. A claim whose
// replicator stopped reporting is Stale, with Since its last report.
type ReplicaClaim struct {
	Side     string    `json:"side"`
	Backends []string  `json:"backends"`
	Peer     string    `json:"peer"`
	Since    time.Time `json:"since,omitzero"`
	Stale    bool      `json:"stale,omitempty"`
}

// poolTable is the part of the FSM the pools come from. A backend's report goes when
// the backend leaves the table, so one that comes back is in no pool until its agent
// reports again. Until a fence agent first reports, Reported is false and each backend
// is a pool of its own.
type poolTable struct {
	Sees     map[string]*seesRecord   `json:"sees,omitempty"`
	Claims   map[string]*ReplicaClaim `json:"claims,omitempty"`
	Reported bool                     `json:"reported,omitempty"`
}

func newPoolTable() poolTable {
	return poolTable{Sees: map[string]*seesRecord{}, Claims: map[string]*ReplicaClaim{}}
}

func (t poolTable) clone() *poolTable {
	out := newPoolTable()
	out.Reported = t.Reported
	for id, s := range t.Sees {
		c := *s
		c.Sees = slices.Clone(s.Sees)
		out.Sees[id] = &c
	}
	for id, c := range t.Claims {
		cc := *c
		cc.Backends = slices.Clone(c.Backends)
		out.Claims[id] = &cc
	}
	return &out
}

// Pool is one storage pool, named for its lowest backend ID.
type Pool struct {
	Name     string
	Backends []string
	// Mirror is the name of the mirror pool, "" when the pool has none.
	Mirror string
}

// Mirror is a pair of pools and the two replicators that name each other.
type Mirror struct {
	Pools [2]string
	Sides [2]string
}

// ClaimState is a replicator's claim and whether it makes a mirror.
type ClaimState struct {
	ReplicaClaim
	State   string
	Problem string
}

// PoolView is the storage layout the table shows.
type PoolView struct {
	Pools []Pool
	// Unpooled lists the backends whose fence agent has not reported a storage check.
	Unpooled []string
	Mirrors  []Mirror
	Claims   []ClaimState
	of       map[string]int
	// reported is whether a fence agent has ever reported. Until one has, moves copy
	// nothing.
	reported bool
}

// PoolOf returns the pool that holds backend id.
func (v *PoolView) PoolOf(id string) (Pool, bool) {
	i, ok := v.of[id]
	if !ok {
		return Pool{}, false
	}
	return v.Pools[i], true
}

// Named returns the pool called name.
func (v *PoolView) Named(name string) (Pool, bool) {
	return v.PoolOf(name)
}

// SamePool reports whether a and b are in one pool.
func (v *PoolView) SamePool(a, b string) bool {
	pa, oka := v.of[a]
	pb, okb := v.of[b]
	return oka && okb && pa == pb
}

func normalizeIDs(ids []string, drop string) []string {
	var out []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" && id != drop {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// computePools groups the backends in rows into pools by mutual visibility and pairs
// the pools that two replicators claim as mirrors. While no fence agent has reported,
// each backend is a pool of its own. A removed backend is in no pool.
func computePools(rows map[string]*BackendRow, t poolTable) *PoolView {
	v := &PoolView{of: map[string]int{}}
	ids := make([]string, 0, len(rows))
	for id, r := range rows {
		if r.Admin != AdminRemoved {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if parent[x] != x {
			parent[x] = find(parent[x])
		}
		return parent[x]
	}
	reported := t.Reported || len(t.Sees) > 0
	v.reported = reported
	for _, id := range ids {
		if t.Sees[id] != nil || !reported {
			parent[id] = id
		} else {
			v.Unpooled = append(v.Unpooled, id)
		}
	}
	for _, a := range ids {
		sa := t.Sees[a]
		if sa == nil {
			continue
		}
		for _, b := range sa.Sees {
			sb := t.Sees[b]
			if _, ok := parent[b]; b == a || !ok || sb == nil || !slices.Contains(sb.Sees, a) {
				continue
			}
			ra, rb := find(a), find(b)
			if ra != rb {
				if rb < ra {
					ra, rb = rb, ra
				}
				parent[rb] = ra
			}
		}
	}
	members := map[string][]string{}
	for _, id := range ids {
		if _, ok := parent[id]; ok {
			r := find(id)
			members[r] = append(members[r], id)
		}
	}
	for _, m := range members {
		v.Pools = append(v.Pools, Pool{Name: m[0], Backends: m})
	}
	slices.SortFunc(v.Pools, func(a, b Pool) int { return cmp.Compare(a.Name, b.Name) })
	for i, p := range v.Pools {
		for _, id := range p.Backends {
			v.of[id] = i
		}
	}
	v.pairMirrors(rows, t)
	return v
}

type mirrorPair struct {
	sides [2]string
	pools [2]string
}

// pairMirrors finds the replicators that name each other and makes their pools
// mirrors. A claim makes no mirror when it is stale, when its peer has not reported,
// is stale or names another side, when one side's backends are unknown, in no pool or
// in more than one pool, when both sides are in one pool, when a side's pool has more
// than one backend, or when a pool would have two mirrors.
func (v *PoolView) pairMirrors(rows map[string]*BackendRow, t poolTable) {
	sides := make([]string, 0, len(t.Claims))
	for s := range t.Claims {
		sides = append(sides, s)
	}
	slices.Sort(sides)
	state := map[string]ClaimState{}
	poolOfSide := func(c *ReplicaClaim) (string, string) {
		var pools []string
		for _, id := range c.Backends {
			if rows[id] == nil {
				return "", fmt.Sprintf("backend %s of replicator %s is not in the backend table", id, c.Side)
			}
			if rows[id].Admin == AdminRemoved {
				return "", fmt.Sprintf("backend %s of replicator %s is removed", id, c.Side)
			}
			i, ok := v.of[id]
			if !ok {
				return "", fmt.Sprintf("backend %s of replicator %s is in no pool yet; its fence agent has not reported", id, c.Side)
			}
			pools = append(pools, v.Pools[i].Name)
		}
		pools = normalizeIDs(pools, "")
		switch len(pools) {
		case 0:
			return "", fmt.Sprintf("replicator %s names no backend", c.Side)
		case 1:
			return pools[0], ""
		}
		return "", fmt.Sprintf("the backends of replicator %s are in pools %s", c.Side, strings.Join(pools, ", "))
	}
	var pairs []mirrorPair
	for _, s := range sides {
		c := t.Claims[s]
		st := ClaimState{ReplicaClaim: *c}
		p := t.Claims[c.Peer]
		switch {
		case c.Stale:
			st.State, st.Problem = ClaimStale, fmt.Sprintf("replicator %s has not reported since %s", c.Side, c.Since.UTC().Format(time.RFC3339))
		case p == nil:
			st.State, st.Problem = ClaimOneSided, fmt.Sprintf("replicator %s has not reported", c.Peer)
		case p.Stale:
			st.State, st.Problem = ClaimOneSided, fmt.Sprintf("replicator %s has not reported since %s", c.Peer, p.Since.UTC().Format(time.RFC3339))
		case p.Peer != c.Side:
			st.State, st.Problem = ClaimOneSided, fmt.Sprintf("replicator %s names %s as its peer", c.Peer, p.Peer)
		default:
			pa, why := poolOfSide(c)
			pb, whyPeer := poolOfSide(p)
			switch {
			case why != "":
				st.State, st.Problem = ClaimConflicting, why
			case whyPeer != "":
				st.State, st.Problem = ClaimConflicting, whyPeer
			case pa == pb:
				st.State, st.Problem = ClaimConflicting, fmt.Sprintf("replicators %s and %s are both in pool %s", c.Side, c.Peer, pa)
			case v.poolSize(pa) > 1:
				st.State, st.Problem = ClaimConflicting, mirrorTooBig(pa, c.Side, v.poolSize(pa))
			case v.poolSize(pb) > 1:
				st.State, st.Problem = ClaimConflicting, mirrorTooBig(pb, c.Peer, v.poolSize(pb))
			default:
				st.State = ClaimMirror
				if c.Side < c.Peer {
					pairs = append(pairs, mirrorPair{sides: [2]string{c.Side, c.Peer}, pools: [2]string{pa, pb}})
				}
			}
		}
		state[s] = st
	}
	uses := map[string][]mirrorPair{}
	for _, pr := range pairs {
		for _, p := range pr.pools {
			uses[p] = append(uses[p], pr)
		}
	}
	for _, pr := range pairs {
		bad := ""
		for _, p := range pr.pools {
			if len(uses[p]) > 1 && bad == "" {
				var names []string
				for _, o := range uses[p] {
					names = append(names, o.sides[0]+" and "+o.sides[1])
				}
				bad = fmt.Sprintf("pool %s would mirror more than one pool: replicators %s", p, strings.Join(names, "; "))
			}
		}
		if bad != "" {
			for _, s := range pr.sides {
				st := state[s]
				st.State, st.Problem = ClaimConflicting, bad
				state[s] = st
			}
			continue
		}
		a, b := pr.pools[0], pr.pools[1]
		m := Mirror{Pools: [2]string{a, b}, Sides: pr.sides}
		if b < a {
			m = Mirror{Pools: [2]string{b, a}, Sides: [2]string{pr.sides[1], pr.sides[0]}}
		}
		v.Mirrors = append(v.Mirrors, m)
		v.Pools[v.of[a]].Mirror = b
		v.Pools[v.of[b]].Mirror = a
	}
	slices.SortFunc(v.Mirrors, func(a, b Mirror) int { return cmp.Compare(a.Pools[0], b.Pools[0]) })
	for _, s := range sides {
		v.Claims = append(v.Claims, state[s])
	}
}

func (v *PoolView) poolSize(name string) int {
	p, _ := v.Named(name)
	return len(p.Backends)
}

func mirrorTooBig(pool, side string, n int) string {
	return fmt.Sprintf("pool %s of replicator %s has %d backends; a mirror needs a pool of one backend on each side", pool, side, n)
}

// refreshPools drops the reports of backends that left the table and the stale claims
// none of whose backends is in the table, and recomputes the pool view; the caller
// holds f.mu.
func (f *FSM) refreshPools() {
	for id := range f.pools.Sees {
		if f.backends[id] == nil {
			delete(f.pools.Sees, id)
		}
	}
	for side, c := range f.pools.Claims {
		if c.Stale && !slices.ContainsFunc(c.Backends, func(b string) bool { return f.backends[b] != nil }) {
			delete(f.pools.Claims, side)
		}
	}
	f.view = computePools(f.backends, f.pools)
	for id, r := range f.backends {
		if p, ok := f.view.PoolOf(id); ok {
			r.Pool = p.Name
		} else {
			r.Pool = ""
		}
	}
}

// PoolView returns the storage layout the table shows.
func (f *FSM) PoolView() *PoolView {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.view
}

// sees returns the check files backend id's agent last reported, and whether it has.
func (f *FSM) sees(id string) ([]string, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	s := f.pools.Sees[id]
	if s == nil {
		return nil, false
	}
	return slices.Clone(s.Sees), true
}

// claim returns a replicator's claim.
func (f *FSM) claim(side string) (ReplicaClaim, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	c := f.pools.Claims[side]
	if c == nil {
		return ReplicaClaim{}, false
	}
	out := *c
	out.Backends = slices.Clone(c.Backends)
	return out, true
}

// applyPools applies the pool commands and the copy step of a move between pools. ok
// is false for any other command.
func (f *FSM) applyPools(c command, user string, idx uint64) (*Result, []Change, []fsmSignal, bool) {
	switch c.Op {
	case opPoolSees:
		if c.P == nil || c.P.ID == "" {
			r, ch, s := fail("pool_sees needs a backend")
			return r, ch, s, true
		}
		f.pools.Sees[c.P.ID] = &seesRecord{Sees: normalizeIDs(c.P.Sees, c.P.ID), Since: c.P.At}
		f.pools.Reported = true
		return &Result{}, nil, nil, true
	case opPoolClaim:
		if c.P == nil || c.P.Claim == nil || c.P.Claim.Side == "" {
			r, ch, s := fail("pool_claim needs a replicator side")
			return r, ch, s, true
		}
		cl := *c.P.Claim
		cl.Backends = normalizeIDs(cl.Backends, "")
		cl.Since, cl.Stale = c.P.At, false
		f.pools.Claims[cl.Side] = &cl
		return &Result{}, nil, nil, true
	case opPoolStale:
		if c.P == nil || f.pools.Claims[c.P.ID] == nil {
			r, ch, s := fail("pool_stale needs a replicator with a claim")
			return r, ch, s, true
		}
		cl := f.pools.Claims[c.P.ID]
		cl.Stale, cl.Since = true, c.P.At
		return &Result{}, nil, nil, true
	case opMoveCopy, opMoveUncopy, opMoveSync:
	default:
		return nil, nil, nil, false
	}
	fail4 := func(format string, a ...any) (*Result, []Change, []fsmSignal, bool) {
		r, ch, s := fail(format, a...)
		return r, ch, s, true
	}
	if c.M == nil || user == "" {
		return fail4("%s needs a user", c.Op)
	}
	m, ok := f.moves[user]
	if !ok {
		return fail4("user %s has no move", user)
	}
	a := f.users[user]
	if c.Op == opMoveSync {
		if m.Step != StepKick || a.Backend != m.From || a.State != StateMoving {
			return fail4("move of %s cannot run its final sync: step %s, assignment %s %s", user, m.Step, a.Backend, a.State)
		}
		m.Step, m.Index, m.StepStart, m.Deadline, m.Epoch = StepSync, idx, c.M.At, c.M.Deadline, a.Epoch
		return &Result{Assignment: a}, nil, nil, true
	}
	if c.Op == opMoveCopy {
		if m.Step != StepQueued || a.Backend != m.From || a.State != StateActive {
			return fail4("move of %s cannot copy: step %s, assignment %s %s", user, m.Step, a.Backend, a.State)
		}
		m.Step, m.Index, m.StepStart, m.Deadline, m.Epoch = StepCopy, idx, c.M.At, c.M.Deadline, a.Epoch
		return &Result{Assignment: a}, nil, nil, true
	}
	if m.Step != StepCopy {
		return fail4("move of %s is at step %s, not copy", user, m.Step)
	}
	m.Step, m.Index, m.StepStart, m.Deadline = StepQueued, idx, time.Time{}, time.Time{}
	m.NotBefore = c.M.NotBefore
	m.Tries++
	return &Result{Assignment: a}, nil, nil, true
}

// restorePools takes the pool table from a snapshot; the caller holds f.mu.
func (f *FSM) restorePools(t *poolTable) {
	f.pools = newPoolTable()
	if t != nil {
		if t.Sees != nil {
			f.pools.Sees = t.Sees
		}
		if t.Claims != nil {
			f.pools.Claims = t.Claims
		}
		f.pools.Reported = t.Reported || len(t.Sees) > 0
	}
	f.refreshPools()
}

// AgentCopy is a move whose copy or final sync writes the user's mail to a backend of
// the agent's pool, at the user's epoch and the move's step.
type AgentCopy struct {
	User  string `json:"user"`
	To    string `json:"to"`
	Epoch uint64 `json:"epoch"`
	Step  string `json:"step"`
}

// poolGrants adds to a watch response what agent id needs to answer doveadm checks
// for users it does not own: the backends of its pool's mirror pool, their users when
// the response is a full list, the moves whose copy or final sync writes to its pool,
// and the moves at their final sync away from its backend. The caller holds f.mu.
func (f *FSM) poolGrants(id string, resp *WatchResponse) {
	v := f.view
	p, ok := v.PoolOf(id)
	if !ok {
		return
	}
	if mp, ok := v.Named(p.Mirror); ok && p.Mirror != "" {
		resp.Mirror = slices.Clone(mp.Backends)
		if resp.Reset {
			for u, a := range f.users {
				if slices.Contains(mp.Backends, a.Backend) {
					resp.Users = append(resp.Users, AgentUser{User: u, Backend: a.Backend, Epoch: a.Epoch, State: a.State})
				}
			}
		}
	}
	for u, m := range f.moves {
		if (m.Step == StepCopy || m.Step == StepSync) && v.SamePool(m.To, id) || m.Step == StepSync && m.From == id {
			resp.Copies = append(resp.Copies, AgentCopy{User: u, To: m.To, Epoch: f.users[u].Epoch, Step: m.Step})
		}
	}
	slices.SortFunc(resp.Copies, func(a, b AgentCopy) int { return cmp.Compare(a.User, b.User) })
}

// liveClaims lists the replicators whose claim is not stale.
func (f *FSM) liveClaims() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var out []string
	for side, c := range f.pools.Claims {
		if !c.Stale {
			out = append(out, side)
		}
	}
	slices.Sort(out)
	return out
}
