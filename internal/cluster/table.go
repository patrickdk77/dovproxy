package cluster

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"time"

	"dovproxy/internal/route"
)

// Backend health, admin and lease states, storage check states and sources.
const (
	HealthUp   = "up"
	HealthDown = "down"

	AdminActive      = "active"
	AdminDraining    = "draining"
	AdminMaintenance = "maintenance"
	AdminRemoved     = "removed"

	LeaseNone    = "none"
	LeaseValid   = "valid"
	LeaseExpired = "expired"

	StorageUnknown = "unknown"
	StorageOK      = "ok"
	StorageFailing = "failing"

	SourceConfig = "config"
	SourceDNS    = "dns"
	SourceCLI    = "cli"
)

// BackendRow is one backend in the table.
type BackendRow struct {
	ID      string  `json:"id"`
	Address string  `json:"address"`
	Group   string  `json:"group,omitempty"`
	Weight  float64 `json:"weight"`
	// WeightAdmin is set once backend weight changed the weight; the config no
	// longer changes it then.
	WeightAdmin bool   `json:"weight_admin,omitempty"`
	Source      string `json:"source"`
	// Present is whether the config or DNS named the backend at the leader's last
	// look. A backend that left them stays while users are assigned to it.
	Present      bool      `json:"present"`
	Admin        string    `json:"admin"`
	Health       string    `json:"health"`
	HealthSince  time.Time `json:"health_since,omitzero"`
	Lease        string    `json:"lease"`
	LeaseSince   time.Time `json:"lease_since,omitzero"`
	Storage      string    `json:"storage"`
	StorageSince time.Time `json:"storage_since,omitzero"`
	// Dovecot is the PID of the backend's anvil process as its fence agent last
	// reported it. Anvil lives as long as Dovecot's master process.
	Dovecot string `json:"dovecot,omitempty"`
	// Listener is the backend's ssl doveadm listener, tcps:host:port, as its fence
	// agent last reported it.
	Listener string `json:"listener,omitempty"`
	// Dead is set by a confirmer or confirm-dead and cleared when the backend is up
	// again or its fence agent holds a valid lease.
	Dead   bool   `json:"dead,omitempty"`
	DeadBy string `json:"dead_by,omitempty"`
	// Pool is the name of the backend's storage pool, "" while its fence agent has not
	// reported; the table computes it.
	Pool string `json:"-"`
}

// Move steps.
const (
	StepQueued   = "queued"
	StepStop     = "stop"
	StepKick     = "kick"
	StepActivate = "activate"
)

// Move is one user's move from one backend to another.
type Move struct {
	User   string `json:"user"`
	From   string `json:"from"`
	To     string `json:"to"`
	Reason string `json:"reason"`
	Step   string `json:"step"`
	// Epoch is the user's epoch after the step's commit.
	Epoch uint64 `json:"epoch"`
	// Index is the Raft index of the step's commit, which acks wait for.
	Index     uint64    `json:"index"`
	Created   time.Time `json:"created"`
	StepStart time.Time `json:"step_start,omitzero"`
	Deadline  time.Time `json:"deadline,omitzero"`
	NotBefore time.Time `json:"not_before,omitzero"`
	Tries     int       `json:"tries,omitempty"`
}

// Running reports whether the move holds one of the moves.max_parallel slots.
func (m *Move) Running() bool { return m.Step != StepQueued }

const (
	opBackendConf    = "backend_conf"
	opBackendAdd     = "backend_add"
	opBackendRemove  = "backend_remove"
	opBackendAdmin   = "backend_admin"
	opBackendWeight  = "backend_weight"
	opBackendHealth  = "backend_health"
	opBackendLease   = "backend_lease"
	opBackendStorage = "backend_storage"
	opBackendDovecot = "backend_dovecot"
	opBackendListen  = "backend_listener"
	opBackendDead    = "backend_dead"
	opFlushCache     = "flush_cache"
	opKick           = "kick"
	opMoveQueue      = "move_queue"
	opMoveStart      = "move_start"
	opMoveKick       = "move_kick"
	opMoveActivate   = "move_activate"
	opMoveDone       = "move_done"
	opMoveRollback   = "move_rollback"
	opMoveCancel     = "move_cancel"
)

type backendCmd struct {
	ID      string    `json:"id"`
	Address string    `json:"address,omitempty"`
	Group   string    `json:"group,omitempty"`
	Weight  float64   `json:"weight,omitempty"`
	Source  string    `json:"source,omitempty"`
	Present bool      `json:"present,omitempty"`
	Value   string    `json:"value,omitempty"`
	At      time.Time `json:"at,omitzero"`
}

// MoveRequest asks for one user's move.
type MoveRequest struct {
	User   string `json:"user"`
	To     string `json:"to"`
	Reason string `json:"reason"`
	// Replaces is the Created time of the queued move a replacing request takes the
	// place of. When set, the request replaces only that move, to whichever backend.
	Replaces time.Time `json:"replaces,omitzero"`
}

type moveCmd struct {
	Queue []MoveRequest `json:"queue,omitempty"`
	// Replace lets a queued request take the place of a user's move that has not
	// started.
	Replace   bool      `json:"replace,omitempty"`
	At        time.Time `json:"at,omitzero"`
	Deadline  time.Time `json:"deadline,omitzero"`
	NotBefore time.Time `json:"not_before,omitzero"`
	// Created names the move a move_cancel cancels or a move_start starts by its
	// Created time; when set, a move with another Created time stays as it is.
	Created time.Time `json:"created,omitzero"`
}

// Kill reasons the table sends to OnFlush.
const (
	flushBackend = "backend"
	flushStorage = "storage"
	flushRestart = "restart"
	flushAdmin   = "flush"
	// flushAddress is a backend whose address changed. Its parked connections go
	// with the backend reason, and open sessions recheck their route.
	flushAddress = "address"
)

type fsmSignal struct {
	backend, user, reason string
}

func (f *FSM) send(sigs []fsmSignal) {
	for _, s := range sigs {
		switch {
		case s.user != "" && f.OnKick != nil:
			f.OnKick(s.user)
		case s.backend != "" && f.OnFlush != nil:
			f.OnFlush(s.backend, s.reason)
		}
	}
}

func fail(format string, a ...any) (*Result, []Change, []fsmSignal) {
	return &Result{Err: fmt.Sprintf(format, a...)}, nil, nil
}

func (f *FSM) referenced(id string) bool {
	if f.byBackend[id] > 0 {
		return true
	}
	for _, m := range f.moves {
		if m.From == id || m.To == id {
			return true
		}
	}
	return false
}

// newRow starts a backend down. The leader marks it up once a majority of proxies
// probe it up.
func newRow(b *backendCmd, source string, at time.Time) *BackendRow {
	return &BackendRow{ID: b.ID, Address: b.Address, Group: b.Group, Weight: b.Weight, Source: source, Present: true,
		Admin: AdminActive, Health: HealthDown, HealthSince: at, Lease: LeaseNone, Storage: StorageUnknown}
}

// skipsKick reports whether move m skips the kick: it copies no mail, and its old
// backend is down with a dead mark, or m is a failover off a backend confirmed dead in
// a stalled pool that has a mirror.
func (f *FSM) skipsKick(m *Move) bool {
	r, ok := f.backends[m.From]
	if !ok || !r.Dead || copiesMail(f.view, *m, true) {
		return false
	}
	return r.Health == HealthDown || m.Reason == ReasonFailover && mirroredStallIn(f.rowsLocked(), f.view, m.From)
}

// SkipsKick is skipsKick for the leader.
func (f *FSM) SkipsKick(m Move) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.skipsKick(&m)
}

func (f *FSM) setAssignment(user string, a Assignment) Change {
	old, had := f.users[user]
	f.put(user, a)
	f.gen++
	return Change{User: user, Old: old, New: a, Had: had}
}

// applyTable applies the backend table and move commands.
func (f *FSM) applyTable(c command, user string, idx uint64) (*Result, []Change, []fsmSignal) {
	if res, changes, sigs, ok := f.applyPools(c, user, idx); ok {
		return res, changes, sigs
	}
	if c.B != nil {
		return f.applyBackend(c.Op, c.B)
	}
	switch c.Op {
	case opKick:
		if user == "" {
			return fail("kick needs a user")
		}
		return &Result{}, nil, []fsmSignal{{user: user}}
	case opMoveQueue:
		if c.M == nil {
			return fail("move_queue needs moves")
		}
		res := &Result{}
		for _, r := range c.M.Queue {
			u := normalize(r.User)
			a, ok := f.users[u]
			old, busy := f.moves[u]
			_, known := f.backends[r.To]
			if !ok || !known || a.State != StateActive || a.Backend == r.To {
				continue
			}
			if busy {
				if !c.M.Replace || old.Running() {
					continue
				}
				if r.Replaces.IsZero() && old.To == r.To || !r.Replaces.IsZero() && !old.Created.Equal(r.Replaces) {
					continue
				}
				res.Replaced++
			}
			f.moves[u] = &Move{User: u, From: a.Backend, To: r.To, Reason: r.Reason, Step: StepQueued,
				Epoch: a.Epoch, Created: c.M.At, NotBefore: c.M.At}
			res.Queued++
		}
		return res, nil, nil
	}
	if c.M == nil || user == "" {
		return fail("unknown command %q", c.Op)
	}
	m, ok := f.moves[user]
	if !ok {
		return fail("user %s has no move", user)
	}
	a := f.users[user]
	step := func(s string) {
		m.Step, m.Index, m.StepStart, m.Deadline, m.Epoch = s, idx, c.M.At, c.M.Deadline, f.users[user].Epoch
	}
	switch c.Op {
	case opMoveStart:
		if (m.Step != StepQueued && m.Step != StepCopy) || a.Backend != m.From || a.State != StateActive {
			return fail("move of %s cannot start: step %s, assignment %s %s", user, m.Step, a.Backend, a.State)
		}
		if !c.M.Created.IsZero() && !m.Created.Equal(c.M.Created) {
			return fail("the queued move of %s is not the one the start names", user)
		}
		ch := f.setAssignment(user, Assignment{Backend: m.From, Epoch: a.Epoch + 1, State: StateMoving})
		step(StepStop)
		return &Result{Assignment: ch.New, Changed: true}, []Change{ch}, nil
	case opMoveKick:
		if m.Step != StepStop {
			return fail("move of %s is at step %s, not stop", user, m.Step)
		}
		step(StepKick)
		return &Result{Assignment: a}, nil, nil
	case opMoveActivate:
		if m.Step != StepKick && m.Step != StepSync && (m.Step != StepStop || !f.skipsKick(m)) {
			return fail("move of %s is at step %s and cannot activate", user, m.Step)
		}
		ch := f.setAssignment(user, Assignment{Backend: m.To, Epoch: a.Epoch + 1, State: StateActive})
		step(StepActivate)
		return &Result{Assignment: ch.New, Changed: true}, []Change{ch}, nil
	case opMoveDone:
		if m.Step != StepActivate {
			return fail("move of %s is at step %s, not activate", user, m.Step)
		}
		delete(f.moves, user)
		return &Result{Assignment: a}, nil, nil
	case opMoveRollback:
		if m.Step != StepStop && m.Step != StepKick && m.Step != StepSync {
			return fail("move of %s is at step %s and cannot roll back", user, m.Step)
		}
		ch := f.setAssignment(user, Assignment{Backend: m.From, Epoch: a.Epoch + 1, State: StateActive})
		m.Step, m.Index, m.Epoch, m.StepStart, m.Deadline = StepQueued, idx, ch.New.Epoch, time.Time{}, time.Time{}
		m.NotBefore = c.M.NotBefore
		m.Tries++
		return &Result{Assignment: ch.New, Changed: true}, []Change{ch}, nil
	case opMoveCancel:
		if m.Step != StepQueued {
			return fail("move of %s is at step %s and cannot be canceled", user, m.Step)
		}
		if !c.M.Created.IsZero() && !m.Created.Equal(c.M.Created) {
			return fail("the queued move of %s is not the one the cancel names", user)
		}
		delete(f.moves, user)
		return &Result{Assignment: a}, nil, nil
	}
	return fail("unknown command %q", c.Op)
}

func (f *FSM) applyBackend(op string, b *backendCmd) (*Result, []Change, []fsmSignal) {
	if b.ID == "" {
		return fail("%s needs a backend id", op)
	}
	r, ok := f.backends[b.ID]
	if op == opBackendConf {
		var sigs []fsmSignal
		switch {
		case !ok && b.Present:
			f.backends[b.ID] = newRow(b, b.Source, b.At)
		case !ok:
		case b.Present:
			if r.Address != b.Address {
				sigs = append(sigs, fsmSignal{backend: b.ID, reason: flushAddress})
			}
			r.Address, r.Group, r.Present = b.Address, b.Group, true
			if b.Source != "" {
				r.Source = b.Source
			}
			if !r.WeightAdmin {
				r.Weight = b.Weight
			}
		case r.Source != b.Source:
		case !f.referenced(b.ID):
			delete(f.backends, b.ID)
		default:
			r.Present = false
		}
		return &Result{}, nil, sigs
	}
	if op == opBackendAdd {
		if ok {
			return fail("backend %s already exists", b.ID)
		}
		if b.Weight <= 0 {
			b.Weight = 1
		}
		f.backends[b.ID] = newRow(b, SourceCLI, b.At)
		return &Result{}, nil, nil
	}
	if !ok {
		return fail("backend %s is not in the table", b.ID)
	}
	var sigs []fsmSignal
	res := &Result{}
	switch op {
	case opBackendRemove:
		if n := f.byBackend[b.ID]; n > 0 {
			return fail("backend %s still has %d users; move them first", b.ID, n)
		}
		for _, m := range f.moves {
			if m.Running() && (m.From == b.ID || m.To == b.ID) {
				return fail("backend %s has the move of %s in progress; wait until it ends", b.ID, m.User)
			}
		}
		for u, m := range f.moves {
			if m.From == b.ID || m.To == b.ID {
				delete(f.moves, u)
				res.Canceled++
			}
		}
		if r.Source == SourceCLI {
			delete(f.backends, b.ID)
		} else {
			r.Admin = AdminRemoved
		}
	case opBackendAdmin:
		switch b.Value {
		case AdminActive, AdminDraining, AdminMaintenance:
			r.Admin = b.Value
		default:
			return fail("admin state %q is not active, draining or maintenance", b.Value)
		}
	case opBackendWeight:
		if b.Weight <= 0 {
			return fail("weight must be greater than zero")
		}
		r.Weight, r.WeightAdmin = b.Weight, true
	case opBackendHealth:
		if b.Value != HealthUp && b.Value != HealthDown {
			return fail("health %q is not up or down", b.Value)
		}
		if r.Health == HealthUp && b.Value == HealthDown {
			sigs = append(sigs, fsmSignal{backend: b.ID, reason: flushBackend})
		}
		if b.Value == HealthUp {
			r.Dead, r.DeadBy = false, ""
		}
		if r.Health != b.Value {
			r.Health, r.HealthSince = b.Value, b.At
		}
	case opBackendLease:
		if b.Value != LeaseValid && b.Value != LeaseExpired {
			return fail("lease state %q is not valid or expired", b.Value)
		}
		if b.Value == LeaseValid && r.Dead {
			res.DeadCleared, res.DeadBy = true, r.DeadBy
			r.Dead, r.DeadBy = false, ""
		}
		if r.Lease != b.Value {
			r.Lease, r.LeaseSince = b.Value, b.At
		}
	case opBackendStorage:
		if b.Value != StorageOK && b.Value != StorageFailing {
			return fail("storage state %q is not ok or failing", b.Value)
		}
		if r.Storage != StorageFailing && b.Value == StorageFailing {
			sigs = append(sigs, fsmSignal{backend: b.ID, reason: flushStorage})
		}
		if r.Storage == StorageFailing && b.Value == StorageOK {
			r.Dead, r.DeadBy = false, ""
		}
		if r.Storage != b.Value {
			r.Storage, r.StorageSince = b.Value, b.At
		}
	case opBackendDovecot:
		if b.Value == "" {
			return fail("backend_dovecot needs a value")
		}
		if r.Dovecot != "" && r.Dovecot != b.Value {
			sigs = append(sigs, fsmSignal{backend: b.ID, reason: flushRestart})
		}
		r.Dovecot = b.Value
	case opBackendListen:
		r.Listener = b.Value
	case opBackendDead:
		if (r.Health != HealthDown || r.Lease != LeaseExpired) && !mirroredStallIn(f.rowsLocked(), f.view, b.ID) {
			return fail("backend %s is %s with fence lease %s; only a down backend whose fence lease expired, or one of a pool with a mirror whose storage is stalled, can be confirmed dead", b.ID, r.Health, r.Lease)
		}
		r.Dead, r.DeadBy = true, b.Value
	case opFlushCache:
		sigs = append(sigs, fsmSignal{backend: b.ID, reason: flushAdmin})
	default:
		return fail("unknown command %q", op)
	}
	return res, nil, sigs
}

// Backend returns a copy of one backend's row.
func (f *FSM) Backend(id string) (BackendRow, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	r, ok := f.backends[id]
	if !ok {
		return BackendRow{}, false
	}
	return *r, true
}

// BackendRows returns a copy of the table, sorted by ID.
func (f *FSM) BackendRows() []BackendRow {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.rowsLocked()
}

func (f *FSM) rowsLocked() []BackendRow {
	out := make([]BackendRow, 0, len(f.backends))
	for _, r := range f.backends {
		out = append(out, *r)
	}
	slices.SortFunc(out, func(a, b BackendRow) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// Move returns a copy of a user's move.
func (f *FSM) Move(user string) (Move, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	m, ok := f.moves[normalize(user)]
	if !ok {
		return Move{}, false
	}
	return *m, true
}

// Moves returns a copy of every move, sorted by user.
func (f *FSM) Moves() []Move {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]Move, 0, len(f.moves))
	for _, m := range f.moves {
		out = append(out, *m)
	}
	slices.SortFunc(out, func(a, b Move) int { return cmp.Compare(a.User, b.User) })
	return out
}

// Assignments returns a copy of every user's assignment.
func (f *FSM) Assignments() map[string]Assignment {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return maps.Clone(f.users)
}

// AllUsers lists every user the table assigns, sorted.
func (f *FSM) AllUsers() []string {
	f.mu.RLock()
	out := slices.Collect(maps.Keys(f.users))
	f.mu.RUnlock()
	slices.Sort(out)
	return out
}

// AllUsers lists every user the local table assigns, sorted.
func (n *Node) AllUsers() []string { return n.fsm.AllUsers() }

func (f *FSM) backendsCopy() map[string]*BackendRow {
	out := make(map[string]*BackendRow, len(f.backends))
	for id, r := range f.backends {
		c := *r
		out[id] = &c
	}
	return out
}

func (f *FSM) movesCopy() map[string]*Move {
	out := make(map[string]*Move, len(f.moves))
	for u, m := range f.moves {
		c := *m
		out[u] = &c
	}
	return out
}

func (f *FSM) restoreTable(d snapshotData) {
	f.backends, f.moves, f.wants = d.Backends, d.Moves, d.Wants
	if f.wants == nil {
		f.wants = map[string]wantRec{}
	}
	if f.backends == nil {
		f.backends = map[string]*BackendRow{}
	}
	if f.moves == nil {
		f.moves = map[string]*Move{}
	}
	f.changes = changeLog{floor: d.Index}
}

// changeLog remembers which users each recent entry changed, so a fence agent's
// watch gets only the changes since its copy's index.
type changeLog struct {
	ents  []changeEnt
	floor uint64
}

type changeEnt struct {
	index uint64
	user  string
}

const changeLogMax = 1 << 16

func (l *changeLog) add(idx uint64, user string) {
	l.ents = append(l.ents, changeEnt{idx, user})
	if len(l.ents) > changeLogMax {
		drop := len(l.ents) / 2
		l.floor = l.ents[drop-1].index
		l.ents = slices.Clone(l.ents[drop:])
	}
}

// since lists the users changed after index, or false when the log no longer reaches
// back that far.
func (l *changeLog) since(index uint64) ([]string, bool) {
	if index < l.floor {
		return nil, false
	}
	i, _ := slices.BinarySearchFunc(l.ents, index+1, func(e changeEnt, t uint64) int { return cmp.Compare(e.index, t) })
	seen := map[string]bool{}
	var out []string
	for _, e := range l.ents[i:] {
		if !seen[e.user] {
			seen[e.user] = true
			out = append(out, e.user)
		}
	}
	return out, true
}

func normalize(u string) string { return route.NormalizeUser(u) }
