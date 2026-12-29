// Package cluster runs the proxies' Raft group: the assignment table that pins each
// user to a backend, the proxy leases that keep a cut-off proxy from routing, first
// contact for unassigned users, and the cluster RPC between proxies.
package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"dovproxy/internal/bans"
	"dovproxy/internal/jobstate"
	"dovproxy/internal/route"

	"github.com/hashicorp/raft"
)

const (
	StateActive = "active"
	// StateMoving is reserved for a user whose move is in progress.
	StateMoving = "moving"
)

// Assignment is one user's entry in the table.
type Assignment struct {
	Backend string `json:"backend"`
	Epoch   uint64 `json:"epoch"`
	State   string `json:"state"`
}

const (
	opAssign = "assign"
	opSet    = "set"
	opImport = "import"
	// opTerm changes no assignment. A new leader commits one so every FSM sees an
	// index at least as high as the leader's no-op entry, which Raft never hands to an
	// FSM. It carries the leader's lease TTL.
	opTerm = "term"
	// opJob changes the scheduled jobs' run state.
	opJob = "job"
	// opBan starts or extends a ban, opUnban removes bans, and opGood stores a
	// known-good pair.
	opBan   = "ban"
	opUnban = "unban"
	opGood  = "good"
)

type command struct {
	Op        string       `json:"op"`
	User      string       `json:"user,omitempty"`
	Backend   string       `json:"backend,omitempty"`
	Users     []string     `json:"users,omitempty"`
	TTLMillis int64        `json:"ttl_ms,omitempty"`
	B         *backendCmd  `json:"b,omitempty"`
	M         *moveCmd     `json:"m,omitempty"`
	P         *poolCmd     `json:"p,omitempty"`
	W         *wantRec     `json:"w,omitempty"`
	Job       *jobstate.Op `json:"job,omitempty"`
	Ban       *banOp       `json:"ban,omitempty"`
}

// Result is the FSM's answer to one command.
type Result struct {
	Assignment Assignment
	Changed    bool
	// Assigned, Already and Elsewhere count an import: users added, users that had an
	// assignment, and those of them on another backend.
	Assigned, Already, Elsewhere int
	// Queued counts the moves a move_queue added, Replaced those of them that took the
	// place of a move that had not started, and Canceled the moves a backend_remove
	// dropped.
	Queued, Replaced, Canceled int
	// DeadCleared is set when a backend_lease cleared a dead mark, which DeadBy had set.
	DeadCleared bool
	DeadBy      string
	Err         string
	// Job is a job op's answer.
	Job jobstate.Result
	// Removed counts the bans an unban removed that held at its time.
	Removed int
}

// Change is one user's assignment before and after a command. Had is false for a user
// the table did not list.
type Change struct {
	User     string
	Old, New Assignment
	Had      bool
}

// FSM is the assignment table. Raft calls Apply, Snapshot, Restore and
// StoreConfiguration from one goroutine; the readers may run on any.
type FSM struct {
	mu        sync.RWMutex
	users     map[string]Assignment
	byBackend map[string]int
	gen       uint64
	maxTTL    int64
	backends  map[string]*BackendRow
	moves     map[string]*Move
	wants     map[string]wantRec
	changes   changeLog
	pools     poolTable
	view      *PoolView
	jobs      *jobstate.State
	bans      *bans.Set
	good      *bans.GoodSet
	// bansPruned and goodPruned are the times of the last commands that dropped the
	// ended bans and known-good pairs.
	bansPruned, goodPruned time.Time

	applied atomic.Uint64
	wmu     sync.Mutex
	wake    chan struct{}

	// OnChange gets the users a command changed, after the table holds the change.
	OnChange func([]Change)
	// OnReset runs after a snapshot replaced the whole table.
	OnReset func()
	// OnFlush gets a backend whose parked connections must all go, with the reason.
	OnFlush func(backend, reason string)
	// OnKick gets a user an admin kicked.
	OnKick func(user string)
	// OnBanStart gets each ban a command started, with the term of its entry, before
	// the entry counts as applied.
	OnBanStart func(b bans.Ban, term uint64)
}

func NewFSM() *FSM {
	f := &FSM{users: map[string]Assignment{}, byBackend: map[string]int{}, wake: make(chan struct{}),
		backends: map[string]*BackendRow{}, moves: map[string]*Move{}, pools: newPoolTable(), wants: map[string]wantRec{}, jobs: &jobstate.State{},
		bans: bans.NewSet(), good: bans.NewGoodSet()}
	f.refreshPools()
	return f
}

func (f *FSM) setApplied(idx uint64) {
	f.applied.Store(idx)
	f.wmu.Lock()
	close(f.wake)
	f.wake = make(chan struct{})
	f.wmu.Unlock()
}

// Applied is the index of the last entry the FSM applied.
func (f *FSM) Applied() uint64 { return f.applied.Load() }

// WaitApplied returns once the FSM has applied idx, or with ctx's error.
func (f *FSM) WaitApplied(ctx context.Context, idx uint64) error {
	for {
		f.wmu.Lock()
		ch := f.wake
		f.wmu.Unlock()
		if f.applied.Load() >= idx {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

func (f *FSM) Apply(l *raft.Log) any {
	var c command
	if err := json.Unmarshal(l.Data, &c); err != nil {
		f.setApplied(l.Index)
		return &Result{Err: fmt.Sprintf("bad command: %v", err)}
	}
	res, changes, sigs := f.apply(c, l.Index)
	if c.Op == opBan && res.Changed && f.OnBanStart != nil {
		f.OnBanStart(*c.Ban.Ban, l.Term)
	}
	f.setApplied(l.Index)
	if len(changes) > 0 && f.OnChange != nil {
		f.OnChange(changes)
	}
	f.send(sigs)
	return res
}

func (f *FSM) put(user string, a Assignment) {
	if old, ok := f.users[user]; ok {
		f.byBackend[old.Backend]--
		if f.byBackend[old.Backend] == 0 {
			delete(f.byBackend, old.Backend)
		}
	}
	f.users[user] = a
	f.byBackend[a.Backend]++
}

func (f *FSM) apply(c command, idx uint64) (*Result, []Change, []fsmSignal) {
	f.mu.Lock()
	defer f.mu.Unlock()
	res, changes, sigs := f.applyLocked(c, idx)
	for _, ch := range changes {
		f.changes.add(idx, ch.User)
	}
	if c.B != nil || c.P != nil {
		f.refreshPools()
	}
	return res, changes, sigs
}

func (f *FSM) applyLocked(c command, idx uint64) (*Result, []Change, []fsmSignal) {
	user := route.NormalizeUser(c.User)
	switch c.Op {
	case opTerm:
		f.maxTTL = max(f.maxTTL, c.TTLMillis)
		return &Result{}, nil, nil
	case opJob:
		if c.Job == nil {
			return &Result{Err: "job needs an op"}, nil, nil
		}
		return &Result{Job: f.jobs.Apply(*c.Job)}, nil, nil
	case opAssign, opSet:
		if user == "" || c.Backend == "" {
			return &Result{Err: c.Op + " needs a user and a backend"}, nil, nil
		}
		old, had := f.users[user]
		if had && c.Op == opSet && old.Backend != c.Backend {
			return &Result{Assignment: old, Err: fmt.Sprintf("user %s is already assigned to %s; moving a user to another backend takes \"user move\"", user, old.Backend)}, nil, nil
		}
		if had {
			return &Result{Assignment: old}, nil, nil
		}
		if _, ok := f.backends[c.Backend]; !ok {
			return &Result{Err: noRow(c.Backend)}, nil, nil
		}
		a := Assignment{Backend: c.Backend, Epoch: old.Epoch + 1, State: StateActive}
		f.put(user, a)
		f.gen++
		return &Result{Assignment: a, Changed: true}, []Change{{User: user, Old: old, New: a, Had: had}}, nil
	case opImport:
		if c.Backend == "" {
			return &Result{Err: "import needs a backend"}, nil, nil
		}
		res := &Result{}
		var changes []Change
		for _, u := range c.Users {
			u = route.NormalizeUser(u)
			if u == "" {
				continue
			}
			if old, ok := f.users[u]; ok {
				res.Already++
				if old.Backend != c.Backend {
					res.Elsewhere++
				}
				continue
			}
			if _, ok := f.backends[c.Backend]; !ok {
				return &Result{Err: noRow(c.Backend)}, nil, nil
			}
			a := Assignment{Backend: c.Backend, Epoch: 1, State: StateActive}
			f.put(u, a)
			res.Assigned++
			changes = append(changes, Change{User: u, New: a})
		}
		if res.Assigned > 0 {
			f.gen++
			res.Changed = true
		}
		return res, changes, nil
	case opWant:
		if user == "" {
			return &Result{Err: "want needs a user"}, nil, nil
		}
		f.setWant(user, c.W)
		return &Result{}, nil, nil
	case opBan, opUnban, opGood:
		return f.applyBan(c)
	}
	return f.applyTable(c, user, idx)
}

// StoreConfiguration counts a configuration entry as applied, so a lease that waits
// for its index does not wait for the next command.
func (f *FSM) StoreConfiguration(index uint64, _ raft.Configuration) { f.setApplied(index) }

// Get returns the user's assignment.
func (f *FSM) Get(user string) (Assignment, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	a, ok := f.users[route.NormalizeUser(user)]
	return a, ok
}

// Users lists the users assigned to backend, sorted.
func (f *FSM) Users(backend string) []string {
	f.mu.RLock()
	out := make([]string, 0, f.byBackend[backend])
	for u, a := range f.users {
		if a.Backend == backend {
			out = append(out, u)
		}
	}
	f.mu.RUnlock()
	slices.Sort(out)
	return out
}

// Len is the number of assigned users; Gen is the table's generation, which every
// change to the table moves.
func (f *FSM) Len() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.users)
}

func (f *FSM) Gen() uint64 {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.gen
}

// MaxLeaseTTL is the largest lease TTL any leader's term entry has carried.
func (f *FSM) MaxLeaseTTL() time.Duration {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return time.Duration(f.maxTTL) * time.Millisecond
}

// Counts is the number of users assigned to each backend.
func (f *FSM) Counts() map[string]int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return maps.Clone(f.byBackend)
}

type snapshotData struct {
	Index       uint64                 `json:"index"`
	Generation  uint64                 `json:"generation"`
	Users       map[string]Assignment  `json:"users"`
	MaxLeaseTTL int64                  `json:"max_lease_ttl_ms,omitempty"`
	Backends    map[string]*BackendRow `json:"backends,omitempty"`
	Moves       map[string]*Move       `json:"moves,omitempty"`
	Pools       *poolTable             `json:"pools,omitempty"`
	Wants       map[string]wantRec     `json:"wants,omitempty"`
	Jobs        *jobstate.State        `json:"jobs,omitempty"`
	Bans        []bans.Ban             `json:"bans,omitempty"`
	KnownGood   []bans.Good            `json:"known_good,omitempty"`
	BansPruned  time.Time              `json:"bans_pruned,omitzero"`
	GoodPruned  time.Time              `json:"good_pruned,omitzero"`
}

type fsmSnapshot struct{ data snapshotData }

func (f *FSM) Snapshot() (raft.FSMSnapshot, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return &fsmSnapshot{data: snapshotData{Index: f.applied.Load(), Generation: f.gen, Users: maps.Clone(f.users), MaxLeaseTTL: f.maxTTL,
		Backends: f.backendsCopy(), Moves: f.movesCopy(), Pools: f.pools.clone(), Wants: maps.Clone(f.wants), Jobs: f.jobs.Clone(),
		Bans: f.bans.List(), KnownGood: f.good.List(), BansPruned: f.bansPruned, GoodPruned: f.goodPruned}}, nil
}

func (s *fsmSnapshot) Persist(sink raft.SnapshotSink) error {
	if err := json.NewEncoder(sink).Encode(&s.data); err != nil {
		_ = sink.Cancel()
		return err
	}
	return sink.Close()
}

func (s *fsmSnapshot) Release() {}

func (f *FSM) Restore(rc io.ReadCloser) error {
	defer func() { _ = rc.Close() }()
	var d snapshotData
	if err := json.NewDecoder(rc).Decode(&d); err != nil {
		return fmt.Errorf("assignment table snapshot: %w", err)
	}
	if d.Users == nil {
		d.Users = map[string]Assignment{}
	}
	f.mu.Lock()
	f.users = d.Users
	f.byBackend = map[string]int{}
	for _, a := range d.Users {
		f.byBackend[a.Backend]++
	}
	f.gen = d.Generation
	f.maxTTL = d.MaxLeaseTTL
	f.restoreTable(d)
	f.restorePools(d.Pools)
	f.jobs = d.Jobs
	if f.jobs == nil {
		f.jobs = &jobstate.State{}
	}
	f.bans.Load(d.Bans)
	f.good.Load(d.KnownGood)
	f.bansPruned, f.goodPruned = d.BansPruned, d.GoodPruned
	f.mu.Unlock()
	f.setApplied(d.Index)
	if f.OnReset != nil {
		f.OnReset()
	}
	return nil
}
