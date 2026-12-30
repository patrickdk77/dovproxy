// Package bans bans users and client address ranges that fail logins, and ranges whose
// connections never log in. With the valkey block the bans, the counts and the
// known-good pairs live in that Valkey. Without it the counts live in each proxy's
// memory, and the bans and the pairs in the cluster's Raft table, or in memory without
// a cluster block.
package bans

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// The kinds of ban.
const (
	KindUser    = "user"
	KindIP      = "ip"
	KindDriveBy = "driveby"
)

// Kinds lists every kind.
var Kinds = []string{KindUser, KindIP, KindDriveBy}

// PruneAfter is how long a table keeps a ban or a known-good pair after its end.
// Lookups honor each entry's own end.
const PruneAfter = 24 * time.Hour

// ErrBusy is a call the shared store refused at once because too many calls are
// waiting for it. It says nothing about whether the store answers.
var ErrBusy = errors.New("too many calls are waiting for an answer")

// Ban is one ban of a user or of an address range. The counts are what started it: the
// failed logins and their users, or the drive-bys; an admin's ban has none.
type Ban struct {
	Kind        string    `json:"kind"`
	Target      string    `json:"target"`
	Start       time.Time `json:"start"`
	Until       time.Time `json:"until"`
	Failures    int       `json:"failures,omitempty"`
	Users       int       `json:"users,omitempty"`
	Connections int       `json:"connections,omitempty"`
	// Source is the proxy that counted it, or admin.
	Source string `json:"source,omitempty"`
}

// Active reports whether b holds at now.
func (b Ban) Active(now time.Time) bool { return now.Before(b.Until) }

// Good is one known-good pair: User logged in from an address in Range at Seen. Until is
// Seen and known_good.keep, after which the pair may be dropped.
type Good struct {
	User  string    `json:"user"`
	Range string    `json:"range"`
	Seen  time.Time `json:"seen"`
	Until time.Time `json:"until"`
}

// Table holds the bans every proxy enforces: the cluster's Raft table, a table in
// Valkey, or Local.
type Table interface {
	// CommitBan stores b, or extends a ban of its kind and target that holds at b's
	// start. It reports whether b started a ban.
	CommitBan(ctx context.Context, b Ban) (bool, error)
	// RemoveBans removes the bans of target of the kinds given, and counts those that
	// held at at.
	RemoveBans(ctx context.Context, target string, at time.Time, kinds ...string) (int, error)
	// Bans lists the bans, ended ones included until they are dropped.
	Bans() []Ban
	// Banned is the ban of kind and target that holds at now.
	Banned(kind, target string, now time.Time) (Ban, bool)
	// RangeBanned is an ip or driveby ban that holds at now on a range holding a.
	RangeBanned(a netip.Addr, now time.Time) (Ban, bool)
}

// StartNotifier is a Table that reports the bans it starts itself, rather than to the
// proxy that commits them: the cluster's table reports a ban on the leader that
// committed it.
type StartNotifier interface {
	NotifyStarts(fn func(Ban))
}

// Ender is a Table whose starts and removals report the bans they end, which the engine
// logs in place of what its copy holds.
type Ender interface {
	// StartBan is CommitBan. It also returns a ban of b's kind and target whose end
	// passed and that the start replaced, before any proxy logged its end.
	StartBan(ctx context.Context, b Ban) (started bool, replaced *Ban, err error)
	// EndBans removes the bans of target of the kinds given, and returns those that
	// held, which it ended.
	EndBans(ctx context.Context, target string, kinds ...string) ([]Ban, error)
}

// Syncer is a Table in a store that every proxy shares. With bans on, the engine calls
// Sync once a second: it ends the bans whose end passed, refreshes the table's copy, and
// returns the bans it ended, which only this proxy logs.
type Syncer interface {
	Sync(ctx context.Context) ([]Ban, error)
}

// GoodStore holds the known-good pairs: the Raft table, Local, or Valkey.
type GoodStore interface {
	// GoodSeen is when user last logged in from rng, for a pair kept at now.
	GoodSeen(ctx context.Context, user, rng string, now time.Time) (time.Time, bool, error)
	// GoodAny reports whether any user logged in from rng after since, in a pair kept
	// at now.
	GoodAny(ctx context.Context, rng string, since, now time.Time) (bool, error)
	// MarkGood stores g. With maxPerUser above 0, a store that keeps the pairs by user
	// drops the user's oldest pairs past that many.
	MarkGood(ctx context.Context, g Good, maxPerUser int) error
}

// Counter counts failed logins and drive-bys in their windows: in memory or in Valkey.
// Each count includes the event it adds.
type Counter interface {
	UserFailure(ctx context.Context, user string, now time.Time, window time.Duration, limit int) (int, error)
	// IPFailure counts the failures of rng and the users they named; user may be empty.
	IPFailure(ctx context.Context, rng, user string, now time.Time, window time.Duration, limit, users int) (fails, distinct int, err error)
	DriveBy(ctx context.Context, rng string, now time.Time, window time.Duration, limit int) (int, error)
	// Reset drops the counts of a target that a ban of kind now covers.
	Reset(ctx context.Context, kind, target string) error
}

type banKey struct{ kind, target string }

// Set is a table of bans, indexed for the lookup of an address. It is not safe for
// concurrent use.
type Set struct {
	m    map[banKey]Ban
	lens map[int]int
}

func NewSet() *Set { return &Set{m: map[banKey]Ban{}, lens: map[int]int{}} }

func rangeKind(kind string) bool { return kind == KindIP || kind == KindDriveBy }

func (s *Set) put(b Ban) {
	k := banKey{b.Kind, b.Target}
	if _, had := s.m[k]; !had && rangeKind(b.Kind) {
		if p, err := netip.ParsePrefix(b.Target); err == nil {
			s.lens[p.Bits()]++
		}
	}
	s.m[k] = b
}

func (s *Set) del(k banKey) {
	if _, had := s.m[k]; !had {
		return
	}
	delete(s.m, k)
	if rangeKind(k.kind) {
		if p, err := netip.ParsePrefix(k.target); err == nil {
			if s.lens[p.Bits()]--; s.lens[p.Bits()] <= 0 {
				delete(s.lens, p.Bits())
			}
		}
	}
}

// Add stores b as Table.CommitBan does, with at the time of the change.
func (s *Set) Add(b Ban, at time.Time) bool {
	k := banKey{b.Kind, b.Target}
	if old, ok := s.m[k]; ok && old.Active(at) {
		if b.Until.After(old.Until) {
			old.Until = b.Until
			s.m[k] = old
		}
		return false
	}
	s.put(b)
	return true
}

// Remove removes the bans of target of kinds and counts those that held at at.
func (s *Set) Remove(target string, at time.Time, kinds ...string) int {
	n := 0
	for _, kind := range kinds {
		k := banKey{kind, target}
		if b, ok := s.m[k]; ok {
			s.del(k)
			if b.Active(at) {
				n++
			}
		}
	}
	return n
}

// Prune drops the bans that ended more than PruneAfter before at.
func (s *Set) Prune(at time.Time) {
	cut := at.Add(-PruneAfter)
	for k, b := range s.m {
		if b.Until.Before(cut) {
			s.del(k)
		}
	}
}

func (s *Set) Get(kind, target string, now time.Time) (Ban, bool) {
	b, ok := s.m[banKey{kind, target}]
	return b, ok && b.Active(now)
}

// Range finds an ip or driveby ban that holds at now on a range that holds a, the one
// that ends last.
func (s *Set) Range(a netip.Addr, now time.Time) (Ban, bool) {
	a = a.Unmap()
	var best Ban
	found := false
	for bits := range s.lens {
		if bits > a.BitLen() {
			continue
		}
		p, err := a.Prefix(bits)
		if err != nil {
			continue
		}
		t := p.String()
		for _, kind := range []string{KindIP, KindDriveBy} {
			if b, ok := s.Get(kind, t, now); ok && (!found || b.Until.After(best.Until)) {
				best, found = b, true
			}
		}
	}
	return best, found
}

// List is every ban, sorted by kind and target.
func (s *Set) List() []Ban {
	out := slices.Collect(maps.Values(s.m))
	slices.SortFunc(out, func(a, b Ban) int {
		if a.Kind != b.Kind {
			return cmp.Compare(a.Kind, b.Kind)
		}
		return cmp.Compare(a.Target, b.Target)
	})
	return out
}

// Load replaces the set's bans with list.
func (s *Set) Load(list []Ban) {
	s.m, s.lens = map[banKey]Ban{}, map[int]int{}
	for _, b := range list {
		s.put(b)
	}
}

// GoodSet is a table of known-good pairs by range, with the ranges of each user. It is
// not safe for concurrent use.
type GoodSet struct {
	m      map[string]map[string]Good
	byUser map[string]map[string]bool
}

func NewGoodSet() *GoodSet {
	return &GoodSet{m: map[string]map[string]Good{}, byUser: map[string]map[string]bool{}}
}

func (s *GoodSet) put(g Good) {
	users := s.m[g.Range]
	if users == nil {
		users = map[string]Good{}
		s.m[g.Range] = users
	}
	users[g.User] = g
	rs := s.byUser[g.User]
	if rs == nil {
		rs = map[string]bool{}
		s.byUser[g.User] = rs
	}
	rs[g.Range] = true
}

func (s *GoodSet) del(user, rng string) {
	if users := s.m[rng]; users != nil {
		delete(users, user)
		if len(users) == 0 {
			delete(s.m, rng)
		}
	}
	if rs := s.byUser[user]; rs != nil {
		delete(rs, rng)
		if len(rs) == 0 {
			delete(s.byUser, user)
		}
	}
}

// Add stores g unless the set has a later sighting of its pair, and drops the pairs of
// its range that ended more than PruneAfter before at. With limit above 0 it then drops
// the user's pairs past limit: the oldest sighting first, and on equal sightings the
// first range in sort order. It reports whether it stored g.
func (s *GoodSet) Add(g Good, at time.Time, limit int) bool {
	cut := at.Add(-PruneAfter)
	for u, o := range s.m[g.Range] {
		if o.Until.Before(cut) {
			s.del(u, g.Range)
		}
	}
	if o, ok := s.m[g.Range][g.User]; ok && !g.Seen.After(o.Seen) {
		return false
	}
	s.put(g)
	s.capUser(g.User, limit)
	return true
}

func (s *GoodSet) capUser(user string, limit int) {
	rs := s.byUser[user]
	if limit <= 0 || len(rs) <= limit {
		return
	}
	list := make([]Good, 0, len(rs))
	for r := range rs {
		list = append(list, s.m[r][user])
	}
	slices.SortFunc(list, func(a, b Good) int {
		if c := a.Seen.Compare(b.Seen); c != 0 {
			return c
		}
		return cmp.Compare(a.Range, b.Range)
	})
	for _, g := range list[:len(list)-limit] {
		s.del(user, g.Range)
	}
}

// Prune drops the pairs that ended more than PruneAfter before at.
func (s *GoodSet) Prune(at time.Time) {
	cut := at.Add(-PruneAfter)
	for r, users := range s.m {
		for u, g := range users {
			if g.Until.Before(cut) {
				s.del(u, r)
			}
		}
	}
}

// Seen is when user last logged in from rng, for a pair that hasn't ended at now.
func (s *GoodSet) Seen(user, rng string, now time.Time) (time.Time, bool) {
	g, ok := s.m[rng][user]
	return g.Seen, ok && now.Before(g.Until)
}

// Any reports whether a pair of rng that hasn't ended at now was seen after since.
func (s *GoodSet) Any(rng string, since, now time.Time) bool {
	for _, g := range s.m[rng] {
		if g.Seen.After(since) && now.Before(g.Until) {
			return true
		}
	}
	return false
}

// List is every pair, sorted by range and user.
func (s *GoodSet) List() []Good {
	var out []Good
	for _, users := range s.m {
		for _, g := range users {
			out = append(out, g)
		}
	}
	slices.SortFunc(out, func(a, b Good) int {
		if a.Range != b.Range {
			return cmp.Compare(a.Range, b.Range)
		}
		return cmp.Compare(a.User, b.User)
	})
	return out
}

// Load replaces the set's pairs with list.
func (s *GoodSet) Load(list []Good) {
	s.m, s.byUser = map[string]map[string]Good{}, map[string]map[string]bool{}
	for _, g := range list {
		s.put(g)
	}
}

// Len is the number of pairs.
func (s *GoodSet) Len() int {
	n := 0
	for _, users := range s.m {
		n += len(users)
	}
	return n
}
