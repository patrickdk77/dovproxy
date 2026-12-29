package bans

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// sweepEvery is how often the in-memory tables drop what ended.
const sweepEvery = time.Minute

// window is the times of the events in a window, oldest first, at most limit of them.
type window struct {
	times []time.Time
	span  time.Duration
}

func (w *window) add(now time.Time, span time.Duration, limit int) int {
	w.span = span
	w.drop(now)
	w.times = append(w.times, now)
	if limit > 0 && len(w.times) > limit {
		w.times = append(w.times[:0], w.times[len(w.times)-limit:]...)
	}
	return len(w.times)
}

func (w *window) drop(now time.Time) {
	i := 0
	for i < len(w.times) && !w.times[i].After(now.Add(-w.span)) {
		i++
	}
	w.times = append(w.times[:0], w.times[i:]...)
}

type ipWindow struct {
	fails window
	users map[string]time.Time
}

// Memory counts in this proxy's memory.
type Memory struct {
	mu       sync.Mutex
	users    map[string]*window
	ips      map[string]*ipWindow
	drivebys map[string]*window
	swept    time.Time
}

func NewMemory() *Memory {
	return &Memory{users: map[string]*window{}, ips: map[string]*ipWindow{}, drivebys: map[string]*window{}}
}

func (m *Memory) sweep(now time.Time) {
	if now.Sub(m.swept) < sweepEvery {
		return
	}
	m.swept = now
	for _, tab := range []map[string]*window{m.users, m.drivebys} {
		for k, w := range tab {
			if w.drop(now); len(w.times) == 0 {
				delete(tab, k)
			}
		}
	}
	for k, w := range m.ips {
		if w.fails.drop(now); len(w.fails.times) == 0 {
			delete(m.ips, k)
		}
	}
}

func count(tab map[string]*window, key string, now time.Time, span time.Duration, limit int) int {
	w := tab[key]
	if w == nil {
		w = &window{}
		tab[key] = w
	}
	return w.add(now, span, limit)
}

func (m *Memory) UserFailure(_ context.Context, user string, now time.Time, span time.Duration, limit int) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep(now)
	return count(m.users, user, now, span, limit), nil
}

func (m *Memory) IPFailure(_ context.Context, rng, user string, now time.Time, span time.Duration, limit, users int) (fails, distinct int, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep(now)
	w := m.ips[rng]
	if w == nil {
		w = &ipWindow{users: map[string]time.Time{}}
		m.ips[rng] = w
	}
	fails = w.fails.add(now, span, limit)
	if user != "" {
		w.users[user] = now
	}
	for u, t := range w.users {
		if !t.After(now.Add(-span)) {
			delete(w.users, u)
		}
	}
	for len(w.users) > users {
		var oldest string
		var at time.Time
		for u, t := range w.users {
			if oldest == "" || t.Before(at) {
				oldest, at = u, t
			}
		}
		delete(w.users, oldest)
	}
	return fails, len(w.users), nil
}

func (m *Memory) DriveBy(_ context.Context, rng string, now time.Time, span time.Duration, limit int) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep(now)
	return count(m.drivebys, rng, now, span, limit), nil
}

func (m *Memory) Reset(_ context.Context, kind, target string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch kind {
	case KindUser:
		delete(m.users, target)
	case KindIP:
		delete(m.ips, target)
	case KindDriveBy:
		delete(m.drivebys, target)
	}
	return nil
}

// Local keeps the bans and the known-good pairs in this proxy's memory, for a proxy
// without a cluster block.
type Local struct {
	mu    sync.RWMutex
	bans  *Set
	good  *GoodSet
	swept time.Time
}

func NewLocal() *Local { return &Local{bans: NewSet(), good: NewGoodSet()} }

func (l *Local) sweep(now time.Time) {
	if now.Sub(l.swept) < sweepEvery {
		return
	}
	l.swept = now
	l.bans.Prune(now)
	l.good.Prune(now)
}

func (l *Local) CommitBan(_ context.Context, b Ban) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep(b.Start)
	return l.bans.Add(b, b.Start), nil
}

func (l *Local) RemoveBans(_ context.Context, target string, at time.Time, kinds ...string) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.bans.Remove(target, at, kinds...), nil
}

func (l *Local) Bans() []Ban {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.bans.List()
}

func (l *Local) Banned(kind, target string, now time.Time) (Ban, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.bans.Get(kind, target, now)
}

func (l *Local) RangeBanned(a netip.Addr, now time.Time) (Ban, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.bans.Range(a, now)
}

func (l *Local) GoodSeen(_ context.Context, user, rng string, now time.Time) (time.Time, bool, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	t, ok := l.good.Seen(user, rng, now)
	return t, ok, nil
}

func (l *Local) GoodAny(_ context.Context, rng string, since, now time.Time) (bool, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.good.Any(rng, since, now), nil
}

func (l *Local) MarkGood(_ context.Context, g Good, maxPerUser int) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep(g.Seen)
	l.good.Add(g, g.Seen, maxPerUser)
	return nil
}
