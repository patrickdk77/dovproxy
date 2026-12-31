package lmtp

import (
	"errors"
	"os"
	"slices"
	"sync"
	"time"
)

// ReuseConfig is backend.reuse: how long a backend session waits idle between
// transactions, 0 for not at all, and how many wait for each backend.
type ReuseConfig struct {
	Idle    time.Duration
	MaxIdle int
}

func (c ReuseConfig) on() bool { return c.Idle > 0 && c.MaxIdle > 0 }

// Reuse holds the backend sessions that ended a transaction with every reply read, by
// backend, newest last, for the next transaction to the same backend. A reader watches
// each one: anything the backend sends, the end of the connection or the end of Idle
// ends it. A nil *Reuse keeps none.
type Reuse struct {
	mu  sync.Mutex
	cfg ReuseConfig
	m   map[string][]*idleSession
	// gen goes up at each Drop and DropAll, so a session that was busy then ends at
	// put. closed keeps every session from Close on.
	gen    uint64
	closed bool
}

type idleSession struct {
	c     *client
	addr  string
	timer *time.Timer
	// taken is a take that stopped the reader, and dirty what the reader saw before
	// that: a byte from the backend or the end of the connection. gone is a session out
	// of the lists for its end.
	taken, dirty, gone bool
	done               chan struct{}
}

// SetConfig applies cfg. Reuse off or another Idle ends every idle session, and a
// lower MaxIdle the oldest ones over it.
func (r *Reuse) SetConfig(cfg ReuseConfig) {
	if r == nil {
		return
	}
	r.mu.Lock()
	idle := r.cfg.Idle
	r.cfg = cfg
	var out []*idleSession
	for id, list := range r.m {
		n := len(list) - cfg.MaxIdle
		if !cfg.on() || cfg.Idle != idle {
			n = len(list)
		}
		if n > 0 {
			out = append(out, r.cutLocked(id, list[:n], list[n:])...)
		}
	}
	r.mu.Unlock()
	end(out)
}

// On reports whether r keeps sessions.
func (r *Reuse) On() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cfg.on() && !r.closed
}

// generation is what a session taken or dialed from now on gets for put.
func (r *Reuse) generation() uint64 {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.gen
}

// Close ends every idle session and keeps none from then on.
func (r *Reuse) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	r.DropAll()
}

// cutLocked keeps rest as backend id's list, marks out gone and returns a copy of it.
func (r *Reuse) cutLocked(id string, out, rest []*idleSession) []*idleSession {
	out = slices.Clone(out)
	if len(rest) == 0 {
		delete(r.m, id)
	} else {
		r.m[id] = rest
	}
	for _, s := range out {
		s.gone = true
	}
	return out
}

// put keeps c, a session to backend id at addr taken or dialed at generation gen, for
// the next take. With reuse off, or after a Drop or DropAll since gen, it ends c.
func (r *Reuse) put(id, addr string, c *client, gen uint64) {
	if r == nil {
		c.quit()
		return
	}
	r.mu.Lock()
	cfg := r.cfg
	if !cfg.on() || r.closed || gen != r.gen {
		r.mu.Unlock()
		c.quit()
		return
	}
	if r.m == nil {
		r.m = map[string][]*idleSession{}
	}
	_ = c.conn.SetDeadline(time.Time{})
	s := &idleSession{c: c, addr: addr, done: make(chan struct{})}
	r.m[id] = append(r.m[id], s)
	var out []*idleSession
	if list := r.m[id]; len(list) > cfg.MaxIdle {
		n := len(list) - cfg.MaxIdle
		out = r.cutLocked(id, list[:n], list[n:])
	}
	s.timer = time.AfterFunc(cfg.Idle, func() { r.drop(id, s) })
	r.mu.Unlock()
	end(out)
	go r.watch(id, s)
}

// watch reads the idle session until the backend sends a byte or the connection ends,
// which ends the session, or a take stops it.
func (r *Reuse) watch(id string, s *idleSession) {
	defer close(s.done)
	_, err := s.c.r.Peek(1)
	r.mu.Lock()
	switch {
	case s.taken:
		s.dirty = err == nil || !errors.Is(err, os.ErrDeadlineExceeded)
		fallthrough
	case s.gone:
		r.mu.Unlock()
		return
	}
	r.removeLocked(id, s)
	s.gone = true
	r.mu.Unlock()
	end([]*idleSession{s})
}

// drop ends s unless a take or another end got it first.
func (r *Reuse) drop(id string, s *idleSession) {
	r.mu.Lock()
	if s.taken || s.gone {
		r.mu.Unlock()
		return
	}
	r.removeLocked(id, s)
	s.gone = true
	r.mu.Unlock()
	end([]*idleSession{s})
}

func (r *Reuse) removeLocked(id string, s *idleSession) {
	list := r.m[id]
	if i := slices.Index(list, s); i >= 0 {
		r.cutLocked(id, nil, slices.Delete(list, i, i+1))
	}
}

// end ends sessions taken out of the lists. The backend gets QUIT, as at the end of a
// session that is not kept.
func end(out []*idleSession) {
	for _, s := range out {
		s.timer.Stop()
		s.c.quit()
	}
}

// take gives the newest idle session to backend id at addr that fits says can serve
// and whose reader saw nothing, or nil. The caller owns it, with no deadline set. A
// session whose reader saw something ends here.
func (r *Reuse) take(id, addr string, fits func(*client) bool) *client {
	if r == nil {
		return nil
	}
	for {
		r.mu.Lock()
		var s *idleSession
		list := r.m[id]
		for i := len(list) - 1; i >= 0; i-- {
			if list[i].addr == addr && fits(list[i].c) {
				s = list[i]
				break
			}
		}
		if s == nil {
			r.mu.Unlock()
			return nil
		}
		s.taken = true
		s.timer.Stop()
		r.removeLocked(id, s)
		r.mu.Unlock()
		_ = s.c.conn.SetReadDeadline(time.Now())
		<-s.done
		if !s.dirty && s.c.conn.SetReadDeadline(time.Time{}) == nil {
			return s.c
		}
		s.c.close()
	}
}

// Drop ends every idle session to backend id and returns how many.
func (r *Reuse) Drop(id string) int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	r.gen++
	out := r.cutLocked(id, r.m[id], nil)
	r.mu.Unlock()
	end(out)
	return len(out)
}

// DropAll ends every idle session and returns how many.
func (r *Reuse) DropAll() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	r.gen++
	var out []*idleSession
	for id, list := range r.m {
		out = append(out, r.cutLocked(id, list, nil)...)
	}
	r.mu.Unlock()
	end(out)
	return len(out)
}

// Len counts the idle sessions to backend id.
func (r *Reuse) Len(id string) int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.m[id])
}
