// Package fanout runs one command for many users, each on the backend that serves the
// user, with a limit on how many run at once on one backend.
package fanout

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"

	"dovproxy/internal/route"
)

// Lister lists users as the auth-userdb socket does. mask "" lists every user.
type Lister interface {
	Iterate(ctx context.Context, mask string, fn func(user string) error) error
}

// TempError is a user the run could not reach now: it has no route, or its backend did
// not answer.
type TempError struct{ Err error }

func (e *TempError) Error() string { return e.Err.Error() }
func (e *TempError) Unwrap() error { return e.Err }

// Users lists the users a run with mask reaches: those the lister gives for mask and the
// known users, each kept when it matches mask as Dovecot's wildcard_match_icase matches.
// mask "" is every user. A user both sources give appears once, under the lister's
// spelling. The list is sorted by lowercased name.
func Users(ctx context.Context, l Lister, known []string, mask string) ([]string, error) {
	match := mask
	if match == "" {
		match = "*"
	}
	seen := map[string]string{}
	add := func(u string) {
		k := route.NormalizeUser(u)
		if _, ok := seen[k]; !ok && u != "" && Match(u, match) {
			seen[k] = u
		}
	}
	if l == nil {
		return nil, errors.New("no user listing is configured")
	}
	if err := l.Iterate(ctx, mask, func(u string) error { add(u); return nil }); err != nil {
		return nil, err
	}
	for _, u := range known {
		add(u)
	}
	keys := slices.Sorted(maps.Keys(seen))
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = seen[k]
	}
	return out, nil
}

// Match is wildcard_match_icase: '*' matches any run of bytes, '?' one byte, and other
// bytes match with ASCII case folded.
func Match(s, mask string) bool {
	si, mi := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		switch {
		case mi < len(mask) && mask[mi] == '*':
			star, mark = mi, si
			mi++
		case mi < len(mask) && (mask[mi] == '?' || upper(mask[mi]) == upper(s[si])):
			si++
			mi++
		case star >= 0:
			mark++
			si, mi = mark, star+1
		default:
			return false
		}
	}
	for mi < len(mask) && mask[mi] == '*' {
		mi++
	}
	return mi == len(mask)
}

func upper(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - 'a' + 'A'
	}
	return c
}

// Result is one user's outcome. Backend is empty when the user had no route.
type Result[T any] struct {
	User    string
	Backend string
	Value   T
	Err     error
}

// Options are a run's router, its limit per backend and the command.
type Options[T any] struct {
	Router route.Router
	// PerBackend is how many users run at once on one backend; less than 1 means 1.
	PerBackend int
	Do         func(ctx context.Context, user string, b route.Backend) (T, error)
	// Hold, when set, runs after a user's route right before its command, with the
	// backend that route gave. The func it returns runs once the command has returned.
	// A false means the user is being moved, and the command does not run.
	Hold func(user string, b route.Backend) (func(), bool)
}

// Run runs Do for each user on the backend the router gives it, at most PerBackend
// users at once on one backend, and calls emit once per user as the user finishes. emit
// calls do not overlap. Each user is routed when the run starts, which picks its
// backend's queue, and again right before its command, so a move or a new assignment
// during the run is honored: a user whose backend changed waits in the new backend's
// queue. A user the router cannot route gets a TempError and the run goes on. Users not
// started when ctx ends get ctx's error, and the users not yet routed are not routed.
// Run returns when every user is emitted.
func Run[T any](ctx context.Context, o Options[T], users []string, emit func(Result[T])) {
	var emu sync.Mutex
	out := func(r Result[T]) {
		emu.Lock()
		defer emu.Unlock()
		emit(r)
	}
	per := max(o.PerBackend, 1)
	type queue struct {
		items   []string
		workers int
	}
	var mu sync.Mutex
	queues := map[string]*queue{}
	var wg sync.WaitGroup
	var push func(user string, b route.Backend)
	work := func(b route.Backend) {
		defer wg.Done()
		for {
			mu.Lock()
			q := queues[b.ID]
			if len(q.items) == 0 {
				q.workers--
				mu.Unlock()
				return
			}
			user := q.items[0]
			q.items = q.items[1:]
			mu.Unlock()
			if err := ctx.Err(); err != nil {
				out(Result[T]{User: user, Backend: b.ID, Err: err})
				continue
			}
			now, err := o.Router.Route(user)
			if err != nil {
				out(Result[T]{User: user, Err: &TempError{fmt.Errorf("no route: %w", err)}})
				continue
			}
			if now.ID != b.ID {
				push(user, now)
				continue
			}
			done := func() {}
			if o.Hold != nil {
				var ok bool
				if done, ok = o.Hold(user, now); !ok {
					out(Result[T]{User: user, Err: &TempError{fmt.Errorf("no route: %w", route.ErrMoving)}})
					continue
				}
			}
			v, err := o.Do(ctx, user, now)
			done()
			out(Result[T]{User: user, Backend: now.ID, Value: v, Err: err})
		}
	}
	push = func(user string, b route.Backend) {
		mu.Lock()
		defer mu.Unlock()
		q := queues[b.ID]
		if q == nil {
			q = &queue{}
			queues[b.ID] = q
		}
		q.items = append(q.items, user)
		if q.workers < per {
			q.workers++
			wg.Add(1)
			go work(b)
		}
	}
	for _, u := range users {
		if err := ctx.Err(); err != nil {
			out(Result[T]{User: u, Err: err})
			continue
		}
		b, err := o.Router.Route(u)
		if err != nil {
			out(Result[T]{User: u, Err: &TempError{fmt.Errorf("no route: %w", err)}})
			continue
		}
		push(u, b)
	}
	wg.Wait()
}
