package cluster

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// lease is this proxy's routing lease. It is valid until the send time of the last
// renewal that counted plus the TTL, the smaller of this proxy's and the leader's. A
// renewal counts once this proxy's FSM has applied the commit index its reply carried,
// and only if that happens before the lease it grants would end.
type lease struct {
	mu     sync.Mutex
	until  time.Time
	reason string
}

func (l *lease) valid(now time.Time) (bool, time.Time, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Before(l.until) {
		return true, l.until, ""
	}
	if l.until.IsZero() {
		return false, l.until, l.reason
	}
	return false, l.until, fmt.Sprintf("expired %s ago: %s", now.Sub(l.until).Round(time.Millisecond), l.reason)
}

func (l *lease) grant(sent time.Time, ttl time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if u := sent.Add(ttl); u.After(l.until) {
		l.until = u
	}
	l.reason = ""
}

func (l *lease) fail(reason string) {
	l.mu.Lock()
	l.reason = reason
	l.mu.Unlock()
}

// renewal reasons, the values of the renew failure metric's reason label.
const (
	failNoLeader = "no_leader"
	failRPC      = "rpc"
	failLate     = "late"
)

var errNoLeader = errors.New("no leader is known")

// keeper renews the lease every TTL/5, with the smaller of this proxy's TTL and the one
// the leader last sent.
type keeper struct {
	lease     lease
	ttl       func() time.Duration
	renew     func(ctx context.Context) (uint64, time.Duration, error)
	applied   func(ctx context.Context, idx uint64) error
	failed    func(reason string)
	now       func() time.Time
	leaderTTL time.Duration
	// wake, when set, starts the next renewal at once.
	wake <-chan struct{}
	// late, when set, gives the failure reason of a renewal whose commit index was not
	// reached in time.
	late func(idx uint64) string
}

func (k *keeper) effectiveTTL() time.Duration {
	if t := k.ttl(); k.leaderTTL <= 0 || t < k.leaderTTL {
		return t
	}
	return k.leaderTTL
}

// once runs one renewal and reports whether it counted.
func (k *keeper) once(ctx context.Context) bool {
	ttl := k.ttl()
	sent := k.now()
	rctx, cancel := context.WithTimeout(ctx, k.effectiveTTL()/2)
	idx, leaderTTL, err := k.renew(rctx)
	cancel()
	if err != nil {
		reason := failRPC
		if errors.Is(err, errNoLeader) || errors.Is(err, errNotLeader) {
			reason = failNoLeader
		}
		k.failed(reason)
		k.lease.fail("renewal failed: " + err.Error())
		return false
	}
	k.leaderTTL = leaderTTL
	if leaderTTL > 0 && leaderTTL < ttl {
		ttl = leaderTTL
	}
	end := sent.Add(ttl)
	actx, cancel := context.WithTimeout(ctx, end.Sub(k.now()))
	defer cancel()
	if err := k.applied(actx, idx); err != nil || !k.now().Before(end) {
		k.failed(failLate)
		if k.late != nil {
			k.lease.fail(k.late(idx))
		} else {
			k.lease.fail(fmt.Sprintf("this proxy did not apply the leader's commit index %d within the lease TTL", idx))
		}
		return false
	}
	k.lease.grant(sent, ttl)
	return true
}

func (k *keeper) run(ctx context.Context) {
	for {
		start := k.now()
		k.once(ctx)
		wait := k.effectiveTTL()/5 - k.now().Sub(start)
		if wait < 0 {
			wait = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		case <-k.wake:
		}
	}
}
