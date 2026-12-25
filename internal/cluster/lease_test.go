package cluster

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type leaseEnv struct {
	k      *keeper
	clock  *fakeClock
	fsm    *FSM
	failed []string
}

func newLeaseEnv(renew func(ctx context.Context) (uint64, time.Duration, error)) *leaseEnv {
	e := &leaseEnv{clock: &fakeClock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}, fsm: NewFSM()}
	e.k = &keeper{ttl: func() time.Duration { return 10 * time.Second }, renew: renew, applied: e.fsm.WaitApplied,
		failed: func(r string) { e.failed = append(e.failed, r) }, now: e.clock.now}
	return e
}

func (e *leaseEnv) valid() (bool, string) {
	ok, _, why := e.k.lease.valid(e.clock.now())
	return ok, why
}

// The lease runs from the renewal's send time, not its reply, and ends one TTL later.
func TestLeaseRunsFromSendTimeAndExpires(t *testing.T) {
	var e *leaseEnv
	e = newLeaseEnv(func(context.Context) (uint64, time.Duration, error) {
		e.clock.add(3 * time.Second)
		return 0, 0, nil
	})
	start := e.clock.now()
	if !e.k.once(t.Context()) {
		t.Fatalf("renewal did not count: %v", e.failed)
	}
	ok, until, _ := e.k.lease.valid(e.clock.now())
	if !ok || !until.Equal(start.Add(10*time.Second)) {
		t.Fatalf("valid %v until %v, want until %v", ok, until, start.Add(10*time.Second))
	}
	e.clock.add(7*time.Second - time.Millisecond)
	if ok, _ := e.valid(); !ok {
		t.Fatal("lease ended before its TTL")
	}
	e.clock.add(time.Millisecond)
	if ok, why := e.valid(); ok || !strings.Contains(why, "expired") {
		t.Fatalf("lease still valid at its end: %v %q", ok, why)
	}
}

// A renewal counts only once this proxy's FSM has applied the leader's commit index.
func TestLeaseWaitsForTheAppliedIndex(t *testing.T) {
	e := newLeaseEnv(func(context.Context) (uint64, time.Duration, error) { return 9, 0, nil })
	done := make(chan bool)
	go func() { done <- e.k.once(context.Background()) }()
	time.Sleep(30 * time.Millisecond)
	if ok, _ := e.valid(); ok {
		t.Fatal("lease valid before the FSM applied the commit index")
	}
	e.fsm.Apply(&raft.Log{Index: 8, Data: []byte(`{"op":"term"}`)})
	select {
	case <-done:
		t.Fatal("renewal finished at index 8 of 9")
	case <-time.After(30 * time.Millisecond):
	}
	e.fsm.Apply(&raft.Log{Index: 9, Data: []byte(`{"op":"term"}`)})
	if !<-done {
		t.Fatalf("renewal did not count once index 9 was applied: %v", e.failed)
	}
	if ok, _ := e.valid(); !ok {
		t.Fatal("lease not valid")
	}
}

// A renewal whose index the FSM reaches only after the lease would have ended grants
// nothing, and neither does a reply that comes after it.
func TestLateRenewalGrantsNothing(t *testing.T) {
	e := newLeaseEnv(func(context.Context) (uint64, time.Duration, error) { return 4, 0, nil })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if e.k.once(ctx) {
		t.Fatal("renewal counted though the FSM never applied its index")
	}
	if ok, why := e.valid(); ok || !strings.Contains(why, "commit index 4") {
		t.Fatalf("valid %v, %q", ok, why)
	}
	var late *leaseEnv
	late = newLeaseEnv(func(context.Context) (uint64, time.Duration, error) {
		late.clock.add(11 * time.Second)
		return 0, 0, nil
	})
	if late.k.once(t.Context()) {
		t.Fatal("a reply after the TTL counted")
	}
	if ok, _ := late.valid(); ok {
		t.Fatal("lease valid after a late reply")
	}
	if len(late.failed) != 1 || late.failed[0] != failLate || e.failed[0] != failLate {
		t.Fatalf("failures %v %v", late.failed, e.failed)
	}
}

func TestRenewFailureKeepsTheLeaseItHad(t *testing.T) {
	fail := false
	e := newLeaseEnv(func(context.Context) (uint64, time.Duration, error) {
		if fail {
			return 0, 0, errNoLeader
		}
		return 0, 0, nil
	})
	e.k.once(t.Context())
	fail = true
	e.clock.add(2 * time.Second)
	if e.k.once(t.Context()) {
		t.Fatal("a failed renewal counted")
	}
	if ok, _ := e.valid(); !ok {
		t.Fatal("a failed renewal ended the lease early")
	}
	e.clock.add(8 * time.Second)
	if ok, why := e.valid(); ok || !strings.Contains(why, "no leader") {
		t.Fatalf("valid %v %q", ok, why)
	}
	if e.failed[0] != failNoLeader {
		t.Fatalf("failures %v", e.failed)
	}
	e.k.renew = func(context.Context) (uint64, time.Duration, error) { return 0, 0, errors.New("connection refused") }
	e.k.once(t.Context())
	if e.failed[1] != failRPC {
		t.Fatalf("failures %v", e.failed)
	}
	e.k.renew = func(context.Context) (uint64, time.Duration, error) {
		return 0, 0, fmt.Errorf("leader 192.0.2.21:7001: %w: the leader stepped down", errNotLeader)
	}
	e.k.once(t.Context())
	if e.failed[2] != failNoLeader {
		t.Fatalf("a refusal from a former leader counted as %v", e.failed)
	}
}

// The lease runs for the smaller of this proxy's TTL and the one the leader sends.
func TestLeaseUsesTheSmallerTTL(t *testing.T) {
	leader := 4 * time.Second
	e := newLeaseEnv(func(context.Context) (uint64, time.Duration, error) { return 0, leader, nil })
	start := e.clock.now()
	if !e.k.once(t.Context()) {
		t.Fatalf("renewal did not count: %v", e.failed)
	}
	if _, until, _ := e.k.lease.valid(e.clock.now()); !until.Equal(start.Add(4 * time.Second)) {
		t.Fatalf("lease until %v with a 4s leader TTL and a 10s own TTL, want %v", until, start.Add(4*time.Second))
	}
	e.clock.add(4 * time.Second)
	leader = 30 * time.Second
	start = e.clock.now()
	e.k.once(t.Context())
	if _, until, _ := e.k.lease.valid(e.clock.now()); !until.Equal(start.Add(10 * time.Second)) {
		t.Fatalf("lease until %v with a 30s leader TTL and a 10s own TTL, want %v", until, start.Add(10*time.Second))
	}
}
