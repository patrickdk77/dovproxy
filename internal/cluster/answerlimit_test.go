package cluster

import (
	"context"
	"fmt"
	"testing"
	"time"

	"dovproxy/internal/route"
)

// slowKick is a backend admin whose kick takes its time.
type slowKick struct{ delay time.Duration }

func (k slowKick) Kick(ctx context.Context, _ route.Backend, _ string) (int, error) {
	select {
	case <-time.After(k.delay):
		return 1, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (slowKick) Who(context.Context, route.Backend, string) (int, error) { return 0, nil }

// A follower waits for the leader's answer to each forwarded write as long as that
// write may take: a kick gets doveadm's bound plus two lease TTLs, and a plan the
// leader commits batch by batch gets as long as the leader's connection lives. Both
// take the leader longer than two TTLs here, and the follower still gets the answer.
func TestAFollowerWaitsAsLongAsTheLeadersWriteMayTake(t *testing.T) {
	const ttl = time.Second
	c := newTestCluster(t, 3)
	c.startUnderP1([]time.Duration{ttl, ttl, ttl}, func(i int, o *Options) {
		o.Admin = slowKick{delay: 3 * ttl}
		if i == 0 {
			o.beforeApply = func(cmd command) {
				if cmd.Op == opMoveQueue {
					time.Sleep(ttl + ttl/2)
				}
			}
		}
	})
	c.waitLeases(0, 1, 2)
	l, f := c.nodes[0], c.nodes[1]
	ctx := t.Context()
	users := make([]string, 3*importBatch)
	for i := range users {
		users[i] = fmt.Sprintf("u%d@example.com", i)
	}
	if _, err := l.Import(ctx, "b1", users); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	res, err := f.KickUser(ctx, users[0])
	if err != nil || res.Kicked != 1 {
		t.Fatalf("a kick through a follower that takes the leader %s: %+v %v", time.Since(start), res, err)
	}
	start = time.Now()
	mr, err := f.Rebalance(ctx, false)
	if err != nil || mr.Queued <= importBatch || mr.Queued != len(mr.Moves) {
		t.Fatalf("a rebalance of %d moves through a follower that took the leader %s: queued %d, %v", len(mr.Moves), time.Since(start), mr.Queued, err)
	}
	if took := time.Since(start); took <= 2*ttl {
		t.Fatalf("the rebalance took %s, not past two TTLs, so it shows nothing", took)
	}
}
