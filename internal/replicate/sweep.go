package replicate

import (
	"context"
	"time"
)

// sweep queues every user not synced within replicate.sweep.max_age, so changes
// the events missed still get copied. The users are the local userdb iterate
// together with the sync-time table, since the iterate can skip accounts that
// still get mail. The first sweep of an empty database queues every user.
func (r *Replicator) sweep(ctx context.Context) error {
	users, err := r.dv.Users(ctx)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	all := map[string]bool{}
	for _, u := range users {
		all[u] = true
	}
	for u := range r.synced {
		all[u] = true
	}
	for u := range all {
		if r.refuseLocked(u, "sweep") {
			delete(all, u)
			if _, ok := r.synced[u]; ok {
				delete(r.synced, u)
				r.dSynced[u] = true
			}
		}
	}
	cut := now.Add(-r.cfg.Sweep.MaxAge)
	first := r.firstSweep
	stale, queued := 0, 0
	for u := range all {
		t, ok := r.synced[u]
		old := !ok || t.Before(cut)
		if old {
			stale++
		}
		if !old && !first {
			continue
		}
		if _, ok := r.local[u]; ok {
			continue
		}
		if _, ok := r.copyOfPeer[u]; ok {
			continue
		}
		r.eventLocked(u, now, nil)
		queued++
	}
	r.stale = stale
	r.lastSweep, r.dSweep = now, true
	if first {
		r.firstSweep, r.dFirstSweep = false, true
	}
	r.changedLocked(r.heldLocked())
	r.m.lastSweep.Set(float64(now.UnixNano()) / 1e9)
	r.m.notSynced.Set(float64(stale))
	r.log.Info("sweep", "first", first, "users", len(all), "iterate", len(users), "not_synced", stale, "queued", queued)
	return nil
}

// firstSweepAtStart runs the first sweep of an empty database before the link
// starts, so its entries go out in the first hello. It gives up after 30 s and
// leaves the sweep to sweepLoop.
func (r *Replicator) firstSweepAtStart(ctx context.Context) {
	end := time.Now().Add(30 * time.Second)
	for {
		err := r.sweep(ctx)
		if err == nil {
			return
		}
		if time.Now().After(end) || ctx.Err() != nil {
			r.log.Warn("first sweep failed; retrying later", "err", err)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(probeEvery):
		}
	}
}

func (r *Replicator) sweepLoop(ctx context.Context) {
	for {
		r.mu.Lock()
		next := r.lastSweep.Add(r.cfg.Sweep.Interval)
		if r.firstSweep {
			next = time.Now()
		}
		r.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		if err := r.sweep(ctx); err != nil {
			r.log.Warn("sweep failed; retrying", "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(min(time.Minute, r.cfg.Sweep.Interval)):
			}
		}
	}
}
