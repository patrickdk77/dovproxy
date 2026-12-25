package replicate

import (
	"maps"
	"time"
)

// Debounce: a user's sync starts once quietFor has passed with no new event for
// them, and at most maxWait after the first. Tests shorten these.
var (
	quietFor = time.Second
	maxWait  = 10 * time.Second
)

// entry is a user in this side's queue.
type entry struct {
	user     string
	queued   time.Time
	priority bool
	// acked is set once the other side holds the entry in its copy of this
	// side's queue. Only an acked entry runs, so the other side never runs its
	// own entry for the user at the same time.
	acked       bool
	first, last time.Time
	running     bool
	rerun       bool
	// rFirst and rLast are the events that came during the running sync.
	rFirst, rLast time.Time
	failures      int
	nextTry       time.Time
	// outage is set when the last failure looked like an outage; the backoff is
	// dropped once the probe answers again.
	outage bool
	// sentAt is when the queue message for the entry last went out.
	sentAt time.Time
	// sieveBy are the Sieve changes recorded for the user since the saved list.
	// They stay on the entry while a sync runs; a sync whose lists agree after it
	// removes the ones it planned with.
	sieveBy []sieveMark
	// again is set while the entry runs the one more sync that Sieve lists that
	// differ after a sync ask for.
	again bool
	// changedRuns counts the syncs in a row that ended as changed.
	changedRuns int
}

func newEntry(user string, t time.Time) *entry {
	return &entry{user: user, queued: t, first: t, last: t}
}

// event records one change event for the entry's user.
func (e *entry) event(t time.Time) {
	if e.running {
		if !e.rerun {
			e.rerun, e.rFirst = true, t
		}
		e.rLast = t
		return
	}
	if e.first.IsZero() {
		e.first = t
	}
	e.last = t
}

// due is when the entry may run. An entry taken over from a side that went down
// waits for no debounce.
func (e *entry) due() time.Time {
	if e.priority {
		return e.nextTry
	}
	d := e.last.Add(quietFor)
	if m := e.first.Add(maxWait); m.Before(d) {
		d = m
	}
	if e.nextTry.After(d) {
		d = e.nextTry
	}
	return d
}

// peerEntry is a user in the copy of the other side's queue.
type peerEntry struct {
	queued   time.Time
	priority bool
	sieveBy  []sieveMark
}

// qItem is a queue entry on the link.
type qItem struct {
	User     string      `json:"user"`
	Queued   time.Time   `json:"queued"`
	Priority bool        `json:"priority,omitempty"`
	Running  bool        `json:"running,omitempty"`
	SieveBy  []sieveMark `json:"sieve_by,omitempty"`
}

// assign is the hello's decision for one user: which side holds the entry.
type assign struct {
	User     string    `json:"user"`
	Owner    string    `json:"owner"`
	Queued   time.Time `json:"queued"`
	Priority bool      `json:"priority,omitempty"`
	// Rerun is set when the owner's sync is running and the other side had its
	// own entry, whose events the running sync may have missed.
	Rerun   bool        `json:"rerun,omitempty"`
	SieveBy []sieveMark `json:"sieve_by,omitempty"`
}

// decide settles who holds each queued user when the link comes up. me is the
// side deciding, with its queue and its copy of the peer's queue. peerQueue and
// peerCopy come from the peer. peerRestarted means the peer runs a new process
// since this one last heard from it, and meRestarted the reverse; the side that
// stayed up takes every entry its copy lists for the side that restarted and
// runs those first. An entry in one side's copy that the other side no longer
// has was lost there, or cleared by a sync whose clear never arrived, and goes to
// the side holding the copy. Otherwise a running entry stays, a user queued on
// both sides goes to the side with the lower ID, and any other entry stays where
// it is. A queue message after the hello follows the same rules, with an entry
// taken over from a side that went down winning over one that was not.
func decide(me, peer string, local map[string]*entry, copyOfPeer map[string]*peerEntry, peerQueue, peerCopy []qItem, peerRestarted, meRestarted bool) []assign {
	pq := map[string]qItem{}
	for _, it := range peerQueue {
		pq[it.User] = it
	}
	pc := map[string]qItem{}
	for _, it := range peerCopy {
		pc[it.User] = it
	}
	users := map[string]bool{}
	for u := range local {
		users[u] = true
	}
	for u := range copyOfPeer {
		users[u] = true
	}
	for u := range pq {
		users[u] = true
	}
	for u := range pc {
		users[u] = true
	}
	lower := me
	if peer < me {
		lower = peer
	}
	if len(users) == 0 {
		return nil
	}
	out := make([]assign, 0, len(users))
	for u := range users {
		l, hasL := local[u]
		c, hasC := copyOfPeer[u]
		q, hasQ := pq[u]
		pcItem, hasPC := pc[u]
		a := assign{User: u}
		var times []time.Time
		if hasL {
			times = append(times, l.queued)
			a.Priority = a.Priority || l.priority
			a.SieveBy = unionMarks(a.SieveBy, l.sieveBy)
		}
		if hasC {
			times = append(times, c.queued)
			a.Priority = a.Priority || c.priority
			a.SieveBy = unionMarks(a.SieveBy, c.sieveBy)
		}
		if hasQ {
			times = append(times, q.Queued)
			a.Priority = a.Priority || q.Priority
			a.SieveBy = unionMarks(a.SieveBy, q.SieveBy)
		}
		if hasPC {
			times = append(times, pcItem.Queued)
			a.Priority = a.Priority || pcItem.Priority
			a.SieveBy = unionMarks(a.SieveBy, pcItem.SieveBy)
		}
		for _, t := range times {
			if a.Queued.IsZero() || t.Before(a.Queued) {
				a.Queued = t
			}
		}
		switch {
		case hasL && l.running:
			a.Owner, a.Rerun = me, hasQ
		case hasQ && q.Running:
			a.Owner, a.Rerun = peer, hasL
		case peerRestarted && hasC:
			a.Owner, a.Priority = me, true
		case meRestarted && hasPC:
			a.Owner, a.Priority = peer, true
		case hasL && hasQ:
			a.Owner = lower
		case hasL:
			a.Owner = me
		case hasQ:
			a.Owner = peer
		case hasC:
			a.Owner, a.Priority = me, true
		case hasPC:
			a.Owner, a.Priority = peer, true
		}
		out = append(out, a)
	}
	return out
}

func queueItems(local map[string]*entry) []qItem {
	out := make([]qItem, 0, len(local))
	for _, e := range local {
		out = append(out, qItem{User: e.user, Queued: e.queued, Priority: e.priority, Running: e.running, SieveBy: e.sieveBy})
	}
	return out
}

func copyItems(peer map[string]*peerEntry) []qItem {
	out := make([]qItem, 0, len(peer))
	for u, p := range peer {
		out = append(out, qItem{User: u, Queued: p.queued, Priority: p.priority, SieveBy: p.sieveBy})
	}
	return out
}

func cloneTimes(m map[string]time.Time) map[string]time.Time {
	return maps.Clone(m)
}
