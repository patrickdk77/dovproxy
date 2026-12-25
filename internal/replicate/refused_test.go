package replicate

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

const refusedMsg = "refusing a user whose name holds * or ?"

// refusedLines counts the log lines that refuse user, which came from from.
func refusedLines(s *side, user, from string) int {
	n := 0
	for _, l := range strings.Split(s.log.String(), "\n") {
		if strings.Contains(l, refusedMsg) && strings.Contains(l, " user="+user+" ") && strings.HasSuffix(l, " from="+from) {
			n++
		}
	}
	return n
}

// namedCalls are the doveadm calls side's fake got that name one of users.
func namedCalls(s *side, users ...string) []string {
	var out []string
	for _, c := range s.dv.commands() {
		if _, u, _ := strings.Cut(c, " "); slices.Contains(users, u) {
			out = append(out, c)
		}
	}
	return out
}

// noEntries fails when either side queues one of users or holds a copy of an
// entry for one.
func noEntries(t *testing.T, users []string, sides ...*side) {
	t.Helper()
	for _, s := range sides {
		local, peer, _ := s.state()
		for _, u := range users {
			if slices.Contains(local, u) || slices.Contains(peer, u) {
				t.Fatalf("%s: queue %v, copy %v; want no entry for %s", s.name, local, peer, u)
			}
		}
	}
}

// Events that name a user whose name holds * or ? queue nothing, and neither side
// runs a doveadm command for the name. The log names each user once, and the
// metric counts them. Another user's change still syncs.
func TestRefusedNamesFromEvents(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	users := []string{"a*b@example.com", "a?b@example.com"}
	for range 2 {
		a.event(users[0])
		a.sieveCmd(users[1], "DELETESCRIPT", "x")
		a.doveadmSieve(users[0], "delete")
		a.doveadmSieve(users[1], "activate")
	}
	a.change(w, "u@example.com", "m1")
	waitUntil(t, 5*time.Second, "u's message on b", func() bool { return w.has("b", "u@example.com", "m1") })
	idle(t, a, b)
	for _, s := range []*side{a, b} {
		if c := namedCalls(s, users...); len(c) > 0 {
			t.Fatalf("%s's doveadm got %v", s.name, c)
		}
	}
	noEntries(t, users, a, b)
	for _, u := range users {
		if n := refusedLines(a, u, "event"); n != 1 {
			t.Fatalf("%d log lines refusing %s from the events; want 1:\n%s", n, u, a.log.String())
		}
	}
	if n, m := a.counter("dovproxy_replicate_users_refused", nil), b.counter("dovproxy_replicate_users_refused", nil); n != 2 || m != 0 {
		t.Fatalf("users_refused %v on a and %v on b; want 2 and 0", n, m)
	}
}

// The sweep queues no user whose name holds * or ?, from the userdb iterate or
// from the sync-time table, and counts none of them. The log names each one
// once, however many sweeps find it. A sync-time record of such a name goes,
// from memory and from the state database.
func TestRefusedNamesFromSweep(t *testing.T) {
	a, _, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	listed := []string{"a*b@example.com", "a?b@example.com"}
	a.dv.users = append(slices.Clone(listed), "u@example.com")
	r := a.build()
	r.mu.Lock()
	r.synced["c*d@example.com"] = time.Now().Add(-48 * time.Hour)
	r.dSynced["c*d@example.com"] = true
	ok := r.commitLocked("ttl")
	r.mu.Unlock()
	if !ok {
		t.Fatal("the commit of the sync-time record failed")
	}
	for range 2 {
		if err := r.sweep(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	users := append(slices.Clone(listed), "c*d@example.com")
	if local, _, _ := a.state(); !slices.Equal(local, []string{"u@example.com"}) {
		t.Fatalf("queue %v; want u alone", local)
	}
	if c := namedCalls(a, users...); len(c) > 0 {
		t.Fatalf("doveadm got %v", c)
	}
	for _, u := range users {
		if n := refusedLines(a, u, "sweep"); n != 1 {
			t.Fatalf("%d log lines refusing %s from the sweep; want 1:\n%s", n, u, a.log.String())
		}
	}
	if !a.logHas("users=1 iterate=3 not_synced=1") {
		t.Fatalf("the sweep counted a refused user:\n%s", a.log.String())
	}
	if n := a.counter("dovproxy_replicate_users_refused", nil); n != 3 {
		t.Fatalf("users_refused %v; want 3", n)
	}
	r.mu.Lock()
	_, inMemory := r.synced["c*d@example.com"]
	ok = r.commitLocked("ttl")
	r.mu.Unlock()
	l, err := r.st.load()
	if !ok || err != nil {
		t.Fatalf("commit %v, load %v", ok, err)
	}
	if _, onDisk := l.synced["c*d@example.com"]; inMemory || onDisk {
		t.Fatalf("c*d's sync-time record: in memory %v, in the state database %v; want it gone", inMemory, onDisk)
	}
}

// An entry for a user whose name holds * or ?, as a state database written
// before or the other side's hello can bring, goes when it would run. No doveadm
// command runs for it, the log names it once more, as it came from another
// place than the events, and the clear takes the other side's copy away.
// Another user's sync goes on.
func TestRefusedNameInQueue(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	const u = "a*b@example.com"
	a.event(u)
	waitUntil(t, 5*time.Second, "u refused from the events", func() bool { return refusedLines(a, u, "event") == 1 })
	a.r.mu.Lock()
	a.r.eventLocked(u, time.Now(), nil)
	a.r.mu.Unlock()
	a.change(w, "v@example.com", "m1")
	waitUntil(t, 5*time.Second, "v's message on b and u's entry gone from both sides", func() bool {
		_, pb, _ := b.state()
		return w.has("b", "v@example.com", "m1") && refusedLines(a, u, "queue") == 1 && !slices.Contains(pb, u)
	})
	idle(t, a, b)
	noEntries(t, []string{u}, a, b)
	for _, s := range []*side{a, b} {
		if c := namedCalls(s, u); len(c) > 0 {
			t.Fatalf("%s's doveadm got %v", s.name, c)
		}
	}
	if n := refusedLines(a, u, "queue"); n != 1 {
		t.Fatalf("%d log lines refusing u from the queue; want 1", n)
	}
	if n := a.counter("dovproxy_replicate_users_refused", nil); n != 1 {
		t.Fatalf("users_refused %v; want 1", n)
	}
}

// A Sieve list or replay that the other side asks for, for a user whose name
// holds * or ?, gets an error and runs no doveadm command. The log names each
// user once, so each of the two handlers refuses on its own.
func TestRefusedNameFromPeer(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	const u, v = "a?b@example.com", "c?d@example.com"
	ctx := context.Background()
	if _, _, err := a.r.peer.sieveList(ctx, a.r.currentLink(), u); err == nil || !strings.Contains(err.Error(), "for a pattern") {
		t.Fatalf("sieve list: %v; want the refusal", err)
	}
	if err := a.r.peer.sieveApply(ctx, a.r.currentLink(), v, []sieveOp{{Op: "delete", Name: "x"}}); err == nil || !strings.Contains(err.Error(), "for a pattern") {
		t.Fatalf("sieve replay: %v; want the refusal", err)
	}
	if c := namedCalls(b, u, v); len(c) > 0 {
		t.Fatalf("b's doveadm got %v", c)
	}
	for _, n := range []string{u, v} {
		if c := refusedLines(b, n, "peer"); c != 1 {
			t.Fatalf("%d log lines on b refusing %s from the peer; want 1:\n%s", c, n, b.log.String())
		}
	}
	if n := b.counter("dovproxy_replicate_users_refused", nil); n != 2 {
		t.Fatalf("users_refused %v on b; want 2", n)
	}
}

// A Sieve replay for a user whose name holds * or ? records no expected event,
// even with own_field unset, where no lookup refuses the name first.
func TestRefusedNameReplayExpectsNothing(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	var re *refusedNameError
	if err := r.applySieve(context.Background(), "a?b@example.com", []sieveOp{{Op: "delete", Name: "x"}}); !errors.As(err, &re) {
		t.Fatalf("replay: %v; want the refusal", err)
	}
	r.mu.Lock()
	n := len(r.expected)
	r.mu.Unlock()
	l, err := r.st.load()
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 || len(l.expect) != 0 {
		t.Fatalf("%d expected events in memory and %d in the state database; want none", n, len(l.expect))
	}
	if c := b.dv.commands(); len(c) != 0 {
		t.Fatalf("doveadm got %v", c)
	}
}

// Every doveadm command for one user refuses a name with * or ? before it sends
// anything: the sync, the Sieve commands and the userdb lookup before a replay.
// The sweep's list of every user still runs.
func TestDoveadmRefusesPatternNames(t *testing.T) {
	_, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	b.cfg.Doveadm.OwnField = ownField
	w.mu.Lock()
	w.ownField = ownField
	w.mu.Unlock()
	b.dv.users = []string{"u@example.com"}
	r := b.build()
	ctx := context.Background()
	const u, v = "a*b@example.com", "a?b@example.com"
	var re *refusedNameError
	if _, err := readSieve(ctx, r.dv, u); !errors.As(err, &re) {
		t.Fatalf("sieve list: %v", err)
	}
	for _, cmd := range []string{"sieveDelete", "sieveRename", "sieveActivate", "sieveDeactivate"} {
		if _, err := r.dv.Run(ctx, cmd, map[string]any{"user": v, "scriptname": "x"}); !errors.As(err, &re) {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if err := r.dv.Sync(ctx, u, "tcp:"+b.dv.tcpAddr); !errors.As(err, &re) {
		t.Fatalf("sync: %v", err)
	}
	if err := r.applySieve(ctx, v, []sieveOp{{Op: "delete", Name: "x"}}); !errors.As(err, &re) {
		t.Fatalf("the lookup before a replay: %v", err)
	}
	got, err := r.dv.Users(ctx)
	if err != nil || !slices.Equal(got, []string{"u@example.com"}) {
		t.Fatalf("users %v, %v", got, err)
	}
	if c := b.dv.commands(); !slices.Equal(c, []string{"user *"}) {
		t.Fatalf("doveadm got %v; want the list of every user alone", c)
	}
}
