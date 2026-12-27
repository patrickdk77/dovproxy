package replicate

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEventCrossesAndClearsBothQueues(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	a.change(w, "u1", "m1")
	waitUntil(t, 5*time.Second, "m1 on b", func() bool { return w.has("b", "u1", "m1") })
	waitUntil(t, 5*time.Second, "both queues empty and sync times on both", func() bool {
		la, pa, sa := a.state()
		lb, pb, sb := b.state()
		return len(la)+len(pa)+len(lb)+len(pb) == 0 && !sa["u1"].IsZero() && sa["u1"].Equal(sb["u1"])
	})
	if s := w.syncsOf(""); len(s) != 1 || s[0].side != "a" {
		t.Fatalf("syncs: %+v", s)
	}
}

func TestUserQueuedOnBothSidesSyncsOnce(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	for i := range 20 {
		u := fmt.Sprintf("u%d", i)
		a.change(w, u, "a"+u)
		b.change(w, u, "b"+u)
	}
	waitUntil(t, 10*time.Second, "every message on both sides", func() bool {
		for i := range 20 {
			u := fmt.Sprintf("u%d", i)
			if !w.has("a", u, "b"+u) || !w.has("b", u, "a"+u) {
				return false
			}
		}
		return true
	})
	time.Sleep(3 * quietFor)
	per := map[string]int{}
	for _, c := range w.syncsOf("") {
		per[c.user]++
	}
	for u, n := range per {
		if n != 1 {
			t.Errorf("%s synced %d times", u, n)
		}
	}
	if len(w.overlaps) > 0 {
		t.Errorf("overlapping syncs: %v", w.overlaps)
	}
}

// A hello that finds a user's sync running on one side, while the other side
// queued the user on its own during the outage, reruns the sync.
func TestHelloRerunsRunningSync(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	block := make(chan struct{})
	w.mu.Lock()
	w.block["u"] = block
	w.mu.Unlock()
	a.change(w, "u", "m1")
	waitUntil(t, 5*time.Second, "a's sync of u in dsync", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.running["u"] == 1
	})
	b.stop()
	waitUntil(t, 5*time.Second, "link down on a", func() bool { return a.counter("dovproxy_replicate_link_up", nil) == 0 })
	b.change(w, "u", "m2")
	b.start()
	waitUntil(t, 5*time.Second, "link up on a", func() bool { return a.counter("dovproxy_replicate_link_up", nil) == 1 })
	close(block)
	waitUntil(t, 5*time.Second, "queues empty", func() bool {
		la, pa, _ := a.state()
		lb, pb, _ := b.state()
		return len(la)+len(pa)+len(lb)+len(pb) == 0
	})
	n := 0
	for _, c := range w.syncsOf("") {
		if c.user == "u" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("u synced %d times, want the running sync and one rerun", n)
	}
}

// No two syncs of one user run at once, with events on both sides during a
// long sync.
func TestNoTwoSyncsOfOneUser(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	w.delay = 300 * time.Millisecond
	a.start()
	b.start()
	waitLinked(t, a, b)
	end := time.Now().Add(3 * time.Second)
	n := 0
	for time.Now().Before(end) {
		for _, u := range []string{"x", "y", "z"} {
			a.change(w, u, fmt.Sprintf("a%d", n))
			b.change(w, u, fmt.Sprintf("b%d", n))
		}
		n++
		time.Sleep(40 * time.Millisecond)
	}
	waitUntil(t, 10*time.Second, "queues empty", func() bool {
		la, pa, _ := a.state()
		lb, pb, _ := b.state()
		return len(la)+len(pa)+len(lb)+len(pb) == 0
	})
	for _, u := range []string{"x", "y", "z"} {
		for i := range n {
			if !w.has("a", u, fmt.Sprintf("b%d", i)) || !w.has("b", u, fmt.Sprintf("a%d", i)) {
				t.Fatalf("%s: change %d missing", u, i)
			}
		}
	}
	if len(w.overlaps) > 0 {
		t.Fatalf("overlapping syncs: %v", w.overlaps)
	}
	if len(w.syncsOf("")) < 6 {
		t.Fatalf("only %d syncs; the reruns did not happen", len(w.syncsOf("")))
	}
}

func TestPausesAndDrainsWhenOtherSideReturns(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 200 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	b.stop()
	b.dv.setDown(true)
	for i := range 10 {
		a.change(w, fmt.Sprintf("u%d", i), "m")
	}
	waitUntil(t, 5*time.Second, "a paused", func() bool { return a.counter("dovproxy_replicate_paused", nil) == 1 })
	time.Sleep(10 * probeEvery)
	if s := w.syncsOf(""); len(s) != 0 {
		t.Fatalf("syncs while the other side was down: %+v", s)
	}
	if f := a.counter("dovproxy_replicate_syncs_total", nil); f != 0 {
		t.Fatalf("%v sync attempts while paused", f)
	}
	local, _, _ := a.state()
	if len(local) != 10 {
		t.Fatalf("queue %v", local)
	}
	// They wait on disk.
	d, err := ReadDump(copyDB(t, a))
	if err != nil || len(d.Local) != 10 {
		t.Fatalf("dump: %v %+v", err, d)
	}
	b.dv.setDown(false)
	b.start()
	waitUntil(t, 10*time.Second, "drained", func() bool {
		la, _, _ := a.state()
		return len(la) == 0
	})
	for i := range 10 {
		if !w.has("b", fmt.Sprintf("u%d", i), "m") {
			t.Fatalf("u%d not on b", i)
		}
	}
}

func TestDoveadmListenerDownPauses(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	b.dv.setListener(false)
	waitUntil(t, 5*time.Second, "a paused", func() bool { return a.counter("dovproxy_replicate_paused", nil) == 1 })
	a.change(w, "u1", "m1")
	time.Sleep(5 * probeEvery)
	if len(w.syncsOf("")) != 0 {
		t.Fatal("synced with the other side's listener down")
	}
	b.dv.setListener(true)
	waitUntil(t, 5*time.Second, "m1 on b", func() bool { return w.has("b", "u1", "m1") })
}

func copyDB(t *testing.T, s *side) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "copy.db")
	copyFile(t, filepath.Join(s.cfg.StateDir, "state.db"), p)
	return p
}

func TestUnknownUserDropsEntryAndForgetsSyncTime(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	a.change(w, "gone", "m1")
	waitUntil(t, 5*time.Second, "first sync", func() bool { _, _, s := b.state(); return !s["gone"].IsZero() })
	w.mu.Lock()
	w.unknown[key("b", "gone")] = true
	w.mu.Unlock()
	a.change(w, "gone", "m2")
	waitUntil(t, 5*time.Second, "entry dropped and sync time forgotten on both", func() bool {
		la, _, sa := a.state()
		_, pb, sb := b.state()
		_, okA := sa["gone"]
		_, okB := sb["gone"]
		return len(la) == 0 && len(pb) == 0 && !okA && !okB
	})
	if n := a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "unknown_user"}); n != 1 {
		t.Fatalf("unknown_user syncs %v", n)
	}
}

func TestFailedSyncBacksOff(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	w.exitFor["bad"] = 65
	a.start()
	b.start()
	waitLinked(t, a, b)
	a.change(w, "bad", "m1")
	waitUntil(t, 5*time.Second, "two failures", func() bool {
		return a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "failed"}) >= 2
	})
	if a.counter("dovproxy_replicate_users_retrying", nil) != 1 {
		t.Fatal("users_retrying is not 1")
	}
	cmds := 0
	for _, c := range a.dv.commands() {
		if c == "sync bad" {
			cmds++
		}
	}
	// After two failures the waits are 600ms, then 1.2s: at most two tries in 1.2s.
	time.Sleep(1200 * time.Millisecond)
	after := 0
	for _, c := range a.dv.commands() {
		if c == "sync bad" {
			after++
		}
	}
	if after-cmds > 2 {
		t.Fatalf("%d tries in 1.2s; no backoff", after-cmds)
	}
	w.mu.Lock()
	delete(w.exitFor, "bad")
	w.mu.Unlock()
	waitUntil(t, 5*time.Second, "m1 on b", func() bool { return w.has("b", "bad", "m1") })
}

func TestBurstCommits(t *testing.T) {
	t.Run("other side stopped", func(t *testing.T) {
		a, b, w := newPair(t, pairOpts{ttl: 800 * time.Millisecond, peerAck: true})
		a.start()
		b.start()
		waitLinked(t, a, b)
		b.stop()
		waitUntil(t, 5*time.Second, "link down", func() bool { return a.counter("dovproxy_replicate_link_up", nil) == 0 })
		time.Sleep(time.Second)
		before := a.counter("dovproxy_replicate_commits_total", nil)
		for i := range 40 {
			a.change(w, fmt.Sprintf("u%d", i), "m")
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(1500 * time.Millisecond)
		if got := a.counter("dovproxy_replicate_commits_total", nil) - before; got != 1 {
			t.Fatalf("%v commits for a burst of 40 events inside one ttl", got)
		}
	})
	// With both sides up, a commit on one side costs the other side one commit of
	// its record of that side's db_gen when the next batch brings it, and that
	// commit adds nothing to db_gen, so nothing comes back. Batches alone cost
	// nothing, from either side.
	bothUp := func(t *testing.T, commitOnA bool) {
		a, b, w := newPair(t, pairOpts{ttl: 800 * time.Millisecond, peerAck: true})
		a.start()
		b.start()
		waitLinked(t, a, b)
		a.change(w, "wa", "m")
		b.change(w, "wb", "m")
		waitUntil(t, 10*time.Second, "both records current", func() bool {
			return len(w.syncsOf("")) == 2 && peerGenOf(a, dbIDOf(b)) == b.r.st.gen.Load() && peerGenOf(b, dbIDOf(a)) == a.r.st.gen.Load()
		})
		time.Sleep(time.Second)
		ba := a.counter("dovproxy_replicate_commits_total", nil)
		bb := b.counter("dovproxy_replicate_commits_total", nil)
		for i := range 40 {
			a.change(w, fmt.Sprintf("a%d", i), "m")
			b.change(w, fmt.Sprintf("b%d", i), "m")
			time.Sleep(5 * time.Millisecond)
			if commitOnA && i == 10 {
				a.r.mu.Lock()
				a.r.dFiles = true
				a.r.commitLocked("ttl")
				a.r.mu.Unlock()
			}
		}
		waitUntil(t, 10*time.Second, "synced", func() bool { return len(w.syncsOf("")) >= 82 })
		idle(t, a, b)
		time.Sleep(1500 * time.Millisecond)
		ga, gb := a.counter("dovproxy_replicate_commits_total", nil)-ba, b.counter("dovproxy_replicate_commits_total", nil)-bb
		want := map[bool]float64{false: 0, true: 1}[commitOnA]
		if ga != want || gb != want {
			t.Fatalf("commits a=%v b=%v with both up, want %v each", ga, gb, want)
		}
	}
	t.Run("both up with peer_ack", func(t *testing.T) { bothUp(t, false) })
	t.Run("both up with peer_ack and a commit on one side", func(t *testing.T) { bothUp(t, true) })
	t.Run("peer_ack off", func(t *testing.T) {
		a, b, w := newPair(t, pairOpts{ttl: 800 * time.Millisecond, peerAck: false})
		a.start()
		b.start()
		waitLinked(t, a, b)
		time.Sleep(time.Second)
		before := a.counter("dovproxy_replicate_commits_total", nil)
		for i := range 20 {
			a.change(w, fmt.Sprintf("u%d", i), "m")
		}
		waitUntil(t, 10*time.Second, "synced", func() bool { return len(w.syncsOf("")) == 20 })
		time.Sleep(1500 * time.Millisecond)
		if got := a.counter("dovproxy_replicate_commits_total", nil) - before; got < 1 || got > 4 {
			t.Fatalf("%v commits with peer_ack off", got)
		}
	})
	t.Run("ttl zero", func(t *testing.T) {
		a, b, w := newPair(t, pairOpts{ttl: 0, peerAck: true})
		a.start()
		b.start()
		waitLinked(t, a, b)
		b.stop()
		waitUntil(t, 5*time.Second, "link down", func() bool { return a.counter("dovproxy_replicate_link_up", nil) == 0 })
		before := a.counter("dovproxy_replicate_commits_total", map[string]string{"reason": "change"})
		for i := range 10 {
			a.change(w, fmt.Sprintf("u%d", i), "m")
			time.Sleep(3 * pollEvery)
		}
		time.Sleep(300 * time.Millisecond)
		if got := a.counter("dovproxy_replicate_commits_total", map[string]string{"reason": "change"}) - before; got != 10 {
			t.Fatalf("%v commits for 10 events with ttl 0", got)
		}
	})
}

// commitsBut counts s's commits but those for reason, which write only a record
// of the other side's db_gen.
func commitsBut(s *side, reason string) float64 {
	return s.counter("dovproxy_replicate_commits_total", nil) - s.counter("dovproxy_replicate_commits_total", map[string]string{"reason": reason})
}

// A side killed inside the ttl, or with acked changes not on disk, loses no
// queued user and no sync time.
func TestCrashLosesNothing(t *testing.T) {
	t.Run("inside the ttl", func(t *testing.T) {
		a, b, w := newPair(t, pairOpts{ttl: time.Hour, peerAck: true})
		a.start()
		b.start()
		waitLinked(t, a, b)
		b.stop()
		waitUntil(t, 5*time.Second, "link down", func() bool { return a.counter("dovproxy_replicate_link_up", nil) == 0 })
		for i := range 10 {
			a.change(w, fmt.Sprintf("u%d", i), "m")
		}
		waitUntil(t, 5*time.Second, "queued", func() bool { l, _, _ := a.state(); return len(l) == 10 })
		a.crash()
		a.start()
		waitUntil(t, 5*time.Second, "queue back", func() bool { l, _, _ := a.state(); return len(l) == 10 })
	})
	t.Run("acked and not on disk", func(t *testing.T) {
		for _, victim := range []string{"a", "b"} {
			t.Run(victim, func(t *testing.T) {
				a, b, w := newPair(t, pairOpts{ttl: time.Hour, peerAck: true})
				a.start()
				b.start()
				waitLinked(t, a, b)
				time.Sleep(200 * time.Millisecond)
				ca, cb := commitsBut(a, "peer_gen"), commitsBut(b, "peer_gen")
				for i := range 10 {
					a.change(w, fmt.Sprintf("u%d", i), "m")
				}
				waitUntil(t, 10*time.Second, "synced", func() bool {
					l, _, s := a.state()
					return len(l) == 0 && len(s) == 10
				})
				// queue some that stay queued: their syncs block
				for i := 10; i < 13; i++ {
					w.mu.Lock()
					w.block[fmt.Sprintf("u%d", i)] = make(chan struct{})
					w.mu.Unlock()
					a.change(w, fmt.Sprintf("u%d", i), "m")
				}
				waitUntil(t, 5*time.Second, "blocked syncs running", func() bool { return a.counter("dovproxy_replicate_syncs_running", nil) == 3 })
				if commitsBut(a, "peer_gen") != ca || commitsBut(b, "peer_gen") != cb {
					t.Fatal("something committed; the test needs acked changes off disk")
				}
				_, _, before := a.state()
				s := map[string]*side{"a": a, "b": b}[victim]
				if victim == "a" {
					// The running syncs finish while the process dies.
					go func() {
						time.Sleep(300 * time.Millisecond)
						for i := 10; i < 13; i++ {
							close(w.block[fmt.Sprintf("u%d", i)])
						}
					}()
				}
				s.crash()
				if victim == "a" {
					// A crash sends nothing: b still lists the blocked syncs' users.
					_, pb, _ := b.state()
					for i := 10; i < 13; i++ {
						if !slices.Contains(pb, fmt.Sprintf("u%d", i)) {
							t.Fatalf("b got the clear of u%d from a crashed side: copy %v", i, pb)
						}
					}
				}
				if victim == "b" {
					for i := 10; i < 13; i++ {
						close(w.block[fmt.Sprintf("u%d", i)])
					}
				}
				s.start()
				waitLinked(t, a, b)
				waitUntil(t, 10*time.Second, "settled", func() bool {
					la, pa, _ := a.state()
					lb, pb, _ := b.state()
					return len(la)+len(pa)+len(lb)+len(pb) == 0
				})
				for _, x := range []*side{a, b} {
					_, _, after := x.state()
					for u, t0 := range before {
						if after[u].Before(t0) {
							t.Errorf("%s: sync time of %s went back from %v to %v", x.name, u, t0, after[u])
						}
					}
					for i := 10; i < 13; i++ {
						if after[fmt.Sprintf("u%d", i)].IsZero() {
							t.Errorf("%s: u%d never synced", x.name, i)
						}
					}
				}
			})
		}
	})
}

func TestRestartKeepsState(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	w.putScript("a", "s1", "keep", "keep;", true)
	a.change(w, "s1", "m0")
	waitUntil(t, 5*time.Second, "s1 synced", func() bool { _, _, s := b.state(); return !s["s1"].IsZero() })
	// b queues a user it cannot sync and stops; a queues one with b down.
	w.mu.Lock()
	w.exitFor["b1"] = 65
	w.mu.Unlock()
	b.change(w, "b1", "x")
	waitUntil(t, 5*time.Second, "b1 in a's copy", func() bool { _, p, _ := a.state(); return slices.Contains(p, "b1") })
	b.stop()
	b.dv.setListener(false)
	a.change(w, "a1", "y")
	waitUntil(t, 5*time.Second, "a1 queued", func() bool { l, _, _ := a.state(); return slices.Contains(l, "a1") })
	time.Sleep(300 * time.Millisecond)
	la, pa, sa := a.state()
	a.stop()
	before, _ := ReadDump(copyDB(t, a))
	a.start()
	lb, pb, sb := a.state()
	if !slices.Equal(la, lb) || !slices.Equal(pa, pb) || len(sa) != len(sb) || !sa["s1"].Equal(sb["s1"]) {
		t.Fatalf("after restart: queue %v/%v copy %v/%v synced %v/%v", la, lb, pa, pb, sa, sb)
	}
	sv, _ := a.r.st.sieve("s1")
	if sv == nil || sv.Active != "keep" || !sv.same(before.Sieve["s1"]) {
		t.Fatalf("sieve list after restart: %+v", sv)
	}
}

func TestSurvivorSyncsStuckUsersFirst(t *testing.T) {
	for _, lost := range []bool{false, true} {
		for _, dead := range []string{"a", "b"} {
			t.Run(fmt.Sprintf("dead=%s lost=%v", dead, lost), func(t *testing.T) {
				a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true, parallel: 1})
				a.start()
				b.start()
				waitLinked(t, a, b)
				d, s := a, b
				if dead == "b" {
					d, s = b, a
				}
				// The dead side's syncs stall, so its entries stay queued.
				for _, u := range []string{"s1", "s2", "s3"} {
					w.mu.Lock()
					w.exitFor[u] = 65
					w.mu.Unlock()
					d.change(w, u, "stuck-"+u)
				}
				waitUntil(t, 5*time.Second, "stuck users in the survivor's copy", func() bool {
					_, p, _ := s.state()
					return len(p) == 3
				})
				d.crash()
				d.dv.setListener(false)
				if lost {
					mustRemoveAll(t, d.cfg.StateDir)
					mustRemove(t, d.cfg.Events.File)
				}
				w.mu.Lock()
				for _, u := range []string{"s1", "s2", "s3"} {
					delete(w.exitFor, u)
				}
				w.mu.Unlock()
				// The users fail over to the survivor, and other users change there.
				for _, u := range []string{"o1", "o2", "o3", "s1"} {
					s.change(w, u, "new-"+u)
				}
				time.Sleep(500 * time.Millisecond)
				n := len(w.syncsOf(""))
				d.dv.setListener(true)
				d.start()
				waitUntil(t, 10*time.Second, "all synced", func() bool {
					for _, u := range []string{"s1", "s2", "s3"} {
						if !w.has(s.name, u, "stuck-"+u) {
							return false
						}
					}
					for _, u := range []string{"o1", "o2", "o3", "s1"} {
						if !w.has(d.name, u, "new-"+u) {
							return false
						}
					}
					return true
				})
				order := w.syncsOf("")[n:]
				users := make([]string, 0, len(order))
				for _, c := range order {
					users = append(users, c.side+":"+c.user)
				}
				for i, c := range order[:3] {
					if c.side != s.name || !strings.HasPrefix(c.user, "s") {
						t.Fatalf("sync %d was %s:%s, not a stuck user on the survivor; order %v", i, c.side, c.user, users)
					}
				}
			})
		}
	}
}

func TestSieveReplay(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	w.putScript("a", "u", "one", "keep;", true)
	w.putScript("a", "u", "two", "discard;", false)
	w.putScript("a", "u", "three", "stop;", false)
	a.event("u")
	waitUntil(t, 5*time.Second, "scripts on b", func() bool { n, _ := w.scriptNames("b", "u"); return len(n) == 3 })
	waitUntil(t, 5*time.Second, "list saved on b", func() bool { l, _ := b.r.st.sieve("u"); return l != nil && len(l.Scripts) == 3 })
	idle(t, a, b)
	// b deletes two, renames the active one; a deactivates nothing.
	w.mu.Lock()
	delete(w.scripts[key("b", "u")], "two")
	w.scripts[key("b", "u")]["uno"] = w.scripts[key("b", "u")]["one"]
	delete(w.scripts[key("b", "u")], "one")
	w.active[key("b", "u")] = "uno"
	w.mu.Unlock()
	b.sieveEvent("u")
	want := []string{"three", "uno"}
	waitUntil(t, 5*time.Second, "rename and delete on both", func() bool {
		na, aa := w.scriptNames("a", "u")
		nb, ab := w.scriptNames("b", "u")
		return slices.Equal(na, want) && slices.Equal(nb, want) && aa == "uno" && ab == "uno"
	})
	// The next change waits for the sync to end. A change made on the other
	// side between a sync's replay and its dsync is undone by the dsync.
	idle(t, a, b)
	// a deactivates; it stays.
	w.mu.Lock()
	delete(w.active, key("a", "u"))
	w.mu.Unlock()
	a.sieveEvent("u")
	waitUntil(t, 5*time.Second, "deactivated on both", func() bool {
		_, aa := w.scriptNames("a", "u")
		_, ab := w.scriptNames("b", "u")
		return aa == "" && ab == ""
	})
	time.Sleep(5 * quietFor)
	na, aa := w.scriptNames("a", "u")
	nb, ab := w.scriptNames("b", "u")
	if !slices.Equal(na, want) || !slices.Equal(nb, want) || aa != "" || ab != "" {
		t.Fatalf("a %v %q b %v %q", na, aa, nb, ab)
	}
}

// A side with an empty state directory copies the sieve lists first, so a
// script deleted on the other side stays deleted, and its first sweep queues
// every user.
func TestEmptyStateCopiesSieveListsFirst(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.dv.users = []string{"u", "v", "x"}
	b.dv.users = []string{"u", "v", "x"}
	a.start()
	b.start()
	waitLinked(t, a, b)
	w.putScript("a", "u", "gone", "discard;", false)
	w.putScript("a", "u", "kept", "keep;", false)
	a.event("u")
	waitUntil(t, 5*time.Second, "lists saved on both", func() bool {
		la, _ := a.r.st.sieve("u")
		lb, _ := b.r.st.sieve("u")
		return la != nil && lb != nil && len(la.Scripts) == 2 && len(lb.Scripts) == 2
	})
	a.stop()
	a.dv.setListener(false)
	w.mu.Lock()
	delete(w.scripts[key("b", "u")], "gone")
	w.mu.Unlock()
	b.sieveEvent("u")
	time.Sleep(300 * time.Millisecond)
	mustRemoveAll(t, a.cfg.StateDir)
	a.dv.setListener(true)
	a.start()
	waitUntil(t, 10*time.Second, "settled", func() bool {
		la, pa, _ := a.state()
		lb, pb, _ := b.state()
		return a.linked() && len(la)+len(pa)+len(lb)+len(pb) == 0
	})
	for _, s := range []string{"a", "b"} {
		if n, _ := w.scriptNames(s, "u"); !slices.Equal(n, []string{"kept"}) {
			t.Fatalf("%s: %v", s, n)
		}
	}
	if !a.logHas("first=true users=3") || !a.logHas("queued=3") {
		t.Fatalf("first sweep did not queue every user:\n%s", a.log.String())
	}
}

func TestSweepIncludesSyncTimeTable(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.dv.users = []string{"listed"}
	b.dv.users = []string{"listed"}
	a.start()
	b.start()
	waitLinked(t, a, b)
	a.change(w, "skipped", "m1")
	waitUntil(t, 5*time.Second, "skipped synced", func() bool { _, _, s := a.state(); return !s["skipped"].IsZero() })
	// A change with no event, then a sweep that finds the user stale.
	w.addMsg("a", "skipped", "m2")
	a.r.mu.Lock()
	a.r.cfg.Sweep.MaxAge = time.Millisecond
	a.r.mu.Unlock()
	time.Sleep(10 * time.Millisecond)
	if err := a.r.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "m2 on b", func() bool { return w.has("b", "skipped", "m2") })
	if !a.logHas("users=2") {
		t.Fatalf("sweep did not list the sync-time table:\n%s", a.log.String())
	}
}

func TestEventsWrittenWhileStopped(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	a.change(w, "u1", "m1")
	waitUntil(t, 5*time.Second, "m1", func() bool { return w.has("b", "u1", "m1") })
	a.stop()
	a.change(w, "u2", "m2")
	a.change(w, "u1", "m3")
	a.start()
	waitUntil(t, 5*time.Second, "m2 and m3", func() bool { return w.has("b", "u2", "m2") && w.has("b", "u1", "m3") })
}

// A rotated file is read until no process holds it, then deleted after the
// commit of its last offset. A late writer that still has it open is not lost.
func TestRotationKeepsLateWriter(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Hour, peerAck: true, rotate: 2000})
	var mu = make(chan struct{}, 1)
	mu <- struct{}{}
	var late *os.File
	var reopened atomic.Int32
	a.dv.reopen = func() { reopened.Add(1) }
	a.held = func(name string, dev, ino uint64) (bool, error) {
		<-mu
		defer func() { mu <- struct{}{} }()
		if late == nil {
			return false, nil
		}
		fi, err := late.Stat()
		if err != nil {
			return false, nil
		}
		d, i := fileID(fi)
		return d == dev && i == ino, nil
	}
	a.start()
	b.start()
	waitLinked(t, a, b)
	// The "old stats process" opens the file before the rotation.
	f, err := os.OpenFile(a.cfg.Events.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	<-mu
	late = f
	mu <- struct{}{}
	for i := range 20 {
		a.change(w, fmt.Sprintf("u%d", i), "m")
	}
	waitUntil(t, 5*time.Second, "rotated", func() bool { return a.counter("dovproxy_replicate_rotations_total", nil) >= 1 })
	waitUntil(t, 5*time.Second, "stats reopen", func() bool { return reopened.Load() > 0 })
	// The late writer appends to the renamed file.
	w.addMsg("a", "late", "m")
	if _, err = fmt.Fprintf(f, `{"event":"imap_command_finished","fields":{"user":"late"}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "late change on b", func() bool { return w.has("b", "late", "m") })
	ents, _ := filepath.Glob(a.cfg.Events.File + ".*")
	if len(ents) != 1 {
		t.Fatalf("rotated files %v while still held", ents)
	}
	<-mu
	cerr := late.Close()
	late = nil
	mu <- struct{}{}
	if cerr != nil {
		t.Fatal(cerr)
	}
	waitUntil(t, 5*time.Second, "rotated file deleted", func() bool {
		e, _ := filepath.Glob(a.cfg.Events.File + ".*")
		return len(e) == 0
	})
	d, err := ReadDump(copyDB(t, a))
	if err != nil || len(d.Files) != 1 || d.Files[0].Name != a.cfg.Events.File {
		t.Fatalf("file records after the retire: %v %+v", err, d)
	}
}

func TestLinkRejectsOtherCA(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	other := t.TempDir()
	testCA(t, other, "a")
	cert, err := tls.LoadX509KeyPair(filepath.Join(other, "a.crt"), filepath.Join(other, "a.key"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := newLinkFiles(a.cfg.TLS, a.r.log)
	if err != nil {
		t.Fatal(err)
	}
	good := files.clientConfig("127.0.0.1")
	for name, c := range map[string]*tls.Certificate{"other CA": &cert, "no certificate": nil} {
		tc := good.Clone()
		tc.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if c == nil {
				return &tls.Certificate{}, nil
			}
			return c, nil
		}
		cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}
		if resp, perr := postProbe(t, cl, b.cfg.Listen); perr == nil {
			_ = resp.Body.Close()
			t.Errorf("%s: accepted with HTTP %d", name, resp.StatusCode)
		}
	}
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: good}}
	resp, err := postProbe(t, cl, b.cfg.Listen)
	if err != nil {
		t.Fatalf("the right certificate: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("probe from a stranger process: HTTP %d", resp.StatusCode)
	}
}

func TestMetricsHaveNoUserLabel(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	a.change(w, "u", "m")
	waitUntil(t, 5*time.Second, "synced and counted", func() bool {
		return w.has("b", "u", "m") && a.counter("dovproxy_replicate_syncs_total", nil) > 0
	})
	mfs, err := a.r.m.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, mf := range mfs {
		names[mf.GetName()] = true
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "user" || l.GetValue() == "u" {
					t.Errorf("%s has label %s=%s", mf.GetName(), l.GetName(), l.GetValue())
				}
			}
		}
	}
	for _, n := range []string{"queue_entries", "queue_oldest_seconds", "sync_duration_seconds", "syncs_total", "users_retrying",
		"paused", "last_sweep_timestamp_seconds", "users_not_synced", "commits_total"} {
		if !names["dovproxy_replicate_"+n] {
			t.Errorf("no metric %s", n)
		}
	}
}
