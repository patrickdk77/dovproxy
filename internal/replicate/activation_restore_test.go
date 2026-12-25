package replicate

import (
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// restoredPair starts a pair with u's x and y saved on both sides, x active, and
// then takes b's scripts and activation away with no event. own sets
// replicate.doveadm.own_field on b.
func restoredPair(t *testing.T, own bool) (a, b *side, w *world) {
	t.Helper()
	a, b, w = newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	w.mu.Lock()
	w.ownField = ownField
	w.mu.Unlock()
	if own {
		b.cfg.Doveadm.OwnField = ownField
	}
	a.start()
	b.start()
	waitLinked(t, a, b)
	w.putScript("a", "u", "x", "keep;", true)
	w.putScript("a", "u", "y", "stop;", false)
	a.sieveEvent("u")
	waitUntil(t, 5*time.Second, "x and y saved on b", func() bool { l, _ := b.r.st.sieve("u"); return l != nil && len(l.Scripts) == 2 })
	idle(t, a, b)
	w.lose("b", "u")
	return a, b, w
}

// After dsync copied b's scripts back, an activation restore on b that fails
// fails a's sync whatever the reason, as a failed replay on b does: the entry
// stays and backs off, and each retry runs the restore on b again. Once b's
// lookup has the field again, or b's doveadm answers, a retry restores the
// activation, and b's metric drops the user.
func TestActivationRestoreOnPeerFailsSync(t *testing.T) {
	for _, c := range []struct {
		what string
		own  bool
	}{
		{"b's lookup without the field", true},
		{"b's doveadm failing the command", false},
	} {
		t.Run(c.what, func(t *testing.T) {
			a, b, w := restoredPair(t, c.own)
			w.mu.Lock()
			if c.own {
				w.noOwnField["b/u"] = true
			} else {
				w.cmdStatus["sieveActivate"] = http.StatusInternalServerError
			}
			w.mu.Unlock()
			a.change(w, "u", "m")
			const restore = "sieve activation restore on the peer: sieve ops on the peer: "
			waitUntil(t, 5*time.Second, "two syncs of u failed at the restore on b, or the entry gone", func() bool {
				return failedSyncs(a, "u", restore) >= 2 || a.logHas("sieve lists still differ after one more sync")
			})
			l, _, _ := a.state()
			names, act := w.scriptNames("b", "u")
			if f := failedSyncs(a, "u", restore); f < 2 || !slices.Contains(l, "u") || !slices.Equal(names, []string{"x", "y"}) || act != "" ||
				a.logHas("sieve lists still differ after one more sync") {
				t.Fatalf("%d failed syncs at the restore, a's queue %v, b: %v active %q; want the entry kept and retried, nothing active on b:\n%s", f, l, names, act, a.log.String())
			}
			if r := a.counter("dovproxy_replicate_users_retrying", nil); r != 1 {
				t.Fatalf("a's users_retrying %v; want 1", r)
			}
			if n := logCount(a, `msg="sieve activation restored on the peer"`); n != 0 {
				t.Fatalf("a logged %d restored lines for restores that failed", n)
			}
			if n, logs := b.counter("dovproxy_replicate_sieve_replays_waiting", nil), logCount(b, `msg="sieve replay fails"`); c.own && (n != 1 || logs != 1) || !c.own && (n != 0 || logs != 0) {
				t.Fatalf("b's sieve_replays_waiting %v, %d log lines; want 1 and 1 with the field missing, else 0 and 0", n, logs)
			}
			w.mu.Lock()
			delete(w.noOwnField, "b/u")
			delete(w.cmdStatus, "sieveActivate")
			w.mu.Unlock()
			waitUntil(t, 5*time.Second, "x active on b", func() bool { _, act := w.scriptNames("b", "u"); return act == "x" })
			idle(t, a, b)
			if n := b.counter("dovproxy_replicate_sieve_replays_waiting", nil); n != 0 || c.own && logCount(b, ownGoField) != 1 {
				t.Fatalf("b's sieve_replays_waiting %v after the restore; want 0, with the line of the lookup with the field:\n%s", n, b.log.String())
			}
			if n := logCount(a, `msg="sieve activation restored on the peer"`); n != 1 {
				t.Fatalf("a logged %d restored lines after the restore went through; want 1", n)
			}
		})
	}
}

// An activation restore on b that finds its script gone ends a's sync as
// changed, as a replay there does, and a's sync time is the time of that sync,
// since dsync ran. The sync after it fails here, so it saves no time of its own.
func TestActivationRestoreOnPeerRaceKeepsSyncTime(t *testing.T) {
	a, _, w := restoredPair(t, false)
	var armed atomic.Bool
	armed.Store(true)
	w.setOnSieve(func(cmd, side, user string, p map[string]any) {
		if cmd != "sieveGet" || side != "b" || user != "u" || p["scriptname"] != "x" || !armed.CompareAndSwap(true, false) {
			return
		}
		w.mu.Lock()
		delete(w.scripts[key("b", "u")], "x")
		w.exitFor["u"] = 65
		w.mu.Unlock()
	})
	_, _, synced := a.state()
	before := synced["u"]
	a.change(w, "u", "m")
	waitUntil(t, 5*time.Second, "a failed sync of u after the restore", func() bool {
		return a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "failed"}) >= 1
	})
	var raced string
	for _, l := range strings.Split(a.log.String(), "\n") {
		if strings.Contains(l, `msg="sync done"`) && strings.Contains(l, " user=u ") && strings.Contains(l, "sieve activation restore on the peer") {
			raced = l
		}
	}
	if !strings.Contains(raced, "result=changed") {
		t.Fatalf("a's sync at the restore: %q; want it ended changed:\n%s", raced, a.log.String())
	}
	if _, _, synced := a.state(); !synced["u"].After(before) {
		t.Fatalf("a's sync time of u %v, %v before the sync; want the time of the sync that ran dsync", synced["u"], before)
	}
	w.mu.Lock()
	delete(w.exitFor, "u")
	w.mu.Unlock()
	waitUntil(t, 5*time.Second, "x back and active on b", func() bool {
		names, act := w.scriptNames("b", "u")
		return slices.Equal(names, []string{"x", "y"}) && act == "x"
	})
}

// After dsync copied b's scripts back, an activation restore here on b that
// fails for any reason fails b's sync, as one on the other side does: the entry
// stays and backs off, and each retry runs dsync and the restore again. Once b's
// doveadm answers, a retry restores the activation.
func TestActivationRestoreHereFailsSync(t *testing.T) {
	a, b, w := restoredPair(t, false)
	w.mu.Lock()
	w.cmdStatus["sieveActivate"] = http.StatusInternalServerError
	w.mu.Unlock()
	syncs := countOf(b, "sync", "u")
	b.change(w, "u", "m")
	const restore = "sieve activation restore here: sieve activate "
	waitUntil(t, 5*time.Second, "two syncs of u failed at the restore on b, or the entry gone", func() bool {
		return failedSyncs(b, "u", restore) >= 2 || b.logHas("sieve lists still differ after one more sync")
	})
	l, _, _ := b.state()
	names, act := w.scriptNames("b", "u")
	if f, s := failedSyncs(b, "u", restore), countOf(b, "sync", "u")-syncs; f < 2 || s < f || !slices.Contains(l, "u") || !slices.Equal(names, []string{"x", "y"}) || act != "" ||
		b.logHas("sieve lists still differ after one more sync") {
		t.Fatalf("%d failed syncs at the restore after %d dsyncs, b's queue %v, b: %v active %q; want the entry kept and each retry to run dsync, nothing active on b:\n%s", f, s, l, names, act, b.log.String())
	}
	if r := b.counter("dovproxy_replicate_users_retrying", nil); r != 1 {
		t.Fatalf("b's users_retrying %v; want 1", r)
	}
	if n := logCount(b, `msg="sieve activation restored here"`); n != 0 {
		t.Fatalf("b logged %d restored lines for restores that failed", n)
	}
	w.mu.Lock()
	delete(w.cmdStatus, "sieveActivate")
	w.mu.Unlock()
	waitUntil(t, 5*time.Second, "x active on b", func() bool { _, act := w.scriptNames("b", "u"); return act == "x" })
	idle(t, a, b)
	if n := logCount(b, `msg="sieve activation restored here"`); n != 1 {
		t.Fatalf("b logged %d restored lines after the restore went through; want 1", n)
	}
}

// An activation restore here on b that finds its script gone ends b's sync as
// changed, as a replay here does, and b's sync time is the time of that sync,
// since dsync ran. The sync after it fails, so it saves no time of its own.
func TestActivationRestoreHereRaceKeepsSyncTime(t *testing.T) {
	_, b, w := restoredPair(t, false)
	var armed atomic.Bool
	armed.Store(true)
	w.setOnSieve(func(cmd, side, user string, p map[string]any) {
		if cmd != "sieveGet" || side != "b" || user != "u" || p["scriptname"] != "x" || !armed.CompareAndSwap(true, false) {
			return
		}
		w.mu.Lock()
		delete(w.scripts[key("b", "u")], "x")
		w.exitFor["u"] = 65
		w.mu.Unlock()
	})
	_, _, synced := b.state()
	before := synced["u"]
	b.change(w, "u", "m")
	waitUntil(t, 5*time.Second, "a failed sync of u after the restore", func() bool {
		return b.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "failed"}) >= 1
	})
	var raced string
	for _, l := range strings.Split(b.log.String(), "\n") {
		if strings.Contains(l, `msg="sync done"`) && strings.Contains(l, " user=u ") && strings.Contains(l, "sieve activation restore here") {
			raced = l
		}
	}
	if !strings.Contains(raced, "result=changed") {
		t.Fatalf("b's sync at the restore: %q; want it ended changed:\n%s", raced, b.log.String())
	}
	if _, _, synced := b.state(); !synced["u"].After(before) {
		t.Fatalf("b's sync time of u %v, %v before the sync; want the time of the sync that ran dsync", synced["u"], before)
	}
	w.mu.Lock()
	delete(w.exitFor, "u")
	w.mu.Unlock()
	waitUntil(t, 5*time.Second, "x back and active on b", func() bool {
		names, act := w.scriptNames("b", "u")
		return slices.Equal(names, []string{"x", "y"}) && act == "x"
	})
}
