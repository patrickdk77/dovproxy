package replicate

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// countOf counts the calls of cmd for user that side's doveadm got.
func countOf(s *side, cmd, user string) int {
	n := 0
	for _, c := range s.dv.commands() {
		if c == cmd+" "+user {
			n++
		}
	}
	return n
}

// failedSyncs counts side's sync done lines for user that ended failed with an
// error holding sub.
func failedSyncs(s *side, user, sub string) int {
	n := 0
	for _, l := range strings.Split(s.log.String(), "\n") {
		if strings.Contains(l, `msg="sync done"`) && strings.Contains(l, " user="+user+" ") && strings.Contains(l, "result=failed") &&
			strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

// missing reports whether user counts in sieve_replays_waiting on r.
func missing(r *Replicator, user string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ownMissing[user]
}

// With own_field set, a Sieve replay runs the userdb lookup of its user first.
// A lookup with the field lets the commands run. One without it fails the replay
// before any command and expected event, with an error that names the column
// and the listener, and each replay looks the user up again. The log says so
// once until a lookup has the field, and the metric counts the user until then.
// A user the userdb does not know runs as with the key unset, a lookup that
// fails fails the replay, and with the key unset no lookup runs.
func TestOwnFieldLookupBeforeReplay(t *testing.T) {
	for _, c := range []struct {
		what                      string
		own                       string
		noField, unknown, lookErr bool
		wantRun, wantLookup       bool
	}{
		{"the field", ownField, false, false, false, true, true},
		{"no field", ownField, true, false, false, false, true},
		{"a user the userdb does not know", ownField, true, true, false, true, true},
		{"a lookup that fails", ownField, false, false, true, false, true},
		{"the key unset", "", true, false, false, true, false},
	} {
		t.Run(c.what, func(t *testing.T) {
			_, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
			b.cfg.Doveadm.OwnField = c.own
			w.mu.Lock()
			w.ownField = ownField
			w.noOwnField["b/u"], w.lookupUnknown["b/u"] = c.noField, c.unknown
			if c.lookErr {
				w.cmdStatus["user"] = http.StatusInternalServerError
			}
			w.mu.Unlock()
			w.putScript("b", "u", "x", "keep;", false)
			r := b.build()
			ops := []sieveOp{{Op: "delete", Name: "x"}}
			tries := 0
			for range 2 {
				tries++
				err := r.applySieve(context.Background(), "u", ops)
				if c.wantRun != (err == nil) {
					t.Fatalf("err %v; want a run %v", err, c.wantRun)
				}
				if c.wantRun {
					break
				}
				var oe *ownFieldError
				if c.lookErr {
					if errors.As(err, &oe) || !strings.Contains(err.Error(), "userdb lookup before the sieve replay") {
						t.Fatalf("err %v; want the failed lookup's error", err)
					}
					break
				}
				if msg := err.Error(); !errors.As(err, &oe) || !strings.Contains(msg, "event_"+ownField+" column") ||
					!strings.Contains(msg, b.cfg.Doveadm.URL) || !strings.Contains(msg, "replicate.doveadm.url") || !strings.Contains(msg, "so the Sieve replay fails:") {
					t.Fatalf("err %v; want one that says the replay fails and names the userdb column event_%s and the listener %s", err, ownField, b.cfg.Doveadm.URL)
				}
			}
			names, _ := w.scriptNames("b", "u")
			if ran := countOf(b, "sieveDelete", "u") > 0; ran != c.wantRun || slices.Contains(names, "x") == c.wantRun {
				t.Fatalf("sieveDelete sent %v, scripts %v; want it sent %v", ran, names, c.wantRun)
			}
			if looked := countOf(b, "user", "u"); c.wantLookup && looked != tries || !c.wantLookup && looked != 0 {
				t.Fatalf("%d userdb lookups of u in %d replays; want one each %v", looked, tries, c.wantLookup)
			}
			r.mu.Lock()
			expected := len(r.expected)
			r.mu.Unlock()
			n := b.counter("dovproxy_replicate_sieve_replays_waiting", nil)
			if logs := logCount(b, `msg="sieve replay fails"`); c.wantRun || c.lookErr {
				if missing(r, "u") || n != 0 || logs != 0 || c.lookErr && expected != 0 {
					t.Fatalf("counted %v, metric %v, %d log lines, %d expected events; want none", missing(r, "u"), n, logs, expected)
				}
			} else if !missing(r, "u") || n != 1 || logs != 1 || expected != 0 {
				t.Fatalf("counted %v, metric %v, %d log lines, %d expected events; want the user counted once, logged once, nothing expected", missing(r, "u"), n, logs, expected)
			}
			if c.wantRun || c.lookErr {
				return
			}
			w.mu.Lock()
			delete(w.noOwnField, "b/u")
			w.mu.Unlock()
			if err := r.applySieve(context.Background(), "u", ops); err != nil {
				t.Fatalf("with the field back: %v", err)
			}
			if n := b.counter("dovproxy_replicate_sieve_replays_waiting", nil); missing(r, "u") || n != 0 || logCount(b, ownGoField) != 1 {
				t.Fatalf("with the field back: counted %v, metric %v; want the user out, with the line", missing(r, "u"), n)
			}
			w.putScript("b", "u", "x", "keep;", false)
			w.mu.Lock()
			w.noOwnField["b/u"] = true
			w.mu.Unlock()
			var oe *ownFieldError
			if err := r.applySieve(context.Background(), "u", ops); !errors.As(err, &oe) {
				t.Fatalf("with the field gone again: %v", err)
			}
			if logs := logCount(b, `msg="sieve replay fails"`); logs != 2 || !missing(r, "u") {
				t.Fatalf("with the field gone again: %d log lines, counted %v; want a second line", logs, missing(r, "u"))
			}
		})
	}
}

// With own_field set on a, a's replay here of b's delete fails while a's userdb
// lookup lacks the field: no Sieve command and no dsync run for the user, and
// the entry backs off as after a failed sync, with one lookup at each try and
// none between. Each failed sync names the column, the log says so once, and
// another user's sync goes on with neither worker paused. Once the lookup has
// the field, the next try replays the delete.
func TestOwnFieldReplayHereFails(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.cfg.Doveadm.OwnField = ownField
	w.mu.Lock()
	w.ownField, w.sieveEvents = ownField, true
	w.mu.Unlock()
	a.start()
	b.start()
	waitLinked(t, a, b)
	w.putScript("a", "u", "x", "keep;", true)
	w.putScript("a", "u", "y", "discard;", false)
	a.event("u")
	waitUntil(t, 5*time.Second, "the list saved on both sides", func() bool {
		la, _ := a.r.st.sieve("u")
		lb, _ := b.r.st.sieve("u")
		return la != nil && len(la.Scripts) == 2 && lb != nil && len(lb.Scripts) == 2
	})
	idle(t, a, b)
	// a holds u's entry, failing in dsync, when b's delete comes, so a plans the
	// replay here.
	w.mu.Lock()
	w.exitFor["u"] = 65
	w.mu.Unlock()
	a.change(w, "u", "m1")
	waitUntil(t, 5*time.Second, "a failed sync of u", func() bool {
		return a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "failed"}) >= 1
	})
	w.mu.Lock()
	w.noOwnField["a/u"] = true
	delete(w.scripts[key("b", "u")], "y")
	w.mu.Unlock()
	b.doveadmSieve("u", "delete")
	col := "event_" + ownField + " column"
	waitUntil(t, 5*time.Second, "a's replay here to fail for the field", func() bool { return failedSyncs(a, "u", col) >= 1 })
	w.mu.Lock()
	delete(w.exitFor, "u")
	w.mu.Unlock()
	start := time.Now()
	syncs, lookups, failed := countOf(a, "sync", "u"), countOf(a, "user", "u"), failedSyncs(a, "u", col)
	a.change(w, "v", "m2")
	waitUntil(t, 5*time.Second, "v's message on b", func() bool { return w.has("b", "v", "m2") })
	time.Sleep(3*time.Second - time.Since(start))
	names, active := w.scriptNames("a", "u")
	if !slices.Equal(names, []string{"x", "y"}) || active != "x" || countOf(a, "sieveDelete", "u") != 0 {
		t.Fatalf("a: %v active %q, %d deletes; the replay ran without the field", names, active, countOf(a, "sieveDelete", "u"))
	}
	if s := countOf(a, "sync", "u"); s != syncs {
		t.Fatalf("%d more syncs of u on a while its lookup lacked the field; want none", s-syncs)
	}
	l, f := countOf(a, "user", "u")-lookups, failedSyncs(a, "u", col)-failed
	t.Logf("%d userdb lookups of u and %d failed syncs for the field in 3 s", l, f)
	if l < 1 || l > 4 || l < f || l > f+1 {
		t.Fatalf("%d userdb lookups of u and %d failed syncs for the field in 3 s; want one lookup at each try, backed off", l, f)
	}
	for _, s := range []*side{a, b} {
		if p := s.counter("dovproxy_replicate_paused", nil); p != 0 {
			t.Fatalf("%s paused while one user's replay fails", s.name)
		}
	}
	if n, r := a.counter("dovproxy_replicate_sieve_replays_waiting", nil), a.counter("dovproxy_replicate_users_retrying", nil); n != 1 || r != 1 {
		t.Fatalf("sieve_replays_waiting %v, users_retrying %v; want 1 and 1", n, r)
	}
	if logCount(a, `msg="sieve replay fails"`) != 1 {
		t.Fatalf("a's log does not say once that u's replay fails:\n%s", a.log.String())
	}
	w.mu.Lock()
	delete(w.noOwnField, "a/u")
	w.mu.Unlock()
	waitUntil(t, 5*time.Second, "the delete of y on both sides", func() bool {
		na, aa := w.scriptNames("a", "u")
		nb, ab := w.scriptNames("b", "u")
		return slices.Equal(na, []string{"x"}) && slices.Equal(nb, []string{"x"}) && aa == "x" && ab == "x"
	})
	if n := a.counter("dovproxy_replicate_sieve_replays_waiting", nil); n != 0 || logCount(a, ownGoField) != 1 {
		t.Fatalf("sieve_replays_waiting %v after the replay; want 0 and the log line", n)
	}
}

// With own_field set on b, b's replay of a's delete fails while b's userdb
// lookup lacks the field. b runs no Sieve command, a's sync of the user ends
// before dsync with b's error in a's log and backs off, b's log says so once,
// and another user's replay on b goes on. Once b's lookup has the field, a's
// next try replays the delete.
func TestOwnFieldReplayOnPeerFails(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	b.cfg.Doveadm.OwnField = ownField
	w.mu.Lock()
	w.ownField, w.sieveEvents = ownField, true
	w.mu.Unlock()
	a.start()
	b.start()
	waitLinked(t, a, b)
	for _, u := range []string{"u", "v"} {
		w.putScript("a", u, "x", "keep;", true)
		w.putScript("a", u, "y", "discard;", false)
		a.event(u)
	}
	waitUntil(t, 5*time.Second, "the lists saved on both sides", func() bool {
		for _, u := range []string{"u", "v"} {
			la, _ := a.r.st.sieve(u)
			lb, _ := b.r.st.sieve(u)
			if la == nil || len(la.Scripts) != 2 || lb == nil || len(lb.Scripts) != 2 {
				return false
			}
		}
		return true
	})
	idle(t, a, b)
	syncs := countOf(a, "sync", "u")
	w.mu.Lock()
	w.noOwnField["b/u"] = true
	delete(w.scripts[key("a", "u")], "y")
	delete(w.scripts[key("a", "v")], "y")
	w.mu.Unlock()
	a.doveadmSieve("u", "delete")
	a.doveadmSieve("v", "delete")
	peerErr := "sieve replay on the peer: sieve ops on the peer: the userdb lookup of u"
	waitUntil(t, 5*time.Second, "v's delete on b and u's replay failed there", func() bool {
		nb, _ := w.scriptNames("b", "v")
		return slices.Equal(nb, []string{"x"}) && failedSyncs(a, "u", peerErr) >= 1
	})
	start := time.Now()
	lookups := countOf(b, "user", "u")
	time.Sleep(3 * time.Second)
	if nb, _ := w.scriptNames("b", "u"); !slices.Equal(nb, []string{"x", "y"}) || countOf(b, "sieveDelete", "u") != 0 || countOf(a, "sync", "u") != syncs {
		t.Fatalf("b: %v, %d deletes there, %d syncs of u; want y kept and neither run", nb, countOf(b, "sieveDelete", "u"), countOf(a, "sync", "u")-syncs)
	}
	l := countOf(b, "user", "u") - lookups
	t.Logf("%d userdb lookups of u on b in 3 s", l)
	if l < 1 || l > 4 {
		t.Fatalf("%d userdb lookups of u on b in %s; want a's tries backed off", l, time.Since(start))
	}
	if n, r := b.counter("dovproxy_replicate_sieve_replays_waiting", nil), a.counter("dovproxy_replicate_users_retrying", nil); n != 1 || r != 1 {
		t.Fatalf("b's sieve_replays_waiting %v, a's users_retrying %v; want 1 and 1", n, r)
	}
	if logCount(b, `msg="sieve replay fails"`) != 1 || !b.logHas("event_"+ownField+" column") {
		t.Fatalf("b's log does not say once that u's replay fails, naming the column:\n%s", b.log.String())
	}
	for _, s := range []*side{a, b} {
		if p := s.counter("dovproxy_replicate_paused", nil); p != 0 {
			t.Fatalf("%s paused while one user's replay fails", s.name)
		}
	}
	w.mu.Lock()
	delete(w.noOwnField, "b/u")
	w.mu.Unlock()
	waitUntil(t, 5*time.Second, "the delete of y on both sides", func() bool {
		na, aa := w.scriptNames("a", "u")
		nb, ab := w.scriptNames("b", "u")
		return slices.Equal(na, []string{"x"}) && slices.Equal(nb, []string{"x"}) && aa == "x" && ab == "x"
	})
	if n := b.counter("dovproxy_replicate_sieve_replays_waiting", nil); n != 0 || logCount(b, ownGoField) != 1 {
		t.Fatalf("b's sieve_replays_waiting %v after the replay; want 0 and the log line", n)
	}
}

// A user whose replay failed for the field leaves the metric at a lookup that
// does not find the user, with a line that says so.
func TestOwnFieldUnknownUserTakesUserOut(t *testing.T) {
	_, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	b.cfg.Doveadm.OwnField = ownField
	w.mu.Lock()
	w.ownField = ownField
	w.noOwnField["b/u"] = true
	w.mu.Unlock()
	w.putScript("b", "u", "x", "keep;", false)
	r := b.build()
	ctx := context.Background()
	ops := []sieveOp{{Op: "delete", Name: "x"}}
	var oe *ownFieldError
	if err := r.applySieve(ctx, "u", ops); !errors.As(err, &oe) {
		t.Fatalf("first replay: %v; want it to fail for the field", err)
	}
	w.mu.Lock()
	w.lookupUnknown["b/u"] = true
	w.mu.Unlock()
	if err := r.applySieve(ctx, "u", ops); err != nil {
		t.Fatalf("second replay: %v", err)
	}
	if missing(r, "u") || logCount(b, ownGoNoUser) != 1 || logCount(b, ownGoField) != 0 {
		t.Fatalf("counted %v; want the user out with %q alone in the log:\n%s", missing(r, "u"), ownGoNoUser, b.log.String())
	}
}

// A sync of the user here that does not fail takes the user out of the metric,
// with a line that says why; one that fails, for the field or anything else,
// leaves it there. A sync of a user not counted logs nothing.
func TestOwnFieldSyncResultTakesUserOut(t *testing.T) {
	for _, c := range []struct {
		what string
		res  syncResult
		line string
	}{
		{"ok", syncResult{kind: resOK, listsAgree: true}, ownGoSynced},
		{"changed", syncResult{kind: resChanged, noSync: true, raced: true}, ownGoSynced},
		{"unknown user", syncResult{kind: resNoUser}, ownGoNoUser},
		{"failed for the field", syncResult{kind: resFailed, err: &ownFieldError{user: "u", field: ownField}, noSync: true}, ""},
		{"failed in dsync", syncResult{kind: resFailed, err: errors.New("exit 65")}, ""},
		{"unreachable", syncResult{kind: resOutage, err: errors.New("down"), noSync: true}, ""},
	} {
		t.Run(c.what, func(t *testing.T) {
			_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
			r := b.build()
			finish := func() {
				r.mu.Lock()
				e := newEntry("u", time.Now())
				e.running, e.acked = true, true
				r.local["u"] = e
				r.finishLocked("u", time.Now(), c.res)
				r.mu.Unlock()
			}
			r.mu.Lock()
			r.ownMissing["u"] = true
			r.mu.Unlock()
			finish()
			if out := c.line != ""; missing(r, "u") == out {
				t.Fatalf("counted %v; want the user out %v", missing(r, "u"), out)
			}
			check := func(when string) {
				var got []string
				for _, l := range strings.Split(b.log.String(), "\n") {
					for _, m := range []string{ownGoSynced, ownGoNoUser, ownGoField} {
						if strings.Contains(l, m) {
							got = append(got, l)
						}
					}
				}
				if c.line == "" && len(got) != 0 || c.line != "" && (len(got) != 1 || !strings.Contains(got[0], "level=INFO") ||
					!strings.Contains(got[0], `msg="`+c.line+`"`) || !strings.Contains(got[0], " user=u")) {
					t.Fatalf("%s: lines %q; want %q at info level with the user", when, got, c.line)
				}
			}
			check("the sync")
			finish()
			check("a second sync, the user no longer counted")
		})
	}
}

// After a's replay here failed for the field, an admin makes the change here by
// hand. The retry has no replay here, its sync gets through while the lookup
// still lacks the field, and that takes the user out of the metric with the
// sync's line.
func TestOwnFieldSyncWithNoReplayHereTakesUserOut(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.cfg.Doveadm.OwnField = ownField
	w.mu.Lock()
	w.ownField, w.sieveEvents = ownField, true
	w.mu.Unlock()
	a.start()
	b.start()
	waitLinked(t, a, b)
	w.putScript("a", "u", "x", "keep;", true)
	w.putScript("a", "u", "y", "discard;", false)
	a.event("u")
	waitUntil(t, 5*time.Second, "the list saved on both sides", func() bool {
		la, _ := a.r.st.sieve("u")
		lb, _ := b.r.st.sieve("u")
		return la != nil && len(la.Scripts) == 2 && lb != nil && len(lb.Scripts) == 2
	})
	idle(t, a, b)
	w.mu.Lock()
	w.exitFor["u"] = 65
	w.mu.Unlock()
	a.change(w, "u", "m1")
	waitUntil(t, 5*time.Second, "a failed sync of u", func() bool {
		return a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "failed"}) >= 1
	})
	w.mu.Lock()
	w.noOwnField["a/u"] = true
	delete(w.scripts[key("b", "u")], "y")
	w.mu.Unlock()
	b.doveadmSieve("u", "delete")
	waitUntil(t, 5*time.Second, "a's replay here to fail for the field", func() bool {
		return failedSyncs(a, "u", "event_"+ownField+" column") >= 1 && a.counter("dovproxy_replicate_sieve_replays_waiting", nil) == 1
	})
	w.mu.Lock()
	delete(w.exitFor, "u")
	delete(w.scripts[key("a", "u")], "y")
	w.mu.Unlock()
	a.doveadmSieve("u", "delete")
	waitUntil(t, 5*time.Second, "a's sync of u to end", func() bool {
		l, _, _ := a.state()
		return !slices.Contains(l, "u")
	})
	if n := a.counter("dovproxy_replicate_sieve_replays_waiting", nil); n != 0 || logCount(a, ownGoField) != 0 || logCount(a, ownGoSynced) != 1 {
		t.Fatalf("sieve_replays_waiting %v, %d lines of a lookup with the field, %d of the sync; want 0, none and one:\n%s", n, logCount(a, ownGoField), logCount(a, ownGoSynced), a.log.String())
	}
}

// An activation restore here after dsync that fails for the field fails the
// sync, so the entry stays and backs off, and each retry runs the restore again.
// Once the lookup has the field, a retry restores the activation.
func TestOwnFieldActivationRestoreFailsSync(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.cfg.Doveadm.OwnField = ownField
	w.mu.Lock()
	w.ownField = ownField
	w.mu.Unlock()
	a.start()
	b.start()
	waitLinked(t, a, b)
	w.putScript("b", "u", "x", "keep;", true)
	w.putScript("b", "u", "y", "stop;", false)
	b.sieveEvent("u")
	waitUntil(t, 5*time.Second, "x and y saved on a", func() bool { l, _ := a.r.st.sieve("u"); return l != nil && len(l.Scripts) == 2 })
	idle(t, a, b)
	w.mu.Lock()
	w.noOwnField["a/u"] = true
	w.mu.Unlock()
	w.lose("a", "u")
	a.change(w, "u", "m")
	const restore = "sieve activation restore here: the userdb lookup of u"
	waitUntil(t, 5*time.Second, "two syncs of u failed at the restore, or the entry gone", func() bool {
		return failedSyncs(a, "u", restore) >= 2 || a.logHas("sieve lists still differ after one more sync")
	})
	l, _, _ := a.state()
	_, act := w.scriptNames("a", "u")
	if f := failedSyncs(a, "u", restore); f < 2 || !slices.Contains(l, "u") || act != "" || a.logHas("sieve lists still differ after one more sync") {
		t.Fatalf("%d failed syncs at the restore, queue %v, active %q; want the entry kept and retried, nothing active:\n%s", f, l, act, a.log.String())
	}
	if n, r := a.counter("dovproxy_replicate_sieve_replays_waiting", nil), a.counter("dovproxy_replicate_users_retrying", nil); n != 1 || r != 1 || logCount(a, `msg="sieve replay fails"`) != 1 {
		t.Fatalf("sieve_replays_waiting %v, users_retrying %v, %d log lines; want 1, 1 and 1", n, r, logCount(a, `msg="sieve replay fails"`))
	}
	w.mu.Lock()
	delete(w.noOwnField, "a/u")
	w.mu.Unlock()
	waitUntil(t, 5*time.Second, "x active on a", func() bool { _, act := w.scriptNames("a", "u"); return act == "x" })
	idle(t, a, b)
	if n := a.counter("dovproxy_replicate_sieve_replays_waiting", nil); n != 0 {
		t.Fatalf("sieve_replays_waiting %v after the restore; want 0", n)
	}
}
