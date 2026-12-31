package replicate

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The clear names every mark a plan of the sync used, also
// one that a later mark of the same kind and name replaced on the entry before
// the next plan. Here a's delete of z, M1, makes the entry and so sits in b's
// copy; the user uploads and deletes z again during the sync, M2, and a change
// on b makes the sync plan again with M2. b's copy must lose M1.
func TestClearNamesEveryUsedMark(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "z", "stop;")
	idle(t, a, b)
	held := make(chan struct{})
	var release sync.Once
	defer release.Do(func() { close(held) })
	var m1 atomic.Uint64
	var q0 time.Time
	var lists atomic.Int32
	w.setOnSieve(func(cmd, side, user string, _ map[string]any) {
		if cmd != "sieveList" || side != "b" || user != "u" {
			return
		}
		switch lists.Add(1) {
		case 1:
			// b gets a new script, so b's list after round 0's replay differs and
			// the sync plans again.
			w.mu.Lock()
			w.scripts[key("b", "u")]["q"] = "discard;"
			w.mu.Unlock()
		case 2:
			a.sieveCmd("u", "PUTSCRIPT", "z")
			a.sieveCmd("u", "DELETESCRIPT", "z")
			waitUntil(t, 5*time.Second, "M2 on a's entry", func() bool {
				return slices.ContainsFunc(marksOf(a, "u"), func(m sieveMark) bool {
					return m.Side == "a" && m.Kind == markDelete && m.Name == "z" && m.Seq > m1.Load()
				})
			})
		case 5:
			<-held
		}
	})
	w.mu.Lock()
	delete(w.scripts[key("a", "u")], "z")
	w.mu.Unlock()
	a.sieveCmd("u", "DELETESCRIPT", "z")
	waitUntil(t, 5*time.Second, "M1 in b's copy", func() bool {
		b.r.mu.Lock()
		defer b.r.mu.Unlock()
		if p := b.r.copyOfPeer["u"]; p != nil && len(p.sieveBy) == 1 {
			m1.Store(p.sieveBy[0].Seq)
			q0 = p.queued
			return true
		}
		return false
	})
	copyMarks := func() []sieveMark {
		b.r.mu.Lock()
		defer b.r.mu.Unlock()
		return slices.Clone(peerMarks(b.r.copyOfPeer["u"]))
	}
	waitUntil(t, 10*time.Second, "the first sync's rerun clear in b's copy", func() bool {
		b.r.mu.Lock()
		defer b.r.mu.Unlock()
		p := b.r.copyOfPeer["u"]
		return lists.Load() >= 5 && p != nil && !p.queued.Equal(q0)
	})
	if slices.ContainsFunc(copyMarks(), func(m sieveMark) bool { return m.Seq == m1.Load() }) {
		t.Fatalf("b's copy %+v still holds M1, seq %d", copyMarks(), m1.Load())
	}
}

// parsed is the mark parseEvent gives line, or nil.
func parsed(line string) evLine { return parseEvent([]byte(line), "") }

// A ManageSieve event allows a change only when it names
// one of the four commands with that command's name fields; a SETACTIVE that
// deactivates names no script. A doveadm Sieve command that changes no script
// gives no mark and queues nothing. No mark covers every kind.
func TestSieveEventNames(t *testing.T) {
	ms := func(fields string) string {
		return `{"event":"managesieve_command_finished","fields":{"user":"u"` + fields + `}}`
	}
	for _, c := range []struct {
		name, line string
		kind       string
		missing    []string
	}{
		{"PUTSCRIPT", ms(`,"cmd_name":"PUTSCRIPT","script_name":"x"`), markPut, nil},
		{"PUTSCRIPT without script_name", ms(`,"cmd_name":"PUTSCRIPT"`), markNone, []string{"script_name"}},
		{"DELETESCRIPT without script_name", ms(`,"cmd_name":"DELETESCRIPT"`), markNone, []string{"script_name"}},
		{"RENAMESCRIPT without names", ms(`,"cmd_name":"RENAMESCRIPT"`), markNone, []string{"old_script_name", "new_script_name"}},
		{"RENAMESCRIPT without new_script_name", ms(`,"cmd_name":"RENAMESCRIPT","old_script_name":"x"`), markNone, []string{"new_script_name"}},
		{"GETSCRIPT", ms(`,"cmd_name":"GETSCRIPT","script_name":"x"`), markNone, nil},
		{"SETACTIVE that deactivates", ms(`,"cmd_name":"SETACTIVE"`), markActivate, nil},
		{"no cmd_name", ms(``), markNone, []string{"cmd_name"}},
	} {
		e := parsed(c.line)
		if e.sieve == nil || e.sieve.Kind != c.kind || !slices.Equal(e.missing, c.missing) || e.ignore {
			t.Errorf("%s: %+v missing %v ignore %v, want kind %q missing %v", c.name, e.sieve, e.missing, e.ignore, c.kind, c.missing)
		}
	}
	da := func(codes string) evLine {
		return parsed(`{"event":"mail_user_session_finished","fields":{"user":"u","reason_code":[` + codes + `]}}`)
	}
	for _, sub := range []string{"list", "get", "check"} {
		if e := da(`"doveadm:cmd_sieve_` + sub + `"`); e.sieve != nil || !e.ignore {
			t.Errorf("doveadm sieve %s: mark %+v ignore %v, want no mark and nothing queued", sub, e.sieve, e.ignore)
		}
	}
	if e := da(`"doveadm:cmd_sieve_delete"`); e.sieve == nil || e.sieve.Kind != markDelete || e.ignore {
		t.Errorf("doveadm sieve delete: %+v ignore %v", e.sieve, e.ignore)
	}
	if e := da(`"doveadm:cmd_flags_add"`); e.sieve != nil || e.ignore {
		t.Errorf("doveadm flags add: %+v ignore %v", e.sieve, e.ignore)
	}
	for _, kind := range []string{markPut, markDelete, markRename, markActivate} {
		if (sieveMark{}).covers(kind) {
			t.Errorf("a mark with no kind covers %s", kind)
		}
	}
}

// The replicator's own sieveList and sieveGet calls, which an admin's
// filter of reason_code=doveadm:cmd_sieve_* would pass, queue no sync; a
// DELETESCRIPT that the exporter passes without its script name deletes nothing
// on the other side, and the reader warns once that the field is missing.
func TestSieveEventsWithoutNamesAllowNothing(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, b, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	syncs := len(w.syncsOf(""))
	a.doveadmSieve("u", "list")
	a.doveadmSieve("u", "get")
	time.Sleep(10 * quietFor)
	if n := len(w.syncsOf("")); n != syncs {
		t.Fatalf("%d syncs after the doveadm sieve list and get events", n-syncs)
	}
	if l, p, _ := a.state(); len(l)+len(p) != 0 {
		t.Fatalf("the events queued %v %v", l, p)
	}
	w.lose("a", "u")
	for range 2 {
		line := `{"event":"managesieve_command_finished","fields":{"user":"u","cmd_name":"DELETESCRIPT"}}` + "\n"
		f, err := os.OpenFile(a.cfg.Events.File, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.WriteString(line); err != nil {
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	waitUntil(t, 5*time.Second, "a sync of u", func() bool { return len(w.syncsOf("")) > syncs })
	idle(t, a, b)
	for _, s := range []string{"a", "b"} {
		if n, _ := w.scriptNames(s, "u"); !slices.Equal(n, []string{"x", "y"}) {
			t.Fatalf("%s: %v; the nameless DELETESCRIPT deleted on b", s, n)
		}
	}
	if n := logCount(a, "has no script_name field"); n != 1 {
		t.Fatalf("%d warnings about script_name, want 1", n)
	}
}

// A ManageSieve SETACTIVE that deactivates comes
// with no script_name, since Pigeonhole adds the field only when it activates,
// and the deactivation still replays.
func TestManageSieveDeactivationReplays(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "x", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	w.mu.Lock()
	delete(w.active, key("b", "u"))
	w.mu.Unlock()
	b.sieveCmd("u", "SETACTIVE")
	waitUntil(t, 5*time.Second, "the deactivation on a", func() bool { _, act := w.scriptNames("a", "u"); return act == "" })
	idle(t, a, b)
	for _, s := range []string{"a", "b"} {
		if _, act := w.scriptNames(s, "u"); act != "" {
			t.Fatalf("%s: active %q; the deactivation came back", s, act)
		}
	}
}

// A rename chain may end at a saved name when an earlier
// named rename on that side moved the name away, and the other side replays the
// rename that moved it before the rename onto it.
func TestRenameOntoSavedName(t *testing.T) {
	saved := sl("x", "x", "hx", "y", "hy")
	a := sl("y", "y", "hx", "w", "hy")
	b := sl("x", "x", "hx", "y", "hy")
	marks := []sieveMark{{Side: "a", Kind: markRename, Name: "y", NewName: "w", Seq: 1}, {Side: "a", Kind: markRename, Name: "x", NewName: "y", Seq: 2}}
	opsA, opsB, a2, b2 := planSieve(saved, a, b, marks, nil)
	want := []sieveOp{{Op: "rename", Name: "y", NewName: "w"}, {Op: "rename", Name: "x", NewName: "y"}}
	if len(opsA) != 0 || !slices.Equal(opsB, want) {
		t.Fatalf("ops on a %+v, on b %+v; want %+v on b", opsA, opsB, want)
	}
	if !b2.same(a2) || b2.Active != "y" {
		t.Fatalf("b after the plan %+v, a %+v", *b2, *a2)
	}
	// The rename onto y came first: y was saved and nothing moved it away.
	marks = []sieveMark{{Side: "a", Kind: markRename, Name: "x", NewName: "y", Seq: 1}, {Side: "a", Kind: markRename, Name: "y", NewName: "w", Seq: 2}}
	if _, opsB, _, _ := planSieve(saved, a, b, marks, nil); len(opsB) != 0 {
		t.Fatalf("ops on b %+v with the renames in the other order", opsB)
	}
	// A chain of two steps onto y, with y moved away between them.
	marks = []sieveMark{{Side: "a", Kind: markRename, Name: "x", NewName: "t", Seq: 1}, {Side: "a", Kind: markRename, Name: "y", NewName: "w", Seq: 2},
		{Side: "a", Kind: markRename, Name: "t", NewName: "y", Seq: 3}}
	if _, opsB, _, _ := planSieve(saved, a, b, marks, nil); !slices.Equal(opsB, want) {
		t.Fatalf("ops on b %+v for a chain of two steps onto y, want %+v", opsB, want)
	}
}

// A raced sync with a rerun whose first event came
// more than maxWait before the race still waits the debounce before the rerun.
func TestRacedRerunAfterLongSyncWaits(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	block := make(chan struct{})
	w.mu.Lock()
	w.block["u"] = block
	w.mu.Unlock()
	a.change(w, "u", "m1")
	waitUntil(t, 5*time.Second, "dsync running", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.running["u"] == 1
	})
	a.change(w, "u", "m2")
	time.Sleep(maxWait + 3*quietFor)
	var armed atomic.Bool
	armed.Store(true)
	w.setOnSieve(func(cmd, side, user string, _ map[string]any) {
		if cmd == "sieveList" && side == "b" && user == "u" && armed.CompareAndSwap(true, false) {
			w.mu.Lock()
			w.scripts[key("b", "u")]["y2"] = w.scripts[key("b", "u")]["y"]
			delete(w.scripts[key("b", "u")], "y")
			w.mu.Unlock()
			b.sieveCmd("u", "RENAMESCRIPT", "y", "y2")
		}
	})
	w.mu.Lock()
	delete(w.block, "u")
	w.mu.Unlock()
	close(block)
	waitUntil(t, 10*time.Second, "the raced sync and its rerun", func() bool {
		return len(logTimes(a, `msg="sync done"`, "user=u", "result=changed")) > 0 &&
			len(logTimes(a, `msg="sync start"`, "user=u")) >= 3
	})
	idle(t, a, b)
	done := logTimes(a, `msg="sync done"`, "user=u", "result=changed")[0]
	starts := logTimes(a, `msg="sync start"`, "user=u")
	i := slices.IndexFunc(starts, func(at time.Time) bool { return !at.Before(done) })
	if i < 0 {
		t.Fatal("no rerun after the raced sync")
	}
	if gap := starts[i].Sub(done); gap < quietFor/2 {
		t.Fatalf("the rerun started %s after the raced sync, before the debounce", gap)
	}
	for _, s := range []string{"a", "b"} {
		if n, _ := w.scriptNames(s, "u"); !slices.Equal(n, []string{"x", "y2"}) {
			t.Fatalf("%s: %v", s, n)
		}
	}
}

// A Sieve call that comes while this side's own hello
// is out waits for the hello, and then carries the link it set up.
func TestSieveCallWaitsForOwnHello(t *testing.T) {
	a, _, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	w.putScript("a", "u", "x", "keep;", false)
	r := a.build()
	ch := make(chan struct{})
	r.mu.Lock()
	r.linkUp, r.linkID, r.helloing = true, "P/1", ch
	r.mu.Unlock()
	go func() {
		time.Sleep(200 * time.Millisecond)
		r.mu.Lock()
		r.linkID, r.helloing = "P/2", nil
		r.mu.Unlock()
		close(ch)
	}()
	if c := postJSON(r.handleSieveList, "/v1/sieve/list", sieveReq{Link: "P/2", User: "u"}); c != http.StatusOK {
		t.Fatalf("sieve/list with the link of the hello in progress: HTTP %d", c)
	}
}

// The hello carries the marks the clears in the
// initiator's outbox name, and the receiver drops them before it decides, so the
// entry the decision gives it holds no mark a finished sync used.
func TestHelloCarriesOutboxRemoves(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	ra, rb := a.build(), b.build()
	srv, err := rb.listen(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	ctx := context.Background()
	ra.hello(ctx)
	if !ra.linkUp {
		t.Fatal("no link")
	}
	m := sieveMark{Side: "a", Kind: markDelete, Name: "z", DB: ra.dbID, Seq: 7}
	n := sieveMark{Side: "a", Kind: markDelete, Name: "q", DB: ra.dbID, Seq: 8}
	now := time.Now()
	rb.mu.Lock()
	rb.copyOfPeer["u"] = &peerEntry{queued: now, sieveBy: []sieveMark{m, n}}
	rb.mu.Unlock()
	ra.mu.Lock()
	ra.local["u"] = &entry{user: "u", queued: now, first: now, last: now, acked: true, running: true, sieveBy: []sieveMark{m}}
	ra.finishLocked("u", now, syncResult{kind: resOK, listsAgree: true, used: []sieveMark{m}})
	ra.linkDownLocked("test", errors.New("cut"))
	ra.mu.Unlock()
	ra.hello(ctx)
	if !ra.linkUp {
		t.Fatal("no second hello")
	}
	rb.mu.Lock()
	defer rb.mu.Unlock()
	e := rb.local["u"]
	if e == nil {
		t.Fatal("b did not take u")
	}
	if !marksEqual(e.sieveBy, []sieveMark{n}) {
		t.Fatalf("b's entry %+v; want only the mark no clear names", e.sieveBy)
	}
}

// listenRST accepts connections and resets each one once it read the client's
// first bytes.
func listenRST(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, _ = c.Read(make([]byte, 1))
				_ = c.(*net.TCPConn).SetLinger(0)
				_ = c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

// listenMute accepts connections and never answers.
func listenMute(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	return ln.Addr().String()
}

// A probe that fails the same way with a new local port each time, on a
// listener that never answers the VERSION line, is logged once at warn.
func TestProbeFailureWithNewPortsLoggedOnce(t *testing.T) {
	restoreAfterPair(t, &probeTimeout)
	probeTimeout = 100 * time.Millisecond
	a, _, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.cfg.Peer.Doveadm = listenMute(t)
	a.start()
	const line = `level=WARN msg="probe failed"`
	waitUntil(t, 5*time.Second, "the failed probe logged", func() bool { return logCount(a, line) >= 1 })
	waitUntil(t, 5*time.Second, "five failed probes", func() bool { return logCount(a, `msg="probe failed"`) >= 5 })
	if n := logCount(a, line); n != 1 {
		t.Fatalf("%d warnings for one failure:\n%s", n, a.log.String())
	}
	if !a.logHas("i/o timeout") {
		t.Fatal("the probe did not time out reading")
	}
}

// A hello that fails the same way with a new local port each time is
// logged once at warn.
func TestHelloFailureWithNewPortsLoggedOnce(t *testing.T) {
	a, _, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.cfg.Peer.Address = listenRST(t)
	a.start()
	const line = `level=WARN msg="hello failed; retrying"`
	waitUntil(t, 5*time.Second, "the failed hello logged", func() bool { return logCount(a, line) >= 1 })
	waitUntil(t, 5*time.Second, "five failed hellos", func() bool { return logCount(a, `msg="hello failed`) >= 5 })
	if n := logCount(a, line); n != 1 {
		t.Fatalf("%d warnings for one failure:\n%s", n, a.log.String())
	}
	if !a.logHas("127.0.0.1:") || !a.logHas("->") {
		t.Fatal("the hello's error names no addresses")
	}
}

// Without an OpenSSL client linked in, the probe of a tcps: listener
// fails, whatever the certificate.
func TestProbeNeedsTLSClient(t *testing.T) {
	defer func(f func(ListenerTLS) (TLSClient, error)) { VerifyListenerCert = f }(VerifyListenerCert)
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	good := tlsListener(t, b.cfg.TLS.CertFile, b.cfg.TLS.KeyFile)
	if err := probeDoveadm(context.Background(), good, probeTLS(t, true, b.cfg.TLS.CAFile, "")); err != nil {
		t.Fatalf("with the client: %v", err)
	}
	VerifyListenerCert = nil
	for _, verify := range []bool{true, false} {
		if err := probeDoveadm(context.Background(), good, probeTLS(t, verify, b.cfg.TLS.CAFile, "")); err == nil {
			t.Fatalf("verify %v: the probe passed with no TLS client", verify)
		}
	}
}

// tlsListener is a Go TLS doveadm listener with the key pair and the changes conf
// makes to its config, which answers the VERSION line; it returns its tcps:
// destination.
func tlsListener(t *testing.T, crt, key string, conf ...func(*tls.Config)) string {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	c := &tls.Config{Certificates: []tls.Certificate{cert}}
	for _, f := range conf {
		f(c)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := bufio.NewReader(c).ReadString('\n'); err == nil {
					_, _ = io.WriteString(c, "VERSION\tdoveadm-client\t1\t4\n")
				}
			}()
		}
	}()
	return "tcps:" + ln.Addr().String()
}

// releaseHeld writes the doveadm events the fake held back for s to its event
// file.
func releaseHeld(t *testing.T, s *side, w *world) {
	t.Helper()
	w.mu.Lock()
	lines := w.heldLines[s.name]
	delete(w.heldLines, s.name)
	w.mu.Unlock()
	if len(lines) == 0 {
		t.Fatal("no held event")
	}
	f, err := os.OpenFile(s.cfg.Events.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		if _, err = f.WriteString(l + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}

func expectedCount(s *side) int {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	return len(s.r.expected)
}

// replayDeleteOnB has a's sync of u replay a delete of x on b, and waits for the
// sync to end.
func replayDeleteOnB(t *testing.T, a, b *side, w *world) {
	t.Helper()
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	w.mu.Lock()
	delete(w.scripts[key("a", "u")], "x")
	w.mu.Unlock()
	a.sieveCmd("u", "DELETESCRIPT", "x")
	waitUntil(t, 5*time.Second, "x gone on b", func() bool { n, _ := w.scriptNames("b", "u"); return !slices.Contains(n, "x") })
	idle(t, a, b)
}

// The expected event is committed before its command
// runs, so after a crash that sends the reader back before the command's event,
// the event is still taken for this side's own.
func TestExpectedEventSurvivesCrash(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	w.mu.Lock()
	w.sieveEvents = true
	w.mu.Unlock()
	a.start()
	b.start()
	waitLinked(t, a, b)
	replayDeleteOnB(t, a, b, w)
	waitUntil(t, 5*time.Second, "b's own event read and taken", func() bool {
		return b.counter("dovproxy_replicate_events_total", nil) == 1 && expectedCount(b) == 0
	})
	b.crash()
	a.stop()
	b.start()
	waitUntil(t, 5*time.Second, "b's event read again", func() bool { return b.counter("dovproxy_replicate_events_total", nil) == 1 })
	time.Sleep(5 * pollEvery)
	if l, _, _ := b.state(); len(l) != 0 {
		t.Fatalf("b's own replay event read again after the crash queued %v with marks %+v", l, marksOf(b, "u"))
	}
}

// An event that Dovecot writes after the replicator
// stopped is taken for its own when it starts again.
func TestExpectedEventAfterStop(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	w.mu.Lock()
	w.sieveEvents, w.holdEvents = true, true
	w.mu.Unlock()
	a.start()
	b.start()
	waitLinked(t, a, b)
	replayDeleteOnB(t, a, b, w)
	b.stop()
	releaseHeld(t, b, w)
	syncs := len(w.syncsOf(""))
	b.start()
	waitLinked(t, a, b)
	waitUntil(t, 5*time.Second, "b's event read", func() bool { return b.counter("dovproxy_replicate_events_total", nil) == 1 })
	time.Sleep(10 * quietFor)
	if n := len(w.syncsOf("")); n != syncs {
		t.Fatalf("%d more syncs; b's own event, read after its restart, queued u", n-syncs)
	}
}

// The event matches by its own start_time, so one
// read long after its command returned is still taken.
func TestExpectedEventReadLateTaken(t *testing.T) {
	restoreAfterPair(t, &callTimeout)
	callTimeout = 300 * time.Millisecond
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	w.mu.Lock()
	w.sieveEvents, w.holdEvents = true, true
	w.mu.Unlock()
	a.start()
	b.start()
	waitLinked(t, a, b)
	replayDeleteOnB(t, a, b, w)
	time.Sleep(3 * callTimeout)
	syncs := len(w.syncsOf(""))
	releaseHeld(t, b, w)
	waitUntil(t, 5*time.Second, "b's event read", func() bool { return b.counter("dovproxy_replicate_events_total", nil) == 1 })
	time.Sleep(10 * quietFor)
	if n := len(w.syncsOf("")); n != syncs || expectedCount(b) != 0 {
		t.Fatalf("%d more syncs, %d expected events left; b's own event read late counted", n-syncs, expectedCount(b))
	}
}

// A doveadm Sieve event without start_time matches nothing, and the
// reader warns once.
func TestDoveadmEventWithoutTimeMatchesNothing(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	w.mu.Lock()
	w.sieveEvents, w.noEventTime = true, true
	w.mu.Unlock()
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	block := make(chan struct{})
	defer close(block)
	w.mu.Lock()
	w.block["u"] = block
	delete(w.scripts[key("a", "u")], "x")
	w.mu.Unlock()
	a.sieveCmd("u", "DELETESCRIPT", "x")
	waitUntil(t, 5*time.Second, "b's doveadm delete mark", func() bool {
		return hasMark(marksOf(a, "u"), "b", markDelete, "") || hasMark(marksOf(b, "u"), "b", markDelete, "")
	})
	if n := logCount(b, "has no start_time"); n != 1 {
		t.Fatalf("%d warnings about start_time, want 1", n)
	}
}

// An event that started after an expected event's window
// leaves the expected event, so its own event read after that is still taken.
func TestExpectedEventSurvivesLaterEvent(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	w.mu.Lock()
	w.sieveEvents, w.holdEvents = true, true
	w.mu.Unlock()
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	w.mu.Lock()
	delete(w.scripts[key("a", "u")], "x")
	w.mu.Unlock()
	a.sieveCmd("u", "DELETESCRIPT", "x")
	waitUntil(t, 5*time.Second, "the replay on b done", func() bool {
		n, _ := w.scriptNames("b", "u")
		return !slices.Contains(n, "x") && expectedCount(b) == 1
	})
	idle(t, a, b)
	time.Sleep(2*expectMargin + 100*time.Millisecond)
	b.doveadmSieve("v", "put")
	waitUntil(t, 5*time.Second, "the later event read", func() bool { return b.counter("dovproxy_replicate_events_total", nil) == 1 })
	idle(t, a, b)
	if expectedCount(b) != 1 {
		t.Fatalf("%d expected events after a later event, want 1", expectedCount(b))
	}
	syncs := len(w.syncsOf(""))
	releaseHeld(t, b, w)
	waitUntil(t, 5*time.Second, "b's own event taken", func() bool { return expectedCount(b) == 0 })
	time.Sleep(10 * quietFor)
	idle(t, a, b)
	if n := len(w.syncsOf("")) - syncs; n != 0 || hasMark(marksOf(a, "u"), "b", markDelete, "") || hasMark(marksOf(b, "u"), "b", markDelete, "") {
		t.Fatalf("%d more syncs, marks a %+v b %+v; b's own event counted as a change", n, marksOf(a, "u"), marksOf(b, "u"))
	}
}

// Each commit prunes the expected events whose window ended
// more than an hour before the newest start_time the reader read, and none
// before the reader read an event.
func TestOldExpectedEventsPruned(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	now := time.Now()
	old := &expectation{User: "u", Kind: markDelete, Start: now.Add(-3 * time.Hour), End: now.Add(-2 * time.Hour)}
	recent := &expectation{User: "u", Kind: markDelete, Start: now.Add(-30 * time.Minute), End: now.Add(-29 * time.Minute)}
	if err := r.st.commit(&batch{expect: map[string]*expectation{"old": old, "recent": recent}}); err != nil {
		t.Fatal(err)
	}
	commit := func() map[string]expectation {
		t.Helper()
		r.mu.Lock()
		r.dSweep = true
		ok := r.commitLocked("test")
		r.mu.Unlock()
		if !ok {
			t.Fatal("commit failed")
		}
		l, err := r.st.load()
		if err != nil {
			t.Fatal(err)
		}
		return l.expect
	}
	r.mu.Lock()
	r.expected["old"], r.expected["recent"] = old, recent
	r.mu.Unlock()
	if l := commit(); len(l) != 2 {
		t.Fatalf("with no event read, on disk %+v", l)
	}
	r.mu.Lock()
	r.lastEvent = now
	r.mu.Unlock()
	if l := commit(); len(l) != 1 || l["recent"].User == "" || r.expected["old"] != nil {
		t.Fatalf("after an event of now: on disk %+v, in memory %+v", l, r.expected)
	}
}

// The event of the replicator's own command, once
// taken, queues nothing, so a replay costs no extra sync.
func TestOwnSieveEventQueuesNothing(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	w.mu.Lock()
	w.sieveEvents = true
	w.mu.Unlock()
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	syncs := len(w.syncsOf(""))
	w.mu.Lock()
	delete(w.scripts[key("a", "u")], "x")
	w.mu.Unlock()
	a.sieveCmd("u", "DELETESCRIPT", "x")
	waitUntil(t, 5*time.Second, "x gone on b", func() bool { n, _ := w.scriptNames("b", "u"); return !slices.Contains(n, "x") })
	idle(t, a, b)
	time.Sleep(10 * quietFor)
	idle(t, a, b)
	if n := len(w.syncsOf("")) - syncs; n != 1 {
		t.Fatalf("%d syncs for one replay, want 1", n)
	}
}

// A command that Dovecot never ran, refused with
// HTTP 401 or with no connection, leaves no expected event; one that timed out
// or failed with an exit code keeps it, its window ending when the call returned.
func TestExpectedEventOfCommandNeverRun(t *testing.T) {
	restoreAfterPair(t, &callTimeout)
	_, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	w.putScript("b", "u", "x", "keep;", false)
	r := b.build()
	ctx := context.Background()
	del := []sieveOp{{Op: "delete", Name: "x"}}
	w.mu.Lock()
	w.cmdStatus["sieveDelete"] = http.StatusUnauthorized
	w.mu.Unlock()
	if err := r.applySieve(ctx, "u", del); err == nil || len(r.expected) != 0 {
		t.Fatalf("HTTP 401: %v, %d expected events", err, len(r.expected))
	}
	w.mu.Lock()
	delete(w.cmdStatus, "sieveDelete")
	w.mu.Unlock()
	url := r.dv.URL
	r.dv.URL = "http://" + freePort(t) + "/doveadm/v1"
	if err := r.applySieve(ctx, "u", del); err == nil || len(r.expected) != 0 {
		t.Fatalf("no connection: %v, %d expected events", err, len(r.expected))
	}
	r.dv.URL = url
	callTimeout = 200 * time.Millisecond
	w.mu.Lock()
	w.cmdHang["sieveDelete"] = true
	w.mu.Unlock()
	before := time.Now()
	err := r.applySieve(ctx, "u", del)
	after := time.Now()
	if err == nil || len(r.expected) != 1 {
		t.Fatalf("timeout: %v, %d expected events", err, len(r.expected))
	}
	for _, x := range r.expected {
		if x.End.Before(before.Add(expectOpen)) || x.End.After(after.Add(expectOpen)) {
			t.Fatalf("the window after a timeout ends at %s, not an hour after the call started, between %s and %s", x.End, before, after)
		}
	}
	w.mu.Lock()
	delete(w.cmdHang, "sieveDelete")
	w.mu.Unlock()
	callTimeout = 30 * time.Second
	var sg *scriptGoneError
	before = time.Now()
	err = r.applySieve(ctx, "u", []sieveOp{{Op: "delete", Name: "nosuch"}})
	after = time.Now()
	if !errors.As(err, &sg) || len(r.expected) != 2 {
		t.Fatalf("exit 68: %v, %d expected events, want 2", err, len(r.expected))
	}
	for _, x := range r.expected {
		if x.Start.After(before.Add(-expectMargin)) && x.End.After(after.Add(expectMargin)) {
			t.Fatalf("the window of the call that returned at once ends at %s, after %s", x.End, after.Add(expectMargin))
		}
	}
}

// Db_gen goes up by one with every commit, the
// open, the batch and the Sieve lists alike, and is stored.
func TestDBGenCountsCommits(t *testing.T) {
	dir := t.TempDir()
	s, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := s.gen.Load()
	if g != 1 {
		t.Fatalf("db_gen %d after the first open", g)
	}
	if err = s.commit(&batch{markSeq: 5}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.putSieve(map[string]*SieveList{"u": {Gen: 1}}, false); err != nil {
		t.Fatal(err)
	}
	if s.gen.Load() != g+2 {
		t.Fatalf("db_gen %d after two commits, want %d", s.gen.Load(), g+2)
	}
	mustCloseStore(t, s)
	if s, err = openStore(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	if s.gen.Load() != g+3 {
		t.Fatalf("db_gen %d after the reopen, want %d", s.gen.Load(), g+3)
	}
}

// The hello answer and every batch carry the sender's db_gen, and
// each side keeps the highest it saw from each of the other side's databases.
func TestDBGenTravels(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 50 * time.Millisecond})
	a.start()
	b.start()
	waitLinked(t, a, b)
	gen := func(s *side, db string) uint64 {
		s.r.mu.Lock()
		defer s.r.mu.Unlock()
		return s.r.peerGens[db].Gen
	}
	if g := gen(a, b.r.dbID); g == 0 || g > b.r.st.gen.Load() {
		t.Fatalf("a's record of b's db_gen after the hello answer: %d, b is at %d", g, b.r.st.gen.Load())
	}
	atHello := gen(b, a.r.dbID)
	for i := range 3 {
		a.change(w, fmt.Sprintf("g%d", i), "m")
		time.Sleep(3 * 50 * time.Millisecond)
	}
	idle(t, a, b)
	waitUntil(t, 5*time.Second, "b's record of a's db_gen up from batches", func() bool { return gen(b, a.r.dbID) > atHello })
}

// A database put back in place, which keeps its inode, birth time
// and ID, says hello with a lower db_gen than the other side saw; the other side
// refuses the hello, and the side takes a new ID, dropping its marks.
func TestRolledBackDatabaseTakesNewID(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 50 * time.Millisecond})
	a.start()
	b.start()
	waitLinked(t, a, b)
	a.stop()
	sa, err := openStore(a.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	oldID := sa.id
	err = sa.commit(&batch{local: map[string]*storedEntry{"v": {Queued: time.Now(), SieveBy: []sieveMark{{Side: "a", Kind: markDelete, Name: "z", DB: oldID, Seq: 3}}}}})
	backupGen := sa.gen.Load()
	mustCloseStore(t, sa)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(a.cfg.StateDir, "state.db")
	backup := filepath.Join(t.TempDir(), "state.db")
	copyFile(t, path, backup)
	a.start()
	waitLinked(t, a, b)
	for i := range 4 {
		a.change(w, fmt.Sprintf("g%d", i), "m")
		time.Sleep(3 * 50 * time.Millisecond)
	}
	idle(t, a, b)
	waitUntil(t, 5*time.Second, "b saw a's later commits", func() bool {
		b.r.mu.Lock()
		defer b.r.mu.Unlock()
		return b.r.peerGens[oldID].Gen > backupGen+3
	})
	a.stop()
	copyFile(t, backup, path)
	a.start()
	waitUntil(t, 10*time.Second, "a linked again with a new ID", func() bool {
		a.r.mu.Lock()
		id := a.r.dbID
		a.r.mu.Unlock()
		return a.linked() && id != oldID
	})
	if !b.logHas("was rolled back") || !a.logHas("takes a new ID") || !a.logHas("dropped=1") {
		t.Fatalf("logs:\n%s\n%s", a.log.String(), b.log.String())
	}
}

// A refusal after a crash that lost a commit
// the other side saw costs little: the marks this process recorded take the new
// ID and keep their numbers. Here b saw a db_gen from a that a's database lacks,
// and a read a Sieve event before its hello.
func TestRollbackFalsePositiveKeepsMarks(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Hour, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	a.stop()
	b.stop()
	sa, err := openStore(a.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	oldID := sa.id
	mustCloseStore(t, sa)
	sb, err := openStore(b.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	err = sb.commit(&batch{peerGens: map[string]peerGen{oldID: {Gen: 1 << 40}}})
	mustCloseStore(t, sb)
	if err != nil {
		t.Fatal(err)
	}
	block := make(chan struct{})
	defer close(block)
	w.mu.Lock()
	w.block["u"] = block
	w.mu.Unlock()
	a.sieveCmd("u", "DELETESCRIPT", "z")
	a.start()
	var seq uint64
	waitUntil(t, 5*time.Second, "the mark under the old ID", func() bool {
		i := slices.IndexFunc(marksOf(a, "u"), func(m sieveMark) bool { return m.DB == oldID })
		if i >= 0 {
			seq = marksOf(a, "u")[i].Seq
		}
		return i >= 0
	})
	b.start()
	waitLinked(t, a, b)
	a.r.mu.Lock()
	newID := a.r.dbID
	a.r.mu.Unlock()
	if newID == oldID {
		t.Fatal("a kept its ID")
	}
	waitUntil(t, 5*time.Second, "the mark under the new ID", func() bool {
		return slices.ContainsFunc(marksOf(a, "u"), func(m sieveMark) bool {
			return m.DB == newID && m.Seq == seq && m.Kind == markDelete && m.Name == "z"
		})
	})
	if n := b.counter("dovproxy_replicate_events_total", nil) + a.counter("dovproxy_replicate_events_total", nil); n != 1 {
		t.Fatalf("%v events read, want 1: nothing is read twice", n)
	}
}

// Mark_seq jumps by 2^32 at each start, and the new
// value is on disk before the reader runs.
func TestMarkSeqJumpsAtStart(t *testing.T) {
	a, _, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	s, err := openStore(a.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.commit(&batch{markSeq: 7}); err != nil {
		t.Fatal(err)
	}
	mustCloseStore(t, s)
	r := a.build()
	l, err := r.st.load()
	if err != nil {
		t.Fatal(err)
	}
	if r.markSeq != 7+1<<32 || l.markSeq != r.markSeq {
		t.Fatalf("mark_seq %d in memory, %d on disk, want %d", r.markSeq, l.markSeq, uint64(7+1<<32))
	}
}

// doveconfDefaults is what Dovecot 2.4.5's doveconf -d -P -f protocol=doveadm
// prints for ssl_client/ and dsyncKeys.
const doveconfDefaults = `ssl_client {
  ssl_cipher_list = 
}
ssl_client_require_valid_cert = yes
ssl_client_ca_file = 
ssl_client_ca_dir = 
ssl_client_cert_file = 
ssl_client_key_file = 
ssl_client_key_password = 
ssl_cipher_list = ALL:!kRSA:!SRP:!kDHd:!DSS:!aNULL:!eNULL:!EXPORT:!DES:!3DES:!MD5:!PSK:!RC4:!ADH:!LOW@STRENGTH
ssl_min_protocol = TLSv1.2
ssl_cipher_suites = 
ssl_curve_list = 
ssl_options = 
ssl_peer_certificate_fingerprint_hash = 
ssl_crypto_device = 
`

// fakeDoveconf writes a doveconf that answers -N -P -f protocol=doveadm with
// vals as Dovecot 2.4.5 prints them, and -d with doveconfDefaults, and makes r
// use it. A key "ssl_client/k" sets k in an ssl_client { } block, and an
// ssl_client_ key goes into the block without its prefix, as doveconf prints it.
func fakeDoveconf(t *testing.T, r *Replicator, vals map[string]string) {
	t.Helper()
	dir := t.TempDir()
	var top, block strings.Builder
	top.WriteString("# 2.4.5 (fake): /dev/null\ndovecot_config_version = 2.4.5\nssl = required\n")
	for _, k := range slices.Sorted(maps.Keys(vals)) {
		switch v := vals[k]; {
		case strings.HasPrefix(k, "ssl_client/"):
			fmt.Fprintf(&block, "  %s = %s\n", strings.TrimPrefix(k, "ssl_client/"), v)
		case strings.HasPrefix(k, "ssl_client_"):
			fmt.Fprintf(&block, "  %s = %s\n", strings.TrimPrefix(k, "ssl_client_"), v)
		default:
			fmt.Fprintf(&top, "%s = %s\n", k, v)
		}
	}
	if block.Len() > 0 {
		fmt.Fprintf(&top, "ssl_client {\n%s}\n", block.String())
	}
	mustWriteFile(t, filepath.Join(dir, "set"), []byte(top.String()))
	mustWriteFile(t, filepath.Join(dir, "defaults"), []byte(doveconfDefaults))
	script := filepath.Join(dir, "doveconf")
	// #nosec G306 -- the code under test runs this script
	if err := os.WriteFile(script, fmt.Appendf(nil, `#!/bin/sh
case " $* " in
*" -f protocol=doveadm "*) ;;
*) exit 1 ;;
esac
case " $* " in
*" -N -P "*) exec cat %s/set ;;
*" -d -P "*) exec cat %s/defaults ;;
esac
exit 1
`, dir, dir), 0o700); err != nil {
		t.Fatal(err)
	}
	r.cfg.Dovecot.Doveconf, r.cfg.Dovecot.Config = script, "/dev/null"
	r.probeMu.Lock()
	r.dsyncConf = nil
	r.probeMu.Unlock()
}

// The probe's client
// applies every ssl_client setting Dovecot's client context applies, read from
// doveconf -N -f protocol=doveadm: a value in an ssl_client { } block first, an
// empty one included, else the one outside it, else the defaults doveconf -d
// prints, where ssl_cipher_list's ssl_client default is "".
func TestProbeAppliesClientSettings(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	dir := t.TempDir()
	listenerCA(t, dir, "listener")
	caFile, crt, key := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "listener.crt"), filepath.Join(dir, "listener.key")
	tls12 := tlsListener(t, crt, key, func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS12
		c.MaxVersion = tls.VersionTLS12 // #nosec G402 -- the test needs a TLS 1.2 peer
	})
	x25519 := tlsListener(t, crt, key, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} })
	pool := poolOf(t, caFile)
	clientCert := tlsListener(t, crt, key, func(c *tls.Config) { c.ClientAuth, c.ClientCAs = tls.RequireAndVerifyClientCert, pool })
	link := tlsListener(t, b.cfg.TLS.CertFile, b.cfg.TLS.KeyFile)
	other := t.TempDir()
	testCA(t, other, "rogue")
	rogue := tlsListener(t, filepath.Join(other, "rogue.crt"), filepath.Join(other, "rogue.key"))
	r := b.build()
	base := map[string]string{"ssl_client_ca_file": caFile}
	with := func(kv ...string) map[string]string {
		m := maps.Clone(base)
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for _, c := range []struct {
		name string
		vals map[string]string
		dest string
		want string
	}{
		{"no settings", base, tls12, ""},
		{"an ML-DSA-87 certificate", with("ssl_client_ca_file", b.cfg.TLS.CAFile), link, ""},
		{"a certificate from another CA, verified by default", base, rogue, "Received invalid SSL certificate"},
		{"ssl_client_require_valid_cert = no", with("ssl_client_require_valid_cert", "no"), rogue, ""},
		{"ssl_client { ssl_min_protocol }", with("ssl_client/ssl_min_protocol", "TLSv1.3"), tls12, "SSL_connect() failed"},
		{"ssl_min_protocol outside ssl_client { }", with("ssl_min_protocol", "TLSv1.3"), tls12, "SSL_connect() failed"},
		{"an unknown ssl_min_protocol", with("ssl_min_protocol", "TLSv9"), tls12, "Can't set minimum protocol to 'TLSv9' (ssl_min_protocol setting): Unknown value"},
		{"ssl_client { ssl_cipher_list } with a security level", with("ssl_client/ssl_cipher_list", "DEFAULT:@SECLEVEL=5"), tls12, "SSL"},
		{"ssl_cipher_list set outside ssl_client { }", with("ssl_cipher_list", "DEFAULT:@SECLEVEL=5"), tls12, "SSL"},
		{"an empty ssl_cipher_list in ssl_client { } over one outside", with("ssl_cipher_list", "DEFAULT:@SECLEVEL=5", "ssl_client/ssl_cipher_list", ""), tls12, ""},
		{"ssl_client { ssl_curve_list }", with("ssl_client/ssl_curve_list", "X448"), x25519, "SSL_connect() failed"},
		{"ssl_curve_list with X25519", with("ssl_curve_list", "X25519"), x25519, ""},
		{"an unknown ssl_cipher_suites", with("ssl_client/ssl_cipher_suites", "NOPE"), tls12, "Can't set ciphersuites to 'NOPE' (ssl_cipher_suites setting)"},
		{"an unknown hash", with("ssl_peer_certificate_fingerprint_hash", "nosuchhash"), tls12, "Unsupported hash algorithm 'nosuchhash' (ssl_peer_certificate_fingerprint_hash setting)"},
		{"no client certificate", base, clientCert, "SSL_read() failed"},
		{"a client certificate", with("ssl_client_cert_file", crt, "ssl_client_key_file", key), clientCert, ""},
		{"a client certificate file with no certificate", with("ssl_client_cert_file", filepath.Join(dir, "ca.key")), tls12, "Can't load SSL certificate (ssl_client_cert_file setting)"},
		{"an unknown ssl_crypto_device", with("ssl_crypto_device", "nosuchprovider"), tls12, "Unknown ssl_crypto_device: nosuchprovider"},
		{"ssl_crypto_device = default", with("ssl_crypto_device", "default"), tls12, ""},
	} {
		fakeDoveconf(t, r, c.vals)
		r.dest = c.dest
		err := r.probeListener(context.Background())
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
	fakeDoveconf(t, r, with("ssl_client/ssl_options", "compression no_ticket"))
	if conf, err := r.dsyncSettings(context.Background()); err != nil || !conf.set.Compression || conf.set.Tickets {
		t.Errorf("ssl_options compression no_ticket: %+v %v", conf, err)
	}
	fakeDoveconf(t, r, with("ssl_options", "no_ticket"))
	if conf, err := r.dsyncSettings(context.Background()); err != nil || conf.set.Compression || conf.set.Tickets {
		t.Errorf("ssl_options no_ticket outside ssl_client { }: %+v %v", conf, err)
	}
	dovecotList := "ALL:!kRSA:!SRP:!kDHd:!DSS:!aNULL:!eNULL:!EXPORT:!DES:!3DES:!MD5:!PSK:!RC4:!ADH:!LOW@STRENGTH"
	fakeDoveconf(t, r, with("ssl_cipher_list", dovecotList))
	if conf, err := r.dsyncSettings(context.Background()); err != nil || conf.set.CipherList != dovecotList {
		t.Errorf("Dovecot's own cipher list set outside ssl_client { }: %+v %v", conf, err)
	}
	fakeDoveconf(t, r, base)
	if conf, err := r.dsyncSettings(context.Background()); err != nil || conf.set.CipherList != "" || conf.set.MinProtocol != "TLSv1.2" || !conf.set.Verify {
		t.Errorf("the defaults: %+v %v", conf, err)
	}
}
