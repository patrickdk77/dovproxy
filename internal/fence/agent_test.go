package fence

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"dovproxy/internal/cluster"
	"dovproxy/internal/config"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

type fakeRPC struct {
	mu      sync.Mutex
	fail    bool
	expired bool
	commit  uint64
	ttl     time.Duration
	reports []cluster.AgentReport
	sent    []time.Time
	watch   chan cluster.WatchResponse
	asked   []uint64
	waits   []time.Duration
}

func (f *fakeRPC) Renew(_ context.Context, rep func() cluster.AgentReport) (uint64, time.Duration, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, rep())
	f.sent = append(f.sent, time.Now())
	if f.fail {
		return 0, 0, false, errors.New("no leader")
	}
	expired := f.expired
	f.expired = false
	return f.commit, f.ttl, expired, nil
}

func (f *fakeRPC) setExpired() {
	f.mu.Lock()
	f.expired = true
	f.mu.Unlock()
}

func (f *fakeRPC) Watch(ctx context.Context, req cluster.WatchRequest) (cluster.WatchResponse, error) {
	f.mu.Lock()
	f.asked = append(f.asked, req.Index)
	if dl, ok := ctx.Deadline(); ok {
		f.waits = append(f.waits, time.Until(dl))
	}
	f.mu.Unlock()
	select {
	case r := <-f.watch:
		return r, nil
	case <-ctx.Done():
		return cluster.WatchResponse{}, ctx.Err()
	}
}

func (f *fakeRPC) setFail(v bool) {
	f.mu.Lock()
	f.fail = v
	f.mu.Unlock()
}

func (f *fakeRPC) lastReport() cluster.AgentReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reports) == 0 {
		return cluster.AgentReport{}
	}
	return f.reports[len(f.reports)-1]
}

type fakeDovecot struct {
	mu      sync.Mutex
	procs   [][]Process
	calls   int
	err     error
	errs    bool
	block   chan struct{}
	kicks   []string
	kickDL  time.Time
	procDL  time.Time
	anvil   int
	anvilOK bool
}

func (f *fakeDovecot) KickAll(ctx context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kicks = append(f.kicks, "*")
	f.kickDL, _ = ctx.Deadline()
	return 1, nil
}

func (f *fakeDovecot) Processes(ctx context.Context) ([]Process, error) {
	f.mu.Lock()
	block := f.block
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.procDL, _ = ctx.Deadline()
	if f.err != nil {
		err := f.err
		if !f.errs {
			f.err = nil
		}
		return nil, err
	}
	f.calls++
	if len(f.procs) == 0 {
		return nil, nil
	}
	p := f.procs[0]
	f.procs = f.procs[1:]
	return p, nil
}

func (f *fakeDovecot) AnvilPID(context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.anvilOK {
		return 0, errors.New("doveadm down")
	}
	return f.anvil, nil
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type env struct {
	a      *Agent
	rpc    *fakeRPC
	dc     *fakeDovecot
	log    *syncBuf
	killed []int
	kmu    sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

func newEnv(t *testing.T, ttl time.Duration) *env {
	t.Helper()
	e := &env{rpc: &fakeRPC{commit: 5, watch: make(chan cluster.WatchResponse, 4)}, dc: &fakeDovecot{}, log: &syncBuf{}}
	fc := config.Fence{ID: "b1", Listen: "127.0.0.1:0", Metrics: config.FenceMetrics{Listen: "127.0.0.1:0"},
		Storage: config.FenceStorage{Path: t.TempDir(), Interval: 50 * time.Millisecond, Timeout: 200 * time.Millisecond}}
	e.a = New(Options{Fence: fc, TTL: ttl, RPC: e.rpc, Dovecot: e.dc, Log: slog.New(slog.NewTextHandler(e.log, nil)),
		kill: func(pid int) error {
			e.kmu.Lock()
			e.killed = append(e.killed, pid)
			e.kmu.Unlock()
			return nil
		}})
	return e
}

func (e *env) run(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel, e.done = cancel, make(chan struct{})
	go func() {
		defer close(e.done)
		if err := e.a.Run(ctx); err != nil {
			t.Error(err)
		}
	}()
	t.Cleanup(func() {
		e.cancel()
		<-e.done
	})
}

func (e *env) kills() []int {
	e.kmu.Lock()
	defer e.kmu.Unlock()
	return slices.Clone(e.killed)
}

func waitFor(t *testing.T, limit time.Duration, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out after %s waiting for %s", limit, what)
}

var copy5 = cluster.WatchResponse{Index: 5, Reset: true, Users: []cluster.AgentUser{
	{User: "alice@example.com", Backend: "b1", Epoch: 3, State: cluster.StateActive},
	{User: "bob@example.com", Backend: "b2", Epoch: 1, State: cluster.StateActive},
	{User: "carol@example.net", Backend: "b1", Epoch: 4, State: cluster.StateMoving},
}}

func (e *env) leased(t *testing.T) {
	t.Helper()
	waitFor(t, 5*time.Second, "a valid lease", func() bool { ok, _, _ := e.a.lease.Valid(time.Now()); return ok && !e.a.lapsed.Load() })
}

func TestCheckAnswersFromTheCopyWithALease(t *testing.T) {
	e := newEnv(t, time.Second)
	if _, ok, why := e.a.Check("alice@example.com"); ok || !strings.Contains(why, "no valid lease") {
		t.Fatalf("a check before any lease: %v %q", ok, why)
	}
	e.rpc.watch <- copy5
	e.run(t)
	e.leased(t)
	for _, tc := range []struct {
		user  string
		epoch uint64
		ok    bool
	}{{"alice@example.com", 3, true}, {"Alice@Example.com", 3, true}, {"bob@example.com", 0, false}, {"carol@example.net", 0, false}, {"dave@example.com", 0, false}} {
		if e2, ok, _ := e.a.Check(tc.user); ok != tc.ok || e2 != tc.epoch {
			t.Errorf("%s: %d %v", tc.user, e2, ok)
		}
	}
	e.rpc.watch <- cluster.WatchResponse{Index: 6, Users: []cluster.AgentUser{{User: "alice@example.com", Backend: "b1", Epoch: 4, State: cluster.StateMoving},
		{User: "bob@example.com", Backend: "b1", Epoch: 2, State: cluster.StateActive}}}
	waitFor(t, 5*time.Second, "the delta", func() bool { _, ok, _ := e.a.Check("bob@example.com"); return ok })
	if _, ok, _ := e.a.Check("alice@example.com"); ok {
		t.Fatal("a user whose move started is still owned")
	}
	if got := testutil.ToFloat64(e.a.m.checks.WithLabelValues("yes")); got < 3 {
		t.Fatalf("yes answers %v", got)
	}
	log := e.log.String()
	for _, want := range []string{`msg="fence grant started" user=alice@example.com backend=b1 epoch=3`,
		`msg="fence grant ended" user=alice@example.com backend=b1 epoch=3`, `why=moved`} {
		if !strings.Contains(log, want) {
			t.Errorf("the grant log has no %q:\n%s", want, log)
		}
	}
	if n := strings.Count(log, `msg="fence grant started" user=alice@example.com`); n != 1 {
		t.Errorf("%d grant starts for alice at one epoch", n)
	}
}

func TestLeaseWaitsForTheCopy(t *testing.T) {
	e := newEnv(t, time.Second)
	e.rpc.commit = 9
	e.rpc.watch <- copy5
	e.run(t)
	time.Sleep(500 * time.Millisecond)
	if ok, _, _ := e.a.lease.Valid(time.Now()); ok {
		t.Fatal("the lease counts though the copy is at 5 and the leader's commit index is 9")
	}
	waitFor(t, 3*time.Second, "the late renewal's reason", func() bool {
		_, _, why := e.a.lease.Valid(time.Now())
		return strings.Contains(why, "the fence agent's copy did not reach the leader's commit index 9")
	})
	e.rpc.watch <- cluster.WatchResponse{Index: 9}
	e.leased(t)
}

func TestSelfFenceOnLapse(t *testing.T) {
	e := newEnv(t, 400*time.Millisecond)
	e.dc.procs = [][]Process{
		{{"alice@example.com", "imap", 102}, {"x@example.com", "lmtp", 1}},
	}
	e.rpc.watch <- copy5
	e.run(t)
	e.leased(t)
	if _, ok, _ := e.a.Check("alice@example.com"); !ok {
		t.Fatal("no yes with a lease")
	}
	e.rpc.setFail(true)
	waitFor(t, 3*time.Second, "the self-fence", func() bool { return testutil.ToFloat64(e.a.m.selfFences) == 1 })
	if _, ok, _ := e.a.Check("alice@example.com"); ok {
		t.Fatal("a yes after the lease lapsed")
	}
	e.dc.mu.Lock()
	kicks := slices.Clone(e.dc.kicks)
	e.dc.mu.Unlock()
	if !slices.Equal(kicks, []string{"*"}) {
		t.Fatalf("kicks %v, want one kick of every user", kicks)
	}
	if k := e.kills(); !slices.Equal(k, []int{102}) {
		t.Fatalf("killed %v, want the one process who still listed, never PID 1", k)
	}
	if !strings.Contains(e.log.String(), `msg="fence grant ended" user=alice@example.com backend=b1 epoch=3`) {
		t.Fatal("the lapse did not end alice's grant")
	}
	time.Sleep(500 * time.Millisecond)
	if got := testutil.ToFloat64(e.a.m.selfFences); got != 1 {
		t.Fatalf("%v self-fences in one lapse", got)
	}
	e.rpc.setFail(false)
	e.leased(t)
	e.rpc.setFail(true)
	waitFor(t, 3*time.Second, "the second lapse's self-fence", func() bool { return testutil.ToFloat64(e.a.m.selfFences) == 2 })
}

func TestSelfFenceRetriesAfterAFailure(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	e.dc.err = errors.New("doveadm timed out")
	e.rpc.fail = true
	e.run(t)
	waitFor(t, 5*time.Second, "a self-fence after the failed one", func() bool { return testutil.ToFloat64(e.a.m.selfFences) == 1 })
	if !strings.Contains(e.log.String(), "self-fence failed") {
		t.Fatal("the failure was not logged")
	}
}

func TestSelfFenceWhenNoLeaseComesAtStart(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	e.rpc.fail = true
	start := time.Now()
	e.run(t)
	waitFor(t, 3*time.Second, "the self-fence", func() bool { return testutil.ToFloat64(e.a.m.selfFences) == 1 })
	if time.Since(start) < 300*time.Millisecond {
		t.Fatal("the self-fence came before one TTL from the start")
	}
}

func TestRenewalsCarryAnvilAndStorage(t *testing.T) {
	e := newEnv(t, 500*time.Millisecond)
	e.dc.anvil, e.dc.anvilOK = 77, true
	e.rpc.watch <- copy5
	e.run(t)
	waitFor(t, 5*time.Second, "a renewal with anvil's PID and a storage state", func() bool {
		r := e.rpc.lastReport()
		return r.ID == "b1" && r.Dovecot == "77" && r.Storage.State == cluster.StorageReportOK
	})
	e.dc.mu.Lock()
	e.dc.anvilOK = false
	e.dc.mu.Unlock()
	waitFor(t, 5*time.Second, "a renewal without anvil's PID", func() bool { return e.rpc.lastReport().Dovecot == "" })
}

func TestRenewalsCarryTheSSLListener(t *testing.T) {
	e := newEnv(t, 500*time.Millisecond)
	e.a.o.Fence.Doveadm.Listener = "tcps:b1.example.net:24245"
	e.rpc.watch <- copy5
	e.run(t)
	waitFor(t, 5*time.Second, "a renewal with the ssl doveadm listener", func() bool {
		r := e.rpc.lastReport()
		return r.ID == "b1" && r.Listener == "tcps:b1.example.net:24245"
	})
}

func TestFenceHandler(t *testing.T) {
	e := newEnv(t, time.Second)
	e.rpc.watch <- copy5
	e.run(t)
	e.leased(t)
	srv := httptest.NewServer(e.a.Handler())
	defer srv.Close()
	for _, tc := range []struct {
		method, body string
		code         int
		reply        string
	}{
		{"POST", "alice@example.com", 200, "3"},
		{"POST", "bob@example.com", 403, "no: not assigned to this backend\n"},
		{"POST", "", 400, "no: bad request\n"},
		{"POST", strings.Repeat("x", 2000), 400, "no: bad request\n"},
		{"GET", "", 405, ""},
	} {
		req, err := http.NewRequestWithContext(t.Context(), tc.method, srv.URL+"/fence", strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != tc.code || (tc.reply != "" && string(b) != tc.reply) {
			t.Errorf("%s %q: %d %q", tc.method, tc.body[:min(len(tc.body), 20)], res.StatusCode, b)
		}
	}
}

func TestStorageCheck(t *testing.T) {
	dir := t.TempDir()
	var results []string
	var mu sync.Mutex
	s := newStorageCheck("b1", dir, 20*time.Millisecond, 100*time.Millisecond, func(r string, _ time.Duration) {
		mu.Lock()
		results = append(results, r)
		mu.Unlock()
	})
	if err := os.MkdirAll(filepath.Join(dir, ".dovproxy-fence"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".dovproxy-fence", "b2"), []byte("b2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var do atomic.Pointer[func(uint64) ([]string, time.Time, error)]
	s.do = func(seq uint64) ([]string, time.Time, error) {
		if f := do.Load(); f != nil {
			return (*f)(seq)
		}
		return s.once(seq)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go s.run(ctx, func(string, ...any) {})
	waitFor(t, 30*time.Second, "an ok check", func() bool { return s.report().State == cluster.StorageReportOK })
	if r := s.report(); !slices.Equal(r.Sees, []string{"b2"}) {
		t.Fatalf("sees %v", r.Sees)
	}
	waitFor(t, 2*time.Second, "the check file", func() bool {
		b, err := os.ReadFile(filepath.Clean(filepath.Join(dir, ".dovproxy-fence", "b1")))
		return err == nil && strings.HasPrefix(string(b), "b1 ")
	})
	block := make(chan struct{})
	var running, peak int
	base := -1
	hang := func(seq uint64) ([]string, time.Time, error) {
		mu.Lock()
		if base < 0 {
			base = len(results)
		}
		running++
		peak = max(peak, running)
		mu.Unlock()
		<-block
		mu.Lock()
		running--
		mu.Unlock()
		return nil, time.Time{}, nil
	}
	do.Store(&hang)
	waitFor(t, 2*time.Second, "a stalled check", func() bool {
		mu.Lock()
		hung := running == 1
		mu.Unlock()
		return hung && s.report().State == cluster.StorageReportStalled
	})
	mu.Lock()
	before := len(results)
	mu.Unlock()
	stalled := s.report()
	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	p := peak
	n := strings.Count(strings.Join(results[base:], ","), "stalled")
	mu.Unlock()
	if p != 1 || n != 1 {
		t.Fatalf("%d checks ran at once and %d stalls counted while one hung, want 1 and 1", p, n)
	}
	if r := s.report(); !r.Since.Equal(stalled.Since) || r.State != cluster.StorageReportStalled {
		t.Fatalf("stalled since moved: %+v then %+v", stalled, r)
	}
	close(block)
	waitFor(t, 2*time.Second, "an ok check after the stall", func() bool { return s.report().State == cluster.StorageReportOK })
	if r := s.report(); r.Since.Before(stalled.Since) {
		t.Fatalf("ok since %v, before the stall began at %v", r.Since, stalled.Since)
	}
	waitFor(t, 2*time.Second, "two results after the stall began", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(results) >= before+2
	})
	mu.Lock()
	if after := results[before:]; len(after) < 2 || after[0] != "stalled" && after[0] != "" || slices.Index(after, "") < 0 || slices.Index(after, "") > 1 {
		mu.Unlock()
		t.Fatalf("results after the stall began %v, want the hung probe to record its time only", after)
	}
	mu.Unlock()
	eio := &os.PathError{Op: "write", Path: "x", Err: syscall.EIO}
	fail := func(uint64) ([]string, time.Time, error) { return nil, time.Time{}, eio }
	do.Store(&fail)
	waitFor(t, 2*time.Second, "a failed check", func() bool { r := s.report(); return r.State == cluster.StorageReportFailed && r.Error == eio.Error() })
}

func TestGrantsEndWhenTheLeaseEnded(t *testing.T) {
	e := newEnv(t, 400*time.Millisecond)
	e.rpc.watch <- copy5
	e.run(t)
	e.leased(t)
	e.a.Check("alice@example.com")
	e.rpc.setFail(true)
	waitFor(t, 3*time.Second, "the lapse", func() bool { return strings.Contains(e.log.String(), "why=\"lease lapsed\"") })
	_, until, _ := e.a.lease.Valid(time.Now())
	if want := "end=" + until.Format(time.RFC3339Nano) + " "; !strings.Contains(e.log.String(), want) {
		t.Fatalf("the grant did not end at the lease's end %s:\n%s", until.Format(time.RFC3339Nano), e.log.String())
	}
}

// An agent that learns of a move only after its lease ran out, as one thawed from a
// freeze does before its monitor sees the lapse, ends the grant at the lease's end.
func TestGrantEndsNoLaterThanTheLease(t *testing.T) {
	e := newEnv(t, 2*time.Second)
	e.a.apply(copy5)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.a.lease.Run(ctx)
	}()
	waitFor(t, 5*time.Second, "a valid lease", func() bool { ok, _, _ := e.a.lease.Valid(time.Now()); return ok })
	cancel()
	<-done
	e.a.lapsed.Store(false)
	if !e.check("alice@example.com") {
		t.Fatalf("no yes with a valid lease:\n%s", e.log.String())
	}
	_, until, _ := e.a.lease.Valid(time.Now())
	time.Sleep(time.Until(until) + 300*time.Millisecond)
	e.a.apply(cluster.WatchResponse{Index: 6, Reset: true, Users: []cluster.AgentUser{{User: "alice@example.com", Backend: "b2", Epoch: 5, State: cluster.StateActive}}})
	want := `msg="fence grant ended" user=alice@example.com backend=b1 epoch=3 `
	if !strings.Contains(e.log.String(), want) || !strings.Contains(e.log.String(), " end="+until.Format(time.RFC3339Nano)+" ") {
		t.Fatalf("the grant did not end at the lease's end %s:\n%s", until.Format(time.RFC3339Nano), e.log.String())
	}
}

func (e *env) check(user string) bool {
	_, ok, _ := e.a.Check(user)
	return ok
}

// After a lapse the agent answers no until one self-fence has succeeded, and keeps
// trying while the lease is valid again.
func TestNoYesUntilASelfFenceSucceeds(t *testing.T) {
	e := newEnv(t, 400*time.Millisecond)
	e.rpc.watch <- copy5
	e.run(t)
	e.leased(t)
	e.dc.mu.Lock()
	e.dc.err, e.dc.errs = errors.New("doveadm timed out"), true
	e.dc.mu.Unlock()
	e.rpc.setFail(true)
	waitFor(t, 3*time.Second, "the failed self-fence", func() bool { return strings.Contains(e.log.String(), "self-fence failed") })
	e.rpc.setFail(false)
	waitFor(t, 3*time.Second, "the lease back", func() bool { ok, _, _ := e.a.lease.Valid(time.Now()); return ok })
	time.Sleep(300 * time.Millisecond)
	if e.check("alice@example.com") {
		t.Fatal("a yes with the lease back before any self-fence succeeded")
	}
	waitFor(t, 5*time.Second, "three failed self-fences", func() bool {
		e.dc.mu.Lock()
		defer e.dc.mu.Unlock()
		return len(e.dc.kicks) >= 3
	})
	if n := strings.Count(e.log.String(), "self-fence failed"); n != 1 {
		t.Fatalf("%d lines for one failure repeated", n)
	}
	e.dc.mu.Lock()
	e.dc.err, e.dc.errs = nil, false
	e.dc.mu.Unlock()
	waitFor(t, 5*time.Second, "a yes after the self-fence succeeded", func() bool { return e.check("alice@example.com") })
	if got := testutil.ToFloat64(e.a.m.selfFences); got != 1 {
		t.Fatalf("self-fences %v", got)
	}
}

// A self-fence that ends after the lease came back and lapsed again does not count for
// the new lapse, which gets its own.
func TestSlowSelfFenceKeepsTheNextLapse(t *testing.T) {
	e := newEnv(t, 400*time.Millisecond)
	block := make(chan struct{})
	e.dc.block = block
	e.rpc.watch <- copy5
	e.run(t)
	e.leased(t)
	e.rpc.setFail(true)
	waitFor(t, 3*time.Second, "the first lapse", func() bool { return strings.Count(e.log.String(), "self-fencing: the lease lapsed") == 1 })
	e.rpc.setFail(false)
	waitFor(t, 3*time.Second, "the lease back", func() bool { ok, _, _ := e.a.lease.Valid(time.Now()); return ok })
	time.Sleep(200 * time.Millisecond)
	e.rpc.setFail(true)
	waitFor(t, 3*time.Second, "the second lapse", func() bool { return strings.Count(e.log.String(), "self-fencing: the lease lapsed") == 2 })
	e.dc.mu.Lock()
	e.dc.block = nil
	e.dc.mu.Unlock()
	close(block)
	waitFor(t, 3*time.Second, "the second lapse's self-fence", func() bool {
		e.dc.mu.Lock()
		defer e.dc.mu.Unlock()
		return e.dc.calls == 2
	})
	waitFor(t, 3*time.Second, "no self-fence pending", func() bool { return e.a.pending.Load() == 0 })
	if got := testutil.ToFloat64(e.a.m.selfFences); got != 1 {
		t.Fatalf("self-fences %v, want the second lapse's only", got)
	}
}

// The process listing and the kills get a deadline of their own after the kick.
func TestSelfFenceListsUnderItsOwnDeadline(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	e.rpc.fail = true
	e.run(t)
	waitFor(t, 3*time.Second, "the self-fence", func() bool { return testutil.ToFloat64(e.a.m.selfFences) == 1 })
	e.dc.mu.Lock()
	defer e.dc.mu.Unlock()
	if !slices.Equal(e.dc.kicks, []string{"*"}) || e.dc.kickDL.IsZero() || !e.dc.procDL.After(e.dc.kickDL) {
		t.Fatalf("kicks %v with deadline %v, listing deadline %v", e.dc.kicks, e.dc.kickDL, e.dc.procDL)
	}
}

// A self-fence whose kill fails for a process that still runs has not succeeded.
func TestSelfFenceFailsWhenAKillFails(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	e.dc.procs = [][]Process{{{"alice@example.com", "imap", 102}}, {{"alice@example.com", "imap", 103}}}
	e.rpc.fail = true
	fails := 1
	e.a.o.kill = func(pid int) error {
		e.kmu.Lock()
		defer e.kmu.Unlock()
		e.killed = append(e.killed, pid)
		if fails > 0 {
			fails--
			return syscall.EPERM
		}
		return nil
	}
	e.run(t)
	waitFor(t, 5*time.Second, "a self-fence that killed everything", func() bool { return testutil.ToFloat64(e.a.m.selfFences) == 1 })
	if k := e.kills(); !slices.Equal(k, []int{102, 103}) {
		t.Fatalf("killed %v, want a second self-fence after the failed kill", k)
	}
}

// The agent's lease runs for the smaller of its TTL and the leader's.
func TestAgentLeaseTakesTheLeadersTTL(t *testing.T) {
	e := newEnv(t, 2*time.Second)
	e.rpc.ttl = 300 * time.Millisecond
	e.rpc.watch <- copy5
	e.run(t)
	e.leased(t)
	_, until, _ := e.a.lease.Valid(time.Now())
	e.rpc.mu.Lock()
	sent := e.rpc.sent[len(e.rpc.sent)-1]
	e.rpc.mu.Unlock()
	if d := until.Sub(sent); d > 400*time.Millisecond {
		t.Fatalf("the lease runs %s past its renewal, with a 300ms leader TTL and a 2s own TTL", d)
	}
}

// A change of the storage state goes to the leader at once, not with the next renewal.
func TestStorageChangeRenewsAtOnce(t *testing.T) {
	e := newEnv(t, 10*time.Second)
	block := make(chan struct{})
	defer close(block)
	var hang atomic.Bool
	real := e.a.store.do
	e.a.store.do = func(seq uint64) ([]string, time.Time, error) {
		if hang.Load() {
			<-block
		}
		return real(seq)
	}
	e.rpc.watch <- copy5
	e.run(t)
	e.leased(t)
	waitFor(t, 3*time.Second, "an ok storage report", func() bool { return e.rpc.lastReport().Storage.State == cluster.StorageReportOK })
	hang.Store(true)
	start := time.Now()
	waitFor(t, 5*time.Second, "a stalled storage report", func() bool { return e.rpc.lastReport().Storage.State == cluster.StorageReportStalled })
	if took := time.Since(start); took > 1500*time.Millisecond {
		t.Fatalf("the stall reached the leader after %s, with renewals every 2s", took)
	}
}

// Shutdown ends every open grant, and a check that passed the lease test while the lease
// lapsed starts no grant.
func TestGrantsEndAtShutdownAndLapse(t *testing.T) {
	e := newEnv(t, 10*time.Second)
	e.rpc.watch <- copy5
	e.run(t)
	e.leased(t)
	e.a.mu.Lock()
	got := make(chan bool)
	go func() { got <- e.check("alice@example.com") }()
	time.Sleep(100 * time.Millisecond)
	e.a.lapsed.Store(true)
	e.a.mu.Unlock()
	if <-got {
		t.Fatal("a check that raced the lapse said yes")
	}
	if strings.Contains(e.log.String(), "fence grant started") {
		t.Fatal("a check that raced the lapse started a grant")
	}
	e.a.lapsed.Store(false)
	if !e.check("alice@example.com") {
		t.Fatal("no yes")
	}
	e.cancel()
	<-e.done
	if !strings.Contains(e.log.String(), `msg="fence grant ended" user=alice@example.com backend=b1 epoch=3`) || !strings.Contains(e.log.String(), `why="agent stopped"`) {
		t.Fatalf("shutdown left alice's grant open:\n%s", e.log.String())
	}
}

// Only an I/O error or a stall fails the storage. A full volume, a quota and other
// errors are logged and counted under their own result and pass.
func TestStorageErrorsThatPass(t *testing.T) {
	for _, tc := range []struct {
		err           error
		state, result string
	}{
		{nil, cluster.StorageReportOK, cluster.StorageReportOK},
		{&os.PathError{Op: "write", Path: "x", Err: syscall.EIO}, cluster.StorageReportFailed, cluster.StorageReportFailed},
		{&os.PathError{Op: "open", Path: "x", Err: syscall.ESTALE}, cluster.StorageReportFailed, cluster.StorageReportFailed},
		{&os.PathError{Op: "write", Path: "x", Err: syscall.ENOSPC}, cluster.StorageReportOK, "no_space"},
		{&os.PathError{Op: "write", Path: "x", Err: syscall.EDQUOT}, cluster.StorageReportOK, "over_quota"},
		{&os.PathError{Op: "open", Path: "x", Err: syscall.EACCES}, cluster.StorageReportOK, "error"},
		{errors.New("x reads back the wrong bytes"), cluster.StorageReportOK, "error"},
	} {
		if s, r := classify(tc.err); s != tc.state || r != tc.result {
			t.Errorf("%v: %s %s, want %s %s", tc.err, s, r, tc.state, tc.result)
		}
	}
	e := newEnv(t, time.Second)
	e.a.store.do = func(uint64) ([]string, time.Time, error) {
		return nil, time.Time{}, &os.PathError{Op: "write", Path: "x", Err: syscall.ENOSPC}
	}
	e.rpc.watch <- copy5
	e.run(t)
	waitFor(t, 3*time.Second, "a no_space check", func() bool { return testutil.ToFloat64(e.a.m.storage.WithLabelValues("no_space")) > 0 })
	if r := e.a.store.report(); r.State != cluster.StorageReportOK || !strings.Contains(r.Error, "no space") {
		t.Fatalf("report %+v on a full volume", r)
	}
	if got := testutil.ToFloat64(e.a.m.storage.WithLabelValues("failed")); got != 0 {
		t.Fatalf("%v failed checks on a full volume", got)
	}
	if !strings.Contains(e.log.String(), "result=no_space") {
		t.Fatal("the full volume was not logged")
	}
}

// A probe that stalls and then finishes counts once, as stalled.
func TestStalledProbeCountsOnce(t *testing.T) {
	m := newMetrics(&Agent{})
	m.storageCheck("stalled", 0)
	m.storageCheck("", 3*time.Second)
	for _, r := range []string{"ok", "failed", "no_space", "over_quota", "error"} {
		if got := testutil.ToFloat64(m.storage.WithLabelValues(r)); got != 0 {
			t.Errorf("%s %v", r, got)
		}
	}
	if got := testutil.ToFloat64(m.storage.WithLabelValues("stalled")); got != 1 {
		t.Fatalf("stalled %v", got)
	}
	if n := testutil.CollectAndCount(m.storageTimes); n != 1 {
		t.Fatalf("%d histograms", n)
	}
	if n := testutil.CollectAndCount(m.storage); n != 6 {
		t.Fatalf("%d storage check series, want the six results", n)
	}
}

// A long poll waits as long as the leader holds it, half the leader's TTL, plus a
// tenth, so a poll to a leader that died ends well before the lease.
func TestWatchWaitsForTheLeadersHold(t *testing.T) {
	e := newEnv(t, 10*time.Second)
	e.rpc.ttl = 2 * time.Second
	e.rpc.watch <- copy5
	e.run(t)
	e.leased(t)
	e.rpc.mu.Lock()
	n0 := len(e.rpc.waits)
	e.rpc.mu.Unlock()
	waitFor(t, 10*time.Second, "a poll after the first renewal", func() bool {
		e.rpc.mu.Lock()
		defer e.rpc.mu.Unlock()
		return len(e.rpc.waits) > n0
	})
	e.rpc.mu.Lock()
	w := e.rpc.waits[len(e.rpc.waits)-1]
	e.rpc.mu.Unlock()
	if w > 1300*time.Millisecond || w < 1000*time.Millisecond {
		t.Fatalf("a poll waits %s with a 2s leader TTL and a 10s own TTL, want 1.2s", w)
	}
}

// An agent whose clock missed the lapse, as one in a VM that stood paused does, still
// holds its lease when the leader's table holds it as expired. The renewal's flag
// makes it self-fence at once: its grants end and every user is kicked. It answers no
// on the old lease, and still no once the flagged renewal counts, until a renewal sent
// after the flag counts. An agent that holds no lease yet ignores the flag.
func TestSelfFenceWhenTheLeaderSawTheLeaseExpire(t *testing.T) {
	e := newEnv(t, 5*time.Second)
	e.rpc.setExpired()
	e.rpc.watch <- copy5
	e.run(t)
	e.leased(t)
	if !e.check("alice@example.com") {
		t.Fatal("no yes with a lease")
	}
	if got := testutil.ToFloat64(e.a.m.selfFences); got != 0 || strings.Contains(e.log.String(), "self-fencing") {
		t.Fatalf("an agent that held no lease self-fenced on the flag: %v self-fences\n%s", got, e.log.String())
	}
	e.rpc.mu.Lock()
	e.rpc.commit, e.rpc.expired = 6, true
	flagged := len(e.rpc.sent)
	e.rpc.mu.Unlock()
	e.a.lease.RenewNow()
	waitFor(t, 2*time.Second, "the self-fence", func() bool { return testutil.ToFloat64(e.a.m.selfFences) == 1 })
	ok, before, _ := e.a.lease.Valid(time.Now())
	if !ok || time.Until(before) < time.Second {
		t.Fatalf("the agent's own lease is valid %v until %s; the test needs it valid", ok, before)
	}
	log := e.log.String()
	for _, want := range []string{`msg="self-fencing: the lease lapsed" reason="the leader's table holds the lease as expired"`,
		`msg="fence grant ended" user=alice@example.com backend=b1 epoch=3`} {
		if !strings.Contains(log, want) {
			t.Errorf("no %q:\n%s", want, log)
		}
	}
	e.dc.mu.Lock()
	kicks := slices.Clone(e.dc.kicks)
	e.dc.mu.Unlock()
	if !slices.Equal(kicks, []string{"*"}) {
		t.Fatalf("kicks %v, want one kick of every user", kicks)
	}
	noYes := func(when string) {
		t.Helper()
		for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if e.check("alice@example.com") {
				t.Fatalf("a yes %s", when)
			}
		}
	}
	noYes("on the old lease after the self-fence")
	e.rpc.mu.Lock()
	e.rpc.commit = 7
	e.rpc.mu.Unlock()
	e.rpc.watch <- cluster.WatchResponse{Index: 6}
	waitFor(t, 2*time.Second, "the flagged renewal to count", func() bool { _, until, _ := e.a.lease.Valid(time.Now()); return until.After(before) })
	waitFor(t, 2*time.Second, "a renewal sent after the flag", func() bool {
		e.rpc.mu.Lock()
		defer e.rpc.mu.Unlock()
		return len(e.rpc.sent) > flagged+1
	})
	noYes("once the flagged renewal counted, before a renewal sent after the flag did")
	e.rpc.watch <- cluster.WatchResponse{Index: 7}
	waitFor(t, 2*time.Second, "a yes once a renewal sent after the flag counts", func() bool { return e.check("alice@example.com") })
	e.rpc.mu.Lock()
	sent := e.rpc.sent[flagged]
	e.rpc.mu.Unlock()
	if _, until, _ := e.a.lease.Valid(time.Now()); !until.After(sent.Add(5 * time.Second)) {
		t.Fatalf("a yes on a lease until %s, no longer than the flagged renewal sent at %s grants", until, sent)
	}
}

// A flagged reply whose TTL is shorter than the one the lease held at the flag came
// with makes flag time plus TTL end before that lease. The agent still answers no
// until a renewal sent after the flag gives a lease that ends later than the one it
// held at the flag.
func TestSelfFenceOutlastsALongerLeaseFromBeforeTheFlag(t *testing.T) {
	e := newEnv(t, 5*time.Second)
	e.rpc.ttl = 5 * time.Second
	e.rpc.watch <- copy5
	e.run(t)
	e.leased(t)
	if !e.check("alice@example.com") {
		t.Fatal("no yes with a lease")
	}
	e.rpc.mu.Lock()
	e.rpc.ttl, e.rpc.expired = 2*time.Second, true
	e.rpc.mu.Unlock()
	e.a.lease.RenewNow()
	waitFor(t, 2*time.Second, "the self-fence", func() bool { return testutil.ToFloat64(e.a.m.selfFences) == 1 })
	ok, before, _ := e.a.lease.Valid(time.Now())
	if !ok || time.Until(before) < 2*time.Second+500*time.Millisecond {
		t.Fatalf("the agent's lease is valid %v until %s; the test needs it to end over 2.5s from now, after the flag plus the 2s TTL", ok, before)
	}
	for end := before.Add(-2*time.Second - 200*time.Millisecond); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if e.check("alice@example.com") {
			_, until, _ := e.a.lease.Valid(time.Now())
			t.Fatalf("a yes on a lease until %s, %s before the one held at the flag ends", until, time.Until(before).Round(time.Millisecond))
		}
	}
	waitFor(t, 3*time.Second, "a yes once a renewal sent after the flag outlasts the lease held then", func() bool { return e.check("alice@example.com") })
	if _, until, _ := e.a.lease.Valid(time.Now()); !until.After(before) {
		t.Fatalf("a yes on a lease until %s, no later than the one held at the flag, until %s", until, before)
	}
}

// grantTimes returns the start and end of the first grant of user the log shows as
// ended.
func grantTimes(t *testing.T, log, user string) (time.Time, time.Time) {
	t.Helper()
	for _, l := range strings.Split(log, "\n") {
		if !strings.Contains(l, `msg="fence grant ended" user=`+user+" ") {
			continue
		}
		var start, end time.Time
		for _, f := range strings.Fields(l) {
			if v, ok := strings.CutPrefix(f, "start="); ok {
				start, _ = time.Parse(time.RFC3339Nano, v)
			}
			if v, ok := strings.CutPrefix(f, "end="); ok {
				end, _ = time.Parse(time.RFC3339Nano, v)
			}
		}
		if start.IsZero() || end.IsZero() {
			t.Fatalf("a grant line without its times: %s", l)
		}
		return start, end
	}
	t.Fatalf("no ended grant of %s:\n%s", user, log)
	return time.Time{}, time.Time{}
}

// leaseOnly gives e's agent a valid lease of its TTL with copy5 applied, and runs
// nothing else of the agent: no renewals, no monitor.
func (e *env) leaseOnly(t *testing.T) time.Time {
	t.Helper()
	e.a.apply(copy5)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.a.lease.Run(ctx)
	}()
	waitFor(t, 5*time.Second, "a valid lease", func() bool { ok, _, _ := e.a.lease.Valid(time.Now()); return ok })
	cancel()
	<-done
	e.a.lapsed.Store(false)
	_, until, _ := e.a.lease.Valid(time.Now())
	return until
}

// A grant ends no earlier than it started, whatever time its end is given.
func TestGrantEndsNoEarlierThanItsStart(t *testing.T) {
	e := newEnv(t, time.Second)
	start := time.Now()
	e.a.mu.Lock()
	e.a.grants["alice@example.com"] = grant{epoch: 3, start: start}
	e.a.endGrantLocked("alice@example.com", start.Add(-time.Second), "moved")
	e.a.mu.Unlock()
	if s, end := grantTimes(t, e.log.String(), "alice@example.com"); end.Before(s) {
		t.Fatalf("the grant ended at %s, before its start %s", end.Format(time.RFC3339Nano), s.Format(time.RFC3339Nano))
	}
}

// apply reads the clock once it holds the lock, so a grant a check started while apply
// waited for the lock ends after it started.
func TestApplyReadsTheClockUnderTheLock(t *testing.T) {
	e := newEnv(t, 2*time.Second)
	e.leaseOnly(t)
	e.a.mu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.a.apply(cluster.WatchResponse{Index: 6, Reset: true, Users: []cluster.AgentUser{{User: "alice@example.com", Backend: "b2", Epoch: 5, State: cluster.StateActive}}})
	}()
	time.Sleep(50 * time.Millisecond)
	e.a.grants["alice@example.com"] = grant{epoch: 3, start: time.Now()}
	e.a.mu.Unlock()
	<-done
	if s, end := grantTimes(t, e.log.String(), "alice@example.com"); !end.After(s) {
		t.Fatalf("the grant ended at %s, not after its start %s", end.Format(time.RFC3339Nano), s.Format(time.RFC3339Nano))
	}
}

// A check that waited for the lock while the lease ran out answers no: it tests the
// lease again with the time it took the lock.
func TestCheckReadsTheClockUnderTheLock(t *testing.T) {
	e := newEnv(t, 500*time.Millisecond)
	until := e.leaseOnly(t)
	if time.Until(until) < 200*time.Millisecond {
		t.Fatalf("the lease ends in %s; the test needs more", time.Until(until))
	}
	e.a.mu.Lock()
	got := make(chan bool, 1)
	go func() {
		_, ok, _ := e.a.Check("alice@example.com")
		got <- ok
	}()
	time.Sleep(time.Until(until) + 100*time.Millisecond)
	e.a.mu.Unlock()
	if <-got {
		t.Fatal("a check that took the lock after the lease ended answered yes")
	}
}

// The monitor reads the lease once it holds the lock, so it decides on a lapse only
// with the lock held, and a renewal that lands before it gets the lock ends no grant.
func TestMonitorDecidesUnderTheLock(t *testing.T) {
	e := newEnv(t, 400*time.Millisecond)
	e.rpc.watch <- copy5
	e.run(t)
	e.leased(t)
	e.rpc.setFail(true)
	time.Sleep(150 * time.Millisecond)
	e.a.mu.Lock()
	_, until, _ := e.a.lease.Valid(time.Now())
	time.Sleep(time.Until(until) + 300*time.Millisecond)
	lapsed := e.a.lapsed.Load()
	e.a.mu.Unlock()
	if lapsed {
		t.Fatal("the monitor decided on the lapse without the lock")
	}
	waitFor(t, 3*time.Second, "the self-fence", func() bool { return testutil.ToFloat64(e.a.m.selfFences) == 1 })
}

// waitAsked waits for a watch, after the first from of them, that asks for index idx.
func (f *fakeRPC) waitAsked(t *testing.T, from int, idx uint64) {
	t.Helper()
	waitFor(t, 5*time.Second, fmt.Sprintf("a watch for index %d", idx), func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return slices.Contains(f.asked[min(from, len(f.asked)):], idx)
	})
}

func (f *fakeRPC) askedLen() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asked)
}

// A watch that fails, as one whose answer, a whole copy from a new leader, was lost on
// the way, makes the next watch ask for the whole copy again, not the changes since the
// copy the agent holds.
func TestFailedWatchAsksForTheWholeCopy(t *testing.T) {
	e := newEnv(t, time.Second)
	e.rpc.watch <- cluster.WatchResponse{Index: 5, Reset: true}
	e.run(t)
	e.leased(t)
	e.rpc.waitAsked(t, 0, 5)
	e.rpc.mu.Lock()
	at := slices.Index(e.rpc.asked, 5)
	e.rpc.mu.Unlock()
	e.rpc.waitAsked(t, at+1, 0)
}

// A whole copy at a lower index, as the leader sends after the table started over,
// replaces the copy and its index: the next watch asks from there, and a renewal waits
// until the copy reaches the new commit index.
func TestResetToALowerIndexReplacesTheCopy(t *testing.T) {
	e := newEnv(t, time.Second)
	e.rpc.watch <- cluster.WatchResponse{Index: 5000, Reset: true, Users: []cluster.AgentUser{
		{User: "alice@example.com", Backend: "b1", Epoch: 3, State: cluster.StateActive}}}
	e.run(t)
	e.leased(t)
	e.rpc.mu.Lock()
	e.rpc.commit = 12
	e.rpc.mu.Unlock()
	from := e.rpc.askedLen()
	e.rpc.watch <- cluster.WatchResponse{Index: 10, Reset: true, Users: []cluster.AgentUser{
		{User: "bob@example.com", Backend: "b1", Epoch: 1, State: cluster.StateActive}}}
	e.rpc.waitAsked(t, from, 10)
	if _, ok, _ := e.a.Check("alice@example.com"); ok {
		t.Fatal("alice is still owned after a whole copy without her")
	}
	waitFor(t, 3*time.Second, "the renewal waiting for index 12", func() bool {
		_, _, why := e.a.lease.Valid(time.Now())
		return strings.Contains(why, "the fence agent's copy did not reach the leader's commit index 12")
	})
	e.rpc.watch <- cluster.WatchResponse{Index: 12}
	e.leased(t)
	if _, ok, _ := e.a.Check("bob@example.com"); !ok {
		t.Fatal("bob is not owned")
	}
}
