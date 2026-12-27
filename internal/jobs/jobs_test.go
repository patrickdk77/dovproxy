package jobs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/cluster"
	"dovproxy/internal/config"
	"dovproxy/internal/doveadm"
	"dovproxy/internal/jobstate"
	"dovproxy/internal/metrics"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
)

// fakeCluster is the replicated job state that every proxy's view shares, with one
// leader at a time.
type fakeCluster struct {
	mu     sync.Mutex
	st     *jobstate.State
	leader string
	ops    []jobstate.Op
	// failOp, when set, refuses the op it returns true for, as a lost leadership does.
	failOp func(jobstate.Op) bool
}

type view struct {
	c  *fakeCluster
	id string
}

func (v view) IsLeader() bool {
	v.c.mu.Lock()
	defer v.c.mu.Unlock()
	return v.c.leader == v.id
}

func (v view) LeaseValid() (bool, string) { return true, "" }

func (v view) Barrier(context.Context) error { return nil }

var errNotLeader = errors.New("not the leader")

func (v view) ApplyJob(_ context.Context, op jobstate.Op) (jobstate.Result, error) {
	v.c.mu.Lock()
	defer v.c.mu.Unlock()
	if v.c.leader != v.id || (v.c.failOp != nil && v.c.failOp(op)) {
		return jobstate.Result{}, errNotLeader
	}
	v.c.ops = append(v.c.ops, op)
	return v.c.st.Apply(op), nil
}

func (v view) Jobs() *jobstate.State {
	v.c.mu.Lock()
	defer v.c.mu.Unlock()
	return v.c.st.Clone()
}

func (v view) StartJob(_ context.Context, job string) (jobstate.Result, error) {
	v.c.mu.Lock()
	defer v.c.mu.Unlock()
	return v.c.st.Apply(jobstate.Op{Kind: jobstate.OpStart, Job: job, Trigger: jobstate.Manual, At: time.Now()}), nil
}

func (c *fakeCluster) setLeader(id string) {
	c.mu.Lock()
	c.leader = id
	c.mu.Unlock()
}

func (c *fakeCluster) kinds(kind string) []jobstate.Op {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []jobstate.Op
	for _, op := range c.ops {
		if op.Kind == kind {
			out = append(out, op)
		}
	}
	return out
}

func (c *fakeCluster) job(name string) *jobstate.Job {
	c.mu.Lock()
	defer c.mu.Unlock()
	if j := c.st.Jobs[name]; j != nil {
		cl := c.st.Clone()
		return cl.Jobs[name]
	}
	return nil
}

// fakeRouter sends users whose name starts with b to mail2 and the rest to mail1. A
// user in moving routes with ErrMoving that many times.
type fakeRouter struct {
	mu     sync.Mutex
	moving map[string]int
}

func (r *fakeRouter) Route(user string) (route.Backend, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.moving[user] > 0 {
		r.moving[user]--
		return route.Backend{}, route.ErrMoving
	}
	if strings.HasPrefix(user, "b") {
		return route.Backend{ID: "mail2", Address: "192.0.2.12"}, nil
	}
	return route.Backend{ID: "mail1", Address: "192.0.2.11"}, nil
}

type lister []string

// fakeUserdb knows every user but those in unknown, fails the lookups of those in fail,
// and answers a name in canon with the user canon gives.
type fakeUserdb struct {
	unknown, fail map[string]bool
	canon         map[string]string
	fields        map[string][]userdb.Field
}

func (f fakeUserdb) Lookup(_ context.Context, r userdb.Request) (*userdb.Reply, error) {
	switch {
	case f.unknown[r.User]:
		return nil, userdb.ErrNotFound
	case f.fail[r.User]:
		return nil, fmt.Errorf("%w: auth-userdb is down", userdb.ErrTemp)
	case f.canon[r.User] != "":
		return &userdb.Reply{User: f.canon[r.User], Fields: f.fields[r.User]}, nil
	}
	return &userdb.Reply{User: r.User, Fields: f.fields[r.User]}, nil
}

// recordingRouter records every user it routes.
type recordingRouter struct {
	route.Router
	mu    sync.Mutex
	users []string
}

func (r *recordingRouter) Route(user string) (route.Backend, error) {
	r.mu.Lock()
	r.users = append(r.users, user)
	r.mu.Unlock()
	return r.Router.Route(user)
}

func (l lister) Iterate(_ context.Context, _ string, fn func(string) error) error {
	for _, u := range l {
		if err := fn(u); err != nil {
			return err
		}
	}
	return nil
}

// fakeDoveadm records each user's commands, and the line doveadm.Client would send for
// each. block, when set, holds a user's command until the context ends.
type fakeDoveadm struct {
	mu      sync.Mutex
	ran     map[string]int
	lines   []string
	status  map[string]string
	block   map[string]bool
	started chan string
	peak    map[string]int
	cur     map[string]int
	delay   time.Duration
}

func (d *fakeDoveadm) RunWith(ctx context.Context, cmds *doveadm.Commands, b route.Backend, user string, args []string) (*doveadm.Reply, error) {
	name, rest, err := cmds.UserCommand(args)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	if d.ran == nil {
		d.ran, d.peak, d.cur = map[string]int{}, map[string]int{}, map[string]int{}
	}
	d.ran[user]++
	d.lines = append(d.lines, doveadm.Line(user, append([]string{name}, rest...)))
	d.cur[b.ID]++
	d.peak[b.ID] = max(d.peak[b.ID], d.cur[b.ID])
	block, st := d.block[user], d.status[user]
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.cur[b.ID]--
		d.mu.Unlock()
	}()
	if d.started != nil {
		d.started <- user
	}
	if block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	time.Sleep(d.delay)
	if st == "" {
		st = "+"
	}
	return &doveadm.Reply{Status: st}, nil
}

func (d *fakeDoveadm) count(user string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ran[user]
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func mustJob(t *testing.T, name, spec string, per int) Job {
	t.Helper()
	s, err := config.ParseSchedule(spec)
	if err != nil {
		t.Fatal(err)
	}
	return Job{Name: name, Spec: spec, Schedule: s, Command: []string{"purge"}, Users: "*", PerBackend: per}
}

func newCfg(t *testing.T, users []string, d *fakeDoveadm, r *fakeRouter, jobs ...Job) *Config {
	loc, err := time.LoadLocation("EST5EDT")
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]Job{}
	for _, j := range jobs {
		m[j.Name] = j
	}
	if r == nil {
		r = &fakeRouter{}
	}
	return &Config{Jobs: m, Location: loc, Router: r, Lister: lister(users), Userdb: fakeUserdb{}, Doveadm: d}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func ended(c *fakeCluster, job string, n int) func() bool {
	return func() bool {
		j := c.job(job)
		return j != nil && j.Current == nil && len(j.History) >= n
	}
}

// The schedule follows jobs.timezone: 03:00 in EST5EDT starts at 08:00 UTC in winter,
// not before, and a start that came during the minute before still happens once.
func TestScheduleTimeZoneAndCatchUp(t *testing.T) {
	c := &fakeCluster{st: &jobstate.State{}, leader: "p1"}
	d := &fakeDoveadm{}
	now := time.Date(2026, 1, 15, 7, 59, 59, 0, time.UTC)
	var nmu sync.Mutex
	s := &Scheduler{Store: view{c, "p1"}, Log: quiet, Now: func() time.Time { nmu.Lock(); defer nmu.Unlock(); return now }}
	s.SetConfig(newCfg(t, []string{"alice@example.com"}, d, nil, mustJob(t, "purge", "0 3 * * *", 4)))
	ctx := t.Context()
	s.tick(ctx)
	if len(c.kinds(jobstate.OpStart)) != 0 {
		t.Fatal("a start before 03:00 EST")
	}
	nmu.Lock()
	now = time.Date(2026, 1, 15, 8, 0, 40, 0, time.UTC)
	nmu.Unlock()
	s.tick(ctx)
	starts := c.kinds(jobstate.OpStart)
	if len(starts) != 1 || !starts[0].Slot.Equal(time.Date(2026, 1, 15, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("starts %+v", starts)
	}
	waitFor(t, "the run to end", ended(c, "purge", 1))
	s.tick(ctx)
	if n := len(c.kinds(jobstate.OpStart)); n != 1 {
		t.Fatalf("%d starts for one slot", n)
	}
	if d.count("alice@example.com") != 1 {
		t.Fatalf("alice ran %d times", d.count("alice@example.com"))
	}
	s.stopAll()
}

// Only the leader starts and runs jobs; a proxy that stops leading stops its runs.
func TestOnlyTheLeaderRunsJobs(t *testing.T) {
	c := &fakeCluster{st: &jobstate.State{}, leader: "p2"}
	d := &fakeDoveadm{block: map[string]bool{"alice@example.com": true}, started: make(chan string, 10)}
	now := time.Date(2026, 1, 15, 8, 0, 10, 0, time.UTC)
	s := &Scheduler{Store: view{c, "p1"}, Log: quiet, Now: func() time.Time { return now }}
	s.SetConfig(newCfg(t, []string{"alice@example.com"}, d, nil, mustJob(t, "purge", "0 3 * * *", 4)))
	s.tick(t.Context())
	if len(c.kinds(jobstate.OpStart)) != 0 || d.count("alice@example.com") != 0 {
		t.Fatal("a follower started a job")
	}
	c.setLeader("p1")
	s.tick(t.Context())
	<-d.started
	if !s.running(1) {
		t.Fatal("the leader runs nothing")
	}
	c.setLeader("p2")
	s.tick(t.Context())
	if s.running(1) {
		t.Fatal("a proxy that stopped leading still runs the job")
	}
}

// A new leader resumes the run at the cursor: users done before stay done, the user
// whose command was running when the old leader stopped is an interrupted failure and
// does not run again, and every other user runs once.
func TestNewLeaderResumesFromTheCursor(t *testing.T) {
	old := chunkSize
	chunkSize = 3
	t.Cleanup(func() { chunkSize = old })
	users := make([]string, 0, 10)
	for _, u := range []string{"a1", "a2", "a3", "a4", "a5", "a6", "a7", "b1", "b2", "b3"} {
		users = append(users, u+"@example.com")
	}
	c := &fakeCluster{st: &jobstate.State{}, leader: "p1"}
	d := &fakeDoveadm{block: map[string]bool{"a5@example.com": true}, started: make(chan string, 100)}
	cfg := newCfg(t, users, d, nil, mustJob(t, "purge", "0 3 * * *", 1))
	p1 := &Scheduler{Store: view{c, "p1"}, Log: quiet}
	p1.SetConfig(cfg)
	res, _ := view{c, "p1"}.StartJob(t.Context(), "purge")
	p1.tick(t.Context())
	for u := range d.started {
		if u == "a5@example.com" {
			break
		}
	}
	c.setLeader("p2")
	p1.tick(t.Context())
	cur := c.job("purge").Current
	if cur == nil || cur.Cursor == "" || cur.Cursor == users[len(users)-1] {
		t.Fatalf("the run stopped without a cursor in the middle: %+v", cur)
	}
	d.mu.Lock()
	d.block = nil
	d.mu.Unlock()
	p2 := &Scheduler{Store: view{c, "p2"}, Log: quiet}
	p2.SetConfig(cfg)
	p2.tick(t.Context())
	waitFor(t, "the resumed run to end", ended(c, "purge", 1))
	end := c.job("purge").History[0]
	if end.ID != res.Run.ID || end.Takes != 2 || end.Done != len(users)-1 || end.Failures != 1 || end.Failed[0].User != "a5@example.com" ||
		end.Failed[0].Error != jobstate.Interrupted || end.Status != jobstate.Failed {
		t.Fatalf("run: %+v", end)
	}
	for _, u := range users {
		if n := d.count(u); n != 1 {
			t.Errorf("%s ran %d times", u, n)
		}
	}
	if chunks := c.kinds(jobstate.OpChunk); len(chunks) != 4 {
		t.Errorf("%d chunks of 3 for 10 users", len(chunks))
	}
	p2.stopAll()
}

// A start that comes while the last run still goes is skipped, not queued.
func TestStartSkippedWhileRunning(t *testing.T) {
	c := &fakeCluster{st: &jobstate.State{}, leader: "p1"}
	d := &fakeDoveadm{block: map[string]bool{"alice@example.com": true}, started: make(chan string, 10)}
	now := time.Date(2026, 1, 15, 8, 0, 10, 0, time.UTC)
	var nmu sync.Mutex
	s := &Scheduler{Store: view{c, "p1"}, Log: quiet, Now: func() time.Time { nmu.Lock(); defer nmu.Unlock(); return now }}
	s.SetConfig(newCfg(t, []string{"alice@example.com"}, d, nil, mustJob(t, "purge", "0 * * * *", 4)))
	s.tick(t.Context())
	<-d.started
	nmu.Lock()
	now = now.Add(time.Hour)
	nmu.Unlock()
	s.tick(t.Context())
	j := c.job("purge")
	if j.Current == nil || j.Current.ID != 1 || len(j.History) != 0 || j.Skipped != 1 ||
		!j.LastSlot.Equal(time.Date(2026, 1, 15, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("job: %+v", j)
	}
	if info, err := s.Status(t.Context(), "purge"); err != nil || info.Skipped != 1 || info.Last != nil {
		t.Errorf("status: %+v %v", info, err)
	}
	s.tick(t.Context())
	if n := len(c.kinds(jobstate.OpStart)); n != 1 {
		t.Fatalf("%d starts", n)
	}
	if n := d.count("alice@example.com"); n != 1 {
		t.Fatalf("alice ran %d times", n)
	}
	s.stopAll()
}

// A user being moved is skipped and retried at the end of the run; one still moving
// then fails.
func TestMovingUsersRetryAtTheEnd(t *testing.T) {
	c := &fakeCluster{st: &jobstate.State{}, leader: "p1"}
	d := &fakeDoveadm{}
	r := &fakeRouter{moving: map[string]int{"a2@example.com": 1, "b9@example.com": 5}}
	users := []string{"a1@example.com", "a2@example.com", "a3@example.com", "b9@example.com"}
	s := &Scheduler{Store: view{c, "p1"}, Log: quiet}
	s.SetConfig(newCfg(t, users, d, r, mustJob(t, "purge", "0 3 * * *", 2)))
	if _, err := (view{c, "p1"}).StartJob(t.Context(), "purge"); err != nil {
		t.Fatal(err)
	}
	s.tick(t.Context())
	waitFor(t, "the run to end", ended(c, "purge", 1))
	end := c.job("purge").History[0]
	if end.Done != 3 || end.Failures != 1 || end.Failed[0].User != "b9@example.com" || !slices.Equal(end.Moving, []string{"a2@example.com", "b9@example.com"}) {
		t.Fatalf("run: %+v", end)
	}
	if d.count("a2@example.com") != 1 || d.count("b9@example.com") != 0 {
		t.Fatalf("a2 ran %d, b9 ran %d", d.count("a2@example.com"), d.count("b9@example.com"))
	}
	ops := c.kinds(jobstate.OpRetry)
	if len(ops) != 1 {
		t.Fatalf("%d retry passes", len(ops))
	}
	s.stopAll()
}

// Failures are recorded per user, a user the backend no longer knows counts as done,
// and per_backend bounds each backend's users at once.
func TestFailuresAndPerBackend(t *testing.T) {
	c := &fakeCluster{st: &jobstate.State{}, leader: "p1"}
	d := &fakeDoveadm{status: map[string]string{"a2@example.com": "-TEMPFAIL", "a3@example.com": "-NOUSER"}, delay: 20 * time.Millisecond}
	users := make([]string, 0, 10)
	for _, u := range []string{"a1", "a2", "a3", "a4", "a5", "a6", "b1", "b2", "b3", "b4"} {
		users = append(users, u+"@example.com")
	}
	m := metrics.NewJobs(prometheus.NewRegistry())
	s := &Scheduler{Store: view{c, "p1"}, Log: quiet, Metrics: m}
	s.SetConfig(newCfg(t, users, d, nil, mustJob(t, "purge", "0 3 * * *", 2)))
	if _, err := (view{c, "p1"}).StartJob(t.Context(), "purge"); err != nil {
		t.Fatal(err)
	}
	s.tick(t.Context())
	waitFor(t, "the run to end", ended(c, "purge", 1))
	if done, failed := testutil.ToFloat64(m.Users.WithLabelValues("purge", "done")), testutil.ToFloat64(m.Users.WithLabelValues("purge", "failed")); done != 9 || failed != 1 {
		t.Errorf("users metric: %v done, %v failed", done, failed)
	}
	var dm dto.Metric
	if err := m.RunSeconds.WithLabelValues("purge").(prometheus.Histogram).Write(&dm); err != nil {
		t.Fatal(err)
	}
	if n := dm.GetHistogram().GetSampleCount(); n != 1 {
		t.Errorf("%d run durations", n)
	}
	end := c.job("purge").History[0]
	if end.Done != 9 || end.Failures != 1 || end.Failed[0] != (jobstate.Failure{User: "a2@example.com", Error: "doveadm -TEMPFAIL"}) || end.Users != 10 {
		t.Fatalf("run: %+v", end)
	}
	d.mu.Lock()
	p1, p2 := d.peak["mail1"], d.peak["mail2"]
	d.mu.Unlock()
	if p1 != 2 || p2 != 2 {
		t.Fatalf("peaks %d %d", p1, p2)
	}
	s.stopAll()
}

// A job removed from the config while its run goes gets the run canceled.
func TestRemovedJobCancelsItsRun(t *testing.T) {
	c := &fakeCluster{st: &jobstate.State{}, leader: "p1"}
	d := &fakeDoveadm{block: map[string]bool{"alice@example.com": true}, started: make(chan string, 10)}
	s := &Scheduler{Store: view{c, "p1"}, Log: quiet}
	s.SetConfig(newCfg(t, []string{"alice@example.com"}, d, nil, mustJob(t, "purge", "0 3 * * *", 4)))
	if _, err := (view{c, "p1"}).StartJob(t.Context(), "purge"); err != nil {
		t.Fatal(err)
	}
	s.tick(t.Context())
	<-d.started
	s.SetConfig(newCfg(t, nil, d, nil))
	s.tick(t.Context())
	j := c.job("purge")
	if j.Current != nil || len(j.History) != 1 || j.History[0].Status != jobstate.Canceled {
		t.Fatalf("job: %+v", j)
	}
}

// A run looks each user up before routing it, as doveadm_mail_all_users does: a user the
// userdb does not know is skipped and counts as done, a failed lookup is the user's
// failure, and the others route by the user the reply names. A name with '*' or '?' is
// left out of the run, since doveadm would take it as a mask.
func TestJobUsersLookedUpFirst(t *testing.T) {
	c := &fakeCluster{st: &jobstate.State{}, leader: "p1"}
	d := &fakeDoveadm{}
	rec := &recordingRouter{Router: &fakeRouter{}}
	cfg := newCfg(t, []string{"a*b@example.com", "alice@example.com", "bobby@example.com", "gone@example.com", "lost@example.com", "x?y@example.com"},
		d, nil, mustJob(t, "purge", "0 3 * * *", 4))
	cfg.Router = rec
	cfg.Userdb = fakeUserdb{unknown: map[string]bool{"gone@example.com": true}, fail: map[string]bool{"lost@example.com": true},
		canon: map[string]string{"bobby@example.com": "carol@example.net"}}
	m := metrics.NewJobs(prometheus.NewRegistry())
	s := &Scheduler{Store: view{c, "p1"}, Log: quiet, Metrics: m}
	s.SetConfig(cfg)
	if _, err := (view{c, "p1"}).StartJob(t.Context(), "purge"); err != nil {
		t.Fatal(err)
	}
	s.tick(t.Context())
	waitFor(t, "the run to end", ended(c, "purge", 1))
	s.stopAll()
	end := c.job("purge").History[0]
	if end.Users != 4 || end.Done != 3 || end.Failures != 1 || end.Failed[0].User != "lost@example.com" ||
		!strings.HasPrefix(end.Failed[0].Error, "User lookup failed: ") {
		t.Errorf("run: %+v", end)
	}
	for _, u := range []string{"a*b@example.com", "gone@example.com", "lost@example.com", "x?y@example.com"} {
		if n := d.count(u); n != 0 {
			t.Errorf("%s ran %d times", u, n)
		}
	}
	if d.count("alice@example.com") != 1 || d.count("bobby@example.com") != 1 {
		t.Errorf("ran %v", d.ran)
	}
	rec.mu.Lock()
	routed := slices.Clone(rec.users)
	rec.mu.Unlock()
	for _, u := range routed {
		if u != "alice@example.com" && u != "carol@example.net" {
			t.Errorf("routed %q", routed)
			break
		}
	}
	if !slices.Contains(routed, "carol@example.net") {
		t.Errorf("bobby did not route by the reply's user: %q", routed)
	}
	if done, failed := testutil.ToFloat64(m.Users.WithLabelValues("purge", "done")), testutil.ToFloat64(m.Users.WithLabelValues("purge", "failed")); done != 3 || failed != 1 {
		t.Errorf("users metric: %v done, %v failed", done, failed)
	}
}

// reloadLister calls reload before it lists the users, as a reload that lands while a
// run lists its users.
type reloadLister struct {
	lister
	reload func()
}

func (l reloadLister) Iterate(ctx context.Context, mask string, fn func(string) error) error {
	l.reload()
	return l.lister.Iterate(ctx, mask, fn)
}

// A run splits its command by the mail commands of the load it started with. Under
// extra_mail_commands [dict set f] the job's command dict set f -t 5 shared/k v goes as
// dict set f in one field, which names no command on the server. A reload to [dict],
// with the command dict set -t 1000000000 f shared/k v, lands while the run lists its
// users. The run's users still get the line of its own load, not the old command split
// by the new names, which stops the server on the timestamp 5.
func TestRunSplitsByTheLoadItStartedWith(t *testing.T) {
	load := func(extra []string, command ...string) map[string]Job {
		t.Helper()
		j := &config.Jobs{Entries: map[string]config.Job{"dict": {Schedule: "0 3 * * *", Command: command, Users: "*", PerBackend: 1}}}
		list, err := FromConfig(j, doveadm.NewCommands(extra))
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	c := &fakeCluster{st: &jobstate.State{}, leader: "p1"}
	d := &fakeDoveadm{}
	s := &Scheduler{Store: view{c, "p1"}, Log: quiet}
	users := []string{"alice@example.com", "amy@example.com"}
	cfg := newCfg(t, users, d, nil)
	cfg.Jobs = load([]string{"dict set f"}, "dict", "set", "f", "-t", "5", "shared/k", "v")
	next := *cfg
	next.Jobs = load([]string{"dict"}, "dict", "set", "-t", "1000000000", "f", "shared/k", "v")
	if err := doveadm.NewCommands([]string{"dict"}).CheckUserCommand(cfg.Jobs["dict"].Command); fmt.Sprint(err) != "Invalid parameter: Invalid number: 5" {
		t.Fatalf("the old command under [dict]: %v", err)
	}
	cfg.Lister = reloadLister{lister(users), func() { s.SetConfig(&next) }}
	s.SetConfig(cfg)
	if _, err := (view{c, "p1"}).StartJob(t.Context(), "dict"); err != nil {
		t.Fatal(err)
	}
	s.tick(t.Context())
	waitFor(t, "the run to end", ended(c, "dict", 1))
	s.stopAll()
	if end := c.job("dict").History[0]; end.Done != 2 || end.Failures != 0 {
		t.Errorf("run: %+v", end)
	}
	d.mu.Lock()
	lines := slices.Sorted(slices.Values(d.lines))
	d.mu.Unlock()
	want := []string{"\talice@example.com\tdict set f\t-t\t5\tshared/k\tv", "\tamy@example.com\tdict set f\t-t\t5\tshared/k\tv"}
	if !slices.Equal(lines, want) {
		t.Errorf("lines %q, want %q", lines, want)
	}
}

// A job's command whose arguments the doveadm server would refuse fails the load with
// the error the server gives a client for them.
func TestJobCommandCheckedAtLoad(t *testing.T) {
	cmds := doveadm.NewCommands(nil)
	for _, c := range []struct {
		command []string
		err     string
	}{
		{[]string{"purge", "-Z"}, "jobs.purge.command: Unexpected or incomplete option: -Z"},
		{[]string{"mailbox", "list", "a", "-s", "--zzz"}, "jobs.purge.command: Unexpected or incomplete option: -"},
		{[]string{"save", "-U", "abc"}, "jobs.purge.command: Invalid parameter: Invalid number: abc"},
		{[]string{"purge", "-A"}, "jobs.purge.command: a command for one user may not select users with -A or -F"},
		{[]string{"reload"}, `jobs.purge.command: "reload" is not a mail command, so it names no user`},
		{[]string{"expunge"}, "jobs.purge.command: doveadm expunge [-u <user>|-A] [-S <socket_path>] [-d] <search query>"},
		{[]string{"expunge", "mailbox", "Trash"}, `jobs.purge.command: expunge: To avoid accidents, each branch in search query must contain something else besides MAILBOX (e.g. just add "all" if you want everything)`},
		{[]string{"save", "-m", "INBOX"}, "jobs.purge.command: Input stream missing (provide with file parameter)"},
		{[]string{"sieve", "put", "main"}, "jobs.purge.command: Input stream missing (provide with file parameter)"},
		{[]string{"expunge", "mailbox", "Trash", "savedbefore", "30d"}, ""},
		{[]string{"save", "-m", "INBOX", "/var/tmp/message"}, ""},
		{[]string{"purge"}, ""},
		{[]string{"mailbox", "list", "-s"}, ""},
	} {
		j := &config.Jobs{Entries: map[string]config.Job{"purge": {Schedule: "0 3 * * *", Command: c.command, Users: "*", PerBackend: 4}}}
		_, err := FromConfig(j, cmds)
		if got := fmt.Sprint(err); (c.err == "" && err != nil) || (c.err != "" && got != c.err) {
			t.Errorf("%q: %v, want %q", c.command, err, c.err)
		}
	}
}

// A run takes each user's command to every pool that holds the user's mail: the user's
// own backend, then the backend Pools gives for the mirror pool. A pool with no backend
// up fails the user.
func TestJobRunsInEveryPoolOfTheUser(t *testing.T) {
	c := &fakeCluster{st: &jobstate.State{}, leader: "p1"}
	d := &fakeDoveadm{}
	m := metrics.NewJobs(prometheus.NewRegistry())
	s := &Scheduler{Store: view{c, "p1"}, Log: quiet, Metrics: m}
	cfg := newCfg(t, []string{"a1@example.com", "a2@example.com", "a3@example.com"}, d, nil, mustJob(t, "purge", "0 3 * * *", 2))
	mirror := route.Backend{ID: "mirror1", Address: "192.0.2.21"}
	cfg.Pools = func(users []string) map[string][]cluster.PoolTarget {
		out := map[string][]cluster.PoolTarget{}
		for _, u := range users {
			own := cluster.PoolTarget{Pool: "p", Backend: route.Backend{ID: "mail1", Address: "192.0.2.11"}}
			switch u {
			case "a1@example.com":
				out[u] = []cluster.PoolTarget{own, {Pool: "m", Backend: mirror}}
			case "a2@example.com":
				out[u] = []cluster.PoolTarget{own, {Pool: "m"}}
			default:
				out[u] = []cluster.PoolTarget{own}
			}
		}
		return out
	}
	s.SetConfig(cfg)
	if _, err := (view{c, "p1"}).StartJob(t.Context(), "purge"); err != nil {
		t.Fatal(err)
	}
	s.tick(t.Context())
	waitFor(t, "the run to end", ended(c, "purge", 1))
	end := c.job("purge").History[0]
	want := jobstate.Failure{User: "a2@example.com", Error: "no backend of pool m, which holds the user's mail too, is up"}
	if end.Done != 2 || end.Failures != 1 || end.Failed[0] != want {
		t.Fatalf("run: %+v", end)
	}
	if d.count("a1@example.com") != 2 || d.count("a2@example.com") != 1 || d.count("a3@example.com") != 1 {
		t.Errorf("commands: a1 %d, a2 %d, a3 %d", d.count("a1@example.com"), d.count("a2@example.com"), d.count("a3@example.com"))
	}
	d.mu.Lock()
	mirrored := d.peak["mirror1"]
	d.mu.Unlock()
	if mirrored != 1 {
		t.Errorf("the mirror pool's backend ran %d commands at once, want a1's", mirrored)
	}
	s.stopAll()
}

func TestMirrorRunsCountAgainstPerBackend(t *testing.T) {
	c := &fakeCluster{st: &jobstate.State{}, leader: "p1"}
	d := &fakeDoveadm{delay: 20 * time.Millisecond}
	users := []string{"a1@example.com", "a2@example.com", "a3@example.com", "a4@example.com", "b1@example.com", "b2@example.com", "b3@example.com", "b4@example.com"}
	s := &Scheduler{Store: view{c, "p1"}, Log: quiet, Metrics: metrics.NewJobs(prometheus.NewRegistry())}
	cfg := newCfg(t, users, d, nil, mustJob(t, "purge", "0 3 * * *", 1))
	mail1, mail2 := route.Backend{ID: "mail1", Address: "192.0.2.11"}, route.Backend{ID: "mail2", Address: "192.0.2.12"}
	cfg.Pools = func(us []string) map[string][]cluster.PoolTarget {
		out := map[string][]cluster.PoolTarget{}
		for _, u := range us {
			if strings.HasPrefix(u, "a") {
				out[u] = []cluster.PoolTarget{{Pool: "p", Backend: mail1}, {Pool: "m", Backend: mail2}}
			} else {
				out[u] = []cluster.PoolTarget{{Pool: "m", Backend: mail2}}
			}
		}
		return out
	}
	s.SetConfig(cfg)
	if _, err := (view{c, "p1"}).StartJob(t.Context(), "purge"); err != nil {
		t.Fatal(err)
	}
	s.tick(t.Context())
	waitFor(t, "the run to end", ended(c, "purge", 1))
	if end := c.job("purge").History[0]; end.Done != 8 || end.Failures != 0 {
		t.Fatalf("run: %+v", end)
	}
	d.mu.Lock()
	p1, p2, n := d.peak["mail1"], d.peak["mail2"], len(d.lines)
	d.mu.Unlock()
	if n != 12 || p1 != 1 || p2 != 1 {
		t.Fatalf("%d commands, peaks %d on mail1 and %d on mail2, want 12 and 1 each", n, p1, p2)
	}
	s.stopAll()
}

// wantRouter records the want of each RouteWant and routes as its Router does.
type wantRouter struct {
	route.Router
	mu    sync.Mutex
	wants map[string]route.Want
}

func (r *wantRouter) RouteWant(_ context.Context, user string, w route.Want) (route.Backend, uint64, error) {
	r.mu.Lock()
	r.wants[user] = w
	r.mu.Unlock()
	b, err := r.Route(user)
	return b, 0, err
}

// A run routes each user by RouteWant with the backend and group its userdb reply's
// fields ask for, as logins do.
func TestJobRoutesWithTheFieldsWant(t *testing.T) {
	c := &fakeCluster{st: &jobstate.State{}, leader: "p1"}
	d := &fakeDoveadm{}
	s := &Scheduler{Store: view{c, "p1"}, Log: quiet, Metrics: metrics.NewJobs(prometheus.NewRegistry())}
	cfg := newCfg(t, []string{"a1@example.com"}, d, nil, mustJob(t, "purge", "0 3 * * *", 2))
	wr := &wantRouter{Router: cfg.Router, wants: map[string]route.Want{}}
	cfg.Router = wr
	cfg.Userdb = fakeUserdb{fields: map[string][]userdb.Field{"a1@example.com": {{Key: "dovproxy_backend", Value: "mail2"}}}}
	s.SetConfig(cfg)
	if _, err := (view{c, "p1"}).StartJob(t.Context(), "purge"); err != nil {
		t.Fatal(err)
	}
	s.tick(t.Context())
	waitFor(t, "the run to end", ended(c, "purge", 1))
	wr.mu.Lock()
	defer wr.mu.Unlock()
	if w := wr.wants["a1@example.com"]; w != (route.Want{Backend: "mail2"}) {
		t.Errorf("want %+v", w)
	}
	s.stopAll()
}

// stallRouter fails every route with the storage check's error while stalled is set.
type stallRouter struct {
	fakeRouter
	stalled *atomic.Bool
}

func (r *stallRouter) Route(user string) (route.Backend, error) {
	if r.stalled.Load() {
		return route.Backend{}, errors.New("mail1: the backend's storage check fails")
	}
	return r.fakeRouter.Route(user)
}

// A run waits while its users' pools fail their storage check, keeps its cursor and
// goes on by itself once the check passes, with no user failed.
func TestRunPausesWhileTheStorageFails(t *testing.T) {
	old := storageWait
	storageWait = 20 * time.Millisecond
	t.Cleanup(func() { storageWait = old })
	var stalled atomic.Bool
	stalled.Store(true)
	c := &fakeCluster{st: &jobstate.State{}, leader: "p1"}
	d := &fakeDoveadm{}
	users := []string{"a1@example.com", "a2@example.com", "b1@example.com"}
	cfg := newCfg(t, users, d, nil, mustJob(t, "purge", "0 3 * * *", 2))
	cfg.Router = &stallRouter{stalled: &stalled}
	cfg.StorageFails = func([]string) bool { return stalled.Load() }
	s := &Scheduler{Store: view{c, "p1"}, Log: quiet}
	s.SetConfig(cfg)
	if _, err := (view{c, "p1"}).StartJob(t.Context(), "purge"); err != nil {
		t.Fatal(err)
	}
	s.tick(t.Context())
	time.Sleep(300 * time.Millisecond)
	j := c.job("purge")
	if j == nil || j.Current == nil || j.Current.Failures != 0 || j.Current.Done != 0 {
		t.Fatalf("during the stall: %+v", j)
	}
	for _, u := range users {
		if n := d.count(u); n != 0 {
			t.Fatalf("%s ran %d times during the stall", u, n)
		}
	}
	stalled.Store(false)
	waitFor(t, "the run to end", ended(c, "purge", 1))
	if end := c.job("purge").History[0]; end.Done != len(users) || end.Failures != 0 {
		t.Fatalf("run: %+v", end)
	}
	s.stopAll()
}
