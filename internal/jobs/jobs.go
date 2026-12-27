// Package jobs runs the scheduled doveadm jobs. Every proxy runs a Scheduler, and only
// the one that is the Raft leader starts and runs jobs. Each run goes through the
// fan-out, and its progress goes into the Raft log as it happens, so a new leader
// resumes a run where the old one stopped without running any user twice.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dovproxy/internal/cluster"
	"dovproxy/internal/config"
	"dovproxy/internal/doveadm"
	"dovproxy/internal/fanout"
	"dovproxy/internal/jobstate"
	"dovproxy/internal/metrics"
	"dovproxy/internal/route"

	"github.com/robfig/cron/v3"
)

// Store is the cluster as the scheduler uses it.
type Store interface {
	IsLeader() bool
	LeaseValid() (bool, string)
	Barrier(ctx context.Context) error
	ApplyJob(ctx context.Context, op jobstate.Op) (jobstate.Result, error)
	Jobs() *jobstate.State
	// StartJob starts a manual run on the leader, wherever it is called.
	StartJob(ctx context.Context, job string) (jobstate.Result, error)
}

// Doveadm runs one command for a user on a backend, split by the mail commands cmds.
type Doveadm interface {
	RunWith(ctx context.Context, cmds *doveadm.Commands, b route.Backend, user string, args []string) (*doveadm.Reply, error)
}

// Job is one configured job. Commands are the mail commands of the load that checked
// Command, which split it when it runs.
type Job struct {
	Name       string
	Spec       string
	Schedule   cron.Schedule
	Command    []string
	Users      string
	PerBackend int
	Commands   *doveadm.Commands
}

// Config is what the scheduler runs with; a reload replaces it whole. A run keeps the
// Config it started with. Userdb looks each user up before its command. Pools gives each
// pool that holds a user's mail, the user's own backend first; the command also runs on
// the others, such as the mirror pool. Without Pools it runs on the user's backend only.
type Config struct {
	Jobs     map[string]Job
	Location *time.Location
	Router   route.Router
	Lister   fanout.Lister
	Known    func() []string
	Userdb   doveadm.UserLookup
	Doveadm  Doveadm
	Pools    func(users []string) map[string][]cluster.PoolTarget
	// StorageFails reports whether the storage check fails in a pool that holds the
	// mail of one of users; nil reports none.
	StorageFails func(users []string) bool
	// InFlight counts the commands in progress for each user, from the route to the
	// last backend's answer.
	InFlight *route.InFlight
}

// FromConfig builds the jobs of a loaded dovproxy.yaml. A job's command has to be a
// mail command of cmds that does not select users itself, with arguments the doveadm
// server takes.
func FromConfig(j *config.Jobs, cmds *doveadm.Commands) (map[string]Job, error) {
	out := map[string]Job{}
	for _, name := range j.Names() {
		e := j.Entries[name]
		s, err := config.ParseSchedule(e.Schedule)
		if err != nil {
			return nil, fmt.Errorf("jobs.%s.schedule: %w", name, err)
		}
		if err := cmds.CheckUserCommand(e.Command); err != nil {
			return nil, fmt.Errorf("jobs.%s.command: %w", name, err)
		}
		out[name] = Job{Name: name, Spec: e.Schedule, Schedule: s, Command: e.Command, Users: e.Users, PerBackend: e.PerBackend, Commands: cmds}
	}
	return out, nil
}

var (
	// tickEvery is how often the scheduler looks for starts that are due and runs that
	// have no runner.
	tickEvery = time.Second
	// catchUp is how late a start may still happen, so a leader change or a restart at
	// the start time does not lose the start.
	catchUp = time.Minute
	// chunkSize is how many users of the sorted list a run takes at a time. The users of
	// one chunk run through the fan-out together, and the next chunk starts once all of
	// them are done.
	chunkSize = 256
	// listRetry is how long a run waits before it lists its users again after a failure.
	listRetry = 10 * time.Second
	// storageWait is how often a paused run checks its pools' storage again.
	storageWait = 2 * time.Second
)

// Scheduler starts the jobs on time and runs them while this proxy leads.
type Scheduler struct {
	Store   Store
	Log     *slog.Logger
	Metrics *metrics.Jobs
	Now     func() time.Time

	cfg     atomic.Pointer[Config]
	mu      sync.Mutex
	runners map[uint64]*runner
	leading bool
}

type runner struct {
	job    string
	cancel context.CancelFunc
	done   chan struct{}
}

func (s *Scheduler) SetConfig(c *Config) { s.cfg.Store(c) }

// Config is the config in use.
func (s *Scheduler) Config() *Config { return s.cfg.Load() }

func (s *Scheduler) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Run ticks until ctx ends, then stops every run this proxy runs.
func (s *Scheduler) Run(ctx context.Context) {
	t := time.NewTicker(tickEvery)
	defer t.Stop()
	defer s.stopAll()
	for {
		s.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Scheduler) stopAll() {
	s.mu.Lock()
	rs := slices.Collect(maps.Values(s.runners))
	s.mu.Unlock()
	for _, r := range rs {
		r.cancel()
		<-r.done
	}
}

func (s *Scheduler) stop(id uint64) {
	s.mu.Lock()
	r := s.runners[id]
	s.mu.Unlock()
	if r != nil {
		r.cancel()
		<-r.done
	}
}

func (s *Scheduler) running(id uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.runners[id]
	return ok
}

func (s *Scheduler) apply(ctx context.Context, op jobstate.Op) (jobstate.Result, error) {
	res, err := s.Store.ApplyJob(ctx, op)
	if err == nil && res.Err != "" {
		err = errors.New(res.Err)
	}
	return res, err
}

// tick does one round: nothing unless this proxy leads with a valid lease; then the
// starts that are due, and a runner for every run that has none.
func (s *Scheduler) tick(ctx context.Context) {
	cfg := s.cfg.Load()
	if cfg == nil {
		return
	}
	if !s.Store.IsLeader() {
		if s.leading {
			s.Log.Info("not the leader any more; stopping the job runs this proxy ran")
		}
		s.leading = false
		s.stopAll()
		return
	}
	if !s.leading {
		bctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := s.Store.Barrier(bctx)
		cancel()
		if err != nil {
			s.Log.Warn("job scheduler: the leader's table is not caught up yet", "err", err)
			return
		}
		s.leading = true
	}
	if ok, _ := s.Store.LeaseValid(); !ok {
		return
	}
	now := s.now()
	st := s.Store.Jobs()
	for _, name := range sortedNames(cfg.Jobs) {
		s.schedule(ctx, cfg, cfg.Jobs[name], st.Jobs[name], now)
	}
	st = s.Store.Jobs()
	for _, name := range slices.Sorted(maps.Keys(st.Jobs)) {
		r := st.Jobs[name].Current
		if r == nil || r.Status != jobstate.Running {
			continue
		}
		job, ok := cfg.Jobs[name]
		if !ok {
			s.stop(r.ID)
			if _, err := s.apply(ctx, jobstate.Op{Kind: jobstate.OpEnd, Job: name, Run: r.ID, At: s.now(), Status: jobstate.Canceled}); err != nil {
				s.Log.Warn("job run of a job no longer configured could not be canceled", "job", name, "run", r.ID, "err", err)
			} else {
				s.Log.Info("job run canceled: the job is no longer configured", "job", name, "run", r.ID)
			}
			continue
		}
		if !s.running(r.ID) {
			s.launch(ctx, cfg, job, r.ID)
		}
	}
}

// schedule starts job when a start time has come that it has not had yet, or skips that
// start while a run is still going. A start counts until catchUp after its time.
func (s *Scheduler) schedule(ctx context.Context, cfg *Config, job Job, st *jobstate.Job, now time.Time) {
	base := now.Add(-catchUp)
	var current *jobstate.Run
	if st != nil {
		if st.LastSlot.After(base) {
			base = st.LastSlot
		}
		current = st.Current
	}
	slot := job.Schedule.Next(base.In(cfg.Location))
	if slot.IsZero() || slot.After(now) {
		return
	}
	if current == nil {
		res, err := s.apply(ctx, jobstate.Op{Kind: jobstate.OpStart, Job: job.Name, Trigger: jobstate.Scheduled, Slot: slot, At: now})
		if err == nil {
			s.Log.Info("job run started", "job", job.Name, "run", res.Run.ID, "slot", slot)
			return
		}
		if !res.Busy {
			s.Log.Warn("job run could not start", "job", job.Name, "slot", slot, "err", err)
			return
		}
	}
	if _, err := s.apply(ctx, jobstate.Op{Kind: jobstate.OpSkip, Job: job.Name, Slot: slot, At: now}); err != nil {
		s.Log.Warn("job start could not be skipped", "job", job.Name, "slot", slot, "err", err)
		return
	}
	going := uint64(0)
	if current != nil {
		going = current.ID
	}
	s.Log.Warn("job start skipped: the last run is still going", "job", job.Name, "slot", slot, "running", going)
}

func (s *Scheduler) launch(ctx context.Context, cfg *Config, job Job, id uint64) {
	rctx, cancel := context.WithCancel(ctx)
	r := &runner{job: job.Name, cancel: cancel, done: make(chan struct{})}
	s.mu.Lock()
	if s.runners == nil {
		s.runners = map[uint64]*runner{}
	}
	s.runners[id] = r
	s.mu.Unlock()
	go func() {
		defer close(r.done)
		defer func() {
			s.mu.Lock()
			delete(s.runners, id)
			s.mu.Unlock()
			cancel()
		}()
		(&run{s: s, cfg: cfg, job: job, id: id, log: s.Log.With("job", job.Name, "run", id)}).execute(rctx)
	}()
}

func sortedNames(m map[string]Job) []string { return slices.Sorted(maps.Keys(m)) }

// canonRouter routes each user of a chunk by the user its userdb reply names and the
// route its fields ask for.
type canonRouter struct {
	ctx   context.Context
	r     route.Router
	users map[string]doveadm.Canon
}

func (c canonRouter) Route(user string) (route.Backend, error) {
	return doveadm.RouteCanon(c.ctx, c.r, c.users[user])
}

// run is one runner of one run.
type run struct {
	s    *Scheduler
	cfg  *Config
	job  Job
	id   uint64
	log  *slog.Logger
	cur  *jobstate.Run
	user map[string]string
}

type entry struct{ key, user string }

func (r *run) op(ctx context.Context, op jobstate.Op) (jobstate.Result, error) {
	op.Job, op.Run = r.job.Name, r.id
	return r.s.apply(ctx, op)
}

// execute takes the run, runs its chunks from the cursor on, then the users it skipped
// for a move, and ends it. It returns early, leaving the run going for the next runner,
// when ctx ends or the leader's table refuses a step.
func (r *run) execute(ctx context.Context) {
	before := 0
	if st := r.s.Store.Jobs().Jobs[r.job.Name]; st != nil && st.Current != nil && st.Current.ID == r.id {
		before = st.Current.Failures
	}
	res, err := r.op(ctx, jobstate.Op{Kind: jobstate.OpTake, At: r.s.now()})
	if err != nil {
		r.log.Warn("job run could not be taken", "err", err)
		return
	}
	r.cur = res.Run
	if r.cur.Takes > 1 {
		r.s.Metrics.User(r.job.Name, "failed", r.cur.Failures-before)
		r.log.Info("job run resumed", "cursor", r.cur.Cursor, "done", r.cur.Done, "failures", r.cur.Failures, "interrupted", r.cur.Failures-before)
	}
	list, ok := r.users(ctx)
	if !ok {
		return
	}
	for !r.cur.Retry {
		var pending []string
		for _, e := range list {
			if e.key > r.cur.From && e.key <= r.cur.Cursor {
				if _, started := r.cur.Started[e.key]; !started {
					pending = append(pending, e.user)
				}
			}
		}
		if len(pending) > 0 && !r.chunk(ctx, pending) {
			return
		}
		i, _ := slices.BinarySearchFunc(list, r.cur.Cursor, func(e entry, k string) int { return strings.Compare(e.key, k) })
		for i < len(list) && list[i].key <= r.cur.Cursor {
			i++
		}
		rest := list[i:]
		if len(rest) == 0 {
			break
		}
		next := rest[:min(chunkSize, len(rest))]
		res, err = r.op(ctx, jobstate.Op{Kind: jobstate.OpChunk, From: r.cur.Cursor, Cursor: next[len(next)-1].key, Users: len(list)})
		if err != nil {
			r.log.Warn("job run stopped: the next chunk was refused", "err", err)
			return
		}
		r.cur = res.Run
	}
	if st := r.s.Store.Jobs().Jobs[r.job.Name]; st != nil && st.Current != nil && st.Current.ID == r.id {
		r.cur = st.Current
	}
	if len(r.cur.Moving) > 0 {
		res, err = r.op(ctx, jobstate.Op{Kind: jobstate.OpRetry})
		if err != nil {
			r.log.Warn("job run stopped: the retry pass was refused", "err", err)
			return
		}
		r.cur = res.Run
		var pending []string
		for _, k := range r.cur.Moving {
			if _, started := r.cur.Started[k]; !started {
				u := r.user[k]
				if u == "" {
					u = k
				}
				pending = append(pending, u)
			}
		}
		r.log.Info("job run retries the users that were being moved", "users", len(pending))
		if len(pending) > 0 && !r.chunk(ctx, pending) {
			return
		}
	}
	res, err = r.op(ctx, jobstate.Op{Kind: jobstate.OpEnd, At: r.s.now()})
	if err != nil {
		r.log.Warn("job run could not end", "err", err)
		return
	}
	end := res.Run
	r.s.Metrics.RunEnded(r.job.Name, end.End.Sub(end.Start))
	r.log.Info("job run ended", "status", end.Status, "users", end.Users, "done", end.Done, "failures", end.Failures,
		"took", end.End.Sub(end.Start).Round(time.Millisecond).String())
}

// users lists the run's users, sorted by routing key, retrying while the listing fails.
func (r *run) users(ctx context.Context) ([]entry, bool) {
	for {
		if ok, why := r.s.Store.LeaseValid(); !ok {
			r.log.Warn("job run stopped: no lease", "reason", why)
			return nil, false
		}
		var known []string
		if r.cfg.Known != nil {
			known = r.cfg.Known()
		}
		users, err := fanout.Users(ctx, r.cfg.Lister, known, r.job.Users)
		if err == nil {
			list := make([]entry, 0, len(users))
			r.user = make(map[string]string, len(users))
			for _, u := range users {
				if doveadm.MaskName(u) {
					r.log.Warn("job user skipped: "+doveadm.MaskNameReason, "user", u)
					continue
				}
				e := entry{route.NormalizeUser(u), u}
				list = append(list, e)
				r.user[e.key] = u
			}
			return list, true
		}
		r.log.Warn("job run could not list its users; trying again", "err", err, "in", listRetry)
		select {
		case <-ctx.Done():
			return nil, false
		case <-time.After(listRetry):
		}
	}
}

type outcome struct {
	skip bool
	ok   bool
	err  string
}

// waitStorage holds the run while the storage check fails in a pool that holds the
// mail of one of users, and reports false when ctx ends or the lease goes first.
func (r *run) waitStorage(ctx context.Context, users []string) bool {
	if r.cfg.StorageFails == nil || !r.cfg.StorageFails(users) {
		return true
	}
	r.log.Warn("job run paused: the storage check fails in a pool of its next users")
	for {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(storageWait):
		}
		if ok, why := r.s.Store.LeaseValid(); !ok {
			r.log.Warn("job run stopped: no lease", "reason", why)
			return false
		}
		if !r.cfg.StorageFails(users) {
			r.log.Info("job run resumed: the storage check passes")
			return true
		}
	}
}

// chunk runs users through the fan-out. Each user's start goes into the log before its
// command runs, and its result after. It reports false when the run has to stop.
func (r *run) chunk(ctx context.Context, users []string) bool {
	if ok, why := r.s.Store.LeaseValid(); !ok {
		r.log.Warn("job run stopped: no lease", "reason", why)
		return false
	}
	if !r.waitStorage(ctx, users) {
		return false
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var stopped atomic.Bool
	stop := func(why string, err error) {
		if !stopped.Swap(true) {
			r.log.Warn("job run stopped: "+why, "err", err)
		}
		cancel()
	}
	// Each user is looked up first, as doveadm_mail_all_users does, and routes by the
	// user the reply names. A user the userdb does not know is skipped and counts as
	// done, as one its backend no longer knows; a failed lookup is the user's failure.
	router := canonRouter{ctx: cctx, r: r.cfg.Router, users: map[string]doveadm.Canon{}}
	var found []string
	for _, u := range users {
		canon, err := doveadm.LookupUser(cctx, r.cfg.Userdb, u)
		ur := jobstate.UserResult{User: route.NormalizeUser(u)}
		switch {
		case err == nil:
			router.users[u] = canon
			found = append(found, u)
			continue
		case errors.Is(err, doveadm.ErrNoUser):
			ur.OK = true
		case cctx.Err() != nil:
			return false
		default:
			if ok, why := r.s.Store.LeaseValid(); !ok {
				stop("no lease", errors.New(why))
				return false
			}
			ur.Error = err.Error()
		}
		if _, err := r.op(cctx, jobstate.Op{Kind: jobstate.OpFinish, Results: []jobstate.UserResult{ur}}); err != nil {
			stop("a user's result was refused", err)
			return false
		}
		if ur.OK {
			r.s.Metrics.User(r.job.Name, "done", 1)
			r.log.Info("job user no longer exists; skipping it", "user", u)
		} else {
			r.s.Metrics.User(r.job.Name, "failed", 1)
			r.log.Warn("job user failed", "user", u, "err", ur.Error)
		}
	}
	sl := &slots{per: max(r.job.PerBackend, 1), m: map[string]chan struct{}{}}
	fanout.Run(cctx, fanout.Options[outcome]{Router: router, PerBackend: r.job.PerBackend,
		Hold: func(user string, b route.Backend) (func(), bool) {
			return r.cfg.InFlight.HoldAt(r.cfg.Router, router.users[user].User, b)
		},
		Do: func(ctx context.Context, user string, b route.Backend) (outcome, error) {
			res, err := r.op(ctx, jobstate.Op{Kind: jobstate.OpBegin, User: route.NormalizeUser(user)})
			if err != nil {
				stop("a user's start was refused", err)
				return outcome{skip: true}, nil
			}
			if res.Already {
				return outcome{skip: true}, nil
			}
			return r.inPools(ctx, sl, user, router.users[user].User, b), nil
		}}, found, func(fr fanout.Result[outcome]) {
		key := route.NormalizeUser(fr.User)
		ur := jobstate.UserResult{User: key}
		switch {
		case fr.Err == nil && fr.Value.skip:
			return
		case fr.Err == nil:
			ur.OK, ur.Error = fr.Value.ok, fr.Value.err
		case errors.Is(fr.Err, route.ErrMoving):
			ur.Moving = true
		case cctx.Err() != nil:
			return
		default:
			if ok, why := r.s.Store.LeaseValid(); !ok {
				stop("no lease", errors.New(why))
				return
			}
			ur.Error = fr.Err.Error()
		}
		if _, err := r.op(cctx, jobstate.Op{Kind: jobstate.OpFinish, Results: []jobstate.UserResult{ur}}); err != nil {
			stop("a user's result was refused", err)
			return
		}
		switch {
		case ur.Moving:
			r.log.Info("job user skipped while being moved; it is retried at the end of the run", "user", fr.User)
		case ur.OK:
			r.s.Metrics.User(r.job.Name, "done", 1)
		default:
			r.s.Metrics.User(r.job.Name, "failed", 1)
			r.log.Warn("job user failed", "user", fr.User, "backend", fr.Backend, "err", ur.Error)
		}
	})
	return !stopped.Load() && ctx.Err() == nil
}

const exNoUser = "-NOUSER"

// slots holds per places on each backend, one for each command that runs there,
// whether the backend is the user's own or that of another pool that holds its mail.
type slots struct {
	per int
	mu  sync.Mutex
	m   map[string]chan struct{}
}

func (s *slots) take(ctx context.Context, id string) (func(), error) {
	s.mu.Lock()
	c := s.m[id]
	if c == nil {
		c = make(chan struct{}, s.per)
		s.m[id] = c
	}
	s.mu.Unlock()
	select {
	case c <- struct{}{}:
		return func() { <-c }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// inPools runs the job's command for user on b, its own backend, and then on the backend
// of each other pool that holds its mail, as Pools gives them for canon. A pool with no
// backend up fails the user.
func (r *run) inPools(ctx context.Context, sl *slots, user, canon string, b route.Backend) outcome {
	out := r.command(ctx, sl, user, b)
	if !out.ok || r.cfg.Pools == nil {
		return out
	}
	ts := r.cfg.Pools([]string{canon})[route.NormalizeUser(canon)]
	for _, t := range ts[min(1, len(ts)):] {
		if t.Backend.ID == "" {
			return outcome{err: fmt.Sprintf("no backend of pool %s, which holds the user's mail too, is up", t.Pool)}
		}
		if o := r.command(ctx, sl, user, t.Backend); !o.ok {
			return o
		}
	}
	return out
}

// command runs the job's command for user on b once b has a free slot in sl. A user
// its backend no longer knows counts as done, as Dovecot's own all-users run skips it.
func (r *run) command(ctx context.Context, sl *slots, user string, b route.Backend) outcome {
	done, err := sl.take(ctx, b.ID)
	if err != nil {
		return outcome{err: err.Error()}
	}
	defer done()
	rep, err := r.cfg.Doveadm.RunWith(ctx, r.job.Commands, b, user, r.job.Command)
	switch {
	case err != nil:
		return outcome{err: err.Error()}
	case rep.OK():
		return outcome{ok: true}
	case rep.Status == exNoUser:
		r.log.Info("job user no longer exists; skipping it", "user", user, "backend", b.ID)
		return outcome{ok: true}
	}
	msg := "doveadm " + rep.Status
	if l := firstLogLine(rep.Log); l != "" {
		msg += ": " + l
	}
	return outcome{err: msg}
}

// firstLogLine is the first line of a log channel's bytes without its level byte, cut
// to 200 bytes.
func firstLogLine(b []byte) string {
	s, _, _ := strings.Cut(string(b), "\n")
	if len(s) > 0 && s[0] < ' ' {
		s = s[1:]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
