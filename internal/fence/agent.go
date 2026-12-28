// Package fence is the fence agent that runs next to each Dovecot backend. It holds a
// backend lease from the proxies' cluster, keeps a copy of the backend's users fed by
// the leader, answers the backend's Lua userdb from that copy, checks the mail
// storage, and self-fences when it loses the lease.
package fence

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"dovproxy/internal/cluster"
	"dovproxy/internal/config"
	"dovproxy/internal/route"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// RPC is the agent's link to the leader; cluster.AgentClient is one. Renew gives the
// leader's commit index, its lease TTL, and whether its table holds the lease as
// expired.
type RPC interface {
	Renew(ctx context.Context, rep func() cluster.AgentReport) (uint64, time.Duration, bool, error)
	Watch(ctx context.Context, req cluster.WatchRequest) (cluster.WatchResponse, error)
}

// Options are what New needs.
type Options struct {
	Fence   config.Fence
	TTL     time.Duration
	RPC     RPC
	Dovecot LocalDovecot
	Log     *slog.Logger
	// Registry gets the agent's metrics; nil makes a registry of its own.
	Registry *prometheus.Registry

	kill func(pid int) error
}

type grant struct {
	epoch uint64
	start time.Time
}

// Agent is one backend's fence agent.
type Agent struct {
	o     Options
	id    string
	log   *slog.Logger
	lease *cluster.Lease
	store *storageCheck
	m     *metrics
	reg   *prometheus.Registry
	start time.Time

	mu     sync.Mutex
	users  map[string]uint64
	index  uint64
	wake   chan struct{}
	grants map[string]grant
	pg     poolGrants

	anvil     atomic.Pointer[string]
	leaderTTL atomic.Int64
	// lapsed makes every check a no. It is set when the lease lapses and cleared once
	// the lease is valid, no self-fence is pending, and the lease ends after
	// untilAtFlag and at or after flagEnd.
	lapsed atomic.Bool
	// After a lapse a renewal's flag started, flagEnd is the flag's time plus the
	// effective TTL and untilAtFlag the lease's end then, so only a renewal sent after
	// the flag clears lapsed. Zero for none.
	flagEnd, untilAtFlag time.Time
	// pending is the number of the lapse whose self-fence has not succeeded yet, 0
	// for none. lapses counts the lapses.
	pending atomic.Uint64
	lapses  atomic.Uint64
	fencing atomic.Bool
	// lapseWake wakes the monitor for a lapse it did not see itself.
	lapseWake chan struct{}
	// fenceErr and kickErr are the last self-fence and kick failures logged, so a
	// failure that repeats every second is logged once. Only the one self-fence in
	// flight touches them.
	fenceErr, kickErr string
}

func New(o Options) *Agent {
	if o.Dovecot == nil {
		o.Dovecot = noDovecot{}
	}
	if o.kill == nil {
		o.kill = func(pid int) error { return syscall.Kill(pid, syscall.SIGKILL) }
	}
	a := &Agent{o: o, id: o.Fence.ID, log: o.Log, users: map[string]uint64{}, wake: make(chan struct{}), grants: map[string]grant{},
		reg: o.Registry, start: time.Now(), lapseWake: make(chan struct{}, 1)}
	if a.reg == nil {
		a.reg = prometheus.NewRegistry()
	}
	a.m = newMetrics(a)
	a.reg.MustRegister(a.m)
	a.store = newStorageCheck(a.id, o.Fence.Storage.Path, o.Fence.Storage.Interval, o.Fence.Storage.Timeout, a.m.storageCheck)
	a.lease = cluster.NewLease(func() time.Duration { return o.TTL }, a.renew, a.waitIndex, nil)
	a.store.changed = a.lease.RenewNow
	none := ""
	a.anvil.Store(&none)
	a.lapsed.Store(true)
	return a
}

// renew runs one renewal. When the leader's table holds the lease as expired while
// this agent still holds it, the agent self-fences before the renewal counts: its
// clock missed the lapse. It answers no until a renewal sent after this one counts.
func (a *Agent) renew(ctx context.Context) (uint64, time.Duration, error) {
	idx, ttl, expired, err := a.o.RPC.Renew(ctx, func() cluster.AgentReport {
		return cluster.AgentReport{ID: a.id, Storage: a.store.report(), Dovecot: *a.anvil.Load(), Listener: a.o.Fence.Doveadm.Listener}
	})
	if err == nil && ttl > 0 {
		a.leaderTTL.Store(int64(ttl))
	}
	if err == nil && expired {
		a.mu.Lock()
		now := time.Now()
		if ok, until, _ := a.lease.Valid(now); ok && !a.lapsed.Load() {
			eff := a.o.TTL
			if ttl > 0 {
				eff = min(eff, ttl)
			}
			a.flagEnd, a.untilAtFlag = now.Add(eff), until
			a.lapseLocked(now, "the leader's table holds the lease as expired")
		}
		a.mu.Unlock()
	}
	return idx, ttl, err
}

// watchTimeout bounds one long poll: the leader holds it for half its lease TTL, and
// a poll to a leader that died gets a tenth more.
func (a *Agent) watchTimeout() time.Duration {
	ttl := time.Duration(a.leaderTTL.Load())
	if ttl <= 0 {
		ttl = a.o.TTL
	}
	return ttl/2 + ttl/10
}

// waitIndex returns once the copy has reached idx.
func (a *Agent) waitIndex(ctx context.Context, idx uint64) error {
	for {
		a.mu.Lock()
		ch, cur := a.wake, a.index
		a.mu.Unlock()
		if cur >= idx {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

// apply brings the copy up to resp. A user that leaves the backend or changes epoch
// ends its grant.
func (a *Agent) apply(resp cluster.WatchResponse) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	mine := func(u cluster.AgentUser) bool { return u.Backend == a.id && u.State == cluster.StateActive }
	if resp.Reset {
		next := map[string]uint64{}
		for _, u := range resp.Users {
			if mine(u) {
				next[u.User] = u.Epoch
			}
		}
		for u := range a.grants {
			if e, ok := next[u]; !ok || e != a.grants[u].epoch {
				a.endGrantLocked(u, now, "moved")
			}
		}
		a.users = next
	} else {
		for _, u := range resp.Users {
			if mine(u) {
				if g, ok := a.grants[u.User]; ok && g.epoch != u.Epoch {
					a.endGrantLocked(u.User, now, "moved")
				}
				a.users[u.User] = u.Epoch
			} else {
				delete(a.users, u.User)
				a.endGrantLocked(u.User, now, "moved")
			}
		}
	}
	a.applyPoolsLocked(resp)
	if resp.Reset || resp.Index > a.index {
		a.index = resp.Index
	}
	close(a.wake)
	a.wake = make(chan struct{})
}

// endGrantLocked ends user's grant at now, or at the lease's end if that came first,
// and never before the grant started.
func (a *Agent) endGrantLocked(user string, now time.Time, why string) {
	g, ok := a.grants[user]
	if !ok {
		return
	}
	delete(a.grants, user)
	if valid, until, _ := a.lease.Valid(now); !valid && !until.IsZero() && until.Before(now) {
		now = until
	}
	if now.Before(g.start) {
		now = g.start
	}
	a.log.Info("fence grant ended", "user", user, "backend", a.id, "epoch", g.epoch,
		"start", g.start.Format(time.RFC3339Nano), "end", now.Format(time.RFC3339Nano), "why", why)
}

// Check answers the backend's fence check: the epoch at which this backend owns user,
// or false with the reason.
func (a *Agent) Check(user string) (uint64, bool, string) { return a.CheckProtocol(user, "") }

// CheckProtocol answers the fence check for a lookup of protocol. With a valid lease,
// doveadm also gets a yes for a user of the mirror pool and for a user whose move
// copies the mail to this backend's pool.
func (a *Agent) CheckProtocol(user, protocol string) (uint64, bool, string) {
	key := route.NormalizeUser(user)
	if ok, _, why := a.lease.Valid(time.Now()); !ok || a.lapsed.Load() {
		if why == "" {
			why = "the lease lapsed"
		}
		a.m.check(false)
		return 0, false, "no valid lease: " + why
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if ok, _, _ := a.lease.Valid(now); !ok || a.lapsed.Load() {
		a.m.check(false)
		return 0, false, "no valid lease: the lease lapsed"
	}
	e, ok := a.users[key]
	if !ok {
		if protocol == doveadmProtocol {
			if de, dok := a.doveadmGrantLocked(key); dok {
				a.m.check(true)
				return de, true, ""
			}
		}
		a.m.check(false)
		return 0, false, "not assigned to this backend"
	}
	if g, open := a.grants[key]; !open || g.epoch != e {
		a.grants[key] = grant{epoch: e, start: now}
		a.log.Info("fence grant started", "user", key, "backend", a.id, "epoch", e, "start", now.Format(time.RFC3339Nano))
	}
	a.m.check(true)
	return e, true, ""
}

// watch keeps the copy current through long polls on the leader.
func (a *Agent) watch(ctx context.Context) {
	fails := 0
	for ctx.Err() == nil {
		a.mu.Lock()
		idx := a.index
		if a.pg.reset || fails > 0 {
			idx = 0
		}
		a.mu.Unlock()
		wctx, cancel := context.WithTimeout(ctx, a.watchTimeout())
		resp, err := a.o.RPC.Watch(wctx, cluster.WatchRequest{ID: a.id, Index: idx})
		cancel()
		if err != nil {
			fails++
			if fails == 1 || fails%50 == 0 {
				a.log.Warn("watch on the leader failed", "err", err)
			}
			sleep(ctx, min(time.Duration(fails)*100*time.Millisecond, time.Second))
			continue
		}
		fails = 0
		a.apply(resp)
	}
}

// monitor self-fences the moment the lease lapses: it answers no to every check, ends
// every grant at the lease's end, kicks every user on the backend and kills each mail
// process doveadm who still lists. With no lease from the start, the lapse comes one
// TTL after start. After a lapse the agent answers no until one self-fence has
// succeeded, and a self-fence that fails runs again until one does, whether or not
// the lease came back. After a lapse a renewal's flag started, it also answers no
// until the lease ends after untilAtFlag and at or after flagEnd.
func (a *Agent) monitor(ctx context.Context) {
	held := false
	for ctx.Err() == nil {
		a.mu.Lock()
		now := time.Now()
		ok, until, why := a.lease.Valid(now)
		switch {
		case ok:
			held = true
			if a.pending.Load() == 0 && until.After(a.untilAtFlag) && !until.Before(a.flagEnd) && a.lapsed.Swap(false) {
				a.flagEnd, a.untilAtFlag = time.Time{}, time.Time{}
				a.log.Info("lease valid; answering fence checks", "until", until)
			}
		case until.IsZero() && a.lapses.Load() == 0 && now.Before(a.start.Add(a.o.TTL)):
		case held || a.lapses.Load() == 0:
			held = false
			end := now
			if !until.IsZero() && until.Before(now) {
				end = until
			}
			a.lapseLocked(end, why)
		}
		a.mu.Unlock()
		if p := a.pending.Load(); p != 0 && a.fencing.CompareAndSwap(false, true) {
			go func() {
				defer a.fencing.Store(false)
				if err := a.kickAndKill(ctx); err != nil {
					if msg := err.Error(); msg != a.fenceErr {
						a.fenceErr = msg
						a.log.Error("self-fence failed; it runs again every second, and fence checks get no until one succeeds", "err", err)
					}
					sleep(ctx, time.Second)
					return
				}
				a.fenceErr, a.kickErr = "", ""
				if a.pending.CompareAndSwap(p, 0) {
					a.m.selfFences.Inc()
				}
			}()
		}
		if ok && a.pending.Load() == 0 && !a.lapsed.Load() {
			select {
			case <-ctx.Done():
			case <-time.After(until.Sub(now)):
			case <-a.lapseWake:
			}
		} else {
			sleep(ctx, 100*time.Millisecond)
		}
	}
}

// lapseLocked starts a self-fence: every check gets no until one self-fence has
// succeeded, and every grant ends at end.
func (a *Agent) lapseLocked(end time.Time, why string) {
	a.lapsed.Store(true)
	a.pending.Store(a.lapses.Add(1))
	for u := range a.grants {
		a.endGrantLocked(u, end, "lease lapsed")
	}
	a.log.Warn("self-fencing: the lease lapsed", "reason", why)
	select {
	case a.lapseWake <- struct{}{}:
	default:
	}
}

// kickAndKill kicks every user with one doveadm kick of the mask "*", then lists the
// mail processes doveadm who still shows and kills each. It fails when the list
// cannot be read or a process that still runs cannot be killed.
func (a *Agent) kickAndKill(ctx context.Context) error {
	kctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	kicked, err := a.o.Dovecot.KickAll(kctx)
	cancel()
	if err != nil && err.Error() != a.kickErr {
		a.kickErr = err.Error()
		a.log.Warn("self-fence: kick failed", "err", err)
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	procs, err := a.o.Dovecot.Processes(pctx)
	if err != nil {
		return err
	}
	killed := 0
	var errs []error
	for _, p := range procs {
		if p.PID <= 1 || p.PID == syscall.Getpid() {
			continue
		}
		if err := a.o.kill(p.PID); err != nil {
			if errors.Is(err, syscall.ESRCH) {
				continue
			}
			a.log.Warn("self-fence: kill failed", "pid", p.PID, "user", p.User, "service", p.Service, "err", err)
			errs = append(errs, fmt.Errorf("pid %d: %w", p.PID, err))
			continue
		}
		killed++
		a.log.Warn("self-fence: killed a mail process", "pid", p.PID, "user", p.User, "service", p.Service)
	}
	if len(errs) > 0 {
		return fmt.Errorf("kill: %w", errors.Join(errs...))
	}
	a.log.Warn("self-fenced", "sessions_kicked", kicked, "processes_killed", killed)
	return nil
}

// watchAnvil reads anvil's PID every TTL/5 for the renewals; Dovecot restarted when it
// changes.
func (a *Agent) watchAnvil(ctx context.Context) {
	for ctx.Err() == nil {
		cctx, cancel := context.WithTimeout(ctx, time.Second)
		pid, err := a.o.Dovecot.AnvilPID(cctx)
		cancel()
		v := ""
		if err == nil && pid > 0 {
			v = strconv.Itoa(pid)
		}
		a.anvil.Store(&v)
		sleep(ctx, a.o.TTL/5)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

const maxUser = 1024

// Handler serves the Lua userdb's fence check: POST /fence with the user as the body
// and the lookup's protocol in the query parameter protocol. A yes is 200 with the
// epoch; every other answer is 403.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /fence", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxUser))
		user := strings.TrimSpace(string(b))
		w.Header().Set("Content-Type", "text/plain")
		if err != nil || user == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "no: bad request\n")
			return
		}
		e, ok, why := a.CheckProtocol(user, r.URL.Query().Get("protocol"))
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "no: "+why+"\n")
			return
		}
		_, _ = io.WriteString(w, strconv.FormatUint(e, 10))
	})
	return mux
}

// Run runs the agent until ctx ends. It binds fence.listen and fence.metrics.listen
// first and returns their errors.
func (a *Agent) Run(ctx context.Context) error {
	var lc net.ListenConfig
	fl, err := lc.Listen(ctx, "tcp", a.o.Fence.Listen)
	if err != nil {
		return err
	}
	ml, err := lc.Listen(ctx, "tcp", a.o.Fence.Metrics.Listen)
	if err != nil {
		_ = fl.Close()
		return err
	}
	fsrv := &http.Server{Handler: a.Handler(), ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second,
		ErrorLog: slog.NewLogLogger(a.log.Handler(), slog.LevelDebug)}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(a.reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	msrv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if serr := fsrv.Serve(fl); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			a.log.Error("fence listener failed", "err", serr)
		}
	}()
	go func() {
		if serr := msrv.Serve(ml); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			a.log.Error("metrics listener failed", "err", serr)
		}
	}()
	a.log.Info("fence agent running", "backend", a.id, "fence_listen", fl.Addr().String(), "metrics_listen", ml.Addr().String(),
		"storage", a.store.dir)
	var wg sync.WaitGroup
	for _, f := range []func(context.Context){a.watch, a.lease.Run, a.monitor, a.watchAnvil,
		func(ctx context.Context) { a.store.run(ctx, a.log.Warn) }} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f(ctx)
		}()
	}
	<-ctx.Done()
	a.lapsed.Store(true)
	a.mu.Lock()
	now := time.Now()
	for u := range a.grants {
		a.endGrantLocked(u, now, "agent stopped")
	}
	a.mu.Unlock()
	_ = fsrv.Close()
	_ = msrv.Close()
	wg.Wait()
	return nil
}
