package bans

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/config"
	"dovproxy/internal/metrics"
	"dovproxy/internal/route"
)

// commitTimeout bounds a ban's or a known-good pair's write.
const commitTimeout = 10 * time.Second

// SourceAdmin is the source of a ban an admin added.
const SourceAdmin = "admin"

// Engine applies the bans block to the logins and connections of one proxy. A nil
// Engine, or one without a bans block, bans nothing.
type Engine struct {
	// ID names this proxy as the source of the bans it starts.
	ID      string
	Log     *slog.Logger
	Metrics *metrics.Bans
	Table   Table
	Good    GoodStore
	Counts  Counter
	// Leader reports whether this proxy logs the ends of bans; nil logs every one.
	Leader func() bool
	// Timeout bounds the known-good lookups on one login's path, all of them together;
	// 0 sets no bound.
	Timeout time.Duration
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	cfg  atomic.Pointer[config.Bans]
	mu   sync.Mutex
	busy map[string]bool
	// amu orders starting background work against Wait and Stop.
	amu      sync.Mutex
	stopped  bool
	wg       sync.WaitGroup
	tick     sync.WaitGroup
	ctx      context.Context
	cancel   context.CancelFunc
	initOnce sync.Once
	failing  atomic.Bool
	last     time.Time
}

func (e *Engine) init() {
	e.initOnce.Do(func() {
		e.busy = map[string]bool{}
		e.ctx, e.cancel = context.WithCancel(context.Background())
		if e.Log == nil {
			e.Log = slog.New(slog.DiscardHandler)
		}
	})
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// SetConfig applies a loaded bans block; nil turns bans off. A block that turns bans on
// first syncs a Syncer table once.
func (e *Engine) SetConfig(b *config.Bans) {
	e.init()
	if b == nil {
		e.cfg.Store(nil)
		return
	}
	c := *b
	if e.cfg.Load() == nil {
		e.syncTable()
	}
	e.cfg.Store(&c)
}

func (e *Engine) conf() *config.Bans {
	if e == nil {
		return nil
	}
	return e.cfg.Load()
}

// On reports whether bans are on.
func (e *Engine) On() bool { return e.conf() != nil }

// Reply is bans.reply, or "" with bans off.
func (e *Engine) Reply() string {
	if c := e.conf(); c != nil {
		return c.Reply
	}
	return ""
}

// Addr is the address the bans count for a client: with bans.forwarded_ip the address a
// trusted host forwarded, which is the connecting one when it forwarded none, and
// without it the connecting one.
func (e *Engine) Addr(forwarded, connecting netip.Addr) netip.Addr {
	c := e.conf()
	if c != nil && c.ForwardedIP {
		return forwarded.Unmap()
	}
	return connecting.Unmap()
}

func prefixOf(a netip.Addr, p config.BanPrefix) netip.Prefix {
	a = a.Unmap().WithZone("")
	bits := p.IPv6
	if a.Is4() {
		bits = p.IPv4
	}
	r, _ := a.Prefix(bits)
	return r
}

// BanRange is the range a ban on a covers.
func BanRange(c *config.Bans, a netip.Addr) netip.Prefix { return prefixOf(a, c.Prefix) }

// GoodRange is the range a known-good pair of a covers.
func GoodRange(c *config.Bans, a netip.Addr) netip.Prefix { return prefixOf(a, c.KnownGood.Prefix) }

// skip reports whether the bans leave a alone: bans are off, a is no address, or the
// whitelist holds it.
func skip(c *config.Bans, a netip.Addr) bool {
	if c == nil || !a.IsValid() {
		return true
	}
	a = a.Unmap().WithZone("")
	for _, p := range c.WhitelistNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Wait is what Check leaves to Admit for one login. Kind is the kind of a range ban that
// refuses the login unless auth names a user known good from its address.
type Wait struct {
	Kind string
	// used is the time the login's known-good lookups took so far.
	used time.Duration
}

// lookupCtx bounds a known-good lookup of a login whose lookups took used so far.
func (e *Engine) lookupCtx(used time.Duration) (context.Context, context.CancelFunc) {
	if e.Timeout > 0 {
		return context.WithTimeout(context.Background(), e.Timeout-used)
	}
	return context.WithCancel(context.Background())
}

// known reports whether user is known good from a; a store that doesn't answer is a
// miss, and so is a login whose lookups used up the command timeout. A lookup cut short
// by what earlier lookups used is not the store failing.
func (e *Engine) known(c *config.Bans, user string, a netip.Addr, used time.Duration) bool {
	if user == "" || e.Timeout > 0 && used >= e.Timeout {
		return false
	}
	ctx, cancel := e.lookupCtx(used)
	defer cancel()
	now := e.now()
	seen, ok, err := e.Good.GoodSeen(ctx, user, GoodRange(c, a).String(), now)
	if used == 0 || !errors.Is(err, context.DeadlineExceeded) {
		e.answered(err)
	}
	return err == nil && ok && now.Sub(seen) < c.KnownGood.Keep.D()
}

// anyKnown reports whether any user is known good from a.
func (e *Engine) anyKnown(c *config.Bans, a netip.Addr) bool {
	ctx, cancel := e.lookupCtx(0)
	defer cancel()
	now := e.now()
	ok, err := e.Good.GoodAny(ctx, GoodRange(c, a).String(), now.Add(-c.KnownGood.Keep.D()), now)
	e.answered(err)
	return err == nil && ok
}

// answered logs the first failed call to the shared store after good ones, and the
// first good one after. A call the store refused as busy is neither.
func (e *Engine) answered(err error) {
	if errors.Is(err, ErrBusy) {
		return
	}
	if err != nil {
		if !e.failing.Swap(true) {
			e.Log.Warn("the bans' store does not answer; nothing is counted and no user is known good until it does", "err", err)
		}
		return
	}
	if e.failing.Swap(false) {
		e.Log.Info("the bans' store answers again")
	}
}

// CloseReply reports whether bans.reply close turns away a connection from a, before
// TLS: an ip or driveby ban holds on a's range.
func (e *Engine) CloseReply(proto string, a netip.Addr) bool {
	c := e.conf()
	if skip(c, a) || c.Reply != config.BanReplyClose {
		return false
	}
	b, ok := e.Table.RangeBanned(a, e.now())
	if !ok {
		return false
	}
	e.Metrics.Refused(proto, b.Kind)
	return true
}

// Check is a login's check before the auth cache and auth. refuse is the kind of a ban
// that refuses it now. wait.Kind is the kind of a range ban that applies unless the
// user, who isn't known yet, is known good from a; Admit decides once auth names the
// user.
func (e *Engine) Check(proto string, a netip.Addr) (refuse string, wait Wait) {
	c := e.conf()
	if skip(c, a) {
		return "", Wait{}
	}
	b, ok := e.Table.RangeBanned(a, e.now())
	if !ok {
		return "", Wait{}
	}
	if c.IP.SkipKnownGood {
		start := time.Now()
		if e.anyKnown(c, a) {
			return "", Wait{Kind: b.Kind, used: time.Since(start)}
		}
	}
	e.Metrics.Refused(proto, b.Kind)
	return b.Kind, Wait{}
}

// Admit is a login's check once auth or the auth cache named the user: accepted is a
// login auth accepted, and a false one a failed login. wait is what Check returned. It
// returns the kind of a ban that refuses the login, or "".
func (e *Engine) Admit(proto, user string, a netip.Addr, wait Wait, accepted bool) string {
	c := e.conf()
	if skip(c, a) {
		return ""
	}
	user = route.NormalizeUser(user)
	var kg *bool
	known := func() bool {
		if kg == nil {
			v := e.known(c, user, a, wait.used)
			kg = &v
		}
		return *kg
	}
	var let []string
	if wait.Kind != "" {
		if !known() {
			e.Metrics.Refused(proto, wait.Kind)
			return wait.Kind
		}
		let = append(let, wait.Kind)
	}
	if user != "" {
		if _, banned := e.Table.Banned(KindUser, user, e.now()); banned {
			if !c.User.SkipKnownGood || !known() {
				e.Metrics.Refused(proto, KindUser)
				return KindUser
			}
			let = append(let, KindUser)
		}
	}
	if accepted {
		for _, kind := range let {
			e.Metrics.LetThrough(proto, kind)
		}
	}
	return ""
}

// async runs fn in the background, unless the engine stopped.
func (e *Engine) async(fn func(ctx context.Context)) {
	e.init()
	e.amu.Lock()
	defer e.amu.Unlock()
	if e.stopped {
		return
	}
	e.wg.Go(func() { fn(e.ctx) })
}

func (e *Engine) claim(key string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.busy[key] {
		return false
	}
	e.busy[key] = true
	return true
}

func (e *Engine) release(key string) {
	e.mu.Lock()
	delete(e.busy, key)
	e.mu.Unlock()
}

// Failed counts a login auth refused for a wrong credential, which no ban refused.
// user is the user auth named, if any.
func (e *Engine) Failed(user string, a netip.Addr) {
	c := e.conf()
	if skip(c, a) {
		return
	}
	user = route.NormalizeUser(user)
	now := e.now()
	e.async(func(ctx context.Context) {
		if c.User.Failures > 0 && user != "" {
			if _, banned := e.Table.Banned(KindUser, user, now); !banned {
				n, err := e.Counts.UserFailure(ctx, user, now, c.User.Window.D(), c.User.Failures)
				e.answered(err)
				if err == nil {
					e.Metrics.Failure(KindUser)
					if n >= c.User.Failures {
						e.ban(ctx, Ban{Kind: KindUser, Target: user, Start: now, Until: now.Add(c.User.Ban.D()), Failures: n})
					}
				}
			}
		}
		if c.IP.Failures > 0 {
			if _, banned := e.Table.RangeBanned(a, now); !banned {
				rng := BanRange(c, a).String()
				fails, users, err := e.Counts.IPFailure(ctx, rng, user, now, c.IP.Window.D(), c.IP.Failures, c.IP.Users)
				e.answered(err)
				if err == nil {
					e.Metrics.Failure(KindIP)
					if fails >= c.IP.Failures && users >= c.IP.Users {
						e.ban(ctx, Ban{Kind: KindIP, Target: rng, Start: now, Until: now.Add(c.IP.Ban.D()), Failures: fails, Users: users})
					}
				}
			}
		}
	})
}

// DriveBy counts a connection from a that ended with no login auth answered.
func (e *Engine) DriveBy(proto, reason string, a netip.Addr) {
	c := e.conf()
	if skip(c, a) || c.DriveBy.Connections <= 0 {
		return
	}
	now := e.now()
	e.async(func(ctx context.Context) {
		if _, banned := e.Table.RangeBanned(a, now); banned {
			return
		}
		rng := BanRange(c, a).String()
		n, err := e.Counts.DriveBy(ctx, rng, now, c.DriveBy.Window.D(), c.DriveBy.Connections)
		e.answered(err)
		if err != nil {
			return
		}
		e.Metrics.DriveBy(proto, reason)
		if n >= c.DriveBy.Connections {
			e.ban(ctx, Ban{Kind: KindDriveBy, Target: rng, Start: now, Until: now.Add(c.DriveBy.Ban.D()), Connections: n})
		}
	})
}

// ban commits b, once at a time for its kind and target.
func (e *Engine) ban(ctx context.Context, b Ban) {
	key := b.Kind + "\x00" + b.Target
	if !e.claim(key) {
		return
	}
	defer e.release(key)
	b.Source = e.ID
	ctx, cancel := context.WithTimeout(ctx, commitTimeout)
	defer cancel()
	started, err := e.commit(ctx, b)
	if err != nil {
		e.Log.Warn("a ban could not be committed; the next count tries again", "kind", b.Kind, "target", b.Target, "err", err)
		return
	}
	e.answered(e.Counts.Reset(ctx, b.Kind, b.Target))
	if started && !e.tableStarts() {
		e.Metrics.Start(b.Kind)
		e.logStart(b)
	}
}

// commit commits b. The end of a ban an Ender table's start replaced is logged first.
func (e *Engine) commit(ctx context.Context, b Ban) (bool, error) {
	en, ok := e.Table.(Ender)
	if !ok {
		return e.Table.CommitBan(ctx, b)
	}
	started, replaced, err := en.StartBan(ctx, b)
	if replaced != nil {
		e.logEnd(*replaced, "expired")
	}
	return started, err
}

// tableStarts reports whether the table reports the bans it starts itself.
func (e *Engine) tableStarts() bool {
	_, ok := e.Table.(StartNotifier)
	return ok
}

// started logs and counts a ban the table reports it started, with bans on.
func (e *Engine) started(b Ban) {
	if e.conf() == nil {
		return
	}
	e.Metrics.Start(b.Kind)
	e.logStart(b)
}

// MarkGood records that user logged in from a, when the pair is new or its entry is
// older than half of known_good.keep.
func (e *Engine) MarkGood(user string, a netip.Addr) {
	c := e.conf()
	if skip(c, a) {
		return
	}
	user = route.NormalizeUser(user)
	if user == "" {
		return
	}
	rng := GoodRange(c, a).String()
	now, keep := e.now(), c.KnownGood.Keep.D()
	e.async(func(ctx context.Context) {
		key := "good\x00" + user + "\x00" + rng
		if !e.claim(key) {
			return
		}
		defer e.release(key)
		ctx, cancel := context.WithTimeout(ctx, commitTimeout)
		defer cancel()
		seen, ok, err := e.Good.GoodSeen(ctx, user, rng, now)
		e.answered(err)
		if err != nil || ok && now.Sub(seen) < keep/2 {
			return
		}
		err = e.Good.MarkGood(ctx, Good{User: user, Range: rng, Seen: now, Until: now.Add(keep)}, c.KnownGood.MaxPerUser)
		e.answered(err)
		if err != nil {
			e.Log.Warn("a known-good pair could not be stored", "user", user, "range", rng, "err", err)
		}
	})
}

func banAttrs(b Ban) []any {
	args := []any{"kind", b.Kind, "target", b.Target, "start", b.Start.UTC().Format(time.RFC3339), "until", b.Until.UTC().Format(time.RFC3339)}
	if b.Failures > 0 {
		args = append(args, "failures", b.Failures)
	}
	if b.Users > 0 {
		args = append(args, "users", b.Users)
	}
	if b.Connections > 0 {
		args = append(args, "connections", b.Connections)
	}
	return append(args, "source", b.Source)
}

func (e *Engine) logStart(b Ban) { e.Log.Info("ban started", banAttrs(b)...) }

func (e *Engine) logEnd(b Ban, why string) {
	e.Log.Info("ban ended", append(banAttrs(b), "reason", why)...)
}

// Start starts logging the ends of bans, and the starts a table reports itself, and
// syncs a Syncer table once a second.
func (e *Engine) Start() {
	e.init()
	if sn, ok := e.Table.(StartNotifier); ok {
		sn.NotifyStarts(e.started)
	}
	e.last = e.now()
	e.tick.Go(func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-e.ctx.Done():
				return
			case <-t.C:
				e.sync()
				e.logEnds()
			}
		}
	})
}

// sync syncs a Syncer table and logs the bans it ended, with bans on.
func (e *Engine) sync() {
	if e.conf() != nil {
		e.syncTable()
	}
}

func (e *Engine) syncTable() {
	sy, ok := e.Table.(Syncer)
	if !ok {
		return
	}
	ended, err := sy.Sync(e.ctx)
	e.answered(err)
	for _, b := range ended {
		e.logEnd(b, "expired")
	}
}

// logEnds logs each ban that ended since the last call, on the proxy that logs ends,
// with bans on. A Syncer table's ends are logged by sync.
func (e *Engine) logEnds() {
	now := e.now()
	_, synced := e.Table.(Syncer)
	if e.conf() != nil && !synced && (e.Leader == nil || e.Leader()) {
		for _, b := range e.Table.Bans() {
			if b.Until.After(e.last) && !b.Until.After(now) {
				e.logEnd(b, "expired")
			}
		}
	}
	e.last = now
}

// Stop stops the background work and waits for it.
func (e *Engine) Stop() {
	e.init()
	e.amu.Lock()
	e.stopped = true
	e.amu.Unlock()
	e.cancel()
	e.wg.Wait()
	e.tick.Wait()
}

// Wait waits for the counts and writes in progress; work that starts meanwhile waits
// for it to return.
func (e *Engine) Wait() {
	e.amu.Lock()
	defer e.amu.Unlock()
	e.wg.Wait()
}

// Active counts the bans that hold now, by kind.
func (e *Engine) Active() map[string]int {
	out := map[string]int{}
	if e == nil || e.Table == nil {
		return out
	}
	now := e.now()
	for _, b := range e.Table.Bans() {
		if b.Active(now) {
			out[b.Kind]++
		}
	}
	return out
}

var _ admin.Bans = (*Engine)(nil)

var errOff = admin.NotFound("bans are off: dovproxy.yaml has no bans block")

func info(b Ban) admin.BanInfo {
	return admin.BanInfo{Kind: b.Kind, Target: b.Target, Start: b.Start, Until: b.Until, Failures: b.Failures, Users: b.Users,
		Connections: b.Connections, Source: b.Source}
}

// target is the ban target an admin names: a user, or an address, which takes the
// configured prefix, or a network.
func target(c *config.Bans, kind, t string) (string, []string, error) {
	switch kind {
	case KindUser:
		u := route.NormalizeUser(strings.TrimSpace(t))
		if u == "" {
			return "", nil, admin.BadRequest("the user is empty")
		}
		return u, []string{KindUser}, nil
	case KindIP:
		t = strings.TrimSpace(t)
		if strings.Contains(t, "/") {
			p, err := config.ParseSource(t)
			if err != nil {
				return "", nil, admin.BadRequest("%q is not an address or network", t)
			}
			return p.String(), []string{KindIP, KindDriveBy}, nil
		}
		a, err := netip.ParseAddr(t)
		if err != nil || a.Zone() != "" {
			return "", nil, admin.BadRequest("%q is not an address or network", t)
		}
		return BanRange(c, a).String(), []string{KindIP, KindDriveBy}, nil
	}
	return "", nil, admin.BadRequest("kind %q is not ip or user", kind)
}

// List lists the bans that hold now.
func (e *Engine) List(_ context.Context) ([]admin.BanInfo, error) {
	if e.conf() == nil {
		return nil, errOff
	}
	now := e.now()
	out := []admin.BanInfo{}
	for _, b := range e.Table.Bans() {
		if b.Active(now) {
			out = append(out, info(b))
		}
	}
	return out, nil
}

// Add bans a user or an address range for d, or extends a ban that ends sooner.
func (e *Engine) Add(ctx context.Context, kind, t, d string) (admin.BanInfo, error) {
	c := e.conf()
	if c == nil {
		return admin.BanInfo{}, errOff
	}
	dur, err := config.ParseDuration(d)
	if err != nil || dur <= 0 {
		return admin.BanInfo{}, admin.BadRequest("the duration %q is not a duration greater than zero", d)
	}
	tg, _, err := target(c, kind, t)
	if err != nil {
		return admin.BanInfo{}, err
	}
	now := e.now()
	b := Ban{Kind: kind, Target: tg, Start: now, Until: now.Add(dur), Source: SourceAdmin}
	started, err := e.commit(ctx, b)
	if err != nil {
		return admin.BanInfo{}, err
	}
	if started {
		if !e.tableStarts() {
			e.Metrics.Start(kind)
			e.logStart(b)
		}
	} else if cur, ok := e.Table.Banned(kind, tg, now); ok {
		b = cur
	}
	return info(b), nil
}

// Remove ends the bans of a user, or the ip and driveby bans of an address range.
func (e *Engine) Remove(ctx context.Context, kind, t string) (int, error) {
	c := e.conf()
	if c == nil {
		return 0, errOff
	}
	tg, kinds, err := target(c, kind, t)
	if err != nil {
		return 0, err
	}
	now := e.now()
	var ending []Ban
	var n int
	if en, ok := e.Table.(Ender); ok {
		ending, err = en.EndBans(ctx, tg, kinds...)
		n = len(ending)
	} else {
		for _, k := range kinds {
			if b, ok := e.Table.Banned(k, tg, now); ok {
				ending = append(ending, b)
			}
		}
		n, err = e.Table.RemoveBans(ctx, tg, now, kinds...)
	}
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, admin.NotFound("no ban on %s %s", kind, tg)
	}
	for _, b := range ending {
		e.logEnd(b, "removed")
	}
	return n, nil
}
