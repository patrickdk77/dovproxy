package cache

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"dovproxy/internal/metrics"
)

// PoolConfig is cache.session from dovproxy.yaml.
type PoolConfig struct {
	TTL             time.Duration
	MaxIdlePerUser  int
	MaxIdle         int
	CheckoutTimeout time.Duration
	ProbeInterval   time.Duration
	ProbeTimeout    time.Duration
}

// On reports whether anything may be parked.
func (c PoolConfig) On() bool { return c.TTL > 0 && c.MaxIdlePerUser > 0 && c.MaxIdle > 0 }

// Pool is the session cache: logged-in IMAP backend connections parked in IDLE under
// (user, backend, epoch), grouped by their ENABLE set. A reader goroutine watches every
// parked connection, and every way it can go bad kills it: it is never reused.
type Pool struct {
	Log     *slog.Logger
	Stats   *Stats
	Metrics *metrics.Proxy
	// Current routes a user now: a connection parks only under the current backend and
	// epoch.
	Current func(user string) (backend string, epoch uint64, ok bool)

	mu     sync.Mutex
	cfg    PoolConfig
	closed bool
	users  map[string][]*Conn
	n      int
	// parking holds the connections out of the pool, from Reserve or Take until put,
	// a kill or Close, with the reason a flush that matched one gave, so the flush
	// reaches them too.
	parking map[*Conn]string
}

func NewPool(cfg PoolConfig, log *slog.Logger, st *Stats) *Pool {
	return &Pool{Log: log, Stats: st, cfg: cfg, users: map[string][]*Conn{}, parking: map[*Conn]string{}}
}

type connState int

const (
	stOut      connState = iota // a session owns it
	stIdle                      // parked in IDLE
	stProbe                     // periodic probe: DONE sent
	stReidle                    // periodic probe: IDLE sent again
	stTaken                     // taken for a checkout
	stCheckout                  // checkout: DONE sent
	stDead
)

// maxParkedLine bounds a line from a parked connection, as MAX_PROXY_INPUT_SIZE does
// for a backend login.
const maxParkedLine = 4096

const stillHere = "* OK Still here"

var (
	ErrNotParked = errors.New("connection is not parked")
	errTimeout   = errors.New("no tagged OK before the deadline")
)

type deadError struct{ reason string }

func (e deadError) Error() string { return "parked connection closed: " + e.reason }

// Source is the client address, local address and port, local name, transport, proxy
// TTL and the client ID imap_id_retain keeps, as a backend login sent them. Dovecot
// applies each of them to the session.
type Source struct {
	Client    netip.Addr
	Local     netip.AddrPort
	LocalName string
	TLS       bool
	ProxyTTL  uint64
	ClientID  string
}

// Conn is one logged-in backend IMAP connection that the session cache can park.
type Conn struct {
	ID      string
	User    string
	Backend string
	// Address is the backend address the connection was made to, set before it parks.
	Address string
	Epoch   uint64
	Reply   string
	Source  Source
	Created time.Time
	// OriginalUsers are the original_user names of the logins that used the connection,
	// the names they gave where the passdb changed them.
	OriginalUsers []string
	// EnableKey groups parked connections by the ENABLE the first command after login
	// ran; Enabled is what that ENABLE turned on, as the backend listed it.
	EnableKey string
	Enabled   []string

	nc net.Conn
	r  *bufio.Reader

	pool          *Pool
	mu            sync.Mutex
	state         connState
	tag           string
	tags          int
	parkedAt      time.Time
	parkedFor     time.Duration
	probeAt       time.Time
	probeInterval time.Duration
	probeTimeout  time.Duration
	timer         *time.Timer
	ttlTimer      *time.Timer
	got           chan error
	exited        chan struct{}
}

// Reserve adds a connection that a session is about to log in to backend at epoch to the
// parking set, so a flush from then on reaches it. Attach gives it the logged-in
// connection; the session ends it with Park or Close.
func (p *Pool) Reserve(id, user, originalUser, backend string, epoch uint64) *Conn {
	c := &Conn{ID: id, User: user, Backend: backend, Epoch: epoch, pool: p}
	c.addOriginalUser(originalUser)
	p.mu.Lock()
	p.parking[c] = ""
	p.mu.Unlock()
	return c
}

// Attach gives c the backend connection its login made, with the login reply and source.
func (c *Conn) Attach(reply string, src Source, nc net.Conn, r *bufio.Reader) {
	c.Reply, c.Source, c.Created, c.nc, c.r = reply, src, time.Now(), nc, r
}

// Close closes a connection that leaves the session cache without parking.
func (c *Conn) Close() {
	if c.nc != nil {
		_ = c.nc.Close()
	}
	c.pool.endParking(c)
}

func (c *Conn) NetConn() net.Conn     { return c.nc }
func (c *Conn) Reader() *bufio.Reader { return c.r }

func (c *Conn) nextTag() string {
	c.tags++
	return "DP" + strconv.Itoa(c.tags)
}

func (p *Pool) Config() PoolConfig {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg
}

// SetConfig applies a reloaded cache.session. Turning the cache off closes every parked
// connection; other changes apply from each connection's next park.
func (p *Pool) SetConfig(cfg PoolConfig) {
	p.mu.Lock()
	p.cfg = cfg
	p.mu.Unlock()
	if !cfg.On() {
		p.FlushAll(KillConfig)
	}
}

// Close stops all parking and closes every parked connection, for drain.
func (p *Pool) Close() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.FlushAll(KillDrain)
}

func (p *Pool) logger() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// Park resets c and parks it: UNSELECT when a mailbox is selected, then IDLE, each with
// probe.timeout to answer. A connection that fails, is past session.ttl, comes while
// the cache is off or closed, or that a flush matched while it was out of the pool is
// closed instead. The caller gives up c either way.
func (p *Pool) Park(c *Conn, selected bool) bool {
	p.mu.Lock()
	cfg, closed, flushed := p.cfg, p.closed, p.parking[c]
	p.mu.Unlock()
	log := p.logger().With("conn", c.ID, "user", c.User, "backend", c.Backend)
	switch {
	case closed:
		p.endParking(c)
		_ = c.nc.Close()
		p.Metrics.Park(c.Backend, "other")
		return false
	case !cfg.On():
		p.endParking(c)
		_ = c.nc.Close()
		p.Metrics.Park(c.Backend, "other")
		return false
	case flushed != "":
		p.endParking(c)
		_ = c.nc.Close()
		p.Stats.kill(flushed)
		p.Metrics.Kill(c.Backend, flushed)
		p.Metrics.Park(c.Backend, "other")
		log.Info("closed a backend connection instead of parking it", "reason", flushed)
		return false
	case time.Since(c.Created) >= cfg.TTL:
		p.endParking(c)
		_ = c.nc.Close()
		p.Stats.kill(KillTTL)
		p.Metrics.Kill(c.Backend, KillTTL)
		p.Metrics.Park(c.Backend, "other")
		log.Info("closed a backend connection instead of parking it", "reason", KillTTL)
		return false
	}
	if err := c.reset(selected, cfg.ProbeTimeout); err != nil {
		p.endParking(c)
		_ = c.nc.Close()
		p.Stats.kill(KillPark)
		p.Metrics.Kill(c.Backend, KillPark)
		result := "reset_failed"
		if errors.Is(err, os.ErrDeadlineExceeded) {
			result = "timeout"
		}
		p.Metrics.Park(c.Backend, result)
		log.Info("closed a backend connection instead of parking it", "reason", KillPark, "err", err)
		return false
	}
	if !p.put(c, log) {
		p.Metrics.Park(c.Backend, "other")
		return false
	}
	p.Metrics.Park(c.Backend, "parked")
	return true
}

func (p *Pool) endParking(c *Conn) {
	p.mu.Lock()
	delete(p.parking, c)
	p.mu.Unlock()
}

// reset runs UNSELECT if needed and IDLE, and waits for "+ idling".
func (c *Conn) reset(selected bool, timeout time.Duration) (rerr error) {
	if err := c.nc.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	defer func() {
		if err := c.nc.SetDeadline(time.Time{}); rerr == nil {
			rerr = err
		}
	}()
	if selected {
		tag := c.nextTag()
		if _, err := io.WriteString(c.nc, tag+" UNSELECT\r\n"); err != nil {
			return err
		}
		c.pool.Metrics.IMAPCommand("UNSELECT", "sent")
		for {
			line, err := readLine(c.r)
			if err != nil {
				return err
			}
			if rest, ok := strings.CutPrefix(line, tag+" "); ok {
				if !strings.HasPrefix(rest, "OK") {
					return fmt.Errorf("UNSELECT: %q", line)
				}
				break
			}
			// Pending updates of the mailbox come untagged before the reply.
			if !strings.HasPrefix(line, "* ") || strings.HasPrefix(line, "* BYE") || strings.HasSuffix(line, "}") {
				return fmt.Errorf("UNSELECT: %q", line)
			}
		}
	}
	tag := c.nextTag()
	if err := c.nc.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err := io.WriteString(c.nc, tag+" IDLE\r\n"); err != nil {
		return err
	}
	c.pool.Metrics.IMAPCommand("IDLE", "sent")
	for {
		line, err := readLine(c.r)
		if err != nil {
			return err
		}
		if line == stillHere {
			continue
		}
		if !strings.HasPrefix(line, "+") {
			return fmt.Errorf("IDLE: %q", line)
		}
		break
	}
	c.tag = tag
	return nil
}

func (p *Pool) put(c *Conn, log *slog.Logger) bool {
	// Each way put refuses the connection from here on writes a kill line after this one.
	log.Info("parked a backend connection", "enable", c.EnableKey)
	now := time.Now()
	c.mu.Lock()
	c.state = stIdle
	c.parkedAt = now
	c.got = make(chan error, 1)
	c.exited = make(chan struct{})
	exited := c.exited
	c.mu.Unlock()
	p.mu.Lock()
	cfg := p.cfg
	flushed := p.parking[c]
	delete(p.parking, c)
	switch {
	case p.closed:
		flushed = KillDrain
	case !cfg.On():
		flushed = KillConfig
	}
	if flushed != "" {
		p.mu.Unlock()
		c.die(flushed)
		return false
	}
	// Under p.mu, so a routing change either shows here or flushes this connection.
	if p.Current != nil {
		if b, e, ok := p.Current(c.User); !ok || b != c.Backend || e != c.Epoch {
			p.mu.Unlock()
			c.die(KillEpoch)
			return false
		}
	}
	p.users[c.User] = append(p.users[c.User], c)
	p.n++
	p.Metrics.ParkedDelta(c.Backend, 1)
	var victims []*Conn
	for len(p.users[c.User]) > cfg.MaxIdlePerUser {
		v := p.users[c.User][0]
		p.removeLocked(v)
		victims = append(victims, v)
	}
	for p.n > cfg.MaxIdle {
		v := p.oldestLocked()
		p.removeLocked(v)
		victims = append(victims, v)
	}
	p.Stats.setParked(p.n)
	p.Stats.park()
	p.mu.Unlock()
	parked := true
	for _, v := range victims {
		if v == c {
			parked = false
		}
		v.die(KillLimit)
	}
	if !parked {
		return false
	}
	c.mu.Lock()
	// A flush since p.mu was let go has killed it and said so.
	if c.state == stDead {
		c.mu.Unlock()
		return false
	}
	c.probeInterval, c.probeTimeout = cfg.ProbeInterval, cfg.ProbeTimeout
	if c.state == stIdle {
		c.timer = time.AfterFunc(c.probeInterval, c.probe)
		c.ttlTimer = time.AfterFunc(time.Until(c.Created.Add(cfg.TTL)), c.expire)
	}
	c.mu.Unlock()
	go c.watch(exited)
	return true
}

func (p *Pool) removeLocked(c *Conn) bool {
	list := p.users[c.User]
	for i, x := range list {
		if x == c {
			list = append(list[:i:i], list[i+1:]...)
			if len(list) == 0 {
				delete(p.users, c.User)
			} else {
				p.users[c.User] = list
			}
			p.n--
			p.Metrics.ParkedDelta(c.Backend, -1)
			return true
		}
	}
	return false
}

func (p *Pool) oldestLocked() *Conn {
	var old *Conn
	for _, list := range p.users {
		if len(list) > 0 && (old == nil || list[0].parkedAt.Before(old.parkedAt)) {
			old = list[0]
		}
	}
	return old
}

func (p *Pool) forget(c *Conn) {
	p.mu.Lock()
	delete(p.parking, c)
	if p.removeLocked(c) {
		p.Stats.setParked(p.n)
	}
	p.mu.Unlock()
}

// LoginReply is the backend login reply of the newest connection parked for user, the
// exact user auth named, on backend at address addr and epoch from src, which a login
// replies with when it holds the backend pick.
func (p *Pool) LoginReply(user, backend, addr string, epoch uint64, src Source) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.users[user]
	for i := len(list) - 1; i >= 0; i-- {
		if c := list[i]; c.Backend == backend && c.Address == addr && c.Epoch == epoch && c.Source == src {
			return c.Reply, true
		}
	}
	return "", false
}

// EnableMismatch reports an idle connection parked for user on backend at address addr
// and epoch from src with login reply reply that only its ENABLE set keeps from Take.
func (p *Pool) EnableMismatch(user, backend, addr string, epoch uint64, key, reply string, src Source) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.users[user] {
		if c.Backend == backend && c.Address == addr && c.Epoch == epoch && c.EnableKey != key && c.Reply == reply && c.Source == src {
			return true
		}
	}
	return false
}

// Take removes and returns the newest idle connection parked for user, the exact user
// auth named, on backend at address addr and epoch from src with ENABLE set key and
// login reply reply, or nil, and adds originalUser to its OriginalUsers. The caller must
// Checkout it.
func (p *Pool) Take(user, originalUser, backend, addr string, epoch uint64, key, reply string, src Source) *Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.users[user]
	for i := len(list) - 1; i >= 0; i-- {
		c := list[i]
		if c.Backend != backend || c.Address != addr || c.Epoch != epoch || c.EnableKey != key || c.Reply != reply || c.Source != src {
			continue
		}
		c.mu.Lock()
		idle := c.state == stIdle
		if idle {
			c.state = stTaken
		}
		c.mu.Unlock()
		if !idle {
			continue
		}
		c.addOriginalUser(originalUser)
		p.removeLocked(c)
		p.parking[c] = ""
		p.Stats.setParked(p.n)
		return c
	}
	return nil
}

// Checkout ends the IDLE of a taken connection: DONE, and the tagged OK within timeout.
// On success the caller owns the connection; on failure it is closed.
func (c *Conn) Checkout(timeout time.Duration) error {
	c.mu.Lock()
	if c.state != stTaken {
		c.mu.Unlock()
		return ErrNotParked
	}
	c.state = stCheckout
	c.stopTimersLocked()
	got, exited, parkedAt := c.got, c.exited, c.parkedAt
	c.mu.Unlock()
	if timeout <= 0 {
		c.die(KillCheckout)
		return errTimeout
	}
	start := time.Now()
	c.parkedFor = start.Sub(parkedAt)
	end := start.Add(timeout)
	if err := c.nc.SetWriteDeadline(end); err != nil {
		c.die(KillCheckout)
		return err
	}
	if _, err := io.WriteString(c.nc, "DONE\r\n"); err != nil {
		c.die(KillCheckout)
		return err
	}
	m := c.pool.Metrics
	m.IMAPCommand("DONE", "sent")
	t := time.NewTimer(time.Until(end))
	defer t.Stop()
	select {
	case err := <-got:
		if err != nil {
			return err
		}
	case <-t.C:
		c.die(KillCheckout)
		return errTimeout
	}
	m.Probe(c.Backend, "checkout", time.Since(start))
	<-exited
	if err := c.nc.SetDeadline(time.Time{}); err != nil {
		c.die(KillCheckout)
		return err
	}
	return nil
}

// ParkedFor is how long the connection sat parked before its last checkout began.
func (c *Conn) ParkedFor() time.Duration { return c.parkedFor }

func (c *Conn) stopTimersLocked() {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if c.ttlTimer != nil {
		c.ttlTimer.Stop()
		c.ttlTimer = nil
	}
}

// probe is the periodic check: DONE, the tagged OK and IDLE again, each within
// probe.timeout.
func (c *Conn) probe() {
	c.mu.Lock()
	if c.state != stIdle {
		c.mu.Unlock()
		return
	}
	c.state = stProbe
	c.timer = time.AfterFunc(c.probeTimeout, c.probeDeadline)
	timeout := c.probeTimeout
	c.probeAt = time.Now()
	c.mu.Unlock()
	if err := c.nc.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		c.die(KillProbe)
		return
	}
	if _, err := io.WriteString(c.nc, "DONE\r\n"); err != nil {
		c.die(KillProbe)
		return
	}
	c.pool.Metrics.IMAPCommand("DONE", "sent")
}

// probeDeadline is the deadline of the probe's DONE, reidleDeadline of its IDLE.
func (c *Conn) probeDeadline() { c.kill(KillProbe, stProbe) }

func (c *Conn) reidleDeadline() { c.kill(KillProbe, stReidle) }

func (c *Conn) expire() { c.kill(KillTTL, stIdle, stProbe, stReidle) }

func (c *Conn) watch(exited chan struct{}) {
	defer close(exited)
	for {
		line, err := readLine(c.r)
		if err != nil {
			c.die(readReason(err))
			return
		}
		if c.handle(line) {
			return
		}
	}
}

// handle takes one line from a parked connection and returns true when the watcher
// stops: at a successful checkout or a kill.
func (c *Conn) handle(line string) bool {
	if line == stillHere {
		return false
	}
	c.mu.Lock()
	st, tag := c.state, c.tag
	switch {
	case strings.HasPrefix(line, "* BYE"):
		c.mu.Unlock()
		c.die(KillBye)
		return true
	case st == stProbe && isTaggedOK(line, tag):
		next := c.nextTag()
		c.tag = next
		c.state = stReidle
		if c.timer != nil {
			c.timer.Stop()
		}
		c.timer = time.AfterFunc(c.probeTimeout, c.reidleDeadline)
		timeout := c.probeTimeout
		took := time.Since(c.probeAt)
		c.mu.Unlock()
		m := c.pool.Metrics
		m.Probe(c.Backend, "periodic", took)
		if err := c.nc.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			c.die(KillProbe)
			return true
		}
		if _, err := io.WriteString(c.nc, next+" IDLE\r\n"); err != nil {
			c.die(KillProbe)
			return true
		}
		m.IMAPCommand("IDLE", "sent")
		return false
	case st == stReidle && strings.HasPrefix(line, "+"):
		c.state = stIdle
		if c.timer != nil {
			c.timer.Stop()
		}
		c.timer = time.AfterFunc(c.probeInterval, c.probe)
		c.mu.Unlock()
		return false
	case st == stCheckout && isTaggedOK(line, tag):
		c.state = stOut
		got := c.got
		c.mu.Unlock()
		select {
		case got <- nil:
		default:
		}
		return true
	}
	c.mu.Unlock()
	reason := KillProtocol
	switch st {
	case stProbe, stReidle:
		reason = KillProbe
	case stCheckout:
		reason = KillCheckout
	}
	c.die(reason)
	return true
}

func isTaggedOK(line, tag string) bool {
	rest, ok := strings.CutPrefix(line, tag+" ")
	return ok && (rest == "OK" || strings.HasPrefix(rest, "OK "))
}

// die kills the connection: it closes the socket, which ends any read or write on it, and
// never blocks.
func (c *Conn) die(reason string) { c.kill(reason) }

// kill is die from the states in from only, or from any but dead when from is empty,
// checked under the lock that marks the connection dead.
func (c *Conn) kill(reason string, from ...connState) {
	c.mu.Lock()
	if c.state == stDead || len(from) > 0 && !slices.Contains(from, c.state) {
		c.mu.Unlock()
		return
	}
	c.state = stDead
	c.stopTimersLocked()
	got, p := c.got, c.pool
	c.mu.Unlock()
	_ = c.nc.Close()
	if got != nil {
		select {
		case got <- deadError{reason}:
		default:
		}
	}
	if p != nil {
		p.forget(c)
		p.Stats.kill(reason)
		p.Metrics.Kill(c.Backend, reason)
		p.logger().Info("closed a parked backend connection", "conn", c.ID, "user", c.User, "backend", c.Backend, "reason", reason)
	}
}

func readLine(r *bufio.Reader) (string, error) {
	b, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) || len(b) > maxParkedLine {
		return "", errLong
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

var errLong = errors.New("line too long")

func readReason(err error) string {
	switch {
	case errors.Is(err, errLong):
		return KillProtocol
	case errors.Is(err, syscall.ETIMEDOUT):
		return KillTimeout
	}
	return KillClosed
}

// collect removes the parked connections match picks and kills them for reason. A
// connection match picks that is out of the pool gets the reason, and put kills it.
func (p *Pool) collect(reason string, match func(*Conn) bool) int {
	p.mu.Lock()
	var out []*Conn
	for _, list := range p.users {
		for _, c := range list {
			if match(c) {
				out = append(out, c)
			}
		}
	}
	for c, r := range p.parking {
		if r == "" && match(c) {
			p.parking[c] = reason
		}
	}
	for _, c := range out {
		p.removeLocked(c)
	}
	p.Stats.setParked(p.n)
	p.mu.Unlock()
	for _, c := range out {
		c.die(reason)
	}
	return len(out)
}

// DropUser kills one user's parked connections, by User or OriginalUsers: a failed
// login, user kick, or a change of the user's epoch. It folds case, so it may drop more
// than one account's.
func (p *Pool) DropUser(user, reason string) int {
	return p.collect(reason, func(c *Conn) bool {
		return strings.EqualFold(c.User, user) || slices.ContainsFunc(c.OriginalUsers, func(n string) bool { return strings.EqualFold(n, user) })
	})
}

func (c *Conn) addOriginalUser(name string) {
	if name == "" || strings.EqualFold(name, c.User) || slices.ContainsFunc(c.OriginalUsers, func(n string) bool { return strings.EqualFold(n, name) }) {
		return
	}
	c.OriginalUsers = append(c.OriginalUsers, name)
}

// FlushBackend kills every parked connection on a backend.
func (p *Pool) FlushBackend(id, reason string) int {
	return p.collect(reason, func(c *Conn) bool { return c.Backend == id })
}

// FlushAll kills every parked connection.
func (p *Pool) FlushAll(reason string) int {
	return p.collect(reason, func(*Conn) bool { return true })
}

// FlushBefore kills every parked connection of an epoch before gen.
func (p *Pool) FlushBefore(gen uint64, reason string) int {
	return p.collect(reason, func(c *Conn) bool { return c.Epoch < gen })
}

// Len counts the parked connections.
func (p *Pool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.n
}

// Out counts the connections out of the pool that a flush still reaches.
func (p *Pool) Out() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.parking)
}
