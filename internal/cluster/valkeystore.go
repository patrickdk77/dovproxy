package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dovproxy/internal/config"

	"github.com/google/uuid"
	"github.com/hashicorp/raft"
	"github.com/valkey-io/valkey-go"
	"golang.org/x/time/rate"
)

// maxScore bounds the log indexes a sorted-set score, a float64, holds exactly.
const maxScore = 1 << 53

// valkeyLogCache is how many recent log entries the leader sends from memory instead of
// reading them back from Valkey.
const valkeyLogCache = 512

// valkeyPause is the wait between the tries of a store call that repeats until Valkey
// answers.
const valkeyPause = 500 * time.Millisecond

// valkeySentinelRefresh is how often the client asks the sentinels for the primary
// again, in case it missed their announcement of a new one.
const valkeySentinelRefresh = 5 * time.Second

const valkeySentinelStale = 10 * time.Second

const (
	valkeySentinelDialsWarn = 100
	valkeySentinelDialsMax  = 3000
)

// errStableNotFound is the error raft takes as a missing stable-store key, by its text.
var errStableNotFound = errors.New("not found")

var (
	// errFenced is a write the script refused: another process owns the keys, the write
	// is older than one already done, or the snapshot is older than the stored one.
	errFenced      = errors.New("valkey refused the write")
	errStoreClosed = errors.New("valkey: the store is closed")
	errConnecting  = errors.New("valkey: another call is connecting")
)

// valkeyScript runs every write and the store's own check. KEYS are the fence, log,
// stable and snapshot keys. ARGV is the operation, the owner token, the write counter
// (for own, the owner it replaces), then the operation's arguments. A write runs only
// for the owner the fence names and a counter above the stored one. With a third
// argument of 1, check deletes an empty range, which a replica refuses.
const valkeyScript = `
local op, owner = ARGV[1], ARGV[2]
if op == 'check' then
  if ARGV[3] == '1' then redis.call('ZREMRANGEBYSCORE', KEYS[2], '+inf', '-inf') end
  local snap = redis.call('HGET', KEYS[4], 'index') or '0'
  local top = redis.call('ZRANGE', KEYS[2], -1, -1, 'WITHSCORES')
  local last = 0
  if #top > 0 then last = tonumber(top[2]) end
  return {tonumber(snap), last, redis.call('ZCOUNT', KEYS[2], '(' .. snap, '+inf'),
    redis.call('HEXISTS', KEYS[3], 'CurrentTerm'), redis.call('EXISTS', KEYS[4])}
end
local cur = redis.call('HGET', KEYS[1], 'owner')
if op == 'own' then
  if (cur or '') ~= ARGV[3] then return redis.error_reply('OWNER the keys changed owner') end
  redis.call('HSET', KEYS[1], 'owner', owner, 'counter', 0)
  return 'OK'
end
if not cur then
  redis.call('HSET', KEYS[1], 'owner', owner, 'counter', 0)
  cur = owner
end
if cur ~= owner then return redis.error_reply('FENCED another process of this proxy owns the keys') end
if tonumber(ARGV[3]) <= tonumber(redis.call('HGET', KEYS[1], 'counter') or '0') then
  return redis.error_reply('FENCED a later write is done')
end
if op == 'snapshot' and tonumber(ARGV[4]) < tonumber(redis.call('HGET', KEYS[4], 'index') or '0') then
  return redis.error_reply('FENCED a newer snapshot is stored')
end
redis.call('HSET', KEYS[1], 'counter', ARGV[3])
if op == 'logs' then
  redis.call('ZREMRANGEBYSCORE', KEYS[2], ARGV[4], '+inf')
  for i = 5, #ARGV, 2 do redis.call('ZADD', KEYS[2], ARGV[i], ARGV[i + 1]) end
elseif op == 'delete' then
  redis.call('ZREMRANGEBYSCORE', KEYS[2], ARGV[4], ARGV[5])
elseif op == 'set' then
  redis.call('HSET', KEYS[3], ARGV[4], ARGV[5])
elseif op == 'snapshot' then
  redis.call('HSET', KEYS[4], 'index', ARGV[4], 'meta', ARGV[5], 'data', ARGV[6])
elseif op == 'reset' then
  redis.call('DEL', KEYS[2], KEYS[3], KEYS[4])
end
return 'OK'
`

var valkeyLua = valkey.NewLuaScript(valkeyScript)

// valkeyStore keeps one proxy's Raft log in a sorted set scored by index, its stable
// store in a hash, its latest snapshot in a hash, and the fence of its writes, the
// owner token and the write counter, in a fourth hash. The four keys share the proxy's
// ID as their hash tag, so they sit in one slot of a Valkey cluster.
type valkeyStore struct {
	opt                                  valkey.ClientOption
	fenceKey, logKey, stableKey, snapKey string
	timeout                              time.Duration
	wait                                 config.RaftValkeyWait
	owner                                string
	stop                                 <-chan struct{}
	log                                  *slog.Logger

	mu        sync.Mutex
	c         valkey.Client
	closed    bool
	building  bool
	good      time.Time
	failed    bool
	resetting sync.Mutex
	dials     *atomic.Int64

	// wmu orders the writes: each takes the next counter and has its answer before the
	// next one starts. prev is the owner token open replaced, and sent reports that
	// Valkey may have run open's takeover.
	wmu     sync.Mutex
	counter uint64
	prev    string
	sent    bool
	last    uint64
	trunc   bool
	set     map[string][]byte
}

func openValkeyStores(id string, v config.RaftValkey, log *slog.Logger, stop <-chan struct{}) (raftStores, error) {
	s, err := newValkeyStore(id, v, log, stop)
	if err != nil {
		return raftStores{}, err
	}
	logs, err := raft.NewLogCache(valkeyLogCache, s)
	if err != nil {
		return raftStores{}, err
	}
	return raftStores{logs: logs, stable: s, snaps: valkeySnapshots{s}, close: s.Close, valkey: s}, nil
}

// newValkeyStore makes the store. Its calls that repeat until Valkey answers stop
// repeating once stop closes.
func newValkeyStore(id string, v config.RaftValkey, log *slog.Logger, stop <-chan struct{}) (*valkeyStore, error) {
	opt := valkey.ClientOption{InitAddress: v.Addresses, Username: v.User, SelectDB: v.Database,
		Dialer: net.Dialer{Timeout: v.Timeout.Connect}, DisableCache: true}
	if v.PasswordFile != "" {
		if _, err := config.ReadSecret(v.PasswordFile); err != nil {
			return nil, fmt.Errorf("cluster.raft.valkey.password_file: %w", err)
		}
		opt.AuthCredentialsFn = func(valkey.AuthCredentialsContext) (valkey.AuthCredentials, error) {
			p, err := config.ReadSecret(v.PasswordFile)
			return valkey.AuthCredentials{Username: v.User, Password: p}, err
		}
	}
	if v.TLS.CAFile != "" {
		t, err := valkeyTLS(v.TLS)
		if err != nil {
			return nil, err
		}
		opt.TLSConfig = t
		opt.DialCtxFn = func(ctx context.Context, dst string, d *net.Dialer, _ *tls.Config) (net.Conn, error) {
			t, err := valkeyTLS(v.TLS)
			if err != nil {
				return nil, err
			}
			return (&tls.Dialer{NetDialer: d, Config: t}).DialContext(ctx, "tcp", dst)
		}
	}
	dialed := new(atomic.Int64)
	if sn := v.Sentinel; sn.MasterSet != "" {
		if sn.PasswordFile != "" {
			if _, err := config.ReadSecret(sn.PasswordFile); err != nil {
				return nil, fmt.Errorf("cluster.raft.valkey.sentinel.password_file: %w", err)
			}
		}
		// The marker tells the sentinels' connections from the primary's: valkey-go passes
		// DialCtxFn the dialer of the side it dials (dial in valkey.go, newSentinelOpt in
		// sentinel.go) and AuthCredentialsFn that conn's RemoteAddr (pipe.go).
		marker := &net.Resolver{}
		var sentinels sync.Map
		var tried atomic.Int64
		dials := rate.NewLimiter(rate.Every(200*time.Millisecond), 10)
		opt.InitAddress = sn.Addresses
		opt.Sentinel = valkey.SentinelOption{MasterSet: sn.MasterSet, TopologyRefreshInterval: valkeySentinelRefresh,
			Dialer: net.Dialer{Timeout: v.Timeout.Connect, Resolver: marker}}
		dial := opt.DialCtxFn
		if dial == nil {
			dial = func(ctx context.Context, dst string, d *net.Dialer, _ *tls.Config) (net.Conn, error) {
				return d.DialContext(ctx, "tcp", dst)
			}
		}
		opt.DialCtxFn = func(ctx context.Context, dst string, d *net.Dialer, t *tls.Config) (net.Conn, error) {
			if d.Resolver == marker {
				select {
				case <-stop:
					return nil, errStoreClosed
				default:
				}
				// A minute without a try means a refresh passed, which ends valkey-go's retry loops.
				if now := time.Now().UnixNano(); now-tried.Swap(now) > int64(time.Minute) {
					dialed.Store(0)
				}
				if err := dials.Wait(ctx); err != nil {
					return nil, err
				}
			}
			c, err := dial(ctx, dst, d, t)
			if err == nil {
				sentinels.Store(c.RemoteAddr().String(), d.Resolver == marker)
				if d.Resolver == marker && dialed.Add(1) == valkeySentinelDialsWarn {
					log.Warn("dovproxy keeps connecting to the valkey sentinels; they may not know the set or may refuse the password, or it can't use the primary they name",
						"master_set", sn.MasterSet, "connects", valkeySentinelDialsWarn, "replaces_client_at", valkeySentinelDialsMax)
				}
			}
			return c, err
		}
		if v.User != "" || v.PasswordFile != "" || sn.User != "" || sn.PasswordFile != "" {
			opt.AuthCredentialsFn = func(c valkey.AuthCredentialsContext) (valkey.AuthCredentials, error) {
				user, file := v.User, v.PasswordFile
				if on, _ := sentinels.Load(c.Address.String()); on == true {
					user, file = sn.User, sn.PasswordFile
				}
				if file == "" {
					return valkey.AuthCredentials{Username: user}, nil
				}
				p, err := config.ReadSecret(file)
				return valkey.AuthCredentials{Username: user, Password: p}, err
			}
		}
	}
	base := v.Prefix + "{" + id + "}:"
	return &valkeyStore{opt: opt, fenceKey: base + "fence", logKey: base + "log", stableKey: base + "stable", snapKey: base + "snapshot",
		timeout: v.Timeout.Command, wait: v.Wait, owner: uuid.NewString(), stop: stop, log: log, good: time.Now(), dials: dialed, set: map[string][]byte{}}, nil
}

func valkeyTLS(t config.RaftValkeyTLS) (*tls.Config, error) {
	ca, err := os.ReadFile(t.CAFile)
	if err != nil {
		return nil, fmt.Errorf("cluster.raft.valkey.tls.ca_file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("cluster.raft.valkey.tls.ca_file: no certificate in %s", t.CAFile)
	}
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if t.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("cluster.raft.valkey.tls: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

// client connects on first use, and again on each use after a failed connect or a
// reset.
func (s *valkeyStore) client() (valkey.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errStoreClosed
	}
	if s.c != nil {
		return s.c, nil
	}
	if s.building {
		return nil, errConnecting
	}
	sentinel := s.opt.Sentinel.MasterSet != ""
	if sentinel {
		s.building = true
		s.mu.Unlock()
	}
	c, err := valkey.NewClient(s.opt)
	if sentinel {
		s.mu.Lock()
		s.building = false
	}
	if err != nil {
		return nil, fmt.Errorf("valkey: %w", err)
	}
	if s.closed {
		c.Close()
		return nil, errStoreClosed
	}
	s.c, s.good, s.failed = c, time.Now(), false
	s.dials.Store(0)
	return c, nil
}

func (s *valkeyStore) answered(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed = err != nil && !errors.Is(err, errFenced) && !ownerRefused(err); !s.failed {
		s.good = time.Now()
	}
}

// resetClient drops a client that keeps failing. While the primary refuses it, each
// failed refresh in valkey-go leaves one more retry loop running (sentinel.go, listWatch
// and refreshRetry), and only closing the client ends them.
func (s *valkeyStore) resetClient() {
	if s.opt.Sentinel.MasterSet == "" || !s.resetting.TryLock() {
		return
	}
	defer s.resetting.Unlock()
	stale := func() bool {
		// The refresh can fail while the store's own calls still pass.
		return s.failed && time.Since(s.good) >= valkeySentinelStale || s.dials.Load() >= valkeySentinelDialsMax
	}
	s.mu.Lock()
	run := stale()
	s.mu.Unlock()
	if !run {
		return
	}
	s.wmu.Lock()
	s.mu.Lock()
	var old valkey.Client
	last, n := time.Since(s.good).Round(time.Second), s.dials.Load()
	if stale() {
		old, s.c, s.good, s.failed = s.c, nil, time.Now(), false
	}
	s.mu.Unlock()
	s.wmu.Unlock()
	if old != nil {
		s.log.Warn("connecting to valkey anew through the sentinels", "last_good_answer", last, "sentinel_connects", n)
		old.Close()
	}
}

func (s *valkeyStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.c != nil {
		s.c.Close()
		s.c = nil
	}
	return nil
}

// repeat runs try until it succeeds, it fails in a way another try can't change, or
// stop closes, with valkeyPause between tries.
func (s *valkeyStore) repeat(what string, try func() error) error {
	failed := false
	for {
		err := try()
		if err == nil || errors.Is(err, errFenced) || errors.Is(err, errStoreClosed) {
			if failed && err == nil {
				s.log.Info("valkey answers again", "call", what)
			}
			return err
		}
		if !failed {
			s.log.Warn("valkey call failed; trying again", "call", what, "err", err, "every", valkeyPause)
			failed = true
		}
		s.resetClient()
		select {
		case <-s.stop:
			return err
		case <-time.After(valkeyPause):
		}
	}
}

// do sends cmd once. Its error is Valkey's or the connection's; a nil reply is no error.
func (s *valkeyStore) do(cmd func(valkey.Builder) valkey.Completed) (valkey.ValkeyResult, error) {
	c, err := s.client()
	if err != nil {
		return valkey.ValkeyResult{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	r := c.Do(ctx, cmd(c.B()))
	err = r.Error()
	if valkey.IsValkeyNil(err) {
		err = nil
	}
	s.answered(err)
	if err != nil {
		return r, fmt.Errorf("valkey: %w", err)
	}
	return r, nil
}

// read sends cmd until Valkey answers it.
func (s *valkeyStore) read(what string, cmd func(valkey.Builder) valkey.Completed) (valkey.ValkeyResult, error) {
	var r valkey.ValkeyResult
	err := s.repeat(what, func() error {
		var err error
		r, err = s.do(cmd)
		return err
	})
	return r, err
}

func valkeyReply(err error) error {
	if err == nil {
		return nil
	}
	if ve, ok := valkey.IsValkeyErr(err); ok && strings.HasPrefix(ve.Error(), "FENCED") {
		return fmt.Errorf("%w: %s", errFenced, strings.TrimPrefix(ve.Error(), "FENCED "))
	}
	return fmt.Errorf("valkey: %w", err)
}

func (s *valkeyStore) keys() []string { return []string{s.fenceKey, s.logKey, s.stableKey, s.snapKey} }

// script runs the script once with argv. With wait.replicas set it runs on a dedicated
// connection, which returns a redirect as an error rather than follow it, with a WAIT
// after it, and fails when fewer replicas than that acknowledge it.
func (s *valkeyStore) script(argv []string) (valkey.ValkeyResult, error) {
	c, err := s.client()
	if err != nil {
		return valkey.ValkeyResult{}, err
	}
	if s.wait.Replicas == 0 || argv[0] == "check" {
		ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
		defer cancel()
		r := valkeyLua.Exec(ctx, c, s.keys(), argv)
		err = valkeyReply(r.Error())
		s.answered(err)
		return r, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout+s.wait.Timeout)
	defer cancel()
	var r valkey.ValkeyResult
	err = c.Dedicated(func(d valkey.DedicatedClient) error {
		res := d.DoMulti(ctx, d.B().Eval().Script(valkeyScript).Numkeys(int64(len(s.keys()))).Key(s.keys()...).Arg(argv...).Build(),
			d.B().Wait().Numreplicas(int64(s.wait.Replicas)).Timeout(s.wait.Timeout.Milliseconds()).Build())
		r = res[0]
		werr := valkeyReply(r.Error())
		s.answered(werr)
		if werr != nil {
			return werr
		}
		n, werr := res[1].AsInt64()
		if werr != nil {
			return fmt.Errorf("valkey: WAIT: %w", werr)
		}
		if n < int64(s.wait.Replicas) {
			return fmt.Errorf("valkey: %d of %d replicas acknowledged the write within %s", n, s.wait.Replicas, s.wait.Timeout)
		}
		return nil
	})
	return r, err
}

// write runs op once with the next counter, and on success done, with wmu held.
func (s *valkeyStore) write(op string, args []string, done func()) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if err := s.writeLocked(op, args); err != nil {
		return err
	}
	if done != nil {
		done()
	}
	return nil
}

// writeLocked sends op with the next counter. When the script refuses it, it takes the
// keys back from the owner open replaced, which Valkey names again after it lost the
// takeover, and sends op once more. Only a fence that names another owner fails the
// write as fenced; any other error of the take-back is returned as it is.
func (s *valkeyStore) writeLocked(op string, args []string) error {
	err := s.send(op, args)
	if !errors.Is(err, errFenced) {
		return err
	}
	if _, oerr := s.script([]string{"own", s.owner, s.prev}); oerr != nil {
		if ownerRefused(oerr) {
			return err
		}
		return oerr
	}
	s.log.Warn("valkey named the process this one replaced as the owner of its keys; took them back")
	return s.send(op, args)
}

// ownerRefused reports whether the script refused an own because the fence names
// another owner than the one expected.
func ownerRefused(err error) bool {
	var ve *valkey.ValkeyError
	return errors.As(err, &ve) && strings.HasPrefix(ve.Error(), "OWNER")
}

func (s *valkeyStore) send(op string, args []string) error {
	s.counter++
	_, err := s.script(append([]string{op, s.owner, strconv.FormatUint(s.counter, 10)}, args...))
	return err
}

// writeUntil repeats write until Valkey takes it.
func (s *valkeyStore) writeUntil(what, op string, args []string, done func()) error {
	return s.repeat(what, func() error { return s.write(op, args, done) })
}

// valkeyState is what the check operation reads in one step.
type valkeyState struct {
	snap, last, above uint64
	term, snapshot    bool
}

// gap reports whether the log above the snapshot misses an entry.
func (v valkeyState) gap() bool { return v.last > v.snap && v.above != v.last-v.snap }

func (s *valkeyStore) state() (valkeyState, error) {
	primary := "0"
	if s.opt.Sentinel.MasterSet != "" {
		primary = "1"
	}
	r, err := s.script([]string{"check", "", primary})
	if err != nil {
		return valkeyState{}, err
	}
	vals, err := r.ToArray()
	if err != nil || len(vals) != 5 {
		return valkeyState{}, fmt.Errorf("valkey: check: %d values: %w", len(vals), err)
	}
	var n [5]uint64
	for i := range vals {
		if n[i], err = vals[i].AsUint64(); err != nil {
			return valkeyState{}, fmt.Errorf("valkey: check: %w", err)
		}
	}
	return valkeyState{snap: n[0], last: n[1], above: n[2], term: n[3] == 1, snapshot: n[4] == 1}, nil
}

// open takes the keys over for this process: from then on the writes of an older
// process of this proxy fail. Once Valkey may have run a takeover, a later call takes
// the keys only from the owner that one found, or from no owner, never from a newer
// process. Then it deletes this proxy's log, stable store and
// snapshot when the log misses an entry above the snapshot, or holds entries or a
// snapshot with no term, and reports whether it did. When it keeps them, check writes
// the vote they hold again if Valkey loses it. It tries each call once.
func (s *valkeyStore) open() (bool, error) {
	s.resetClient()
	err := func() error {
		r, err := s.do(func(b valkey.Builder) valkey.Completed { return b.Hget().Key(s.fenceKey).Field("owner").Build() })
		if err != nil {
			return err
		}
		cur, err := r.ToString()
		if valkey.IsValkeyNil(err) {
			cur, err = "", nil
		}
		if err != nil || cur == s.owner {
			return err
		}
		s.wmu.Lock()
		defer s.wmu.Unlock()
		if s.sent && cur != "" && cur != s.prev {
			return fmt.Errorf("%w: a newer process of this proxy owns the keys", errFenced)
		}
		var res valkey.ValkeyResult
		res, err = s.script([]string{"own", s.owner, cur})
		if _, refused := valkey.IsValkeyErr(res.Error()); !refused {
			s.sent = true
			if cur != "" {
				s.prev = cur
			}
		}
		if err != nil {
			return err
		}
		s.counter = 0
		return nil
	}()
	if err != nil {
		return false, err
	}
	st, err := s.state()
	if err != nil {
		return false, err
	}
	s.wmu.Lock()
	s.last = st.last
	s.wmu.Unlock()
	if !st.gap() && (st.term || (st.last == 0 && !st.snapshot)) {
		vote := []string{"LastVoteTerm", "LastVoteCand"}
		r, err := s.do(func(b valkey.Builder) valkey.Completed { return b.Hmget().Key(s.stableKey).Field(vote...).Build() })
		if err != nil {
			return false, err
		}
		vals, err := r.ToArray()
		if err != nil || len(vals) != len(vote) {
			return false, fmt.Errorf("valkey: %d values: %w", len(vals), err)
		}
		s.wmu.Lock()
		defer s.wmu.Unlock()
		for i, v := range vals {
			if b, err := v.AsBytes(); err == nil {
				s.set[vote[i]] = b
			}
		}
		return false, nil
	}
	if err := s.write("reset", nil, func() {
		s.last, s.trunc = 0, false
		clear(s.set)
	}); err != nil {
		return false, err
	}
	return true, nil
}

// check reports whether the log above the snapshot misses an entry, or ends below the
// last entry this process wrote. It deletes the entries above that last one, which a
// write that failed left, and writes again each stable value this process wrote, or
// open found as the vote, that Valkey no longer holds as written. It returns the keys
// it wrote again. It tries each call once.
func (s *valkeyStore) check() (bool, []string, error) {
	s.resetClient()
	s.wmu.Lock()
	last := s.last
	s.wmu.Unlock()
	st, err := s.state()
	if err != nil {
		return false, nil, err
	}
	gap := st.gap() || max(st.last, st.snap) < last
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if st.last > s.last {
		if err := s.writeLocked("delete", []string{strconv.FormatUint(s.last+1, 10), "+inf"}); err != nil {
			return gap, nil, err
		}
		s.log.Warn("deleted raft log entries in valkey above the last one this proxy wrote", "from", s.last+1, "to", st.last)
	}
	var fixed []string
	for _, k := range slices.Sorted(maps.Keys(s.set)) {
		r, err := s.do(func(b valkey.Builder) valkey.Completed { return b.Hget().Key(s.stableKey).Field(k).Build() })
		if err != nil {
			return gap, fixed, err
		}
		got, err := r.AsBytes()
		if err != nil && !valkey.IsValkeyNil(err) {
			return gap, fixed, fmt.Errorf("valkey: %w", err)
		}
		if err == nil && bytes.Equal(got, s.set[k]) {
			continue
		}
		if err := s.writeLocked("set", []string{k, string(s.set[k])}); err != nil {
			return gap, fixed, err
		}
		fixed = append(fixed, k)
	}
	return gap, fixed, nil
}

func (s *valkeyStore) FirstIndex() (uint64, error) { return s.edgeIndex("0") }

func (s *valkeyStore) LastIndex() (uint64, error) { return s.edgeIndex("-1") }

func (s *valkeyStore) edgeIndex(rank string) (uint64, error) {
	r, err := s.read("read a log index", func(b valkey.Builder) valkey.Completed {
		return b.Zrange().Key(s.logKey).Start(rank).Stop(rank).Withscores().Build()
	})
	if err != nil {
		return 0, err
	}
	zs, err := r.AsZScores()
	if err != nil {
		return 0, fmt.Errorf("valkey: %w", err)
	}
	if len(zs) == 0 {
		return 0, nil
	}
	return uint64(zs[0].Score), nil
}

func (s *valkeyStore) GetLog(index uint64, out *raft.Log) error {
	if index >= maxScore {
		return raft.ErrLogNotFound
	}
	i := strconv.FormatUint(index, 10)
	r, err := s.read("read a log entry", func(b valkey.Builder) valkey.Completed {
		return b.Zrange().Key(s.logKey).Min(i).Max(i).Byscore().Build()
	})
	if err != nil {
		return err
	}
	vals, err := r.AsStrSlice()
	if err != nil {
		return fmt.Errorf("valkey: %w", err)
	}
	if len(vals) == 0 {
		return raft.ErrLogNotFound
	}
	if err := json.Unmarshal([]byte(vals[0]), out); err != nil {
		return fmt.Errorf("valkey: log entry %d: %w", index, err)
	}
	if out.Index != index {
		return fmt.Errorf("valkey: log entry %d holds index %d", index, out.Index)
	}
	return nil
}

func (s *valkeyStore) StoreLog(l *raft.Log) error { return s.StoreLogs([]*raft.Log{l}) }

// StoreLogs replaces every entry from the first index of logs up with logs, in one
// step. It tries once, unless it follows a truncation of the tail or starts at index 1;
// then it repeats until Valkey takes it.
func (s *valkeyStore) StoreLogs(logs []*raft.Log) error {
	if len(logs) == 0 {
		return nil
	}
	args := make([]string, 1, 1+2*len(logs))
	args[0] = strconv.FormatUint(logs[0].Index, 10)
	for _, l := range logs {
		if l.Index >= maxScore {
			return fmt.Errorf("valkey: log index %d is too large for a sorted-set score", l.Index)
		}
		b, err := json.Marshal(l)
		if err != nil {
			return err
		}
		args = append(args, strconv.FormatUint(l.Index, 10), string(b))
	}
	done := func() { s.last, s.trunc = logs[len(logs)-1].Index, false }
	s.wmu.Lock()
	trunc := s.trunc
	s.wmu.Unlock()
	if trunc || logs[0].Index == 1 {
		return s.writeUntil("store log entries", "logs", args, done)
	}
	return s.write("logs", args, done)
}

// DeleteRange deletes the entries from lo to hi. One whose range reaches the last
// index truncates the tail, and repeats until Valkey takes it.
func (s *valkeyStore) DeleteRange(lo, hi uint64) error {
	args := []string{strconv.FormatUint(lo, 10), strconv.FormatUint(hi, 10)}
	s.wmu.Lock()
	tail := hi >= s.last
	if tail {
		s.trunc = true
	}
	s.wmu.Unlock()
	if !tail {
		return s.write("delete", args, nil)
	}
	return s.writeUntil("truncate the log", "delete", args, func() { s.last = min(s.last, lo-1) })
}

// Set repeats until Valkey takes it.
func (s *valkeyStore) Set(key, val []byte) error {
	k, v := string(key), slices.Clone(val)
	return s.writeUntil("save "+k, "set", []string{k, string(val)}, func() { s.set[k] = v })
}

func (s *valkeyStore) Get(key []byte) ([]byte, error) {
	r, err := s.read("read "+string(key), func(b valkey.Builder) valkey.Completed {
		return b.Hget().Key(s.stableKey).Field(string(key)).Build()
	})
	if err != nil {
		return nil, err
	}
	v, err := r.AsBytes()
	if valkey.IsValkeyNil(err) {
		return nil, errStableNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("valkey: %w", err)
	}
	return v, nil
}

func (s *valkeyStore) SetUint64(key []byte, val uint64) error {
	return s.Set(key, binary.BigEndian.AppendUint64(nil, val))
}

func (s *valkeyStore) GetUint64(key []byte) (uint64, error) {
	v, err := s.Get(key)
	if err != nil {
		return 0, err
	}
	if len(v) != 8 {
		return 0, fmt.Errorf("valkey: %s holds %d bytes, not 8", key, len(v))
	}
	return binary.BigEndian.Uint64(v), nil
}

// valkeySnapshots keeps the latest snapshot. A sink writes it only on Close, in one
// step, so a canceled snapshot leaves the one before, and Valkey refuses one older than
// the stored one.
type valkeySnapshots struct{ s *valkeyStore }

func (v valkeySnapshots) Create(version raft.SnapshotVersion, index, term uint64, configuration raft.Configuration,
	configurationIndex uint64, _ raft.Transport) (raft.SnapshotSink, error) {
	if version != 1 {
		return nil, fmt.Errorf("unsupported snapshot version %d", version)
	}
	return &valkeySink{s: v.s, meta: raft.SnapshotMeta{Version: version, ID: fmt.Sprintf("%d-%d-%d", term, index, time.Now().UnixMilli()),
		Index: index, Term: term, Configuration: configuration, ConfigurationIndex: configurationIndex}}, nil
}

func (v valkeySnapshots) List() ([]*raft.SnapshotMeta, error) {
	r, err := v.s.read("list the snapshot", func(b valkey.Builder) valkey.Completed { return b.Hget().Key(v.s.snapKey).Field("meta").Build() })
	if err != nil {
		return nil, err
	}
	b, err := r.AsBytes()
	if valkey.IsValkeyNil(err) {
		return []*raft.SnapshotMeta{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("valkey: %w", err)
	}
	var m raft.SnapshotMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("valkey: snapshot meta: %w", err)
	}
	return []*raft.SnapshotMeta{&m}, nil
}

func (v valkeySnapshots) Open(id string) (*raft.SnapshotMeta, io.ReadCloser, error) {
	r, err := v.s.read("read the snapshot", func(b valkey.Builder) valkey.Completed {
		return b.Hmget().Key(v.s.snapKey).Field("meta", "data").Build()
	})
	if err != nil {
		return nil, nil, err
	}
	vals, err := r.ToArray()
	if err != nil {
		return nil, nil, fmt.Errorf("valkey: %w", err)
	}
	if len(vals) != 2 || vals[0].IsNil() || vals[1].IsNil() {
		return nil, nil, fmt.Errorf("valkey: no snapshot %s", id)
	}
	mb, err := vals[0].AsBytes()
	if err != nil {
		return nil, nil, fmt.Errorf("valkey: %w", err)
	}
	var m raft.SnapshotMeta
	if err = json.Unmarshal(mb, &m); err != nil {
		return nil, nil, fmt.Errorf("valkey: snapshot meta: %w", err)
	}
	if m.ID != id {
		return nil, nil, fmt.Errorf("valkey: no snapshot %s; the latest is %s", id, m.ID)
	}
	data, err := vals[1].AsBytes()
	if err != nil {
		return nil, nil, fmt.Errorf("valkey: %w", err)
	}
	return &m, io.NopCloser(bytes.NewReader(data)), nil
}

type valkeySink struct {
	s      *valkeyStore
	meta   raft.SnapshotMeta
	buf    bytes.Buffer
	closed bool
}

func (k *valkeySink) Write(p []byte) (int, error) {
	n, err := k.buf.Write(p)
	k.meta.Size += int64(n)
	return n, err
}

func (k *valkeySink) ID() string { return k.meta.ID }

func (k *valkeySink) Cancel() error {
	k.buf.Reset()
	return nil
}

func (k *valkeySink) Close() error {
	if k.closed {
		return nil
	}
	k.closed = true
	meta, err := json.Marshal(k.meta)
	if err != nil {
		return err
	}
	return k.s.write("snapshot", []string{strconv.FormatUint(k.meta.Index, 10), string(meta), k.buf.String()}, nil)
}
