package cluster

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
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
)

// maxScore bounds the log indexes a sorted-set score, a float64, holds exactly.
const maxScore = 1 << 53

// valkeyLogCache is how many recent log entries the leader sends from memory instead of
// reading them back from Valkey.
const valkeyLogCache = 512

// valkeyPause is the wait between the tries of a store call that repeats until Valkey
// answers.
const valkeyPause = 500 * time.Millisecond

// errStableNotFound is the error raft takes as a missing stable-store key, by its text.
var errStableNotFound = errors.New("not found")

// errFenced is a write the script refused: another process owns the keys, the write is
// older than one already done, or the snapshot is older than the stored one.
var errFenced = errors.New("valkey refused the write")

// valkeyScript runs every write and the store's own reads of the index. KEYS are the
// fence, entrysets, stable and snapmeta keys, then the entry keys a logs operation
// writes, the chunk key a chunk operation writes, or the chunk keys of the snapshot a
// snapshot operation switches to. The index of the entries is split into sorted sets,
// entries:<n> for the indexes from n*65536 to n*65536+65535, and entrysets holds each n
// whose set holds an index, as member and score. The index sets and the entry and chunk
// keys it names itself from the entrysets key's name, so they carry the same hash tag.
// ARGV is the operation, the owner token, the write counter (for own, the owner it
// replaces), then the operation's arguments. A write runs only for the owner the fence
// names and a counter above the stored one. With a third argument of 1, check deletes
// an empty range, which a replica refuses. edge returns the first index for a third
// argument of 0, the last for -1, or 0 without entries.
const valkeyScript = `
local op, owner = ARGV[1], ARGV[2]
local base = string.sub(KEYS[2], 1, -10)
local function shard(n) return base .. 'entries:' .. n end
local function dropentries(lo, hi)
  local slo, shi = lo, hi
  if lo ~= '-inf' then slo = math.floor(tonumber(lo) / 65536) end
  if hi ~= '+inf' then shi = math.floor(tonumber(hi) / 65536) end
  for _, n in ipairs(redis.call('ZRANGE', KEYS[2], slo, shi, 'BYSCORE')) do
    local k = shard(n)
    for _, i in ipairs(redis.call('ZRANGE', k, lo, hi, 'BYSCORE')) do
      redis.call('DEL', base .. 'entry:' .. i)
    end
    redis.call('ZREMRANGEBYSCORE', k, lo, hi)
    if redis.call('EXISTS', k) == 0 then redis.call('ZREM', KEYS[2], n) end
  end
end
local function edge(rank)
  local sets = redis.call('ZRANGE', KEYS[2], 0, -1)
  for i = 1, #sets do
    local j = i
    if rank == '-1' then j = #sets + 1 - i end
    local e = redis.call('ZRANGE', shard(sets[j]), rank, rank)
    if #e > 0 then return tonumber(e[1]) end
  end
  return 0
end
local function dropchunks(id, n)
  if not id then return end
  for i = 0, (tonumber(n) or 0) - 1 do redis.call('DEL', base .. 'snap:' .. id .. ':' .. i) end
end
if op == 'edge' then return edge(ARGV[3]) end
if op == 'check' then
  if ARGV[3] == '1' then redis.call('ZREMRANGEBYSCORE', KEYS[2], '+inf', '-inf') end
  local snap = redis.call('HGET', KEYS[4], 'index') or '0'
  local above = 0
  for _, n in ipairs(redis.call('ZRANGE', KEYS[2], 0, -1)) do
    above = above + redis.call('ZCOUNT', shard(n), '(' .. snap, '+inf')
  end
  return {tonumber(snap), edge('-1'), above,
    redis.call('HEXISTS', KEYS[3], 'CurrentTerm'), redis.call('HEXISTS', KEYS[4], 'meta'),
    redis.call('HEXISTS', KEYS[4], 'pending')}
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
if op == 'snapshot' then
  if tonumber(ARGV[4]) < tonumber(redis.call('HGET', KEYS[4], 'index') or '0') then
    return redis.error_reply('FENCED a newer snapshot is stored')
  end
  for i = 5, #KEYS do
    if redis.call('EXISTS', KEYS[i]) == 0 then return redis.error_reply('MISSING a chunk of the snapshot is missing') end
  end
end
redis.call('HSET', KEYS[1], 'counter', ARGV[3])
local snap = redis.call('HMGET', KEYS[4], 'id', 'chunks', 'pending', 'pendingchunks')
if op == 'logs' then
  dropentries(ARGV[4], '+inf')
  for i = 5, #KEYS do
    local j = 2 * i - 5
    local n = tostring(math.floor(tonumber(ARGV[j]) / 65536))
    redis.call('SET', KEYS[i], ARGV[j + 1])
    redis.call('ZADD', shard(n), ARGV[j], ARGV[j])
    redis.call('ZADD', KEYS[2], n, n)
  end
elseif op == 'delete' then
  dropentries(ARGV[4], ARGV[5])
elseif op == 'set' then
  redis.call('HSET', KEYS[3], ARGV[4], ARGV[5])
elseif op == 'chunk' then
  if snap[3] and snap[3] ~= ARGV[4] and snap[3] ~= snap[1] then dropchunks(snap[3], snap[4]) end
  redis.call('SET', KEYS[5], ARGV[6])
  redis.call('HSET', KEYS[4], 'pending', ARGV[4], 'pendingchunks', tonumber(ARGV[5]) + 1)
elseif op == 'snapshot' then
  redis.call('HSET', KEYS[4], 'index', ARGV[4], 'meta', ARGV[5], 'id', ARGV[6], 'chunks', ARGV[7])
  if snap[1] and snap[1] ~= ARGV[6] then dropchunks(snap[1], snap[2]) end
  if snap[3] and snap[3] ~= ARGV[6] and snap[3] ~= snap[1] then dropchunks(snap[3], snap[4]) end
  redis.call('HDEL', KEYS[4], 'pending', 'pendingchunks')
elseif op == 'strays' then
  if snap[3] and snap[3] ~= snap[1] then dropchunks(snap[3], snap[4]) end
  redis.call('HDEL', KEYS[4], 'pending', 'pendingchunks')
elseif op == 'reset' then
  dropentries('-inf', '+inf')
  dropchunks(snap[1], snap[2])
  if snap[3] ~= snap[1] then dropchunks(snap[3], snap[4]) end
  redis.call('DEL', KEYS[2], KEYS[3], KEYS[4])
end
return 'OK'
`

var valkeyLua = valkey.NewLuaScript(valkeyScript)

// valkeyStore keeps each of one proxy's Raft log entries in a string key of its own,
// and their indexes in sorted sets scored by index, 65,536 indexes to a set, which a
// sorted set, entrysets, lists. Its stable store is a hash, and
// its latest snapshot sits compressed in chunk keys that a hash, snapmeta, names with
// the snapshot's meta. The fence of its writes, the owner token and the write
// counter, is a third hash. Every key carries the proxy's ID as its hash tag, so all
// of them sit in one slot of a Valkey cluster. It reaches Valkey through the process's
// client of the valkey block.
type valkeyStore struct {
	*Valkey
	base                                  string
	fenceKey, setsKey, stableKey, metaKey string
	wait                                  config.RaftValkeyWait
	owner                                 string
	stop                                  <-chan struct{}
	log                                   *slog.Logger
	done                                  atomic.Bool
	once                                  sync.Once

	// snapmu orders the snapshot writes and reads, so that one snapshot's chunks are
	// written and switched to before the next snapshot starts its own.
	snapmu sync.Mutex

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

func openValkeyStores(id string, v config.RaftValkey, k *Valkey, log *slog.Logger, stop <-chan struct{}) (raftStores, error) {
	if k == nil {
		return raftStores{}, errors.New("cluster.raft.store valkey needs the valkey block")
	}
	s := newValkeyStore(id, v, k, log, stop)
	logs, err := raft.NewLogCache(valkeyLogCache, s)
	if err != nil {
		_ = s.Close()
		return raftStores{}, err
	}
	return raftStores{logs: logs, stable: s, snaps: valkeySnapshots{s}, close: s.Close, valkey: s}, nil
}

// newValkeyStore makes the store on k. Its calls that repeat until Valkey answers stop
// repeating once stop closes.
func newValkeyStore(id string, v config.RaftValkey, k *Valkey, log *slog.Logger, stop <-chan struct{}) *valkeyStore {
	base := v.Prefix + "{" + id + "}:"
	s := &valkeyStore{Valkey: k, base: base, fenceKey: base + "fence", setsKey: base + "entrysets", stableKey: base + "stable", metaKey: base + "snapmeta",
		wait: v.Wait, owner: uuid.NewString(), stop: stop, log: log, set: map[string][]byte{}}
	k.use(stop, &s.wmu)
	return s
}

// client is the process's client, until the store closes.
func (s *valkeyStore) client(ctx context.Context) (valkey.Client, error) {
	if s.done.Load() {
		return nil, errStoreClosed
	}
	return s.Valkey.client(ctx)
}

// connect returns the client, waiting at most the command timeout for a connect
// another call has in progress.
func (s *valkeyStore) connect() (valkey.Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	return s.client(ctx)
}

// Close ends the store's use of the client, which closes once its other users are done.
func (s *valkeyStore) Close() error {
	s.once.Do(func() {
		s.done.Store(true)
		s.release()
	})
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
	c, err := s.connect()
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

func (s *valkeyStore) keys() []string {
	return []string{s.fenceKey, s.setsKey, s.stableKey, s.metaKey}
}

// entryKey is the key of the log entry at index.
func (s *valkeyStore) entryKey(index uint64) string {
	return s.base + "entry:" + strconv.FormatUint(index, 10)
}

// chunkKey is the key of chunk n of the snapshot with the ID id.
func (s *valkeyStore) chunkKey(id string, n int) string {
	return s.base + "snap:" + id + ":" + strconv.Itoa(n)
}

// script runs the script once with argv, and extra after the store's keys. With
// wait.replicas set, a write runs on a dedicated connection, which returns a redirect
// as an error rather than follow it, with a WAIT after it, and fails when fewer
// replicas than that acknowledge it.
func (s *valkeyStore) script(argv []string, extra ...string) (valkey.ValkeyResult, error) {
	plain := s.wait.Replicas == 0 || argv[0] == "check" || argv[0] == "edge"
	limit := s.timeout
	if !plain {
		limit += s.wait.Timeout
	}
	c, err := s.connect()
	if err != nil {
		return valkey.ValkeyResult{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	keys := append(s.keys(), extra...)
	if plain {
		r := valkeyLua.Exec(ctx, c, keys, argv)
		err = valkeyReply(r.Error())
		s.answered(err)
		return r, err
	}
	var r valkey.ValkeyResult
	err = c.Dedicated(func(d valkey.DedicatedClient) error {
		res := d.DoMulti(ctx, d.B().Eval().Script(valkeyScript).Numkeys(int64(len(keys))).Key(keys...).Arg(argv...).Build(),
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

// write runs op once with the next counter and keys after the store's own, and on
// success done, with wmu held.
func (s *valkeyStore) write(op string, keys, args []string, done func()) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if err := s.writeLocked(op, keys, args); err != nil {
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
func (s *valkeyStore) writeLocked(op string, keys, args []string) error {
	err := s.send(op, keys, args)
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
	return s.send(op, keys, args)
}

// ownerRefused reports whether the script refused an own because the fence names
// another owner than the one expected.
func ownerRefused(err error) bool {
	var ve *valkey.ValkeyError
	return errors.As(err, &ve) && strings.HasPrefix(ve.Error(), "OWNER")
}

func (s *valkeyStore) send(op string, keys, args []string) error {
	s.counter++
	_, err := s.script(append([]string{op, s.owner, strconv.FormatUint(s.counter, 10)}, args...), keys...)
	return err
}

// writeUntil repeats write until Valkey takes it.
func (s *valkeyStore) writeUntil(what, op string, keys, args []string, done func()) error {
	return s.repeat(what, func() error { return s.write(op, keys, args, done) })
}

// valkeyState is what the check operation reads in one step. strays reports chunks of
// a snapshot that was never switched to.
type valkeyState struct {
	snap, last, above      uint64
	term, snapshot, strays bool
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
	if err != nil || len(vals) != 6 {
		return valkeyState{}, fmt.Errorf("valkey: check: %d values: %w", len(vals), err)
	}
	var n [6]uint64
	for i := range vals {
		if n[i], err = vals[i].AsUint64(); err != nil {
			return valkeyState{}, fmt.Errorf("valkey: check: %w", err)
		}
	}
	return valkeyState{snap: n[0], last: n[1], above: n[2], term: n[3] == 1, snapshot: n[4] == 1, strays: n[5] == 1}, nil
}

// open takes the keys over for this process: from then on the writes of an older
// process of this proxy fail. Once Valkey may have run a takeover, a later call takes
// the keys only from the owner that one found, or from no owner, never from a newer
// process. Then it deletes this proxy's log, stable store and
// snapshot when the log misses an entry above the snapshot, or holds entries or a
// snapshot with no term, and reports whether it did. When it keeps them, it deletes the
// chunks of a snapshot that was never switched to, and check writes the vote they hold
// again if Valkey loses it. It tries each call once.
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
		if st.strays {
			if err := s.write("strays", nil, nil, nil); err != nil {
				return false, err
			}
		}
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
	if err := s.write("reset", nil, nil, func() {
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
		if err := s.writeLocked("delete", nil, []string{strconv.FormatUint(s.last+1, 10), "+inf"}); err != nil {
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
		if err := s.writeLocked("set", nil, []string{k, string(s.set[k])}); err != nil {
			return gap, fixed, err
		}
		fixed = append(fixed, k)
	}
	return gap, fixed, nil
}

func (s *valkeyStore) FirstIndex() (uint64, error) { return s.edgeIndex("0") }

func (s *valkeyStore) LastIndex() (uint64, error) { return s.edgeIndex("-1") }

func (s *valkeyStore) edgeIndex(rank string) (uint64, error) {
	var r valkey.ValkeyResult
	err := s.repeat("read a log index", func() error {
		var err error
		r, err = s.script([]string{"edge", "", rank})
		return err
	})
	if err != nil {
		return 0, err
	}
	n, err := r.AsUint64()
	if err != nil {
		return 0, fmt.Errorf("valkey: %w", err)
	}
	return n, nil
}

func (s *valkeyStore) GetLog(index uint64, out *raft.Log) error {
	if index >= maxScore {
		return raft.ErrLogNotFound
	}
	r, err := s.read("read a log entry", func(b valkey.Builder) valkey.Completed {
		return b.Get().Key(s.entryKey(index)).Build()
	})
	if err != nil {
		return err
	}
	b, err := r.AsBytes()
	if valkey.IsValkeyNil(err) {
		return raft.ErrLogNotFound
	}
	if err != nil {
		return fmt.Errorf("valkey: %w", err)
	}
	if err := decodeEntry(b, out); err != nil {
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
	keys := make([]string, 0, len(logs))
	args := make([]string, 1, 1+2*len(logs))
	args[0] = strconv.FormatUint(logs[0].Index, 10)
	for _, l := range logs {
		if l.Index >= maxScore {
			return fmt.Errorf("valkey: log index %d is too large for a sorted-set score", l.Index)
		}
		b, err := encodeEntry(l)
		if err != nil {
			return err
		}
		keys = append(keys, s.entryKey(l.Index))
		args = append(args, strconv.FormatUint(l.Index, 10), valkey.BinaryString(b))
	}
	done := func() { s.last, s.trunc = logs[len(logs)-1].Index, false }
	s.wmu.Lock()
	trunc := s.trunc
	s.wmu.Unlock()
	if trunc || logs[0].Index == 1 {
		return s.writeUntil("store log entries", "logs", keys, args, done)
	}
	return s.write("logs", keys, args, done)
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
		return s.write("delete", nil, args, nil)
	}
	return s.writeUntil("truncate the log", "delete", nil, args, func() { s.last = min(s.last, lo-1) })
}

// Set repeats until Valkey takes it.
func (s *valkeyStore) Set(key, val []byte) error {
	k, v := string(key), slices.Clone(val)
	return s.writeUntil("save "+k, "set", nil, []string{k, string(val)}, func() { s.set[k] = v })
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

// valkeySnapshots keeps the latest snapshot. A sink compresses the snapshot as it is
// written and stores it only on Close: first its chunks, then, in one step, the switch
// to it, which deletes the chunks of the one before. So a canceled snapshot, or one cut
// off before the switch, leaves the one before, and Valkey refuses one older than the
// stored one.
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
	r, err := v.s.read("list the snapshot", func(b valkey.Builder) valkey.Completed { return b.Hget().Key(v.s.metaKey).Field("meta").Build() })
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
	v.s.snapmu.Lock()
	defer v.s.snapmu.Unlock()
	r, err := v.s.read("read the snapshot", func(b valkey.Builder) valkey.Completed {
		return b.Hmget().Key(v.s.metaKey).Field("meta", "chunks").Build()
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
	n, err := vals[1].AsInt64()
	if err != nil || n < 1 {
		return nil, nil, fmt.Errorf("valkey: snapshot %s: %d chunks: %w", id, n, err)
	}
	keys := make([]string, n)
	for i := range keys {
		keys[i] = v.s.chunkKey(id, i)
	}
	r, err = v.s.read("read the snapshot", func(b valkey.Builder) valkey.Completed { return b.Mget().Key(keys...).Build() })
	if err != nil {
		return nil, nil, err
	}
	if vals, err = r.ToArray(); err != nil || len(vals) != len(keys) {
		return nil, nil, fmt.Errorf("valkey: snapshot %s: %d chunks: %w", id, len(vals), err)
	}
	parts := make([]io.Reader, len(vals))
	for i, c := range vals {
		b, err := c.AsBytes()
		if err != nil {
			return nil, nil, fmt.Errorf("valkey: snapshot %s: chunk %d: %w", id, i, err)
		}
		parts[i] = bytes.NewReader(b)
	}
	return &m, flate.NewReader(io.MultiReader(parts...)), nil
}

// valkeySnapChunk is the most bytes of a compressed snapshot one key holds.
const valkeySnapChunk = 16 << 20

// putChunks stores data in the chunk keys of the snapshot with the ID id, in order,
// and returns how many it wrote.
func (s *valkeyStore) putChunks(id string, data []byte) (int, error) {
	n := 0
	for {
		c := data[:min(valkeySnapChunk, len(data))]
		data = data[len(c):]
		if err := s.write("chunk", []string{s.chunkKey(id, n)}, []string{id, strconv.Itoa(n), valkey.BinaryString(c)}, nil); err != nil {
			return n, err
		}
		n++
		if len(data) == 0 {
			return n, nil
		}
	}
}

// putSnapshot switches to the snapshot of meta, stored in n chunks, unless every chunk
// isn't there or a newer snapshot is stored, and deletes the chunks of the one it
// replaces.
func (s *valkeyStore) putSnapshot(meta raft.SnapshotMeta, n int) error {
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	keys := make([]string, n)
	for i := range keys {
		keys[i] = s.chunkKey(meta.ID, i)
	}
	return s.write("snapshot", keys, []string{strconv.FormatUint(meta.Index, 10), string(b), meta.ID, strconv.Itoa(n)}, nil)
}

type valkeySink struct {
	s      *valkeyStore
	meta   raft.SnapshotMeta
	buf    bytes.Buffer
	zw     *flate.Writer
	closed bool
}

func (k *valkeySink) writer() (*flate.Writer, error) {
	if k.zw == nil {
		zw, err := flate.NewWriter(&k.buf, flate.BestSpeed)
		if err != nil {
			return nil, err
		}
		k.zw = zw
	}
	return k.zw, nil
}

func (k *valkeySink) Write(p []byte) (int, error) {
	zw, err := k.writer()
	if err != nil {
		return 0, err
	}
	n, err := zw.Write(p)
	k.meta.Size += int64(n)
	return n, err
}

func (k *valkeySink) ID() string { return k.meta.ID }

func (k *valkeySink) Cancel() error {
	k.zw = nil
	k.buf = bytes.Buffer{}
	return nil
}

func (k *valkeySink) Close() error {
	if k.closed {
		return nil
	}
	k.closed = true
	zw, err := k.writer()
	if err != nil {
		return err
	}
	if err = zw.Close(); err != nil {
		return err
	}
	k.s.snapmu.Lock()
	defer k.s.snapmu.Unlock()
	n, err := k.s.putChunks(k.meta.ID, k.buf.Bytes())
	if err != nil {
		return err
	}
	return k.s.putSnapshot(k.meta, n)
}

// The encoding of a log entry: entryVersion, a byte of flags, then the index, the
// term, the type, AppendedAt in Unix nanoseconds, and the lengths of Data and
// Extensions as varints, then Data and Extensions. Data longer than
// entryCompressAbove is stored compressed.
const (
	entryVersion       = 1
	entryCompressed    = 1 << 0
	entryNoTime        = 1 << 1
	entryCompressAbove = 1 << 10
)

func encodeEntry(l *raft.Log) ([]byte, error) {
	data, flags := l.Data, byte(0)
	if len(data) > entryCompressAbove {
		var b bytes.Buffer
		w, err := flate.NewWriter(&b, flate.BestSpeed)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(data); err != nil {
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		data, flags = b.Bytes(), flags|entryCompressed
	}
	var at int64
	if l.AppendedAt.IsZero() {
		flags |= entryNoTime
	} else {
		at = l.AppendedAt.UnixNano()
	}
	out := make([]byte, 0, 3+5*binary.MaxVarintLen64+len(data)+len(l.Extensions))
	out = append(out, entryVersion, flags)
	out = binary.AppendUvarint(out, l.Index)
	out = binary.AppendUvarint(out, l.Term)
	out = append(out, byte(l.Type))
	out = binary.AppendVarint(out, at)
	out = binary.AppendUvarint(out, uint64(len(data)))
	out = binary.AppendUvarint(out, uint64(len(l.Extensions)))
	out = append(out, data...)
	return append(out, l.Extensions...), nil
}

func decodeEntry(b []byte, out *raft.Log) error {
	if len(b) < 2 {
		return fmt.Errorf("%d bytes are no entry", len(b))
	}
	if b[0] != entryVersion {
		return fmt.Errorf("unknown entry version %d", b[0])
	}
	flags := b[1]
	if flags&^(entryCompressed|entryNoTime) != 0 {
		return fmt.Errorf("unknown entry flags %#x", flags)
	}
	r := bytes.NewReader(b[2:])
	index, err1 := binary.ReadUvarint(r)
	term, err2 := binary.ReadUvarint(r)
	typ, err3 := r.ReadByte()
	at, err4 := binary.ReadVarint(r)
	dl, err5 := binary.ReadUvarint(r)
	el, err6 := binary.ReadUvarint(r)
	if err := errors.Join(err1, err2, err3, err4, err5, err6); err != nil {
		return fmt.Errorf("entry header: %w", err)
	}
	rest := b[len(b)-r.Len():]
	if dl > uint64(len(rest)) || el != uint64(len(rest))-dl {
		return fmt.Errorf("entry holds %d bytes after its header, not %d and %d", len(rest), dl, el)
	}
	data, ext := rest[:dl], rest[dl:]
	if flags&entryCompressed != 0 {
		var err error
		if data, err = io.ReadAll(flate.NewReader(bytes.NewReader(data))); err != nil {
			return fmt.Errorf("entry data: %w", err)
		}
	}
	*out = raft.Log{Index: index, Term: term, Type: raft.LogType(typ)}
	if len(data) > 0 {
		out.Data = data
	}
	if len(ext) > 0 {
		out.Extensions = ext
	}
	if flags&entryNoTime == 0 {
		out.AppendedAt = time.Unix(0, at)
	}
	return nil
}
