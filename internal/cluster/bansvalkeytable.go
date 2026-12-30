package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"dovproxy/internal/bans"

	"github.com/valkey-io/valkey-go"
)

// BansValkeyTable is the table of bans in the Valkey of the valkey block, under
// bans.valkey.prefix, so every proxy that shares the Valkey enforces the same bans,
// with or without a cluster block. Its keys share the hash tag {bans}, so each script
// touches one slot of a Valkey cluster:
//   - {bans}:set:<n>, banSets sorted sets of "<kind> <target>", each member in the one
//     the FNV-1a hash of the member picks, scored by the ban's end in Unix milliseconds
//     on Valkey's clock
//   - {bans}:ban:<kind> <target>, the ban as JSON, which expires banKeyKeep after the
//     ban's end
//
// The target goes into the member as valkeyName makes it; the JSON keeps it as given.
//
// The proxy keeps a copy of the table, which Sync refreshes, and its lookups read only
// the copy. Each call to Valkey is bound as BansValkey's are.
type BansValkeyTable struct {
	v *BansValkey
	// smu runs one Sync at a time.
	smu sync.Mutex
	mu  sync.RWMutex
	set *bans.Set
	// cur is the copy by member, each ban with its end from the sorted set. While a
	// refresh reads Valkey, dirty holds the changes this proxy makes meanwhile, a ban by
	// its member or nil for one it removed, which the refresh puts over what it read.
	cur   map[string]bans.Ban
	dirty map[string]*bans.Ban
}

// banKeyKeep is how long a ban's key outlives the ban's end, for a member the end
// script never removes.
const banKeyKeep = time.Hour

// banScanCount and banGetCount bound the members one ZSCAN asks for and the keys one
// MGET reads. banSets is the number of sorted sets the members spread over.
const (
	banScanCount = 1000
	banGetCount  = 1000
	banSets      = 16
)

// banStartLua starts or extends a ban, on Valkey's clock. KEYS are the member's set and
// the ban's key. ARGV is the member, the ban's length and its JSON in milliseconds, and
// banKeyKeep in milliseconds. A ban that holds keeps the later end. It returns 1 for a
// ban it started, else 0, the end, and the ban's JSON. A start that replaces a ban whose
// end passed also returns that ban's member, end and JSON.
const banStartScript = `
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local finish = now + tonumber(ARGV[2])
local old = redis.call('ZSCORE', KEYS[1], ARGV[1])
local cur = tonumber(old)
if cur and cur > now then
  if finish > cur then
    redis.call('ZADD', KEYS[1], finish, ARGV[1])
    redis.call('PEXPIREAT', KEYS[2], finish + tonumber(ARGV[4]))
  else
    finish = cur
  end
  return {0, finish, redis.call('GET', KEYS[2])}
end
local out = {1, finish, ARGV[3]}
if cur then
  out[4], out[5], out[6] = ARGV[1], old, redis.call('GET', KEYS[2]) or ''
end
redis.call('ZADD', KEYS[1], finish, ARGV[1])
redis.call('SET', KEYS[2], ARGV[3], 'PXAT', finish + tonumber(ARGV[4]))
return out
`

// banEndScript removes the bans whose end passed on Valkey's clock. KEYS are the sets,
// ARGV the prefix of the bans' keys. It returns each ban's member, end and JSON, which
// is empty when its key is gone.
const banEndScript = `
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local out = {}
for _, set in ipairs(KEYS) do
  local gone = redis.call('ZRANGE', set, '-inf', now, 'BYSCORE', 'WITHSCORES')
  for i = 1, #gone, 2 do
    local k = ARGV[1] .. gone[i]
    out[#out + 1] = gone[i]
    out[#out + 1] = gone[i + 1]
    out[#out + 1] = redis.call('GET', k) or ''
    redis.call('DEL', k)
    redis.call('ZREM', set, gone[i])
  end
end
return out
`

// banRemoveScript removes the bans ARGV names that hold on Valkey's clock, and leaves a
// ban whose end passed to banEndScript. KEYS are each ban's set and key, in ARGV's
// order. It returns each removed ban's member, end and JSON.
const banRemoveScript = `
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local out = {}
for i = 1, #ARGV do
  local set, key = KEYS[2 * i - 1], KEYS[2 * i]
  local score = redis.call('ZSCORE', set, ARGV[i])
  local s = tonumber(score)
  if not s then
    redis.call('DEL', key)
  elseif s > now then
    out[#out + 1] = ARGV[i]
    out[#out + 1] = score
    out[#out + 1] = redis.call('GET', key) or ''
    redis.call('ZREM', set, ARGV[i])
    redis.call('DEL', key)
  end
end
return out
`

var (
	banStartLua  = valkey.NewLuaScript(banStartScript)
	banEndLua    = valkey.NewLuaScript(banEndScript)
	banRemoveLua = valkey.NewLuaScript(banRemoveScript)
)

var (
	_ bans.Table  = (*BansValkeyTable)(nil)
	_ bans.Syncer = (*BansValkeyTable)(nil)
	_ bans.Ender  = (*BansValkeyTable)(nil)
)

// Table is the table of bans in b's Valkey.
func (b *BansValkey) Table() *BansValkeyTable {
	return &BansValkeyTable{v: b, set: bans.NewSet(), cur: map[string]bans.Ban{}}
}

func banMember(kind, target string) string { return kind + " " + valkeyName(target) }

// setKey is the sorted set of member.
func (t *BansValkeyTable) setKey(member string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(member))
	return t.setKeyN(h.Sum32() % banSets)
}

func (t *BansValkeyTable) setKeyN(n uint32) string {
	return t.v.key("{bans}:set:", strconv.FormatUint(uint64(n), 10))
}

// setKeys lists the sorted sets.
func (t *BansValkeyTable) setKeys() []string {
	keys := make([]string, banSets)
	for n := range keys {
		keys[n] = t.setKeyN(uint32(n))
	}
	return keys
}

func (t *BansValkeyTable) banKey(member string) string { return t.v.key("{bans}:ban:", member) }

// banEntry is the ban of member that ends at end, in Unix milliseconds, with the rest
// from data when it holds the ban's JSON. The kind and target come from member, unless
// the JSON's make member.
func banEntry(member string, end int64, data string) bans.Ban {
	var b bans.Ban
	if data != "" {
		_ = json.Unmarshal([]byte(data), &b)
	}
	if banMember(b.Kind, b.Target) != member {
		b.Kind, b.Target, _ = strings.Cut(member, " ")
	}
	b.Until = time.UnixMilli(end)
	return b
}

// banTriples reads the member, end and JSON of each ban in vals.
func banTriples(what string, vals []string) ([]bans.Ban, error) {
	if len(vals)%3 != 0 {
		return nil, fmt.Errorf("valkey: %s: %d values, not three per ban", what, len(vals))
	}
	var out []bans.Ban
	for i := 0; i < len(vals); i += 3 {
		end, err := strconv.ParseFloat(vals[i+1], 64)
		if err != nil {
			return nil, fmt.Errorf("valkey: %s: %w", what, err)
		}
		out = append(out, banEntry(vals[i], int64(end), vals[i+2]))
	}
	return out, nil
}

func (t *BansValkeyTable) exec(ctx context.Context, lua *valkey.Lua, keys, args []string) (valkey.ValkeyResult, error) {
	rs, err := t.v.call(ctx, func(ctx context.Context, c valkey.Client) []valkey.ValkeyResult {
		return []valkey.ValkeyResult{lua.Exec(ctx, c, keys, args)}
	})
	if err != nil {
		return valkey.ValkeyResult{}, err
	}
	return rs[0], nil
}

// CommitBan is StartBan without the ban a start replaced.
func (t *BansValkeyTable) CommitBan(ctx context.Context, b bans.Ban) (bool, error) {
	started, _, err := t.StartBan(ctx, b)
	return started, err
}

// StartBan starts b in Valkey, or extends a ban of its kind and target that holds, on
// Valkey's clock, for b's length, and puts the result in the copy. It returns the ban
// whose end passed that the start replaced, if any.
func (t *BansValkeyTable) StartBan(ctx context.Context, b bans.Ban) (bool, *bans.Ban, error) {
	m := banMember(b.Kind, b.Target)
	data, err := json.Marshal(b)
	if err != nil {
		return false, nil, err
	}
	length := max(b.Until.Sub(b.Start).Milliseconds(), 1)
	r, err := t.exec(ctx, banStartLua, []string{t.setKey(m), t.banKey(m)},
		[]string{m, strconv.FormatInt(length, 10), string(data), strconv.FormatInt(banKeyKeep.Milliseconds(), 10)})
	if err != nil {
		return false, nil, err
	}
	vals, err := r.ToArray()
	if err != nil {
		return false, nil, fmt.Errorf("valkey: ban start: %w", err)
	}
	if len(vals) != 3 && len(vals) != 6 {
		return false, nil, fmt.Errorf("valkey: ban start: %d values, not 3 or 6", len(vals))
	}
	started, err := vals[0].AsInt64()
	if err != nil {
		return false, nil, fmt.Errorf("valkey: ban start: %w", err)
	}
	end, err := vals[1].AsInt64()
	if err != nil {
		return false, nil, fmt.Errorf("valkey: ban start: %w", err)
	}
	js, err := vals[2].ToString()
	if err != nil && !valkey.IsValkeyNil(err) {
		return false, nil, fmt.Errorf("valkey: ban start: %w", err)
	}
	var replaced *bans.Ban
	if len(vals) == 6 {
		old := make([]string, 0, 3)
		for _, v := range vals[3:] {
			s, err := v.ToString()
			if err != nil {
				return false, nil, fmt.Errorf("valkey: ban start: %w", err)
			}
			old = append(old, s)
		}
		l, err := banTriples("ban start", old)
		if err != nil {
			return false, nil, err
		}
		replaced = &l[0]
	}
	nb := banEntry(m, end, js)
	t.mu.Lock()
	t.cur[m] = nb
	t.set.Remove(nb.Target, nb.Until, nb.Kind)
	t.set.Add(nb, nb.Until)
	t.changed(m, &nb)
	t.mu.Unlock()
	return started == 1, replaced, nil
}

// RemoveBans is EndBans with a count; at is unused.
func (t *BansValkeyTable) RemoveBans(ctx context.Context, target string, _ time.Time, kinds ...string) (int, error) {
	ended, err := t.EndBans(ctx, target, kinds...)
	return len(ended), err
}

// EndBans removes target's bans of kinds from Valkey and the copy, and returns those
// that held on Valkey's clock, which it removed. A ban whose end passed stays for Sync.
func (t *BansValkeyTable) EndBans(ctx context.Context, target string, kinds ...string) ([]bans.Ban, error) {
	keys, members := make([]string, 0, 2*len(kinds)), make([]string, 0, len(kinds))
	for _, k := range kinds {
		m := banMember(k, target)
		members = append(members, m)
		keys = append(keys, t.setKey(m), t.banKey(m))
	}
	r, err := t.exec(ctx, banRemoveLua, keys, members)
	if err != nil {
		return nil, err
	}
	vals, err := r.AsStrSlice()
	if err != nil {
		return nil, fmt.Errorf("valkey: ban remove: %w", err)
	}
	ended, err := banTriples("ban remove", vals)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	for _, m := range members {
		delete(t.cur, m)
		t.changed(m, nil)
	}
	t.set.Remove(target, time.Time{}, kinds...)
	t.set.Remove(valkeyName(target), time.Time{}, kinds...)
	t.mu.Unlock()
	return ended, nil
}

// changed notes a change of member for a refresh that runs, with mu held.
func (t *BansValkeyTable) changed(member string, b *bans.Ban) {
	if t.dirty != nil {
		t.dirty[member] = b
	}
}

// Bans lists the copy, ended bans included until a proxy removes them from Valkey.
func (t *BansValkeyTable) Bans() []bans.Ban {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.set.List()
}

// Banned is the ban of kind and target in the copy that holds at now. A ban whose JSON
// was gone is in the copy under the target of its member.
func (t *BansValkeyTable) Banned(kind, target string, now time.Time) (bans.Ban, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if b, ok := t.set.Get(kind, target, now); ok {
		return b, true
	}
	return t.set.Get(kind, valkeyName(target), now)
}

// RangeBanned is an ip or driveby ban in the copy that holds at now on a range that
// holds a.
func (t *BansValkeyTable) RangeBanned(a netip.Addr, now time.Time) (bans.Ban, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.set.Range(a, now)
}

// Sync removes the bans whose end passed from Valkey and returns them, then reads the
// table into the copy. A copy Valkey can't refresh stays as it is.
func (t *BansValkeyTable) Sync(ctx context.Context) ([]bans.Ban, error) {
	t.smu.Lock()
	defer t.smu.Unlock()
	r, err := t.exec(ctx, banEndLua, t.setKeys(), []string{t.banKey("")})
	if err != nil {
		return nil, err
	}
	vals, err := r.AsStrSlice()
	if err != nil {
		return nil, fmt.Errorf("valkey: ban end: %w", err)
	}
	ended, err := banTriples("ban end", vals)
	if err != nil {
		return nil, err
	}
	if len(ended) > 0 {
		t.mu.Lock()
		for _, b := range ended {
			if cur, ok := t.cur[banMember(b.Kind, b.Target)]; ok && cur.Until.Equal(b.Until) {
				delete(t.cur, banMember(b.Kind, b.Target))
				t.set.Remove(b.Target, time.Time{}, b.Kind)
			}
		}
		t.mu.Unlock()
	}
	return ended, t.refresh(ctx)
}

// refresh reads the sorted sets, and the keys of the members the copy lacks or has with
// another end, and replaces the copy. Each ZSCAN and each MGET is a call of its own.
func (t *BansValkeyTable) refresh(ctx context.Context) error {
	t.mu.Lock()
	t.dirty = map[string]*bans.Ban{}
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		t.dirty = nil
		t.mu.Unlock()
	}()
	ends := map[string]int64{}
	for _, set := range t.setKeys() {
		cursor := uint64(0)
		for {
			rs, err := t.v.multi(ctx, func(c valkey.Builder) []valkey.Completed {
				return []valkey.Completed{c.Zscan().Key(set).Cursor(cursor).Count(banScanCount).Build()}
			})
			if err != nil {
				return err
			}
			e, err := rs[0].AsScanEntry()
			if err != nil {
				return fmt.Errorf("valkey: ban scan: %w", err)
			}
			if len(e.Elements)%2 != 0 {
				return fmt.Errorf("valkey: ban scan: %d elements, not two per member", len(e.Elements))
			}
			for i := 0; i < len(e.Elements); i += 2 {
				end, err := strconv.ParseFloat(e.Elements[i+1], 64)
				if err != nil {
					return fmt.Errorf("valkey: ban scan: %w", err)
				}
				ends[e.Elements[i]] = int64(end)
			}
			if cursor = e.Cursor; cursor == 0 {
				break
			}
		}
	}
	next := make(map[string]bans.Ban, len(ends))
	var need []string
	t.mu.RLock()
	for m, end := range ends {
		if b, ok := t.cur[m]; ok && b.Until.UnixMilli() == end {
			next[m] = b
		} else {
			need = append(need, m)
		}
	}
	t.mu.RUnlock()
	for i := 0; i < len(need); i += banGetCount {
		batch := need[i:min(i+banGetCount, len(need))]
		keys := make([]string, 0, len(batch))
		for _, m := range batch {
			keys = append(keys, t.banKey(m))
		}
		rs, err := t.v.multi(ctx, func(c valkey.Builder) []valkey.Completed {
			return []valkey.Completed{c.Mget().Key(keys...).Build()}
		})
		if err != nil {
			return err
		}
		vals, err := rs[0].ToArray()
		if err != nil {
			return fmt.Errorf("valkey: ban read: %w", err)
		}
		if len(vals) != len(batch) {
			return fmt.Errorf("valkey: ban read: %d values for %d keys", len(vals), len(batch))
		}
		for j, m := range batch {
			js, err := vals[j].ToString()
			if err != nil && !valkey.IsValkeyNil(err) {
				return fmt.Errorf("valkey: ban read: %w", err)
			}
			next[m] = banEntry(m, ends[m], js)
		}
	}
	t.apply(next)
	return nil
}

// apply makes next the copy, with the changes this proxy made while the refresh read
// Valkey put over it.
func (t *BansValkeyTable) apply(next map[string]bans.Ban) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for m, b := range t.dirty {
		if b == nil {
			delete(next, m)
		} else {
			next[m] = *b
		}
	}
	list := make([]bans.Ban, 0, len(next))
	for _, b := range next {
		list = append(list, b)
	}
	t.cur = next
	t.set.Load(list)
}
