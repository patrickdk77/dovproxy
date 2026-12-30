package cluster

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"dovproxy/internal/bans"

	"github.com/valkey-io/valkey-go"
)

// BansValkey keeps the bans' counts and known-good pairs in the Valkey of the valkey
// block, through the process's client of it, under bans.valkey.prefix. Every command
// touches one key. A call that gets no answer within timeout.command fails, and so does
// one that finds bansValkeyCalls calls still waiting for Valkey.
//
// The keys, after the prefix, are sorted sets:
//   - fail:user:<user>, the user's failed logins in the window, scored by Unix
//     milliseconds
//   - fail:ip:<range>, the range's failed logins in the window
//   - users:ip:<range>, the users those failures named, scored by their last failure
//   - driveby:<range>, the range's drive-bys in the window
//   - good:<range>, the users known good from the range, scored by their last login,
//     at most goodMax of them
//
// A user name goes into a key name or a member as valkeyName makes it.
type BansValkey struct {
	k      *Valkey
	prefix atomic.Pointer[string]
	stop   chan struct{}
	once   sync.Once
	done   atomic.Bool
	calls  chan struct{}
}

// bansValkeyCalls bounds the calls that wait for Valkey at once, which a Valkey that
// takes connections and never answers holds until the connect gives up.
const bansValkeyCalls = 64

// goodMax is the most users a good:<range> key keeps, the newest.
const goodMax = 50000

// valkeyNameMax is the longest user name that goes into a key name or a member as it
// is.
const valkeyNameMax = 254

// valkeyName is name as it goes into a Valkey key name or sorted-set member: as it is up
// to valkeyNameMax bytes, else # and the hex SHA-256 of name.
func valkeyName(name string) string {
	if len(name) <= valkeyNameMax {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	return "#" + hex.EncodeToString(sum[:])
}

var errBansValkeyBusy = fmt.Errorf("valkey: %w", bans.ErrBusy)

var (
	_ bans.Counter   = (*BansValkey)(nil)
	_ bans.GoodStore = (*BansValkey)(nil)
)

// OpenBansValkey makes the bans' store on k. Close ends its use of k.
func OpenBansValkey(k *Valkey, prefix string) *BansValkey {
	b := &BansValkey{k: k, stop: make(chan struct{}), calls: make(chan struct{}, bansValkeyCalls)}
	b.SetPrefix(prefix)
	k.use(b.stop, nil)
	return b
}

// SetPrefix sets bans.valkey.prefix.
func (b *BansValkey) SetPrefix(p string) { b.prefix.Store(&p) }

// Timeout is timeout.command.
func (b *BansValkey) Timeout() time.Duration { return b.k.timeout }

func (b *BansValkey) Close() {
	b.once.Do(func() {
		close(b.stop)
		b.done.Store(true)
		b.k.release()
	})
}

func (b *BansValkey) client(ctx context.Context) (valkey.Client, error) {
	if b.done.Load() {
		return nil, errStoreClosed
	}
	return b.k.client(ctx)
}

func (b *BansValkey) key(parts ...string) string {
	k := *b.prefix.Load()
	for _, p := range parts {
		k += p
	}
	return k
}

// call runs do with the client and waits up to timeout.command for its answers. A nil
// reply is no error. A failed call lets the client check whether to connect anew, after
// it answered.
func (b *BansValkey) call(ctx context.Context, do func(context.Context, valkey.Client) []valkey.ValkeyResult) ([]valkey.ValkeyResult, error) {
	select {
	case b.calls <- struct{}{}:
	default:
		return nil, errBansValkeyBusy
	}
	ctx, cancel := context.WithTimeout(ctx, b.k.timeout)
	defer cancel()
	type answer struct {
		r   []valkey.ValkeyResult
		err error
	}
	ch := make(chan answer, 1)
	go func() {
		defer func() { <-b.calls }()
		c, err := b.client(ctx)
		if err != nil {
			ch <- answer{err: err}
			b.k.resetClient()
			return
		}
		rs := do(ctx, c)
		for _, r := range rs {
			if e := r.Error(); e != nil && !valkey.IsValkeyNil(e) {
				err = e
				break
			}
		}
		b.k.answered(err)
		ch <- answer{r: rs, err: err}
		if err != nil {
			b.k.resetClient()
		}
	}()
	select {
	case a := <-ch:
		if a.err != nil {
			return nil, fmt.Errorf("valkey: %w", a.err)
		}
		return a.r, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("valkey: %w", context.Cause(ctx))
	}
}

// multi sends the commands build makes in one round trip, as call does.
func (b *BansValkey) multi(ctx context.Context, build func(valkey.Builder) []valkey.Completed) ([]valkey.ValkeyResult, error) {
	return b.call(ctx, func(ctx context.Context, c valkey.Client) []valkey.ValkeyResult {
		return c.DoMulti(ctx, build(c.B())...)
	})
}

func ms(t time.Time) string { return strconv.FormatInt(t.UnixMilli(), 10) }

// windowCmds adds member at now to the sorted set key, drops what is older than span
// and all but the newest limit, counts the rest and sets the key to expire after span.
func windowCmds(c valkey.Builder, key, member string, now time.Time, span time.Duration, limit int) []valkey.Completed {
	cmds := []valkey.Completed{
		c.Zadd().Key(key).ScoreMember().ScoreMember(float64(now.UnixMilli()), member).Build(),
		c.Zremrangebyscore().Key(key).Min("-inf").Max(ms(now.Add(-span))).Build(),
	}
	if limit > 0 {
		cmds = append(cmds, c.Zremrangebyrank().Key(key).Start(0).Stop(int64(-limit-1)).Build())
	}
	return append(cmds, c.Zcard().Key(key).Build(), c.Pexpire().Key(key).Milliseconds(max(span.Milliseconds(), 1)).Build())
}

// event is a sorted-set member no other event has.
func event(now time.Time) string { return strconv.FormatInt(now.UnixNano(), 36) + "-" + rand.Text() }

func card(rs []valkey.ValkeyResult, i int) (int, error) {
	n, err := rs[i].AsInt64()
	return int(n), err
}

func (b *BansValkey) count(ctx context.Context, key string, now time.Time, span time.Duration, limit int) (int, error) {
	var n int
	rs, err := b.multi(ctx, func(c valkey.Builder) []valkey.Completed {
		cmds := windowCmds(c, key, event(now), now, span, limit)
		n = len(cmds)
		return cmds
	})
	if err != nil {
		return 0, err
	}
	return card(rs, n-2)
}

func (b *BansValkey) UserFailure(ctx context.Context, user string, now time.Time, span time.Duration, limit int) (int, error) {
	return b.count(ctx, b.key("fail:user:", valkeyName(user)), now, span, limit)
}

func (b *BansValkey) IPFailure(ctx context.Context, rng, user string, now time.Time, span time.Duration, limit, users int) (fails, distinct int, err error) {
	fk, uk := b.key("fail:ip:", rng), b.key("users:ip:", rng)
	var nf int
	rs, err := b.multi(ctx, func(c valkey.Builder) []valkey.Completed {
		cmds := windowCmds(c, fk, event(now), now, span, limit)
		nf = len(cmds)
		if user != "" {
			cmds = append(cmds, windowCmds(c, uk, valkeyName(user), now, span, users)...)
		} else {
			cmds = append(cmds, c.Zremrangebyscore().Key(uk).Min("-inf").Max(ms(now.Add(-span))).Build(), c.Zcard().Key(uk).Build())
		}
		return cmds
	})
	if err != nil {
		return 0, 0, err
	}
	if fails, err = card(rs, nf-2); err != nil {
		return 0, 0, err
	}
	last := len(rs) - 2
	if user == "" {
		last = len(rs) - 1
	}
	distinct, err = card(rs, last)
	return fails, distinct, err
}

func (b *BansValkey) DriveBy(ctx context.Context, rng string, now time.Time, span time.Duration, limit int) (int, error) {
	return b.count(ctx, b.key("driveby:", rng), now, span, limit)
}

func (b *BansValkey) Reset(ctx context.Context, kind, target string) error {
	var keys []string
	switch kind {
	case bans.KindUser:
		keys = []string{b.key("fail:user:", valkeyName(target))}
	case bans.KindIP:
		keys = []string{b.key("fail:ip:", target), b.key("users:ip:", target)}
	case bans.KindDriveBy:
		keys = []string{b.key("driveby:", target)}
	default:
		return nil
	}
	_, err := b.multi(ctx, func(c valkey.Builder) []valkey.Completed {
		cmds := make([]valkey.Completed, 0, len(keys))
		for _, k := range keys {
			cmds = append(cmds, c.Del().Key(k).Build())
		}
		return cmds
	})
	return err
}

// GoodSeen ignores now: a write drops the pairs of its range older than keep, and the
// key expires keep after its last write.
func (b *BansValkey) GoodSeen(ctx context.Context, user, rng string, _ time.Time) (time.Time, bool, error) {
	rs, err := b.multi(ctx, func(c valkey.Builder) []valkey.Completed {
		return []valkey.Completed{c.Zscore().Key(b.key("good:", rng)).Member(valkeyName(user)).Build()}
	})
	if err != nil {
		return time.Time{}, false, err
	}
	f, err := rs[0].AsFloat64()
	if valkey.IsValkeyNil(err) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return time.UnixMilli(int64(f)), true, nil
}

func (b *BansValkey) GoodAny(ctx context.Context, rng string, since, _ time.Time) (bool, error) {
	rs, err := b.multi(ctx, func(c valkey.Builder) []valkey.Completed {
		return []valkey.Completed{c.Zcount().Key(b.key("good:", rng)).Min("(" + ms(since)).Max("+inf").Build()}
	})
	if err != nil {
		return false, err
	}
	n, err := rs[0].AsInt64()
	return n > 0, err
}

// MarkGood ignores maxPerUser: the pairs are kept by range, each expires on its own, and
// a range keeps its newest goodMax users.
func (b *BansValkey) MarkGood(ctx context.Context, g bans.Good, _ int) error {
	keep := g.Until.Sub(g.Seen)
	if keep <= 0 {
		return errors.New("a known-good pair that ends before it starts")
	}
	k := b.key("good:", g.Range)
	_, err := b.multi(ctx, func(c valkey.Builder) []valkey.Completed {
		return []valkey.Completed{
			c.Zadd().Key(k).ScoreMember().ScoreMember(float64(g.Seen.UnixMilli()), valkeyName(g.User)).Build(),
			c.Zremrangebyscore().Key(k).Min("-inf").Max(ms(g.Seen.Add(-keep))).Build(),
			c.Zremrangebyrank().Key(k).Start(0).Stop(-goodMax - 1).Build(),
			c.Pexpire().Key(k).Milliseconds(max(keep.Milliseconds(), 1)).Build(),
		}
	})
	return err
}
