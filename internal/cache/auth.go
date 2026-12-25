package cache

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/metrics"
)

// AuthMechs are the mechanisms whose client sends the same credential every time, so
// the proxy can compare it. Every other mechanism goes to Dovecot auth on every login.
var AuthMechs = map[string]bool{"PLAIN": true, "LOGIN": true, "XOAUTH2": true, "OAUTHBEARER": true}

// AuthCache remembers logins Dovecot auth accepted. An entry is keyed by an HMAC-SHA256
// of the mechanism, the auth request's fields and the client's credential, under a
// random key that lives only in this process, and holds auth's OK reply.
type AuthCache struct {
	hkey []byte
	now  func() time.Time
	// Metrics counts the entries auth.ttl expires.
	Metrics *metrics.Proxy

	mu        sync.Mutex
	ttl       time.Duration
	entries   map[[32]byte]authEntry
	byUser    map[string]map[[32]byte]bool
	lastSweep time.Time
	// drops holds, for each user DropUser ran for within the TTL, the last drop's
	// place in the order of drops, which seq counts. ttlSeq is the place of the last
	// TTL change, which counts as a drop of every user. lastMark is when the newest
	// Mark was taken; a drop files no record once it is as old as the TTL.
	drops    map[string]drop
	seq      uint64
	ttlSeq   uint64
	lastMark time.Time
}

type drop struct {
	seq uint64
	at  time.Time
}

type authEntry struct {
	user string
	// orig is the OK reply's original_user, the name the login gave where the passdb
	// changed it.
	orig string
	rep  authclient.Reply
	// userdb is the userdb reply the login got after the OK.
	userdb Userdb
	at     time.Time
}

// Userdb is the userdb reply a login got after auth's OK: the user it names, "" without
// a reply, and its fields.
type Userdb struct {
	User   string
	Fields []authclient.Param
}

func (u Userdb) clone() Userdb { return Userdb{User: u.User, Fields: slices.Clone(u.Fields)} }

// Mark is the moment auth accepted a login, which PutLogin checks later drops against.
type Mark struct {
	seq uint64
	at  time.Time
}

func NewAuthCache(ttl time.Duration) *AuthCache {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return &AuthCache{hkey: k, now: time.Now, ttl: ttl, entries: map[[32]byte]authEntry{}, byUser: map[string]map[[32]byte]bool{},
		drops: map[string]drop{}}
}

// Mark is taken when auth accepts a login whose entry PutLogin stores later.
func (c *AuthCache) Mark() Mark {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastMark = c.now()
	return Mark{seq: c.seq, at: c.lastMark}
}

// Key is the HMAC of the mechanism, the request fields and the credential's steps.
func (c *AuthCache) Key(mech string, fields []string, steps []string) [32]byte {
	m := hmac.New(sha256.New, c.hkey)
	put := func(s string) {
		var n [4]byte
		l := uint32(math.MaxUint32)
		if n := len(s); n <= math.MaxUint32 {
			l = uint32(n)
		}
		binary.BigEndian.PutUint32(n[:], l)
		m.Write(n[:])
		m.Write([]byte(s))
	}
	put(strings.ToUpper(mech))
	put("fields")
	for _, f := range fields {
		put(f)
	}
	put("steps")
	for _, s := range steps {
		put(s)
	}
	var k [32]byte
	copy(k[:], m.Sum(nil))
	return k
}

// TTL is auth.ttl; zero means the cache is off.
func (c *AuthCache) TTL() time.Duration {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ttl
}

// SetTTL applies a new auth.ttl to every entry. Zero turns the cache off and empties it.
// A longer TTL first drops the entries the old one had expired, so none comes back.
func (c *AuthCache) SetTTL(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d != c.ttl {
		c.seq++
		c.ttlSeq = c.seq
	}
	if d > c.ttl {
		now := c.now()
		n := 0
		for k, e := range c.entries {
			if now.Sub(e.at) >= c.ttl {
				c.deleteLocked(k, e)
				n++
			}
		}
		c.Metrics.AuthCacheExpired(n)
	}
	c.ttl = d
	if d <= 0 {
		clear(c.entries)
		clear(c.byUser)
		clear(c.drops)
	}
}

// Get returns the cached OK reply for k when it is younger than the TTL.
func (c *AuthCache) Get(k [32]byte) (authclient.Reply, bool) {
	rep, _, ok := c.GetLogin(k)
	return rep, ok
}

// GetLogin is Get with the userdb reply PutLogin stored.
func (c *AuthCache) GetLogin(k [32]byte) (authclient.Reply, Userdb, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[k]
	if !ok || c.ttl <= 0 {
		return authclient.Reply{}, Userdb{}, false
	}
	if c.now().Sub(e.at) >= c.ttl {
		c.deleteLocked(k, e)
		c.Metrics.AuthCacheExpired(1)
		return authclient.Reply{}, Userdb{}, false
	}
	return copyReply(e.rep), e.userdb.clone(), true
}

// Put stores an accepted login for user, the canonical user of the OK reply, and under
// the reply's original_user too.
func (c *AuthCache) Put(k [32]byte, user string, rep authclient.Reply) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.putLocked(k, user, rep, Userdb{})
}

// PutLogin is Put with the userdb reply the login got after the OK, which auth gave
// at m. It stores nothing when DropUser ran for the user since m, when the TTL changed
// since m, or when m is as old as the TTL.
func (c *AuthCache) PutLogin(k [32]byte, user string, rep authclient.Reply, userdb Userdb, m Mark) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ttl <= 0 || c.now().Sub(m.at) >= c.ttl || c.ttlSeq > m.seq {
		return
	}
	orig, _ := rep.Get("original_user")
	for _, n := range []string{user, orig} {
		if d, ok := c.drops[strings.ToLower(n)]; ok && d.seq > m.seq {
			return
		}
	}
	c.putLocked(k, user, rep, userdb)
}

func (c *AuthCache) putLocked(k [32]byte, user string, rep authclient.Reply, userdb Userdb) {
	if c.ttl <= 0 {
		return
	}
	now := c.now()
	c.sweepLocked(now)
	user = strings.ToLower(user)
	orig, _ := rep.Get("original_user")
	if orig = strings.ToLower(orig); orig == user {
		orig = ""
	}
	if old, ok := c.entries[k]; ok {
		c.deleteLocked(k, old)
	}
	c.entries[k] = authEntry{user: user, orig: orig, rep: copyReply(rep), userdb: userdb.clone(), at: now}
	for _, n := range []string{user, orig} {
		if n == "" {
			continue
		}
		if c.byUser[n] == nil {
			c.byUser[n] = map[[32]byte]bool{}
		}
		c.byUser[n][k] = true
	}
}

// sweepLocked forgets the expired entries and drop records, at most once per TTL.
func (c *AuthCache) sweepLocked(now time.Time) {
	if now.Sub(c.lastSweep) < c.ttl {
		return
	}
	c.lastSweep = now
	n := 0
	for k, e := range c.entries {
		if now.Sub(e.at) >= c.ttl {
			c.deleteLocked(k, e)
			n++
		}
	}
	c.Metrics.AuthCacheExpired(n)
	for u, d := range c.drops {
		if now.Sub(d.at) >= c.ttl {
			delete(c.drops, u)
		}
	}
}

// DropUser removes every entry filed under user, as a failed or refused login does.
func (c *AuthCache) DropUser(user string) int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	user = strings.ToLower(user)
	if c.ttl > 0 {
		now := c.now()
		c.sweepLocked(now)
		if now.Sub(c.lastMark) < c.ttl {
			c.seq++
			c.drops[user] = drop{seq: c.seq, at: now}
		}
	}
	keys := c.byUser[user]
	n := len(keys)
	for k := range keys {
		c.deleteLocked(k, c.entries[k])
	}
	delete(c.byUser, user)
	return n
}

// Len counts the entries, expired ones included until a sweep.
func (c *AuthCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func (c *AuthCache) deleteLocked(k [32]byte, e authEntry) {
	delete(c.entries, k)
	for _, n := range []string{e.user, e.orig} {
		if m := c.byUser[n]; m != nil {
			delete(m, k)
			if len(m) == 0 {
				delete(c.byUser, n)
			}
		}
	}
}

func copyReply(r authclient.Reply) authclient.Reply {
	r.Fields = slices.Clone(r.Fields)
	return r
}
