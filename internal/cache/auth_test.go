package cache

import (
	"fmt"
	"testing"
	"time"

	"dovproxy/internal/authclient"
)

func okReply(user string) authclient.Reply {
	return authclient.Reply{Kind: "OK", Fields: []authclient.Param{authclient.KV("user", user)}}
}

func TestAuthCacheHitMissTTL(t *testing.T) {
	c := NewAuthCache(90 * time.Second)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	fields := []string{"protocol=imap", "rip=192.0.2.5"}
	k := c.Key("PLAIN", fields, []string{"AGFsaWNlAHB3"})
	if _, ok := c.Get(k); ok {
		t.Fatal("hit before any Put")
	}
	c.Put(k, "Alice@Example.com", okReply("alice@example.com"))
	rep, ok := c.Get(k)
	if !ok || rep.Kind != "OK" {
		t.Fatalf("no hit after Put: %v %v", rep, ok)
	}
	if u, _ := rep.Get("user"); u != "alice@example.com" {
		t.Fatalf("user %q", u)
	}
	// A different credential, mechanism or request field is another key.
	for _, k2 := range [][32]byte{
		c.Key("PLAIN", fields, []string{"AGFsaWNlAHB4"}),
		c.Key("LOGIN", fields, []string{"AGFsaWNlAHB3"}),
		c.Key("PLAIN", []string{"protocol=imap", "rip=192.0.2.6"}, []string{"AGFsaWNlAHB3"}),
		c.Key("PLAIN", fields, []string{"AGFsaWNl", "AHB3"}),
	} {
		if k2 == k {
			t.Fatal("distinct inputs gave the same key")
		}
		if _, ok := c.Get(k2); ok {
			t.Fatal("hit on another key")
		}
	}
	now = now.Add(89 * time.Second)
	if _, ok := c.Get(k); !ok {
		t.Fatal("miss inside the TTL")
	}
	now = now.Add(time.Second)
	if _, ok := c.Get(k); ok {
		t.Fatal("hit at the TTL")
	}
	if c.Len() != 0 {
		t.Fatal("expired entry kept")
	}
}

func TestAuthCacheKeyIsKeyed(t *testing.T) {
	a, b := NewAuthCache(time.Minute), NewAuthCache(time.Minute)
	if a.Key("PLAIN", nil, []string{"x"}) == b.Key("PLAIN", nil, []string{"x"}) {
		t.Fatal("two processes' keys match: the HMAC key is not random")
	}
}

func TestAuthCacheTTLZeroIsOff(t *testing.T) {
	c := NewAuthCache(0)
	k := c.Key("PLAIN", nil, []string{"x"})
	c.Put(k, "alice@example.com", okReply("alice@example.com"))
	if _, ok := c.Get(k); ok || c.Len() != 0 {
		t.Fatal("auth.ttl 0 cached a login")
	}
	c.SetTTL(time.Minute)
	c.Put(k, "alice@example.com", okReply("alice@example.com"))
	if _, ok := c.Get(k); !ok {
		t.Fatal("no hit after turning the cache on")
	}
	c.SetTTL(0)
	if _, ok := c.Get(k); ok || c.Len() != 0 {
		t.Fatal("setting auth.ttl to 0 kept entries")
	}
}

func TestAuthCacheDropUser(t *testing.T) {
	c := NewAuthCache(time.Minute)
	k1 := c.Key("PLAIN", nil, []string{"a1"})
	k2 := c.Key("XOAUTH2", nil, []string{"a2"})
	k3 := c.Key("PLAIN", nil, []string{"b1"})
	c.Put(k1, "alice@example.com", okReply("alice@example.com"))
	c.Put(k2, "alice@example.com", okReply("alice@example.com"))
	c.Put(k3, "bob@example.com", okReply("bob@example.com"))
	if n := c.DropUser("ALICE@example.com"); n != 2 {
		t.Fatalf("dropped %d entries, want 2", n)
	}
	if _, ok := c.Get(k1); ok {
		t.Fatal("alice's PLAIN entry survived")
	}
	if _, ok := c.Get(k2); ok {
		t.Fatal("alice's XOAUTH2 entry survived")
	}
	if _, ok := c.Get(k3); !ok {
		t.Fatal("bob's entry went too")
	}
}

func TestAuthCacheSweeps(t *testing.T) {
	c := NewAuthCache(time.Minute)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	for i := range 50 {
		c.Put(c.Key("PLAIN", nil, []string{string(rune('a' + i))}), "u", okReply("u"))
	}
	now = now.Add(2 * time.Minute)
	c.Put(c.Key("PLAIN", nil, []string{"new"}), "u", okReply("u"))
	if c.Len() != 1 {
		t.Fatalf("%d entries after a sweep, want 1", c.Len())
	}
}

// The drop records of failed logins go once they are older than the TTL, while no
// login is stored.
func TestAuthCacheDropRecordsSweepWithoutAStore(t *testing.T) {
	c := NewAuthCache(time.Minute)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	c.Mark()
	for i := range 1000 {
		c.DropUser(fmt.Sprintf("spray%d@example.com", i))
	}
	now = now.Add(30 * time.Second)
	c.Mark()
	c.DropUser("half@example.com")
	if n := len(c.drops); n != 1001 {
		t.Fatalf("%d drop records within the TTL, want 1001", n)
	}
	now = now.Add(31 * time.Second)
	c.DropUser("late@example.com")
	if n := len(c.drops); n != 2 {
		t.Fatalf("%d drop records a TTL after the first drops, want 2", n)
	}
	for _, u := range []string{"half@example.com", "late@example.com"} {
		if _, ok := c.drops[u]; !ok {
			t.Errorf("the drop record of %s went within the TTL", u)
		}
	}
}

// A drop files a record only while the newest Mark is younger than the TTL. A store
// from an older Mark is refused for its age, so a record could refuse nothing.
func TestAuthCacheDropRecordsNeedAYoungMark(t *testing.T) {
	c := NewAuthCache(time.Minute)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	for i := range 1000 {
		c.DropUser(fmt.Sprintf("spray%d@example.com", i))
	}
	if n := len(c.drops); n != 0 {
		t.Fatalf("%d drop records with no Mark, want 0", n)
	}
	m := c.Mark()
	now = now.Add(59 * time.Second)
	c.DropUser("young@example.com")
	if _, ok := c.drops["young@example.com"]; !ok {
		t.Fatal("no drop record while a Mark is younger than the TTL")
	}
	now = now.Add(time.Second)
	c.DropUser("old@example.com")
	if _, ok := c.drops["old@example.com"]; ok {
		t.Fatal("a drop record once the newest Mark is as old as the TTL")
	}
	k := c.Key("PLAIN", nil, []string{"old"})
	c.PutLogin(k, "old@example.com", okReply("old@example.com"), Userdb{}, m)
	if _, _, ok := c.GetLogin(k); ok {
		t.Fatal("a store from a Mark as old as the TTL")
	}
}

func TestAuthCacheReturnsCopies(t *testing.T) {
	c := NewAuthCache(time.Minute)
	k := c.Key("PLAIN", nil, []string{"x"})
	rep := okReply("alice@example.com")
	c.Put(k, "alice@example.com", rep)
	rep.Fields[0].Value = "mallory"
	got, _ := c.Get(k)
	got.Fields[0].Value = "eve"
	again, _ := c.Get(k)
	if u, _ := again.Get("user"); u != "alice@example.com" {
		t.Fatalf("cached reply changed to %q", u)
	}
}

func TestAuthMechs(t *testing.T) {
	for _, m := range []string{"PLAIN", "LOGIN", "XOAUTH2", "OAUTHBEARER"} {
		if !AuthMechs[m] {
			t.Errorf("%s not cacheable", m)
		}
	}
	for _, m := range []string{"SCRAM-SHA-256", "SCRAM-SHA-256-PLUS", "GSSAPI", "EXTERNAL", "ANONYMOUS", "CRAM-MD5", "DIGEST-MD5", "plain"} {
		if AuthMechs[m] {
			t.Errorf("%s cacheable", m)
		}
	}
}

// An entry the old auth.ttl expired stays expired when a reload makes the TTL
// longer.
func TestAuthCacheLongerTTLKeepsExpired(t *testing.T) {
	c := NewAuthCache(20 * time.Second)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	old := c.Key("PLAIN", nil, []string{"old"})
	c.Put(old, "alice@example.com", okReply("alice@example.com"))
	now = now.Add(15 * time.Second)
	fresh := c.Key("PLAIN", nil, []string{"fresh"})
	c.Put(fresh, "bob@example.com", okReply("bob@example.com"))
	now = now.Add(10 * time.Second)
	c.SetTTL(90 * time.Second)
	if _, ok := c.Get(old); ok {
		t.Fatal("an entry auth.ttl 20s had expired came back when the TTL grew to 90s")
	}
	if _, ok := c.Get(fresh); !ok {
		t.Fatal("a live entry was dropped when the TTL grew")
	}
}

// An entry whose OK names original_user is filed under it too. A drop by
// either name removes the entry from both.
func TestAuthCacheOriginalUser(t *testing.T) {
	for _, drop := range []string{"Bob", "bob@example.net"} {
		c := NewAuthCache(time.Minute)
		k := c.Key("PLAIN", nil, []string{"AGJvYgBwdw=="})
		rep := okReply("bob@example.net")
		rep.Fields = append(rep.Fields, authclient.KV("original_user", "bob"))
		c.Put(k, "bob@example.net", rep)
		if n := c.DropUser(drop); n != 1 || c.Len() != 0 || len(c.byUser) != 0 {
			t.Errorf("DropUser(%q) dropped %d, left %d entries and %d names", drop, n, c.Len(), len(c.byUser))
		}
	}
}

// PutLogin keeps the userdb reply with the OK reply, and Put keeps none.
func TestAuthCacheUserdbFields(t *testing.T) {
	c := NewAuthCache(time.Minute)
	k := c.Key("PLAIN", nil, []string{"a"})
	udb := Userdb{User: "robert@example.com", Fields: []authclient.Param{authclient.KV("dovproxy_backend", "b1")}}
	c.PutLogin(k, "alice@example.com", okReply("alice@example.com"), udb, c.Mark())
	udb.Fields[0].Value = "changed"
	rep, got, ok := c.GetLogin(k)
	if !ok || got.User != "robert@example.com" || len(got.Fields) != 1 || got.Fields[0] != authclient.KV("dovproxy_backend", "b1") ||
		rep.Fields[0].Value != "alice@example.com" {
		t.Fatalf("GetLogin = %+v %+v %v", rep, got, ok)
	}
	c.Put(k, "alice@example.com", okReply("alice@example.com"))
	if _, got, ok := c.GetLogin(k); !ok || got.User != "" || got.Fields != nil {
		t.Fatalf("after Put: %+v %v", got, ok)
	}
}

// A login whose entry is stored after its userdb lookup stores nothing when a failed
// login dropped its user, or its original_user, after auth's OK, or when the TTL
// changed since. A drop before the OK, or of another user, changes nothing.
func TestAuthCacheDropSinceMark(t *testing.T) {
	now := time.Unix(1000, 0)
	rep := authclient.Reply{Kind: "OK", Fields: []authclient.Param{authclient.KV("user", "alice@example.com"), authclient.KV("original_user", "Alice.Old@example.com")}}
	for _, c := range []struct {
		name   string
		before func(c *AuthCache)
		after  func(c *AuthCache)
		stored bool
	}{
		{"no drop", nil, nil, true},
		{"the user dropped before the OK", func(c *AuthCache) { c.DropUser("alice@example.com") }, nil, true},
		{"another user dropped", nil, func(c *AuthCache) { c.DropUser("bob@example.com") }, true},
		{"the user dropped", nil, func(c *AuthCache) { c.DropUser("Alice@Example.com") }, false},
		{"the original user dropped", nil, func(c *AuthCache) { c.DropUser("alice.old@example.com") }, false},
		{"the TTL changed", nil, func(c *AuthCache) { c.SetTTL(2 * time.Minute) }, false},
		{"the same TTL again", nil, func(c *AuthCache) { c.SetTTL(time.Minute) }, true},
		{"the OK is as old as the TTL", nil, func(*AuthCache) { now = now.Add(time.Minute) }, false},
		{"a drop that a sweep forgot", nil, func(c *AuthCache) {
			c.DropUser("alice@example.com")
			now = now.Add(time.Minute)
			c.Put(c.Key("PLAIN", nil, []string{"sweep"}), "carol@example.com", okReply("carol@example.com"))
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ac := NewAuthCache(time.Minute)
			ac.now = func() time.Time { return now }
			if c.before != nil {
				c.before(ac)
			}
			k := ac.Key("PLAIN", nil, []string{c.name})
			m := ac.Mark()
			if c.after != nil {
				c.after(ac)
			}
			ac.PutLogin(k, "alice@example.com", rep, Userdb{User: "alice@example.com"}, m)
			if _, _, ok := ac.GetLogin(k); ok != c.stored {
				t.Fatalf("stored %v, want %v", ok, c.stored)
			}
		})
	}
}
