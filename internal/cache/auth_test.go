package cache

import (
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
