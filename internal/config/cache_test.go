package config

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestCacheKeys(t *testing.T) {
	c, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	want := Cache{Auth: CacheAuth{TTL: 90 * time.Second}, Session: CacheSession{TTL: 5 * time.Minute, MaxIdlePerUser: 4,
		MaxIdle: 1000, CheckoutTimeout: 2 * time.Second, Probe: CacheProbe{Interval: 60 * time.Second, Timeout: 5 * time.Second}}}
	if c.Cache.Auth != want.Auth || c.Cache.Session != want.Session || len(c.Cache.SourceNets) != 0 {
		t.Fatalf("defaults %+v", c.Cache)
	}
	doc := minimal + `cache:
  sources: [198.51.100.0/24, 203.0.113.7, "2001:db8::/32", "::ffff:192.0.2.0/120", 203.0.113.137/25]
  auth:
    ttl: 0s
  session:
    ttl: 2m
    max_idle_per_user: 2
    max_idle: 50
    checkout_timeout: 1s
    probe:
      interval: 30s
      timeout: 3s
`
	c, err = Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if c.Cache.Auth.TTL != 0 || c.Cache.Session.TTL != 2*time.Minute || c.Cache.Session.MaxIdlePerUser != 2 ||
		c.Cache.Session.MaxIdle != 50 || c.Cache.Session.CheckoutTimeout != time.Second ||
		c.Cache.Session.Probe.Interval != 30*time.Second || c.Cache.Session.Probe.Timeout != 3*time.Second {
		t.Fatalf("parsed %+v", c.Cache)
	}
	nets := make([]string, 0, len(c.Cache.SourceNets))
	for _, p := range c.Cache.SourceNets {
		nets = append(nets, p.String())
	}
	if got := strings.Join(nets, " "); got != "198.51.100.0/24 203.0.113.7/32 2001:db8::/32 192.0.2.0/24 203.0.113.128/25" {
		t.Fatalf("sources %s", got)
	}
	if !c.Cache.SourceNets[0].Contains(netip.MustParseAddr("198.51.100.99")) {
		t.Fatal("source does not match an address inside it")
	}
}

func TestCacheRejects(t *testing.T) {
	for name, block := range map[string]string{
		"bad source":           "  sources: [horde]\n",
		"source with zone":     "  sources: [\"2001:db8::1%eth0\"]\n",
		"negative auth ttl":    "  auth:\n    ttl: -1s\n",
		"negative session ttl": "  session:\n    ttl: -1s\n",
		"negative per user":    "  session:\n    max_idle_per_user: -1\n",
		"negative total":       "  session:\n    max_idle: -1\n",
		"zero checkout":        "  session:\n    checkout_timeout: 0s\n",
		"zero probe interval":  "  session:\n    probe:\n      interval: 0s\n",
		"zero probe timeout":   "  session:\n    probe:\n      timeout: 0s\n",
		"unknown key":          "  session:\n    pool_size: 4\n",
		"flat key":             "  session_ttl: 5m\n",
	} {
		if _, err := Parse([]byte(minimal + "cache:\n" + block)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
