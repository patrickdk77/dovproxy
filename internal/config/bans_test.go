package config

import (
	"strings"
	"testing"
	"time"
)

// Without a bans block bans are off; with one, every key the block leaves out takes
// its default.
func TestBansDefaults(t *testing.T) {
	c, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.BansSet || c.BansOn() != nil {
		t.Fatal("bans on without a bans block")
	}
	for _, doc := range []string{minimal + "bans: {}\n", minimal + "bans:\n"} {
		c, err := Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		b := c.BansOn()
		if b == nil {
			t.Fatalf("%q: bans off", doc)
		}
		want := Bans{Reply: "fail", ForwardedIP: true, Prefix: BanPrefix{IPv4: 32, IPv6: 64},
			KnownGood: BanKnownGood{Keep: Duration(30 * 24 * time.Hour), Prefix: BanPrefix{IPv4: 32, IPv6: 64}, MaxPerUser: 100},
			User:      BanUser{Failures: 10, Window: Duration(15 * time.Minute), Ban: Duration(30 * time.Minute), SkipKnownGood: true},
			IP:        BanIP{Failures: 20, Users: 3, Window: Duration(15 * time.Minute), Ban: Duration(time.Hour), SkipKnownGood: true},
			DriveBy:   BanDriveBy{Connections: 50, Window: Duration(10 * time.Minute), Ban: Duration(time.Hour)},
			Valkey:    BanValkey{Prefix: "dovproxy:bans:"}}
		if b.Reply != want.Reply || b.ForwardedIP != want.ForwardedIP || b.Prefix != want.Prefix || b.KnownGood != want.KnownGood ||
			b.User != want.User || b.IP != want.IP || b.DriveBy != want.DriveBy || b.Valkey != want.Valkey ||
			len(b.Whitelist) != 0 || len(b.WhitelistNets) != 0 {
			t.Fatalf("%q: defaults %+v", doc, *b)
		}
	}
}

// The block of PLAN.md parses key for key.
func TestBansKeys(t *testing.T) {
	doc := minimal + `bans:
  whitelist: [192.0.2.0/24, "2001:db8::/48", 198.51.100.7]
  reply: close
  forwarded_ip: false
  prefix:
    ipv4: 24
    ipv6: 56
  known_good:
    keep: 1w
    prefix:
      ipv4: 28
      ipv6: 48
    max_per_user: 0
  user:
    failures: 5
    window: 1d12h
    ban: 2h
    skip_known_good: false
  ip:
    failures: 7
    users: 2
    window: 90s
    ban: 1.5h
    skip_known_good: false
  driveby:
    connections: 0
    window: 1m
    ban: 30d
  valkey:
    prefix: "mail:bans:"
`
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	b := c.BansOn()
	nets := make([]string, 0, len(b.WhitelistNets))
	for _, p := range b.WhitelistNets {
		nets = append(nets, p.String())
	}
	if got := strings.Join(nets, " "); got != "192.0.2.0/24 2001:db8::/48 198.51.100.7/32" {
		t.Errorf("whitelist %s", got)
	}
	if b.Reply != BanReplyClose || b.ForwardedIP || b.Prefix != (BanPrefix{24, 56}) || b.KnownGood.Keep.D() != 7*24*time.Hour ||
		b.KnownGood.Prefix != (BanPrefix{28, 48}) || b.KnownGood.MaxPerUser != 0 {
		t.Errorf("top keys %+v", *b)
	}
	if b.User != (BanUser{Failures: 5, Window: Duration(36 * time.Hour), Ban: Duration(2 * time.Hour)}) {
		t.Errorf("user %+v", b.User)
	}
	if b.IP != (BanIP{Failures: 7, Users: 2, Window: Duration(90 * time.Second), Ban: Duration(90 * time.Minute)}) {
		t.Errorf("ip %+v", b.IP)
	}
	if b.DriveBy != (BanDriveBy{Window: Duration(time.Minute), Ban: Duration(30 * 24 * time.Hour)}) || b.Valkey.Prefix != "mail:bans:" {
		t.Errorf("driveby %+v valkey %+v", b.DriveBy, b.Valkey)
	}
}

func TestBansRejects(t *testing.T) {
	for want, block := range map[string]string{
		"bans.whitelist[0]":                                 "  whitelist: [horde]\n",
		"bans.reply \"drop\" is not fail, ban or close":     "  reply: drop\n",
		"bans.prefix.ipv4 must be from 1 to 32":             "  prefix:\n    ipv4: 33\n",
		"bans.prefix.ipv6 must be from 1 to 128":            "  prefix:\n    ipv6: 0\n",
		"bans.known_good.prefix.ipv4":                       "  known_good:\n    prefix:\n      ipv4: 0\n",
		"bans.known_good.keep must be greater than zero":    "  known_good:\n    keep: 0s\n",
		"bans.known_good.max_per_user must not be negative": "  known_good:\n    max_per_user: -1\n",
		"bans.user.failures must not be negative":           "  user:\n    failures: -1\n",
		"bans.user.window must be greater than zero":        "  user:\n    window: 0s\n",
		"bans.ip.ban must be greater than zero":             "  ip:\n    ban: -1h\n",
		"bans.ip.users must be at least 1":                  "  ip:\n    users: 0\n",
		"bans.driveby.connections must not be negative":     "  driveby:\n    connections: -2\n",
		"bans.driveby.window must be greater than zero":     "  driveby:\n    window: 0s\n",
		"bans.valkey.prefix is empty":                       "  valkey:\n    prefix: \"\"\n",
		`bans.valkey.prefix "mail{}:" must not hold { or }`: "  valkey:\n    prefix: \"mail{}:\"\n",
		`bans.valkey.prefix "mail}:" must not hold { or }`:  "  valkey:\n    prefix: \"mail}:\"\n",
		"is not a duration":                                 "  user:\n    ban: soon\n",
		"line":                                              "  user:\n    ban: [1h]\n",
	} {
		_, err := Parse([]byte(minimal + "bans:\n" + block))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", block, err)
		}
	}
	if _, err := Parse([]byte(minimal + "bans:\n  user:\n    failures: 0\n    window: 0s\n    ban: 0s\n")); err != nil {
		t.Errorf("a rule that is off needs no window or ban: %v", err)
	}
	if _, err := Parse([]byte(minimal + "bans:\n  block: true\n")); err == nil {
		t.Error("an unknown key passed")
	}
}

func TestParseDuration(t *testing.T) {
	for s, want := range map[string]time.Duration{"15m": 15 * time.Minute, "30d": 30 * 24 * time.Hour, "1w": 7 * 24 * time.Hour,
		"1d12h": 36 * time.Hour, "1.5h": 90 * time.Minute, "0": 0} {
		if got, err := ParseDuration(s); err != nil || got != want {
			t.Errorf("%s: %v %v", s, got, err)
		}
	}
	for _, s := range []string{"", "d", "soon", "1x"} {
		if _, err := ParseDuration(s); err == nil {
			t.Errorf("%q parsed", s)
		}
	}
}
