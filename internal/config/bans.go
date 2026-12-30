package config

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/prometheus/common/model"
	"go.yaml.in/yaml/v3"
)

// The values of bans.reply.
const (
	BanReplyFail  = "fail"
	BanReplyBan   = "ban"
	BanReplyClose = "close"
)

// Bans is the bans block. Without it dovproxy bans nothing.
type Bans struct {
	Whitelist   []string     `yaml:"whitelist"`
	Reply       string       `yaml:"reply"`
	ForwardedIP bool         `yaml:"forwarded_ip"`
	Prefix      BanPrefix    `yaml:"prefix"`
	KnownGood   BanKnownGood `yaml:"known_good"`
	User        BanUser      `yaml:"user"`
	IP          BanIP        `yaml:"ip"`
	DriveBy     BanDriveBy   `yaml:"driveby"`
	Valkey      BanValkey    `yaml:"valkey"`
	// WhitelistNets are Whitelist parsed; a bare address is a one-address network.
	WhitelistNets []netip.Prefix `yaml:"-"`
}

// BanPrefix is how many leading bits of an address a ban or a known-good pair covers.
type BanPrefix struct {
	IPv4 int `yaml:"ipv4"`
	IPv6 int `yaml:"ipv6"`
}

// BanKnownGood keeps a known-good pair for Keep. MaxPerUser caps one user's pairs in
// the Raft table and in memory; 0 sets no cap.
type BanKnownGood struct {
	Keep       Duration  `yaml:"keep"`
	Prefix     BanPrefix `yaml:"prefix"`
	MaxPerUser int       `yaml:"max_per_user"`
}

// BanUser bans a user after Failures failed logins within Window; 0 failures turns the
// rule off.
type BanUser struct {
	Failures      int      `yaml:"failures"`
	Window        Duration `yaml:"window"`
	Ban           Duration `yaml:"ban"`
	SkipKnownGood bool     `yaml:"skip_known_good"`
}

// BanIP bans an address range after Failures failed logins within Window for at least
// Users users; 0 failures turns the rule off.
type BanIP struct {
	Failures      int      `yaml:"failures"`
	Users         int      `yaml:"users"`
	Window        Duration `yaml:"window"`
	Ban           Duration `yaml:"ban"`
	SkipKnownGood bool     `yaml:"skip_known_good"`
}

// BanDriveBy bans an address range after Connections connections within Window that
// ended with no login auth answered; 0 connections turns the rule off.
type BanDriveBy struct {
	Connections int      `yaml:"connections"`
	Window      Duration `yaml:"window"`
	Ban         Duration `yaml:"ban"`
}

// BanValkey is where the bans keep their keys in the Valkey of the valkey block.
type BanValkey struct {
	Prefix string `yaml:"prefix"`
}

// Duration is a duration as time.ParseDuration reads it, or with the d, w and y units
// Prometheus takes, such as 30d or 1d12h.
type Duration time.Duration

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: not a duration", n.Line)
	}
	v, err := ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = Duration(v)
	return nil
}

// D is d as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// ParseDuration reads a duration as time.ParseDuration does, or with the d, w and y
// units Prometheus takes.
func ParseDuration(s string) (time.Duration, error) {
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	d, err := model.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a duration", s)
	}
	return time.Duration(d), nil
}

func bansDefaults() Bans {
	return Bans{
		Reply:       BanReplyFail,
		ForwardedIP: true,
		Prefix:      BanPrefix{IPv4: 32, IPv6: 64},
		KnownGood:   BanKnownGood{Keep: Duration(30 * 24 * time.Hour), Prefix: BanPrefix{IPv4: 32, IPv6: 64}, MaxPerUser: 100},
		User:        BanUser{Failures: 10, Window: Duration(15 * time.Minute), Ban: Duration(30 * time.Minute), SkipKnownGood: true},
		IP:          BanIP{Failures: 20, Users: 3, Window: Duration(15 * time.Minute), Ban: Duration(time.Hour), SkipKnownGood: true},
		DriveBy:     BanDriveBy{Connections: 50, Window: Duration(10 * time.Minute), Ban: Duration(time.Hour)},
		Valkey:      BanValkey{Prefix: "dovproxy:bans:"},
	}
}

// hasBans reports whether the document has a top-level bans key, with or without a
// value.
func hasBans(data []byte) bool { return hasTopKey(data, "bans") }

// hasTopKey reports whether the document has the top-level key, with or without a
// value.
func hasTopKey(data []byte, key string) bool {
	var doc yaml.Node
	if yaml.NewDecoder(bytes.NewReader(data)).Decode(&doc) != nil || len(doc.Content) == 0 {
		return false
	}
	top := doc.Content[0]
	if top.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value == key {
			return true
		}
	}
	return false
}

// BansOn is the bans block, or nil when dovproxy.yaml has none.
func (c *Config) BansOn() *Bans {
	if !c.BansSet {
		return nil
	}
	return &c.Bans
}

func (c *Config) validateBans(add func(string, ...any)) {
	b := &c.Bans
	b.WhitelistNets = nil
	if !c.BansSet {
		return
	}
	for i, w := range b.Whitelist {
		p, err := ParseSource(w)
		if err != nil {
			add("bans.whitelist[%d] %q is not an address or network", i, w)
			continue
		}
		b.WhitelistNets = append(b.WhitelistNets, p)
	}
	switch b.Reply {
	case BanReplyFail, BanReplyBan, BanReplyClose:
	default:
		add("bans.reply %q is not fail, ban or close", b.Reply)
	}
	prefix := func(key string, p BanPrefix) {
		if p.IPv4 < 1 || p.IPv4 > 32 {
			add("%s.ipv4 must be from 1 to 32", key)
		}
		if p.IPv6 < 1 || p.IPv6 > 128 {
			add("%s.ipv6 must be from 1 to 128", key)
		}
	}
	prefix("bans.prefix", b.Prefix)
	prefix("bans.known_good.prefix", b.KnownGood.Prefix)
	if b.KnownGood.Keep <= 0 {
		add("bans.known_good.keep must be greater than zero")
	}
	if b.KnownGood.MaxPerUser < 0 {
		add("bans.known_good.max_per_user must not be negative")
	}
	rule := func(block, limitKey string, limit int, window, ban Duration) {
		if limit < 0 {
			add("%s.%s must not be negative", block, limitKey)
		}
		if limit > 0 && window <= 0 {
			add("%s.window must be greater than zero", block)
		}
		if limit > 0 && ban <= 0 {
			add("%s.ban must be greater than zero", block)
		}
	}
	rule("bans.user", "failures", b.User.Failures, b.User.Window, b.User.Ban)
	rule("bans.ip", "failures", b.IP.Failures, b.IP.Window, b.IP.Ban)
	rule("bans.driveby", "connections", b.DriveBy.Connections, b.DriveBy.Window, b.DriveBy.Ban)
	if b.IP.Users < 1 {
		add("bans.ip.users must be at least 1")
	}
	if b.Valkey.Prefix == "" {
		add("bans.valkey.prefix is empty")
	}
	if strings.ContainsAny(b.Valkey.Prefix, "{}") {
		add("bans.valkey.prefix %q must not hold { or }; dovproxy adds {bans} as the hash tag", b.Valkey.Prefix)
	}
}
