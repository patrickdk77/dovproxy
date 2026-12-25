// Package cache holds the auth cache and the session cache, with the counts
// exported as metrics.
package cache

import (
	"sync/atomic"
)

// Kill reasons for a parked connection.
const (
	KillClosed   = "closed"   // the backend closed or reset the socket
	KillTimeout  = "timeout"  // TCP keepalive or TCP_USER_TIMEOUT
	KillBye      = "bye"      // the backend sent BYE
	KillProtocol = "protocol" // anything unexpected from the backend
	KillProbe    = "probe"    // the periodic probe failed
	KillCheckout = "checkout" // the checkout probe failed
	KillPark     = "park"     // the UNSELECT or IDLE that parks the connection failed
	KillTTL      = "ttl"      // the connection reached session.ttl
	KillLimit    = "limit"    // max_idle_per_user or max_idle
	KillBackend  = "backend"  // the backend left the up state
	KillEpoch    = "epoch"    // the routing table changed
	KillLogin    = "login"    // a failed login for the user
	KillReply    = "reply"    // a fresh login for the user got another reply than the parked one
	KillKick     = "kick"     // user kick
	KillFlush    = "flush"    // backend flush-cache
	KillConfig   = "config"   // the session cache was turned off
	KillDrain    = "drain"    // the proxy is draining
	KillStorage  = "storage"  // the backend's fence agent reports its storage check failing
	KillRestart  = "restart"  // the backend's fence agent reports that Dovecot restarted
)

var killReasons = [...]string{KillClosed, KillTimeout, KillBye, KillProtocol, KillProbe, KillCheckout, KillPark, KillTTL,
	KillLimit, KillBackend, KillEpoch, KillLogin, KillReply, KillKick, KillFlush, KillConfig, KillDrain, KillStorage, KillRestart}

// Stats are the cache counts for the metrics: auth calls, auth cache hits,
// session cache hits and misses, plus parked connections and why they died. A nil
// *Stats counts nothing.
type Stats struct {
	authCalls, authHits, authMisses atomic.Uint64
	sessionHits, sessionMisses      atomic.Uint64
	parks                           atomic.Uint64
	parked                          atomic.Int64
	kills                           [len(killReasons)]atomic.Uint64
}

func (s *Stats) AuthCall() {
	if s != nil {
		s.authCalls.Add(1)
	}
}

func (s *Stats) AuthHit() {
	if s != nil {
		s.authHits.Add(1)
	}
}

func (s *Stats) AuthMiss() {
	if s != nil {
		s.authMisses.Add(1)
	}
}

func (s *Stats) SessionHit() {
	if s != nil {
		s.sessionHits.Add(1)
	}
}

func (s *Stats) SessionMiss() {
	if s != nil {
		s.sessionMisses.Add(1)
	}
}

func (s *Stats) park() {
	if s != nil {
		s.parks.Add(1)
	}
}

func (s *Stats) setParked(n int) {
	if s != nil {
		s.parked.Store(int64(n))
	}
}

func (s *Stats) kill(reason string) {
	if s == nil {
		return
	}
	for i, r := range killReasons {
		if r == reason {
			s.kills[i].Add(1)
			return
		}
	}
}

// Snapshot is the counts at one moment.
type Snapshot struct {
	AuthCalls, AuthHits, AuthMisses uint64
	SessionHits, SessionMisses      uint64
	Parks                           uint64
	Parked                          int64
	Kills                           map[string]uint64
}

func (s *Stats) Snapshot() Snapshot {
	if s == nil {
		return Snapshot{Kills: map[string]uint64{}}
	}
	out := Snapshot{
		AuthCalls: s.authCalls.Load(), AuthHits: s.authHits.Load(), AuthMisses: s.authMisses.Load(),
		SessionHits: s.sessionHits.Load(), SessionMisses: s.sessionMisses.Load(),
		Parks: s.parks.Load(), Parked: s.parked.Load(), Kills: map[string]uint64{},
	}
	for i, r := range killReasons {
		if n := s.kills[i].Load(); n > 0 {
			out.Kills[r] = n
		}
	}
	return out
}
