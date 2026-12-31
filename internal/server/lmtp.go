package server

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"

	"dovproxy/internal/backend"
	"dovproxy/internal/config"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/frontend"
	"dovproxy/internal/lmtp"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
)

type lmtpState struct {
	deps     atomic.Pointer[lmtp.Deps]
	hostOnce sync.Once
	host     string
	inFlight route.InFlight
	cuts     lmtp.Cuts
	reuse    lmtp.Reuse
}

var hostDomain = lmtp.HostDomain

const lmtpProto = "lmtp"

// lmtpServed reports whether dovproxy serves LMTP: protocols lists lmtp and the master
// binds an lmtp listener.
func lmtpServed(snap *doveconf.Snapshot) bool {
	return slices.Contains(snap.FrontProtocols(), lmtpProto)
}

// applyLMTP builds the LMTP dependencies; on is whether dovproxy serves LMTP. The lmtp
// package bounds the dial itself.
func (s *Server) applyLMTP(cfg *config.Config, on bool) {
	if on {
		s.lmtp.hostOnce.Do(func() { s.lmtp.host = hostDomain() })
	}
	d := &backend.Dialer{Keepalive: backend.Keepalive{
		Idle: cfg.Backend.Keepalive.Idle, Interval: cfg.Backend.Keepalive.Interval,
		Count: cfg.Backend.Keepalive.Count, UserTimeout: cfg.Backend.Keepalive.UserTimeout,
	}, TLS: &s.btls}
	s.lmtp.reuse.SetConfig(lmtp.ReuseConfig{Idle: cfg.Backend.Reuse.Idle, MaxIdle: cfg.Backend.Reuse.MaxIdle})
	s.lmtp.deps.Store(&lmtp.Deps{
		Userdb:    &userdb.Client{Path: cfg.Dovecot.Auth.UserdbSocket, Timeout: cfg.Dovecot.Auth.Timeout},
		Router:    doveadmRouter{s},
		Dial:      d.Dial,
		Log:       s.Log,
		Metrics:   s.metrics,
		OnBackend: s.setReach,
		Hostname:  s.lmtp.host,
		InFlight:  &s.lmtp.inFlight,
		Cuts:      &s.lmtp.cuts,
		Reuse:     &s.lmtp.reuse,
	})
}

func (s *Server) serveLMTP(ctx context.Context, c *frontend.LMTPConn) {
	lmtp.Serve(ctx, s.lmtp.deps.Load(), c)
}
