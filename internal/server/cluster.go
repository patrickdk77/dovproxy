package server

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"

	"dovproxy/internal/admin"
	"dovproxy/internal/cache"
	"dovproxy/internal/cluster"
	"dovproxy/internal/config"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
)

// sessionRouter is what logins route with: the cluster's assignment table, or the
// routing file without a cluster block.
func (s *Server) sessionRouter() route.Router {
	if s.cluster != nil {
		return s.cluster
	}
	return &s.router
}

// localRouter is what open sessions and the session cache check their route with. It
// never starts a first contact.
func (s *Server) localRouter() cluster.Router {
	if s.cluster != nil {
		return s.cluster.Local()
	}
	return &s.router
}

// inFlight counts the user's LMTP transactions and logins in progress.
func (s *Server) inFlight(user string) int {
	return s.lmtp.inFlight.Count(user) + s.logins.Count(user)
}

// backendList gives, at each call, the backends the front ends and the doveadm proxy
// know: the cluster's table, or static without a cluster block.
func (s *Server) backendList(static []route.Backend) func() []route.Backend {
	return func() []route.Backend {
		if s.cluster == nil {
			return static
		}
		ids := s.cluster.BackendIDs()
		out := make([]route.Backend, 0, len(ids))
		for _, id := range slices.Sorted(maps.Keys(ids)) {
			out = append(out, route.Backend{ID: id, Address: ids[id]})
		}
		return out
	}
}

func (s *Server) routeCount() int {
	if s.cluster != nil {
		return s.cluster.TableLen()
	}
	return s.router.Len()
}

func (s *Server) reachable(id string) bool {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	return s.reach[id].ok
}

// checkCluster runs before a load changes anything: it refuses adding or removing the
// cluster block on a reload, reads the TLS files, and on the first load starts the node.
func (s *Server) checkCluster(cfg *config.Config, initial bool) (*cluster.TLS, error) {
	if !initial && (s.cluster != nil) != cfg.ClusterSet {
		return nil, errors.New("adding or removing the cluster block takes a restart")
	}
	if !cfg.ClusterSet {
		return nil, nil
	}
	t, err := cluster.LoadTLS(&cfg.Cluster)
	if err == nil && t != nil && !t.AgentCA() {
		s.Log.Warn("cluster.tls.agent_ca_file is not set: the proxies refuse every agent certificate, so no fence agent can join unless it holds a peer certificate")
	}
	if err != nil || !initial {
		return t, err
	}
	n, err := cluster.New(cluster.Options{Config: cfg.Cluster, Backends: cfg.Backend.Static, TLS: t,
		Reachable: s.reachable, Log: s.Log, Registry: s.metrics.Reg,
		OnChange: s.onAssignment, OnReset: s.onTableReset, OnFlush: s.onFlush, OnKick: s.onKick, OnDead: s.onDead,
		DNS: cfg.Backend.DNS, Probe: cfg.Backend.Probe, Moves: cfg.Moves, Failover: cfg.Failover, Admin: s.backendAdmin(),
		Syncer: s.syncer(), InFlight: s.inFlight, DoveadmInFlight: s.doveadmInFlight.Count, Valkey: s.valkey})
	if err != nil {
		return nil, err
	}
	s.cluster = n
	n.Start()
	s.startJobs()
	return t, nil
}

// backendAdmin is BackendAdmin, or the doveadm client when the server has none.
func (s *Server) backendAdmin() cluster.BackendAdmin {
	if s.BackendAdmin != nil {
		return s.BackendAdmin
	}
	return s.doveadm.Client()
}

// syncer is Syncer, or the doveadm client when the server has none.
func (s *Server) syncer() cluster.Syncer {
	if s.Syncer != nil {
		return s.Syncer
	}
	return s.doveadm.Client()
}

// reloadCluster applies a reloaded cluster block and backend list. A backend whose
// address changed loses its parked connections, which the assignment epoch alone would
// keep.
func (s *Server) reloadCluster(old, cfg *config.Config, t *cluster.TLS) {
	if old != nil {
		for _, k := range config.ClusterRestartKeys(&old.Cluster, &cfg.Cluster) {
			s.Log.Warn(k+" changed; it takes effect on restart", "key", k)
		}
	}
	s.cluster.Reload(cfg.Cluster, cluster.SettingsOf(cfg), t)
	if old != nil {
		addr := map[string]string{}
		for _, b := range cfg.Backend.Static {
			addr[b.ID] = b.Address
		}
		for _, b := range old.Backend.Static {
			if addr[b.ID] != b.Address {
				s.pool.FlushBackend(b.ID, cache.KillBackend)
			}
		}
	}
	s.enforceRoutes()
}

// onAssignment drops the parked connections of a user whose backend or epoch changed and
// closes the user's sessions on another backend.
func (s *Server) onAssignment(changes []cluster.Change) {
	moved := false
	for _, c := range changes {
		if c.Had && (c.Old.Backend != c.New.Backend || c.Old.Epoch != c.New.Epoch) {
			s.pool.DropUser(c.User, cache.KillEpoch)
			moved = true
		}
	}
	if moved {
		s.enforceRoutes()
	}
}

// flushReasons maps the table's flush signals to the session cache's kill reasons. An
// address change kills with the backend reason.
var flushReasons = map[string]string{"backend": cache.KillBackend, "storage": cache.KillStorage,
	"restart": cache.KillRestart, "flush": cache.KillFlush, "address": cache.KillBackend}

func (s *Server) onFlush(backend, reason string) {
	r, ok := flushReasons[reason]
	if !ok {
		r = cache.KillBackend
	}
	if n := s.pool.FlushBackend(backend, r); n > 0 {
		s.Log.Info("closed the parked connections of a backend", "backend", backend, "reason", r, "count", n)
	}
	s.dropIdle(backend)
	if reason == "address" {
		s.enforceRoutes()
	}
}

func (s *Server) onKick(user string) {
	s.pool.DropUser(user, cache.KillKick)
	s.metrics.AuthCacheDropped("kick", s.authCache.DropUser(user))
}

// onDead ends this proxy's LMTP sessions to a backend confirmed dead, so their
// recipients get their failure now and the backend's moves need not wait for them.
func (s *Server) onDead(backend string) {
	if n := s.lmtp.cuts.Cut(backend); n > 0 {
		s.Log.Warn("closed the LMTP connections to a backend confirmed dead", "backend", backend, "count", n)
	}
}

// backendsReady fails readiness when this proxy reaches none of the backends a
// majority of proxies report up. Without a cluster, or before the leader answered,
// it fails when no backend is reachable.
func (s *Server) backendsReady() []string {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if s.cluster != nil {
		if ids, ok := s.cluster.MajorityUp(); ok {
			if len(ids) == 0 {
				return []string{"no backend is up for a majority of proxies"}
			}
			for _, id := range ids {
				if s.reach[id].ok {
					return nil
				}
			}
			return []string{"this proxy reaches none of the backends a majority of proxies report up: " + strings.Join(ids, ", ")}
		}
	}
	for _, st := range s.reach {
		if st.ok {
			return nil
		}
	}
	return []string{"no backend is reachable"}
}

func (s *Server) onTableReset() {
	s.pool.FlushAll(cache.KillEpoch)
	s.enforceRoutes()
}

func (s *Server) leaseCheck() []readyCheck {
	if s.cluster == nil {
		return nil
	}
	c := readyCheck{name: "lease"}
	if ok, why := s.cluster.LeaseValid(); !ok {
		c.why = []string{"lease: " + why}
	}
	return []readyCheck{c}
}

func (s *Server) adminAPI() http.Handler {
	a := &admin.Server{
		TokenFile: func() string {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.cfg.Admin.TokenFile
		},
		Userdb: func(ctx context.Context, fn func(string) error) error {
			s.mu.Lock()
			a := s.cfg.Dovecot.Auth
			s.mu.Unlock()
			if a.UserdbSocket == "" {
				return errors.New("dovecot.auth.userdb_socket is empty")
			}
			return (&userdb.Client{Path: a.UserdbSocket, Timeout: a.Timeout}).Iterate(ctx, "", fn)
		},
		Reload:  func() error { return s.adminReload("admin API") },
		Drain:   s.Drain,
		Log:     s.Log,
		Doveadm: s.adminDoveadm,
		Bans:    s.bans,
	}
	if s.cluster != nil {
		a.Cluster = s.cluster
		a.Jobs = s.jobs
	}
	return a.Handler()
}
