package server

import (
	"context"
	"slices"
	"time"

	"dovproxy/internal/config"
	"dovproxy/internal/doveconf"
)

// watched fingerprints the watched files a full reload reads, the routing file apart,
// and backend.tls.ca_file, which a full reload reads too.
func (s *Server) watched(cfg *config.Config, refs []string) (full, routes, ca string) {
	full = fileFP(s.ConfigPath) + "\n" + dovecotFP(cfg) + "|" + refsFP(refs) + "|" + certFP(s.fcfg.Load().Snap) + "|" + clusterFP(cfg)
	if cfg.Backend.TLS != nil {
		ca = fileFP(cfg.Backend.TLS.CAFile)
	}
	return full, fileFP(cfg.Routing.File), ca
}

// adminReload is Reload for the admin API. A request that waited while another full
// reload ran returns that reload's result instead when that reload's last doveconf
// -P -n run started after the request came and no watched file changed after the
// reload started. That run read every file doveconf reads, !include targets in other
// directories too, as they were when the request came or later.
func (s *Server) adminReload(reason string) error {
	asked := time.Now()
	seen := s.fulls.Load()
	s.cycleMu.Lock()
	defer s.cycleMu.Unlock()
	if s.fulls.Load() != seen && s.lastDump.After(asked) {
		s.mu.Lock()
		cfg, refs := s.cfg, s.fileRefs
		s.mu.Unlock()
		if full, routes, ca := s.watched(cfg, refs); full+"\n"+routes+"\n"+ca == s.lastFull {
			s.Log.Info("skipped a reload: a full reload of the same files ran while it waited", "reason", reason)
			return s.lastErr
		}
	}
	return s.cycleLocked(true, reason)
}

// timeDumps wraps a load's runner so that dumpAt holds the start of its newest -P -n
// run.
func (s *Server) timeDumps(r doveconf.OptsRunner) doveconf.OptsRunner {
	return dumpClock{r, s}
}

type dumpClock struct {
	doveconf.OptsRunner
	s *Server
}

func (d dumpClock) RunOpts(ctx context.Context, o doveconf.RunOpts, args ...string) ([]byte, error) {
	if slices.Equal(args, []string{"-P", "-n"}) {
		now := time.Now()
		d.s.dumpAt.Store(&now)
	}
	return d.OptsRunner.RunOpts(ctx, o, args...)
}
