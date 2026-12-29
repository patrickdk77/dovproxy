package server

import (
	"context"
	"fmt"
	"time"

	"dovproxy/internal/bans"
	"dovproxy/internal/cluster"
	"dovproxy/internal/config"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/metrics"
)

const keyAuthFailureDelay = "auth_failure_delay"

// authFailureDelay reads auth_failure_delay for each login protocol, as auth's
// settings for that protocol give it: how long auth holds a FAIL, which a ban refusal
// keeps. runs counts the doveconf runs.
func authFailureDelay(ctx context.Context, r doveconf.Runner, snap *doveconf.Snapshot) (map[string]time.Duration, int, error) {
	out := map[string]time.Duration{}
	runs := 0
	for _, p := range snap.Protocols {
		runs++
		b, err := r.Run(ctx, "-P", "-f", "protocol="+p, keyAuthFailureDelay)
		if err != nil {
			return nil, runs, err
		}
		blk, err := doveconf.Parse(b)
		if err != nil {
			return nil, runs, err
		}
		v, ok := blk.Get(keyAuthFailureDelay)
		if !ok {
			return nil, runs, fmt.Errorf("doveconf printed no %s for protocol %s", keyAuthFailureDelay, p)
		}
		d, err := doveconf.ParseDuration(v)
		if err != nil {
			return nil, runs, fmt.Errorf("%s: %w", keyAuthFailureDelay, err)
		}
		out[p] = d
	}
	return out, runs, nil
}

// startBans makes the bans engine on the first load. The bans live in the cluster's
// table, or in memory without a cluster block. With cluster.raft.store valkey the counts
// and the known-good pairs live in that Valkey; without it the counts live in memory.
func (s *Server) startBans(cfg *config.Config) error {
	e := &bans.Engine{Log: s.Log.With("component", "bans"), Counts: bans.NewMemory()}
	if s.cluster != nil {
		e.ID, e.Table, e.Good, e.Leader = cfg.Cluster.ID, s.cluster, s.cluster, s.cluster.IsLeader
		if cfg.Cluster.Raft.Store == config.RaftStoreValkey {
			v, err := cluster.OpenBansValkey(cfg.Cluster.Raft.Valkey, cfg.Bans.Valkey.Prefix, s.Log)
			if err != nil {
				return err
			}
			s.bansValkey = v
			e.Counts, e.Good, e.Timeout = v, v, v.Timeout()
		}
	} else {
		l := bans.NewLocal()
		e.Table, e.Good = l, l
	}
	e.Metrics = metrics.NewBans(s.metrics.Reg, e.Active)
	e.Start()
	s.bans = e
	return nil
}

// applyBans applies a loaded bans block.
func (s *Server) applyBans(cfg *config.Config) {
	if s.bansValkey != nil {
		s.bansValkey.SetPrefix(cfg.Bans.Valkey.Prefix)
	}
	s.bans.SetConfig(cfg.BansOn())
}

func (s *Server) stopBans() {
	if s.bans != nil {
		s.bans.Stop()
	}
	if s.bansValkey != nil {
		s.bansValkey.Close()
	}
}
