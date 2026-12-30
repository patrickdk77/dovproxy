package server

import (
	"context"
	"fmt"
	"os"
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

// startBans makes the bans engine on the first load. With the valkey block, the bans,
// the counts and the known-good pairs live in that Valkey, with or without a cluster
// block. Without it the counts live in memory, and the bans and the pairs in the
// cluster's table, or in memory without a cluster block. A ban's source is the cluster
// ID, or the host name with the valkey block and no cluster block.
func (s *Server) startBans(cfg *config.Config) error {
	e := &bans.Engine{Log: s.Log.With("component", "bans"), Counts: bans.NewMemory()}
	switch {
	case s.cluster != nil:
		e.ID = cfg.Cluster.ID
	case s.valkey != nil:
		e.ID, _ = os.Hostname()
	}
	switch {
	case s.valkey != nil:
		v := cluster.OpenBansValkey(s.valkey, cfg.Bans.Valkey.Prefix)
		s.bansValkey = v
		e.Table, e.Counts, e.Good, e.Timeout = v.Table(), v, v, v.Timeout()
	case s.cluster != nil:
		e.Table, e.Good, e.Leader = s.cluster, s.cluster, s.cluster.IsLeader
	default:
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
