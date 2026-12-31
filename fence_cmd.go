package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"sync"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/cluster"
	"dovproxy/internal/config"
	"dovproxy/internal/fence"
)

// fenceDovecot is the agent's doveadm link to the local Dovecot, over TLS when bt
// covers the fence's backend ID; nil leaves the agent without kicks, process lists and
// the restart signal.
var fenceDovecot func(f config.Fence, bt *backend.TLS) fence.LocalDovecot

// fenceTLSEvery is how often the agent rereads the cluster TLS files.
var fenceTLSEvery = 2 * time.Second

func runFence(args []string) int {
	fs := flag.NewFlagSet("fence", flag.ExitOnError)
	path := fs.String("config", "/etc/dovproxy/dovproxy.yaml", "path to dovproxy.yaml")
	debug := fs.Bool("debug", false, "log at debug level")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	fenceStats(log)
	cfg, err := config.LoadFence(*path)
	if err != nil {
		log.Error("startup failed", "err", err)
		return 1
	}
	t, err := cluster.LoadAgentTLS(&cfg.Cluster)
	if err == nil {
		err = t.NamesAgent(cfg.Fence.ID)
	}
	if err != nil {
		log.Error("startup failed", "err", err)
		return 1
	}
	client := cluster.NewAgentClient(cfg.Cluster, t, nil, log.With("component", "rpc"))
	defer client.Close()
	o := fence.Options{Fence: cfg.Fence, TTL: cfg.Cluster.Lease.TTL, RPC: client, Log: log}
	if fenceDovecot != nil {
		var bt *backend.TLS
		if t := cfg.Backend.TLS; t != nil {
			bt = backend.NewTLS(t.Roots, t.Plaintext, cfg.Backend.Timeout.Connect)
		}
		o.Dovecot = fenceDovecot(cfg.Fence, bt)
	} else {
		log.Warn("no doveadm client to the local Dovecot: the agent cannot kick users, kill mail processes or see Dovecot restart")
	}
	tr := &tlsReloader{cl: cfg.Cluster, id: cfg.Fence.ID, cur: t, client: client, log: log}
	ctx, stop := replicateSignals(func() { tr.reload("SIGHUP") })
	defer stop()
	go tr.watch(ctx)
	if err := fence.New(o).Run(ctx); err != nil {
		log.Error("fence agent failed", "err", err)
		return 1
	}
	return 0
}

// tlsReloader rereads the cluster TLS files on SIGHUP and every fenceTLSEvery, and
// hands changed material to the client, so a renewed certificate takes effect before
// the old one expires. It keeps the material it has when the new certificate does not
// name the backend id.
type tlsReloader struct {
	cl     config.Cluster
	id     string
	side   bool
	client *cluster.AgentClient
	log    *slog.Logger

	mu     sync.Mutex
	cur    *cluster.TLS
	failed string
}

func (r *tlsReloader) reload(why string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, err := cluster.LoadAgentTLS(&r.cl)
	names, who := t.NamesAgent, "the agent"
	if r.side {
		names, who = t.NamesSide, "the replicator"
	}
	if err == nil {
		err = names(r.id)
	}
	if err != nil {
		if msg := err.Error(); msg != r.failed {
			r.failed = msg
			r.log.Warn("could not reread the cluster TLS files; "+who+" keeps the ones it has", "why", why, "err", err)
		}
		return
	}
	r.failed = ""
	if t.Same(r.cur) {
		return
	}
	r.cur = t
	r.client.SetTLS(t)
	r.log.Info("reread the cluster TLS files", "why", why)
}

func (r *tlsReloader) watch(ctx context.Context) {
	tk := time.NewTicker(fenceTLSEvery)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			r.reload("changed")
		}
	}
}
