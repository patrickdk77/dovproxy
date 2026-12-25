package main

import (
	"context"
	"log/slog"

	"dovproxy/internal/cluster"
	"dovproxy/internal/config"
)

// startReplicaReports reports this replicator's side, its backends and its peer to the
// cluster leader until ctx ends, when the file has a cluster block. It rereads the
// cluster TLS files as the fence agent does, with the side's ID in place of fence.id,
// and gives that reloader, nil without a cluster block.
func startReplicaReports(ctx context.Context, cfg *config.Config, log *slog.Logger) (*tlsReloader, error) {
	if !cfg.ClusterSet {
		return nil, nil
	}
	t, err := cluster.LoadAgentTLS(&cfg.Cluster)
	if err != nil {
		return nil, err
	}
	l := log.With("component", "cluster")
	client := cluster.NewAgentClient(cfg.Cluster, t, nil, l)
	tr := &tlsReloader{cl: cfg.Cluster, id: cfg.Replicate.ID, side: true, cur: t, client: client, log: l}
	rep := cluster.ReplicaReport{Side: cfg.Replicate.ID, Backends: cfg.Replicate.Backends, Peer: cfg.Replicate.Peer.ID}
	go tr.watch(ctx)
	go func() {
		defer client.Close()
		cluster.RunReplicaReports(ctx, client, rep, l)
	}()
	return tr, nil
}
