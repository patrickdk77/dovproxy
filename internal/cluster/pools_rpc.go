package cluster

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"dovproxy/internal/admin"
)

// ReplicaReport is what a replicator sends the leader: its side, the backends on its
// storage and the side it syncs with.
type ReplicaReport struct {
	Side     string   `json:"side"`
	Backends []string `json:"backends"`
	Peer     string   `json:"peer"`
}

// ReplicaReportEvery is how often a replicator reports to the leader.
var ReplicaReportEvery = 5 * time.Second

func (n *Node) poolRPC(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/replica/report", func(w http.ResponseWriter, r *http.Request) {
		var req ReplicaReport
		n.serve(w, r, &req, func() (any, error) {
			if err := n.replicaFor(r, req.Side); err != nil {
				return nil, err
			}
			return struct{}{}, n.replicaReport(context.WithoutCancel(r.Context()), req)
		})
	})
}

// replicaReport notes when the replicator reported and commits its claim when it
// differs from the one the table holds or that one is stale. It holds the claims lock
// throughout, so an expiry cannot mark the claim stale between the two.
func (n *Node) replicaReport(ctx context.Context, rep ReplicaReport) error {
	ls := n.ls.Load()
	if !n.isLeader() || ls == nil {
		return errNotLeader
	}
	bad := func(s string) bool { return s == "" || strings.ContainsAny(s, " \t\r\n") }
	switch {
	case bad(rep.Side) || bad(rep.Peer):
		return badRequest("a replicator report needs a side and a peer without white space")
	case rep.Side == rep.Peer:
		return badRequest("a replicator's peer must differ from its side")
	case len(normalizeIDs(rep.Backends, "")) == 0:
		return badRequest("a replicator report needs its backends")
	}
	backends := normalizeIDs(rep.Backends, "")
	ls.pools.claims.Lock()
	defer ls.pools.claims.Unlock()
	now := time.Now()
	ls.mu.Lock()
	if ls.pools.replicas == nil {
		ls.pools.replicas = map[string]time.Time{}
	}
	ls.pools.replicas[rep.Side] = now
	ls.mu.Unlock()
	if old, ok := n.fsm.claim(rep.Side); ok && !old.Stale && old.Peer == rep.Peer && slices.Equal(old.Backends, backends) {
		return nil
	}
	cl := ReplicaClaim{Side: rep.Side, Backends: backends, Peer: rep.Peer}
	if _, _, err := n.apply(ctx, command{Op: opPoolClaim, P: &poolCmd{Claim: &cl, At: now}}); err != nil {
		return err
	}
	n.log.Info("replicator reported its side", "side", rep.Side, "backends", backends, "peer", rep.Peer)
	return nil
}

// ReportReplica sends a replicator's report to the leader.
func (c *AgentClient) ReportReplica(ctx context.Context, rep ReplicaReport) error {
	var resp struct{}
	return c.call(ctx, "/v1/replica/report", rep, &resp)
}

// RunReplicaReports reports rep to the leader every ReplicaReportEvery until ctx ends.
// It logs when reports start failing, when the error changes, and when they work
// again.
func RunReplicaReports(ctx context.Context, c *AgentClient, rep ReplicaReport, log *slog.Logger) {
	last := ""
	ok := false
	for {
		rctx, cancel := context.WithTimeout(ctx, ReplicaReportEvery)
		err := c.ReportReplica(rctx, rep)
		cancel()
		switch {
		case ctx.Err() != nil:
			return
		case err != nil && err.Error() != last:
			last = err.Error()
			ok = false
			log.Warn("could not report this replicator's side to the cluster leader", "err", err)
		case err == nil && !ok:
			ok, last = true, ""
			log.Info("reported this replicator's side to the cluster leader", "side", rep.Side, "backends", rep.Backends, "peer", rep.Peer)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(ReplicaReportEvery):
		}
	}
}

// poolStatus fills in the storage layout from this proxy's table.
func (n *Node) poolStatus(st *admin.Status) {
	v := n.fsm.PoolView()
	for _, p := range v.Pools {
		st.Pools = append(st.Pools, admin.PoolInfo{Name: p.Name, Backends: slices.Clone(p.Backends), Mirror: p.Mirror})
	}
	st.Unpooled = slices.Clone(v.Unpooled)
	waits := map[string]int{}
	for _, m := range n.fsm.Moves() {
		if m.Step == StepQueued {
			for _, id := range awaitedAgents(v, m) {
				waits[id]++
			}
		}
	}
	for _, id := range v.Unpooled {
		if waits[id] > 0 {
			st.Waiting = append(st.Waiting, admin.AgentWait{Backend: id, Moves: waits[id]})
		}
	}
	for _, m := range v.Mirrors {
		st.Mirrors = append(st.Mirrors, admin.MirrorInfo{Pools: m.Pools, Replicators: m.Sides})
	}
	for _, c := range v.Claims {
		st.Replicators = append(st.Replicators, admin.ReplicatorClaim{Side: c.Side, Backends: slices.Clone(c.Backends), Peer: c.Peer,
			Since: c.Since, State: c.State, Problem: c.Problem})
	}
}
