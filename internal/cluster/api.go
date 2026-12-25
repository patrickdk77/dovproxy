package cluster

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/route"

	"github.com/hashicorp/raft"
)

var _ admin.Cluster = (*Node)(nil)

func sortLeases(l []admin.LeaseInfo) {
	slices.SortFunc(l, func(a, b admin.LeaseInfo) int { return cmp.Compare(a.ID, b.ID) })
}

func suffrage(s raft.ServerSuffrage) string {
	switch s {
	case raft.Voter:
		return "voter"
	case raft.Nonvoter:
		return "nonvoter"
	}
	return strings.ToLower(s.String())
}

func (n *Node) Status(ctx context.Context) (admin.Status, error) {
	st := admin.Status{ID: n.self(), State: stateStarting}
	ok, until, why := n.keeper.lease.valid(time.Now())
	st.Lease = admin.Lease{Valid: ok, Until: until, Reason: why}
	st.Users, st.Generation, st.AppliedIndex = n.fsm.Len(), n.fsm.Gen(), n.fsm.Applied()
	n.poolStatus(&st)
	r := n.raft()
	if r == nil {
		if w := n.waiting.Load(); w != nil {
			st.Lease.Reason = *w
		}
		return st, nil
	}
	st.State = strings.ToLower(r.State().String())
	addr, id := r.LeaderWithID()
	st.Leader, st.LeaderAddress = string(id), string(addr)
	st.Term, st.CommitIndex = r.CurrentTerm(), r.CommitIndex()
	st.Peers, _ = n.Peers(ctx)
	if r.State() == raft.Leader {
		st.Leases = n.leaseList()
		return st, nil
	}
	lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := n.post(lctx, "/v1/leases", nil, &st.Leases, time.Time{}); err != nil {
		st.LeasesError = err.Error()
	}
	return st, nil
}

func (n *Node) Peers(ctx context.Context) ([]admin.Peer, error) {
	var out []admin.Peer
	member := map[string]bool{}
	if r := n.raft(); r != nil {
		_, leader := r.LeaderWithID()
		cf := r.GetConfiguration()
		if err := cf.Error(); err != nil {
			return nil, err
		}
		for _, s := range cf.Configuration().Servers {
			member[string(s.ID)] = true
			out = append(out, admin.Peer{ID: string(s.ID), Address: string(s.Address), Suffrage: suffrage(s.Suffrage),
				Member: true, Leader: s.ID == leader})
		}
	}
	dctx, cancel := context.WithTimeout(ctx, discoverEvery)
	known, err := discover(dctx, n.cfg.Load(), n.o.Resolver)
	cancel()
	if err != nil {
		if k := n.known.Load(); k != nil {
			known = *k
		}
	}
	for _, p := range known {
		if !member[p.ID] {
			out = append(out, admin.Peer{ID: p.ID, Address: p.Address})
		}
	}
	slices.SortFunc(out, func(a, b admin.Peer) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

func (n *Node) waitIndex(ctx context.Context, idx uint64) error {
	ctx, cancel := context.WithTimeout(ctx, n.ttl())
	defer cancel()
	if err := n.fsm.WaitApplied(ctx, idx); err != nil {
		return admin.Unavailable("the leader committed index %d, which this proxy has not applied yet: %v", idx, err)
	}
	return nil
}

func unavailable(err error) error {
	if se := (*admin.StatusError)(nil); errors.As(err, &se) {
		return err
	}
	return admin.Unavailable("%v", err)
}

func (n *Node) RemovePeer(ctx context.Context, id string) error {
	if id == "" {
		return admin.BadRequest("no peer id")
	}
	var resp indexResp
	err := n.onLeader(ctx, "/v1/peer/remove", removeReq{ID: id}, &resp, false, 0, func() error {
		var err error
		resp, err = n.leaderRemove(ctx, id)
		return err
	})
	if err != nil {
		return unavailable(err)
	}
	// The leader stops replicating to a proxy once it leaves, so this proxy may never
	// learn that its own removal committed.
	if id == n.self() {
		return nil
	}
	return n.waitIndex(ctx, resp.Index)
}

func userOf(user string, a Assignment) admin.User {
	return admin.User{User: user, Backend: a.Backend, Epoch: a.Epoch, State: a.State}
}

func (n *Node) User(_ context.Context, user string) (admin.User, bool, error) {
	key := route.NormalizeUser(user)
	a, ok := n.fsm.Get(key)
	return userOf(key, a), ok, nil
}

func (n *Node) Assign(ctx context.Context, user, backend string) (admin.User, error) {
	key := route.NormalizeUser(strings.TrimSpace(user))
	if key == "" || backend == "" {
		return admin.User{}, admin.BadRequest("assign needs a user and a backend")
	}
	var resp assignResp
	req := assignReq{User: key, Backend: backend}
	err := n.onLeader(ctx, "/v1/set", req, &resp, false, 0, func() error {
		var err error
		resp, err = n.leaderSet(ctx, key, backend)
		return err
	})
	if err != nil {
		return admin.User{}, unavailable(err)
	}
	if err := n.waitIndex(ctx, resp.Index); err != nil {
		return admin.User{}, err
	}
	return userOf(key, resp.Assignment), nil
}

func (n *Node) Import(ctx context.Context, backend string, users []string) (admin.ImportResult, error) {
	if backend == "" {
		return admin.ImportResult{}, admin.BadRequest("import needs a backend")
	}
	seen := map[string]bool{}
	var list []string
	for _, u := range users {
		u = route.NormalizeUser(strings.TrimSpace(u))
		if u != "" && !seen[u] {
			seen[u] = true
			list = append(list, u)
		}
	}
	var out admin.ImportResult
	var last uint64
	for len(list) > 0 {
		batch := list[:min(importBatch, len(list))]
		list = list[len(batch):]
		var resp importResp
		err := n.onLeader(ctx, "/v1/import", importReq{Backend: backend, Users: batch}, &resp, false, 0, func() error {
			var err error
			resp, err = n.leaderImport(ctx, backend, batch)
			return err
		})
		if err != nil {
			return out, unavailable(fmt.Errorf("after %d users: %w", out.Assigned+out.Already, err))
		}
		out.Assigned += resp.Assigned
		out.Already += resp.Already
		out.Elsewhere += resp.Elsewhere
		last = resp.Index
	}
	return out, n.waitIndex(ctx, last)
}

func (n *Node) Users(_ context.Context, backend string) ([]string, error) {
	return n.fsm.Users(backend), nil
}
