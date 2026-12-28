package cluster

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"dovproxy/internal/config"
	"dovproxy/internal/route"

	"github.com/hashicorp/raft"
)

// Storage check states a fence agent reports.
const (
	StorageReportOK      = "ok"
	StorageReportStalled = "stalled"
	StorageReportFailed  = "failed"
	StorageReportUnknown = "unknown"
)

// StorageReport is the state of a fence agent's storage check. Since is when the
// probe that stalled started, or when the state began. Sees lists the backends whose
// check files the agent finds next to its own, and SeesAge how long before the report
// the agent listed them.
type StorageReport struct {
	State   string        `json:"state"`
	Since   time.Time     `json:"since,omitzero"`
	Error   string        `json:"error,omitempty"`
	Sees    []string      `json:"sees,omitempty"`
	SeesAge time.Duration `json:"sees_age,omitempty"`
}

// AgentReport is what a fence agent sends with each lease renewal.
type AgentReport struct {
	ID      string        `json:"id"`
	Storage StorageReport `json:"storage"`
	// Dovecot is the PID of the local Dovecot's anvil process, "" when doveadm did
	// not answer.
	Dovecot string `json:"dovecot,omitempty"`
	// Listener is the backend's ssl doveadm listener, its fence.doveadm.listener.
	Listener string `json:"listener,omitempty"`
}

// reportTextLog is how many bytes of a text field of an agent's report the leader's
// log lines carry.
const reportTextLog = 255

// anvilPID reports whether v is a Dovecot value a fence agent sends: "" or the
// decimal form strconv.Itoa gives a positive PID.
func anvilPID(v string) bool {
	if v == "" {
		return true
	}
	p, err := strconv.Atoi(v)
	return err == nil && p > 0 && strconv.Itoa(p) == v
}

// WatchRequest asks the leader for the changes to a backend's users after Index, the
// index of the agent's copy.
type WatchRequest struct {
	ID    string `json:"id"`
	Index uint64 `json:"index"`
}

// AgentUser is one user's assignment as an agent sees it.
type AgentUser struct {
	User    string `json:"user"`
	Backend string `json:"backend"`
	Epoch   uint64 `json:"epoch"`
	State   string `json:"state"`
}

// WatchResponse brings an agent's copy up to Index. With Reset, Users is every user
// active on the agent's backend and every user assigned to a backend in Mirror;
// otherwise it is the current assignment of every user that changed after the
// request's index. Mirror lists the backends of the mirror pool of the agent's pool,
// and Copies the moves whose copy or final sync writes to the agent's pool, and the
// moves at their final sync away from the agent's backend.
type WatchResponse struct {
	Index  uint64      `json:"index"`
	Reset  bool        `json:"reset,omitempty"`
	Users  []AgentUser `json:"users"`
	Mirror []string    `json:"mirror,omitempty"`
	Copies []AgentCopy `json:"copies,omitempty"`
}

// agentView answers a watch from the table.
func (f *FSM) agentView(id string, since uint64) WatchResponse {
	f.mu.RLock()
	defer f.mu.RUnlock()
	resp := WatchResponse{Index: f.applied.Load(), Users: []AgentUser{}}
	changed, ok := f.changes.since(since)
	if since == 0 || !ok {
		resp.Reset = true
		for u, a := range f.users {
			if a.Backend == id && a.State == StateActive {
				resp.Users = append(resp.Users, AgentUser{User: u, Backend: a.Backend, Epoch: a.Epoch, State: a.State})
			}
		}
		f.poolGrants(id, &resp)
		return resp
	}
	for _, u := range changed {
		a := f.users[u]
		resp.Users = append(resp.Users, AgentUser{User: u, Backend: a.Backend, Epoch: a.Epoch, State: a.State})
	}
	f.poolGrants(id, &resp)
	return resp
}

// waitAfter returns once the FSM has applied an index after idx, at limit, or when
// ctx ends.
func (f *FSM) waitAfter(ctx context.Context, idx uint64, limit time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	_ = f.WaitApplied(ctx, idx+1)
}

// agentLeaseIndex is the commit index an agent's renewal granted now waits for. It
// needs this proxy to lead in the term whose first entry it committed, and a
// leadership check, so the index covers every entry an earlier leader committed.
func (n *Node) agentLeaseIndex(ctx context.Context, ls *leaderState) (uint64, error) {
	r := n.raft()
	if r == nil || r.State() != raft.Leader || ls.term != r.CurrentTerm() {
		return 0, fmt.Errorf("%w: this proxy has not committed an entry of the current term", errNotLeader)
	}
	if err := waitFuture(ctx, r.VerifyLeader()); err != nil {
		return 0, fmt.Errorf("%w: leadership check failed: %w", errNotLeader, err)
	}
	return r.CommitIndex(), nil
}

func (n *Node) agentLease(ctx context.Context, rep AgentReport) (leaseResp, error) {
	if !n.isLeader() {
		return leaseResp{}, errNotLeader
	}
	ls := n.ls.Load()
	if ls == nil {
		return leaseResp{}, errNotLeader
	}
	if rep.ID == "" {
		return leaseResp{}, badRequest("no id")
	}
	if _, ok := n.fsm.Backend(rep.ID); !ok {
		return leaseResp{}, notFound("backend " + rep.ID + " is not in the table")
	}
	if !anvilPID(rep.Dovecot) {
		n.refuseDovecot(ctx, rep)
		return leaseResp{}, badRequest("dovecot is not a PID")
	}
	if _, ok := config.SSLListener(rep.Listener); rep.Listener != "" && !ok {
		return leaseResp{}, badRequest("listener is not tcps:host:port")
	}
	idx, err := n.agentLeaseIndex(ctx, ls)
	if err != nil {
		return leaseResp{}, err
	}
	row, _ := n.fsm.Backend(rep.ID)
	ttl := n.grantTTL()
	ls.mu.Lock()
	now := time.Now()
	rec := ls.agents[rep.ID]
	ended := rec == nil || !now.Before(rec.until)
	if rec == nil {
		rec = &agentRecord{}
		ls.agents[rep.ID] = rec
	}
	rec.renewed, rec.report = now, rep
	if u := now.Add(ttl); u.After(rec.until) {
		rec.until = u
	}
	ls.mu.Unlock()
	return leaseResp{CommitIndex: idx, TTLMillis: ttl.Milliseconds(), Expired: row.Lease == LeaseExpired && ended}, nil
}

// refuseDovecot logs a renewal refused for its Dovecot value, at most once a minute
// for each pair of certificate and backend.
func (n *Node) refuseDovecot(ctx context.Context, rep AgentReport) {
	leaf, _ := ctx.Value(agentCert{}).(*x509.Certificate)
	var dns []string
	cn := ""
	var raw []byte
	if leaf != nil {
		dns, cn, raw = leaf.DNSNames, leaf.Subject.CommonName, leaf.Raw
	}
	if n.dovecotRefused.due(raw, rep.ID, time.Now()) {
		n.log.Warn("refused an agent renewal whose dovecot value is not a PID", "backend", rep.ID,
			"dovecot", rep.Dovecot[:min(len(rep.Dovecot), reportTextLog)], "dns_names", dns, "common_name", cn)
	}
}

func (n *Node) agentWatch(ctx context.Context, req WatchRequest) (WatchResponse, error) {
	if !n.isLeader() {
		return WatchResponse{}, errNotLeader
	}
	ls := n.ls.Load()
	if ls == nil {
		return WatchResponse{}, errNotLeader
	}
	if req.ID == "" {
		return WatchResponse{}, badRequest("no id")
	}
	if req.Index > n.fsm.Applied() {
		req.Index = 0
	}
	ls.mu.Lock()
	rec := ls.agents[req.ID]
	if rec == nil {
		rec = &agentRecord{}
		ls.agents[req.ID] = rec
	}
	if !rec.watched {
		rec.watched = true
		req.Index = 0
	}
	if req.Index > rec.index {
		rec.index = req.Index
	}
	ls.mu.Unlock()
	if req.Index == 0 {
		if _, err := n.agentLeaseIndex(ctx, ls); err != nil {
			return WatchResponse{}, err
		}
	}
	n.fsm.waitAfter(ctx, req.Index, n.ttl()/2)
	if !n.isLeader() {
		return WatchResponse{}, errNotLeader
	}
	return n.fsm.agentView(req.ID, req.Index), nil
}

func (n *Node) moreRPC(mux *http.ServeMux) {
	leader := func(do func(ls *leaderState) (any, error)) func() (any, error) {
		return func() (any, error) {
			var ls *leaderState
			if n.isLeader() {
				ls = n.ls.Load()
			}
			if ls == nil {
				return nil, errNotLeader
			}
			return do(ls)
		}
	}
	mux.HandleFunc("POST /v1/agent/lease", func(w http.ResponseWriter, r *http.Request) {
		var req AgentReport
		n.serve(w, r, &req, func() (any, error) {
			if err := n.agentFor(r, req.ID); err != nil {
				return nil, err
			}
			return n.agentLease(r.Context(), req)
		})
	})
	mux.HandleFunc("POST /v1/agent/watch", func(w http.ResponseWriter, r *http.Request) {
		var req WatchRequest
		n.serve(w, r, &req, func() (any, error) {
			if err := n.agentFor(r, req.ID); err != nil {
				return nil, err
			}
			return n.agentWatch(r.Context(), req)
		})
	})
	mux.HandleFunc("POST /v1/probe", func(w http.ResponseWriter, r *http.Request) {
		var req probeReq
		n.serve(w, r, &req, leader(func(ls *leaderState) (any, error) {
			if req.ID == "" {
				return nil, badRequest("no id")
			}
			now := time.Now()
			ls.recordProbes(req.ID, req.Results, now)
			ids, known := n.majorityUp(ls, now)
			return probeResp{MajorityUp: ids, Unknown: !known}, nil
		}))
	})
	mux.HandleFunc("POST /v1/move/ack", func(w http.ResponseWriter, r *http.Request) {
		var req ackReq
		n.serve(w, r, &req, leader(func(ls *leaderState) (any, error) {
			for _, a := range req.Acks {
				ls.recordAck(req.ID, route.NormalizeUser(a.User), a.Epoch)
			}
			return struct{}{}, nil
		}))
	})
	mux.HandleFunc("POST /v1/move", func(w http.ResponseWriter, r *http.Request) {
		var req MoveRequest
		n.serve(w, r, &req, leader(func(*leaderState) (any, error) { return n.leaderMove(context.WithoutCancel(r.Context()), req) }))
	})
	mux.HandleFunc("POST /v1/backend", func(w http.ResponseWriter, r *http.Request) {
		var req backendOpReq
		n.serve(w, r, &req, leader(func(*leaderState) (any, error) {
			return n.leaderBackendOp(context.WithoutCancel(r.Context()), req, n.rearm(w))
		}))
	})
	mux.HandleFunc("POST /v1/kick", func(w http.ResponseWriter, r *http.Request) {
		var req kickReq
		n.serve(w, r, &req, leader(func(*leaderState) (any, error) {
			return n.leaderKick(context.WithoutCancel(r.Context()), route.NormalizeUser(req.User))
		}))
	})
	mux.HandleFunc("POST /v1/want", func(w http.ResponseWriter, r *http.Request) {
		var req wantReq
		n.serve(w, r, &req, leader(func(*leaderState) (any, error) { return n.leaderWant(context.WithoutCancel(r.Context()), req) }))
	})
	mux.HandleFunc("POST /v1/rebalance", func(w http.ResponseWriter, r *http.Request) {
		var req rebalanceReq
		n.serve(w, r, &req, leader(func(*leaderState) (any, error) {
			return n.leaderRebalance(context.WithoutCancel(r.Context()), req, n.rearm(w))
		}))
	})
}
