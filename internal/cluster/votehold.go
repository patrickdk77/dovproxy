package cluster

import (
	"context"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/raft"
)

// logPos is the term and index of a last log entry.
type logPos struct{ term, index uint64 }

func (a logPos) less(b logPos) bool { return a.term < b.term || a.term == b.term && a.index < b.index }

// voteHold is raft's transport for a proxy that may have started with no Raft state,
// and so has forgotten its votes and the entries it acknowledged. While held is set it
// refuses every vote and pre-vote request itself. It lets a request through once a
// leader has brought this proxy up to date since the start, which ends the hold, or when
// a complete round of raft-state answers, two election timeouts or more after Raft
// started, included the candidate and no peer reported a later last entry than the
// candidate's.
type voteHold struct {
	raft.Transport
	n    *Node
	out  chan raft.RPC
	held atomic.Bool

	mu    sync.Mutex
	top   logPos
	peers map[string]bool

	silent []string
}

func newVoteHold(n *Node, t raft.Transport) *voteHold {
	h := &voteHold{Transport: t, n: n, out: make(chan raft.RPC)}
	h.held.Store(true)
	return h
}

func (h *voteHold) Consumer() <-chan raft.RPC { return h.out }

// RequestPreVote refuses this proxy's own pre-vote requests itself while the hold lasts,
// until a complete round has run and no peer in it reported a later last entry.
func (h *voteHold) RequestPreVote(id raft.ServerID, target raft.ServerAddress, args *raft.RequestPreVoteRequest, resp *raft.RequestPreVoteResponse) error {
	if !h.ended() {
		h.mu.Lock()
		held := h.peers == nil || (logPos{args.LastLogTerm, args.LastLogIndex}).less(h.top)
		h.mu.Unlock()
		if held {
			resp.Term = args.Term
			return nil
		}
	}
	return h.Transport.(raft.WithPreVote).RequestPreVote(id, target, args, resp)
}

func (h *voteHold) Close() error {
	if c, ok := h.Transport.(raft.WithClose); ok {
		return c.Close()
	}
	return nil
}

// filter passes raft every RPC the hold does not answer, until ctx ends.
func (h *voteHold) filter(ctx context.Context) {
	in := h.Transport.Consumer()
	for {
		select {
		case <-ctx.Done():
			return
		case rpc := <-in:
			if h.refuse(rpc) {
				continue
			}
			select {
			case h.out <- rpc:
			case <-ctx.Done():
				return
			}
		}
	}
}

// ended reports whether the hold is over, and ends it once a lease has counted since
// the start: the leader's commit index was applied here, so this proxy holds every
// entry committed before that renewal.
func (h *voteHold) ended() bool {
	if !h.held.Load() {
		return true
	}
	if _, until, _ := h.n.keeper.lease.valid(time.Now()); until.IsZero() {
		return false
	}
	if h.held.CompareAndSwap(true, false) {
		h.n.log.Info("vote hold over: a leader brought this proxy up to date")
	}
	return true
}

// refuse answers rpc, refused, when it asks for a vote the hold keeps back.
func (h *voteHold) refuse(rpc raft.RPC) bool {
	var id string
	var pos logPos
	var term uint64
	pre := false
	switch req := rpc.Command.(type) {
	case *raft.RequestVoteRequest:
		id, pos, term = string(req.ID), logPos{req.LastLogTerm, req.LastLogIndex}, req.Term
	case *raft.RequestPreVoteRequest:
		id, pos, term, pre = string(req.ID), logPos{req.LastLogTerm, req.LastLogIndex}, req.Term, true
	default:
		return false
	}
	if h.ended() {
		return false
	}
	h.mu.Lock()
	ok := h.peers[id] && !pos.less(h.top)
	top := h.top
	h.mu.Unlock()
	if ok {
		h.n.log.Info("vote hold: passing a vote request on; no peer reported a later last entry", "candidate", id,
			"last_term", pos.term, "last_index", pos.index)
		return false
	}
	h.n.log.Debug("vote hold: refused a vote request", "candidate", id, "last_term", pos.term, "last_index", pos.index,
		"highest_term", top.term, "highest_index", top.index)
	hdr := raft.RPCHeader{ProtocolVersion: raft.ProtocolVersionMax, ID: []byte(h.n.self()),
		Addr: h.EncodePeer(raft.ServerID(h.n.self()), h.LocalAddr())}
	if pre {
		rpc.Respond(&raft.RequestPreVoteResponse{RPCHeader: hdr, Term: term}, nil)
	} else {
		rpc.Respond(&raft.RequestVoteResponse{RPCHeader: hdr, Term: term}, nil)
	}
	return true
}

// rounds asks every known peer for its last entry, every discoverEvery from two
// election timeouts after Raft started, until the hold ends.
func (h *voteHold) rounds(electionTimeout time.Duration) {
	if !h.n.sleep(2 * electionTimeout) {
		return
	}
	for !h.ended() {
		h.round()
		if !h.n.sleep(discoverEvery) {
			return
		}
	}
}

// round counts only when every peer the static list or the DNS answer names answered,
// and the last round that counted decides.
func (h *voteHold) round() {
	cl := h.n.cfg.Load()
	ctx, cancel := context.WithTimeout(h.n.ctx, discoverEvery)
	known, err := discover(ctx, cl, h.n.o.Resolver)
	cancel()
	if err != nil {
		return
	}
	answers, failed := h.n.askPeers(known)
	if len(failed) > 0 {
		if s := slices.Sorted(maps.Keys(failed)); !slices.Equal(s, h.silent) {
			h.silent = s
			h.n.log.Info("vote hold: peers did not answer, so the round does not count", "peers", s)
		}
		return
	}
	h.silent = nil
	var top logPos
	peers := map[string]bool{}
	for id, a := range answers {
		if a.ExistingState && a.LastIndex == 0 {
			return
		}
		if p := (logPos{a.LastTerm, a.LastIndex}); top.less(p) {
			top = p
		}
		peers[id] = true
	}
	h.mu.Lock()
	h.top = top
	h.peers = peers
	h.mu.Unlock()
}
