package cluster

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

const ackEvery = 200 * time.Millisecond

type probeReq struct {
	ID      string          `json:"id"`
	Results map[string]bool `json:"results"`
}

type probeResp struct {
	MajorityUp []string `json:"majority_up"`
	// Unknown is set until the leader holds fresh reports from a majority of the
	// members.
	Unknown bool `json:"unknown,omitempty"`
}

type moveAck struct {
	User  string `json:"user"`
	Epoch uint64 `json:"epoch"`
}

type ackReq struct {
	ID   string    `json:"id"`
	Acks []moveAck `json:"acks"`
}

// majoritySet is the leader's last answer to this proxy's probe report: the backends
// a majority of proxies report up.
type majoritySet struct {
	ids []string
	at  time.Time
	ok  bool
}

// ReportProbes sends this proxy's probe round to the leader, which answers with the
// backends a majority of proxies report up.
func (n *Node) ReportProbes(ctx context.Context, results map[string]bool) {
	var resp probeResp
	var err error
	if ls := n.ls.Load(); ls != nil && n.isLeader() {
		now := time.Now()
		ls.recordProbes(n.self(), results, now)
		var known bool
		resp.MajorityUp, known = n.majorityUp(ls, now)
		resp.Unknown = !known
	} else {
		err = n.post(ctx, "/v1/probe", probeReq{ID: n.self(), Results: results}, &resp, time.Time{})
	}
	if err != nil {
		return
	}
	n.pmu.Lock()
	n.pset = majoritySet{ids: resp.MajorityUp, at: time.Now(), ok: !resp.Unknown}
	n.pmu.Unlock()
}

// MajorityUp is the backends a majority of proxies report up, as the leader last
// answered, and whether it has answered within one lease TTL.
func (n *Node) MajorityUp() ([]string, bool) {
	n.pmu.Lock()
	defer n.pmu.Unlock()
	if !n.pset.ok || time.Since(n.pset.at) > n.ttl() {
		return nil, false
	}
	return slices.Clone(n.pset.ids), true
}

// BackendIDs lists the backends in the table, which this proxy probes.
func (n *Node) BackendIDs() map[string]string {
	out := map[string]string{}
	for _, r := range n.fsm.BackendRows() {
		out[r.ID] = r.Address
	}
	return out
}

// inFlight counts the user's LMTP transactions, logins and proxied doveadm commands in
// progress on this proxy.
func (n *Node) inFlight(user string) int {
	c := 0
	if n.o.InFlight != nil {
		c += n.o.InFlight(user)
	}
	if n.o.DoveadmInFlight != nil {
		c += n.o.DoveadmInFlight(user)
	}
	return c
}

// cutDead hands OnDead each backend whose row turned dead since was, and returns the
// backends whose rows are dead now.
func (n *Node) cutDead(was map[string]bool) map[string]bool {
	now := map[string]bool{}
	for _, r := range n.fsm.BackendRows() {
		if !r.Dead {
			continue
		}
		now[r.ID] = true
		if !was[r.ID] && n.o.OnDead != nil {
			n.o.OnDead(r.ID)
		}
	}
	return now
}

// acker acks each move in its stop step once this proxy has no LMTP transaction, login
// or proxied doveadm command in progress for the user. It sends the full list whenever
// the list, the leader or the Raft term changes, since a leader that wins again
// starts with no acks. Before that it hands OnDead the backends that turned dead.
func (n *Node) acker() {
	last := ""
	dead := map[string]bool{}
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-time.After(ackEvery):
		}
		dead = n.cutDead(dead)
		var acks []moveAck
		for _, m := range n.fsm.Moves() {
			if m.Step != StepStop {
				continue
			}
			if n.inFlight(m.User) > 0 {
				continue
			}
			acks = append(acks, moveAck{User: m.User, Epoch: m.Epoch})
		}
		if len(acks) == 0 {
			last = ""
			continue
		}
		r := n.raft()
		if r == nil {
			continue
		}
		_, leader := r.LeaderWithID()
		var b strings.Builder
		fmt.Fprintf(&b, "%s\x00%d", leader, r.CurrentTerm())
		for _, a := range acks {
			fmt.Fprintf(&b, "\x00%s\x00%d", a.User, a.Epoch)
		}
		key := b.String()
		if key == last {
			continue
		}
		if ls := n.ls.Load(); ls != nil && n.isLeader() {
			for _, a := range acks {
				ls.recordAck(n.self(), a.User, a.Epoch)
			}
			last = key
			continue
		}
		ctx, cancel := context.WithTimeout(n.ctx, n.ttl()/2)
		if err := n.post(ctx, "/v1/move/ack", ackReq{ID: n.self(), Acks: acks}, nil, time.Time{}); err == nil {
			last = key
		}
		cancel()
	}
}
