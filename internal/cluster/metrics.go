package cluster

import (
	"time"

	"github.com/hashicorp/raft"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	ns = "dovproxy"

	labelBackend = "backend"
	labelLeader  = "leader"
	labelResult  = "result"
	labelState   = "state"

	stateStarting = "starting"
)

var (
	raftStateDesc = prometheus.NewDesc(ns+"_raft_state", "1 for this proxy's Raft state, 0 for the others: starting, follower, candidate, leader or shutdown.",
		[]string{labelState}, nil)
	raftLeaderDesc = prometheus.NewDesc(ns+"_raft_leader", "1 with the ID of the leader this proxy knows; 0 with an empty leader when it knows none.",
		[]string{labelLeader}, nil)
	raftCommitDesc  = prometheus.NewDesc(ns+"_raft_commit_index", "The Raft commit index this proxy knows.", nil, nil)
	raftAppliedDesc = prometheus.NewDesc(ns+"_raft_applied_index", "The last Raft index this proxy's assignment table applied.", nil, nil)
	raftPeersDesc   = prometheus.NewDesc(ns+"_raft_peers", "Raft members by suffrage: voter or nonvoter.", []string{"suffrage"}, nil)
	leaseValidDesc  = prometheus.NewDesc(ns+"_lease_valid", "1 while this proxy holds a valid routing lease, 0 when it does not.", nil, nil)
	assignmentsDesc = prometheus.NewDesc(ns+"_assignments", "Users the assignment table pins, by backend.", []string{labelBackend}, nil)
)

var raftStates = []string{stateStarting, "follower", "candidate", "leader", "shutdown"}

type nodeMetrics struct {
	n              *Node
	renewFailures  *prometheus.CounterVec
	assignRequests *prometheus.CounterVec
	mv             moveMetrics
	pm             poolMetrics
}

func newNodeMetrics(n *Node) *nodeMetrics {
	m := &nodeMetrics{n: n,
		renewFailures: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "lease_renew_failures_total",
			Help: "Lease renewals that did not count, by reason: no_leader, rpc (the request failed) or late (this proxy applied the leader's commit index only after the lease would have ended)."},
			[]string{"reason"}),
		assignRequests: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "assignment_requests_total",
			Help: "First-contact requests this proxy sent for unassigned users, by result: assigned, existing (the user had an assignment when the leader took the request), no_backend, no_leader or error."},
			[]string{labelResult}),
		mv: newMoveMetrics(),
		pm: newPoolMetrics(),
	}
	for _, r := range []string{failNoLeader, failRPC, failLate} {
		m.renewFailures.WithLabelValues(r)
	}
	for _, r := range []string{"assigned", assignExisting, "no_backend", "no_leader", "error"} {
		m.assignRequests.WithLabelValues(r)
	}
	return m
}

func (m *nodeMetrics) renewFailed(reason string) { m.renewFailures.WithLabelValues(reason).Inc() }

func (m *nodeMetrics) assignRequest(result string) { m.assignRequests.WithLabelValues(result).Inc() }

func (m *nodeMetrics) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{raftStateDesc, raftLeaderDesc, raftCommitDesc, raftAppliedDesc, raftPeersDesc, leaseValidDesc, assignmentsDesc} {
		ch <- d
	}
	m.renewFailures.Describe(ch)
	m.assignRequests.Describe(ch)
	m.describeBackends(ch)
}

func gaugeOf(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func (m *nodeMetrics) Collect(ch chan<- prometheus.Metric) {
	n := m.n
	state := stateStarting
	var commit uint64
	leader := ""
	voters, nonvoters := 0, 0
	if r := n.raft(); r != nil {
		switch r.State() {
		case raft.Follower:
			state = "follower"
		case raft.Candidate:
			state = "candidate"
		case raft.Leader:
			state = "leader"
		case raft.Shutdown:
			state = "shutdown"
		}
		commit = r.CommitIndex()
		_, id := r.LeaderWithID()
		leader = string(id)
		if cf := r.GetConfiguration(); cf.Error() == nil {
			for _, s := range cf.Configuration().Servers {
				if s.Suffrage == raft.Voter {
					voters++
				} else {
					nonvoters++
				}
			}
		}
	}
	for _, s := range raftStates {
		ch <- prometheus.MustNewConstMetric(raftStateDesc, prometheus.GaugeValue, gaugeOf(s == state), s)
	}
	ch <- prometheus.MustNewConstMetric(raftLeaderDesc, prometheus.GaugeValue, gaugeOf(leader != ""), leader)
	ch <- prometheus.MustNewConstMetric(raftCommitDesc, prometheus.GaugeValue, float64(commit))
	ch <- prometheus.MustNewConstMetric(raftAppliedDesc, prometheus.GaugeValue, float64(n.fsm.Applied()))
	ch <- prometheus.MustNewConstMetric(raftPeersDesc, prometheus.GaugeValue, float64(voters), "voter")
	ch <- prometheus.MustNewConstMetric(raftPeersDesc, prometheus.GaugeValue, float64(nonvoters), "nonvoter")
	ok, _, _ := n.keeper.lease.valid(time.Now())
	ch <- prometheus.MustNewConstMetric(leaseValidDesc, prometheus.GaugeValue, gaugeOf(ok))
	counts := n.fsm.Counts()
	for _, r := range n.fsm.BackendRows() {
		if _, ok := counts[r.ID]; !ok {
			counts[r.ID] = 0
		}
	}
	for b, c := range counts {
		ch <- prometheus.MustNewConstMetric(assignmentsDesc, prometheus.GaugeValue, float64(c), b)
	}
	m.renewFailures.Collect(ch)
	m.assignRequests.Collect(ch)
	m.collectBackends(ch)
}
