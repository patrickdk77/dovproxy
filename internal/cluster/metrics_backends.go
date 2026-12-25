package cluster

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

var (
	backendHealthDesc = prometheus.NewDesc(ns+"_backend_health", "1 for each backend's health in the cluster's table, 0 for the other: up or down.",
		[]string{labelBackend, "health"}, nil)
	backendAdminDesc = prometheus.NewDesc(ns+"_backend_admin_state", "1 for each backend's admin state, 0 for the others: active, draining, maintenance or removed.",
		[]string{labelBackend, labelState}, nil)
	backendLeaseDesc = prometheus.NewDesc(ns+"_backend_lease", "1 for the state of each backend's fence lease, 0 for the others: none (no fence agent has renewed), valid or expired.",
		[]string{labelBackend, labelState}, nil)
)

var (
	healthStates = []string{HealthUp, HealthDown}
	adminStates  = []string{AdminActive, AdminDraining, AdminMaintenance, AdminRemoved}
	leaseStates  = []string{LeaseNone, LeaseValid, LeaseExpired}
)

type moveMetrics struct {
	moves     *prometheus.CounterVec
	steps     *prometheus.HistogramVec
	failovers *prometheus.CounterVec
}

func newMoveMetrics() moveMetrics {
	m := moveMetrics{
		moves: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "moves_total",
			Help: "User moves this proxy ran as the leader, by result: done, rolled_back (the move went back to the queue: step 1 or 2 ran past its deadline, a move between pools failed its copy or final sync, reached step 2 while its old backend was confirmed dead and down, or could not start step 1 after its copy or by the copy step's deadline) or canceled (dropped before it started: the user was no longer on the backend the move started from, another move took its place, its target was removed or left the configuration, the user's database fields ruled out its target, a queued failover's old backend was no longer confirmed dead, or a move between pools needed a copy from an old backend confirmed dead)."},
			[]string{labelResult}),
		steps: prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: ns, Name: "move_step_duration_seconds",
			Help:    "How long each step of a move took on this proxy as the leader, by step: stop (the proxies' and the old fence agent's acks), kick (the kick and the wait for the user's processes to end) and activate (the new fence agent's ack). The copy and the final sync of a move between pools are not observed here; dovproxy_move_syncs_total counts them.",
			Buckets: []float64{.01, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60}},
			[]string{"step"}),
		failovers: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "failovers_total",
			Help: "Failovers this proxy ran as the leader: down backends confirmed dead whose users it moved, once for each time a backend went down, by confirmer: kubernetes, command or manual (confirm-dead)."},
			[]string{"confirmer"}),
	}
	for _, r := range []string{moveDone, moveRolledBack, moveCancelled} {
		m.moves.WithLabelValues(r)
	}
	for _, c := range []string{"kubernetes", "command", "manual"} {
		m.failovers.WithLabelValues(c)
	}
	return m
}

func (m *nodeMetrics) moveResult(r string) { m.mv.moves.WithLabelValues(r).Inc() }
func (m *nodeMetrics) moveStep(step string, d time.Duration) {
	m.mv.steps.WithLabelValues(step).Observe(d.Seconds())
}
func (m *nodeMetrics) failover(confirmer string) { m.mv.failovers.WithLabelValues(confirmer).Inc() }
func (m *nodeMetrics) describeBackends(ch chan<- *prometheus.Desc) {
	ch <- backendHealthDesc
	ch <- backendAdminDesc
	ch <- backendLeaseDesc
	m.mv.moves.Describe(ch)
	m.mv.steps.Describe(ch)
	m.mv.failovers.Describe(ch)
	m.describePools(ch)
}

func (m *nodeMetrics) collectBackends(ch chan<- prometheus.Metric) {
	for _, r := range m.n.fsm.BackendRows() {
		for _, s := range healthStates {
			ch <- prometheus.MustNewConstMetric(backendHealthDesc, prometheus.GaugeValue, gaugeOf(r.Health == s), r.ID, s)
		}
		for _, s := range adminStates {
			ch <- prometheus.MustNewConstMetric(backendAdminDesc, prometheus.GaugeValue, gaugeOf(r.Admin == s), r.ID, s)
		}
		for _, s := range leaseStates {
			ch <- prometheus.MustNewConstMetric(backendLeaseDesc, prometheus.GaugeValue, gaugeOf(r.Lease == s), r.ID, s)
		}
	}
	m.mv.moves.Collect(ch)
	m.mv.steps.Collect(ch)
	m.mv.failovers.Collect(ch)
	m.collectPools(ch)
}
