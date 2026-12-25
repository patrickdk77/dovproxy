package cluster

import "github.com/prometheus/client_golang/prometheus"

var (
	poolBackendsDesc = prometheus.NewDesc(ns+"_pool_backends", "Backends in each storage pool of the cluster's table, by pool, which is named for its lowest backend ID. A backend whose fence agent has not reported is in no pool.",
		[]string{"pool"}, nil)
	poolMirrorDesc = prometheus.NewDesc(ns+"_pool_mirror", "1 for each storage pool with a mirror pool, from two replicators that name each other, by pool and mirror.",
		[]string{"pool", "mirror"}, nil)
)

type poolMetrics struct {
	failoverMoves *prometheus.CounterVec
	syncs         *prometheus.CounterVec
}

func newPoolMetrics() poolMetrics {
	m := poolMetrics{
		failoverMoves: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "failover_moves_total",
			Help: "Users of dead backends this proxy queued moves for as the leader, by target: pool (another backend of the dead backend's pool) or mirror (a backend of the mirror pool, when no backend of the pool can take them)."},
			[]string{"target"}),
		syncs: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "move_syncs_total",
			Help: "Syncs of a user's mail this proxy ran as the leader for moves between pools, the copy before step 1 and the final sync after step 2, by result: ok or failed (an error or the deadline)."},
			[]string{labelResult}),
	}
	for _, t := range []string{targetPool, targetMirror} {
		m.failoverMoves.WithLabelValues(t)
	}
	for _, r := range []string{syncOK, syncFailed} {
		m.syncs.WithLabelValues(r)
	}
	return m
}

func (m *nodeMetrics) failoverMoves(target string, n int) {
	if target != "" && n > 0 {
		m.pm.failoverMoves.WithLabelValues(target).Add(float64(n))
	}
}

func (m *nodeMetrics) moveSync(result string) { m.pm.syncs.WithLabelValues(result).Inc() }

func (m *nodeMetrics) describePools(ch chan<- *prometheus.Desc) {
	ch <- poolBackendsDesc
	ch <- poolMirrorDesc
	m.pm.failoverMoves.Describe(ch)
	m.pm.syncs.Describe(ch)
}

func (m *nodeMetrics) collectPools(ch chan<- prometheus.Metric) {
	v := m.n.fsm.PoolView()
	for _, p := range v.Pools {
		ch <- prometheus.MustNewConstMetric(poolBackendsDesc, prometheus.GaugeValue, float64(len(p.Backends)), p.Name)
		if p.Mirror != "" {
			ch <- prometheus.MustNewConstMetric(poolMirrorDesc, prometheus.GaugeValue, 1, p.Name, p.Mirror)
		}
	}
	m.pm.failoverMoves.Collect(ch)
	m.pm.syncs.Collect(ch)
}
