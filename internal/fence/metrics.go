package fence

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

const ns = "dovproxy"

type metrics struct {
	a            *Agent
	checks       *prometheus.CounterVec
	selfFences   prometheus.Counter
	storage      *prometheus.CounterVec
	storageTimes prometheus.Histogram
}

func newMetrics(a *Agent) *metrics {
	m := &metrics{a: a,
		checks: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "fence_checks_total",
			Help: "Fence checks the backend's Lua userdb asked, by answer: yes or no."}, []string{"answer"}),
		selfFences: prometheus.NewCounter(prometheus.CounterOpts{Namespace: ns, Name: "fence_self_fences_total",
			Help: "Times the agent lost its lease and kicked every user and killed the mail processes doveadm who still listed."}),
		storage: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "fence_storage_checks_total",
			Help: "Storage checks by result: ok, failed (an I/O error), stalled (still running at fence.storage.timeout), or no_space, over_quota and error, which leave the storage passing."}, []string{"result"}),
		storageTimes: prometheus.NewHistogram(prometheus.HistogramOpts{Namespace: ns, Name: "fence_storage_check_duration_seconds",
			Help:    "How long each finished storage check took to write, fsync and read back its file.",
			Buckets: []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60}}),
	}
	for _, v := range []string{"yes", "no"} {
		m.checks.WithLabelValues(v)
	}
	for _, v := range []string{"ok", "failed", "stalled", resultNoSpace, resultOverQuota, resultError} {
		m.storage.WithLabelValues(v)
	}
	return m
}

func (m *metrics) check(yes bool) {
	if yes {
		m.checks.WithLabelValues("yes").Inc()
	} else {
		m.checks.WithLabelValues("no").Inc()
	}
}

func (m *metrics) storageCheck(result string, d time.Duration) {
	if result != "" {
		m.storage.WithLabelValues(result).Inc()
	}
	if result != "stalled" {
		m.storageTimes.Observe(d.Seconds())
	}
}

func (m *metrics) Describe(ch chan<- *prometheus.Desc) {
	m.checks.Describe(ch)
	m.selfFences.Describe(ch)
	m.storage.Describe(ch)
	m.storageTimes.Describe(ch)
}

func (m *metrics) Collect(ch chan<- prometheus.Metric) {
	m.checks.Collect(ch)
	m.selfFences.Collect(ch)
	m.storage.Collect(ch)
	m.storageTimes.Collect(ch)
}
