package metrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

var jobBuckets = prometheus.ExponentialBuckets(1, 4, 9)

// Jobs is the scheduled jobs' metrics, counted on the leader that ran each part of a
// run. A nil *Jobs counts nothing.
type Jobs struct {
	RunSeconds *prometheus.HistogramVec
	Users      *prometheus.CounterVec
}

// NewJobs makes the jobs' metrics in reg.
func NewJobs(reg prometheus.Registerer) *Jobs {
	m := &Jobs{
		RunSeconds: histogram("job_run_duration_seconds", "Time from the start of a job run to its end, by job, observed by the leader that ended the run.",
			jobBuckets, "job"),
		Users: counter("job_users_total", "Users of job runs, by job and result: done, or failed for a user whose command failed, "+
			"could not reach its backend, was still being moved at the end of the run, or was running when the run's leader stopped.",
			"job", "result"),
	}
	reg.MustRegister(m.RunSeconds, m.Users)
	return m
}

func (m *Jobs) RunEnded(job string, d time.Duration) {
	if m != nil {
		m.RunSeconds.WithLabelValues(job).Observe(d.Seconds())
	}
}

func (m *Jobs) User(job, result string, n int) {
	if m != nil && n > 0 {
		m.Users.WithLabelValues(job, result).Add(float64(n))
	}
}
