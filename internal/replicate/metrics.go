package replicate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// metrics are the replicator's Prometheus metrics. None has a user label.
type metrics struct {
	reg           *prometheus.Registry
	commits       *prometheus.CounterVec
	commitErrors  prometheus.Counter
	syncs         *prometheus.CounterVec
	syncSeconds   prometheus.Histogram
	linkUp        prometheus.Gauge
	lastSweep     prometheus.Gauge
	notSynced     prometheus.Gauge
	events        prometheus.Counter
	skipped       prometheus.Counter
	rotations     prometheus.Counter
	sieveOps      *prometheus.CounterVec
	helloFailures prometheus.Counter
}

const ns = "dovproxy_replicate"

func newMetrics(r *Replicator) *metrics {
	m := &metrics{
		reg: prometheus.NewRegistry(),
		commits: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "commits_total",
			Help: "State database commits, each one fsync, by what started them."}, []string{"reason"}),
		commitErrors: prometheus.NewCounter(prometheus.CounterOpts{Namespace: ns, Name: "commit_errors_total",
			Help: "State database commits that failed."}),
		syncs: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "syncs_total",
			Help: "Syncs run by this side, by result."}, []string{"result"}),
		syncSeconds: prometheus.NewHistogram(prometheus.HistogramOpts{Namespace: ns, Name: "sync_duration_seconds",
			Help: "Time per sync, with the Sieve replay and lists.", Buckets: prometheus.ExponentialBuckets(0.05, 2, 12)}),
		linkUp: prometheus.NewGauge(prometheus.GaugeOpts{Namespace: ns, Name: "link_up",
			Help: "1 while the link to the other replicator is up."}),
		lastSweep: prometheus.NewGauge(prometheus.GaugeOpts{Namespace: ns, Name: "last_sweep_timestamp_seconds",
			Help: "When the last sweep ran."}),
		notSynced: prometheus.NewGauge(prometheus.GaugeOpts{Namespace: ns, Name: "users_not_synced",
			Help: "Users not synced within replicate.sweep.max_age at the last sweep."}),
		events: prometheus.NewCounter(prometheus.CounterOpts{Namespace: ns, Name: "events_total",
			Help: "Event lines read that name a user."}),
		skipped: prometheus.NewCounter(prometheus.CounterOpts{Namespace: ns, Name: "event_lines_skipped_total",
			Help: "Event lines that did not parse or named no user."}),
		rotations: prometheus.NewCounter(prometheus.CounterOpts{Namespace: ns, Name: "rotations_total",
			Help: "Event file rotations."}),
		sieveOps: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "sieve_replays_total",
			Help: "Sieve operations replayed on this side, by operation."}, []string{"op"}),
		helloFailures: prometheus.NewCounter(prometheus.CounterOpts{Namespace: ns, Name: "hello_failures_total",
			Help: "Hellos to the other replicator that failed."}),
	}
	gauge := func(name, help string, side string, f func() float64) prometheus.Collector {
		opts := prometheus.GaugeOpts{Namespace: ns, Name: name, Help: help}
		if side != "" {
			opts.ConstLabels = prometheus.Labels{"side": side}
		}
		return prometheus.NewGaugeFunc(opts, func() float64 {
			r.mu.Lock()
			defer r.mu.Unlock()
			return f()
		})
	}
	oldest := func(times func(yield func(time.Time) bool)) float64 {
		var o time.Time
		for t := range times {
			if o.IsZero() || t.Before(o) {
				o = t
			}
		}
		if o.IsZero() {
			return 0
		}
		return time.Since(o).Seconds()
	}
	m.reg.MustRegister(m.commits, m.commitErrors, m.syncs, m.syncSeconds, m.linkUp, m.lastSweep,
		m.notSynced, m.events, m.skipped, m.rotations, m.sieveOps, m.helloFailures,
		gauge("queue_entries", "Users queued on this side or, for side peer, in the copy of the other side's queue.", "local",
			func() float64 { return float64(len(r.local)) }),
		gauge("queue_entries", "Users queued on this side or, for side peer, in the copy of the other side's queue.", "peer",
			func() float64 { return float64(len(r.copyOfPeer)) }),
		gauge("queue_oldest_seconds", "Age of the oldest queue entry.", "local", func() float64 {
			return oldest(func(yield func(time.Time) bool) {
				for _, e := range r.local {
					if !yield(e.queued) {
						return
					}
				}
			})
		}),
		gauge("queue_oldest_seconds", "Age of the oldest queue entry.", "peer", func() float64 {
			return oldest(func(yield func(time.Time) bool) {
				for _, e := range r.copyOfPeer {
					if !yield(e.queued) {
						return
					}
				}
			})
		}),
		gauge("users_retrying", "Users whose last sync failed and who wait for a retry.", "", func() float64 {
			n := 0
			for _, e := range r.local {
				if e.failures > 0 {
					n++
				}
			}
			return float64(n)
		}),
		gauge("paused", "1 while the worker is paused and probing.", "", func() float64 {
			if r.readyLocked() {
				return 0
			}
			return 1
		}),
		gauge("syncs_running", "Syncs running now.", "", func() float64 { return float64(r.running) }),
		gauge("sieve_replays_waiting", "Users whose last Sieve replay here failed because their userdb lookup lacked event_<replicate.doveadm.own_field>. A user leaves at a lookup that has the field or does not find the user, or at a sync of the user here that does not fail.", "",
			func() float64 { return float64(len(r.ownMissing)) }),
		gauge("users_refused", "Users refused since this process started: their names hold * or ?, which doveadm takes for a pattern, so their mail and Sieve scripts are not replicated.", "",
			func() float64 { return float64(len(r.refused)) }),
		gauge("rotated_files", "Rotated event files still being read.", "", func() float64 { return float64(len(r.files) - 1) }),
	)
	return m
}

func (r *Replicator) serveMetrics(ctx context.Context) (*http.Server, error) {
	if r.cfg.Metrics.Listen == "" {
		return nil, nil
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", r.cfg.Metrics.Listen)
	if err != nil {
		return nil, fmt.Errorf("replicate.metrics.listen: %w", err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(r.m.reg, promhttp.HandlerOpts{}))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			r.log.Error("metrics listener failed", "err", err)
		}
	}()
	return srv, nil
}
