package metrics

import (
	"testing"
	"time"

	"dovproxy/internal/config"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// A dial, master login or probe that takes as long as its default timeout lands
// in a finite bucket.
func TestFastBucketsCoverTimeouts(t *testing.T) {
	d := config.Defaults()
	m := New()
	for _, c := range []struct {
		name string
		o    prometheus.Observer
		max  time.Duration
	}{
		{"backend_dial_duration_seconds", m.BackendDialSeconds.WithLabelValues("b1"), d.Backend.Timeout.Connect},
		{"backend_login_duration_seconds", m.BackendLoginSeconds.WithLabelValues("b1", "imap"), d.Backend.Timeout.Login},
		{"session_cache_probe_duration_seconds", m.ProbeSeconds.WithLabelValues("b1", "periodic"), d.Cache.Session.Probe.Timeout},
	} {
		c.o.Observe(c.max.Seconds())
		var dm dto.Metric
		if err := c.o.(prometheus.Metric).Write(&dm); err != nil {
			t.Fatal(err)
		}
		b := dm.GetHistogram().GetBucket()
		if top := b[len(b)-1]; top.GetUpperBound() < c.max.Seconds() || top.GetCumulativeCount() != 1 {
			t.Errorf("%s: top bucket le=%v holds %d of one %v observation, want the timeout inside a bucket",
				c.name, top.GetUpperBound(), top.GetCumulativeCount(), c.max)
		}
	}
}
