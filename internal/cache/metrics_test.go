package cache

import (
	"testing"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/metrics"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func meteredPool(cfg PoolConfig) (*Pool, *metrics.Proxy) {
	p, _, _ := testPool(cfg)
	p.Metrics = metrics.New()
	return p, p.Metrics
}

func TestMetricsParkCheckoutAndCommands(t *testing.T) {
	p, m := meteredPool(baseCfg)
	c, _ := newParkable(t, p, "alice@example.com", "b1")
	if !p.Park(c, true) {
		t.Fatal("park failed")
	}
	if v := testutil.ToFloat64(m.Parked.WithLabelValues("b1")); v != 1 {
		t.Errorf("parked gauge %v after a park, want 1", v)
	}
	if v := testutil.ToFloat64(m.Parks.WithLabelValues("b1", "parked")); v != 1 {
		t.Errorf("parks{parked} %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.IMAPCommands.WithLabelValues("UNSELECT", "sent")); v != 1 {
		t.Errorf("UNSELECT sent %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.IMAPCommands.WithLabelValues("IDLE", "sent")); v != 1 {
		t.Errorf("IDLE sent %v, want 1", v)
	}
	time.Sleep(20 * time.Millisecond)
	got := p.Take("alice@example.com", "", "b1", "", 1, "", c.Reply, Source{})
	if got != c {
		t.Fatal("Take did not return the parked connection")
	}
	if v := testutil.ToFloat64(m.Parked.WithLabelValues("b1")); v != 0 {
		t.Errorf("parked gauge %v after a take, want 0", v)
	}
	if err := c.Checkout(time.Second); err != nil {
		t.Fatal(err)
	}
	if v := testutil.ToFloat64(m.IMAPCommands.WithLabelValues("DONE", "sent")); v != 1 {
		t.Errorf("DONE sent %v, want 1", v)
	}
	if n := metrics.SampleCount(m.ProbeSeconds.WithLabelValues("b1", "checkout")); n != 1 {
		t.Errorf("checkout probe observations %d, want 1", n)
	}
	if n := metrics.SampleCount(m.ParkedSeconds.WithLabelValues("b1")); n != 0 {
		t.Errorf("parked duration observations %d after a checkout, want 0: the login that reuses it counts it", n)
	}
	if d := c.ParkedFor(); d < 20*time.Millisecond || d > 10*time.Second {
		t.Errorf("parked for %s, want the 20ms the test waited", d)
	}
}

func TestMetricsPeriodicProbe(t *testing.T) {
	cfg := baseCfg
	cfg.ProbeInterval = 20 * time.Millisecond
	p, m := meteredPool(cfg)
	c, f := newParkable(t, p, "alice@example.com", "b1")
	p.Park(c, false)
	waitFor(t, "a periodic probe and its IDLE", func() bool { return f.count(" IDLE") >= 2 })
	waitFor(t, "the probe metrics", func() bool {
		return metrics.SampleCount(m.ProbeSeconds.WithLabelValues("b1", "periodic")) >= 1 &&
			testutil.ToFloat64(m.IMAPCommands.WithLabelValues("IDLE", "sent")) >= 2
	})
	if v := testutil.ToFloat64(m.IMAPCommands.WithLabelValues("DONE", "sent")); v < 1 {
		t.Errorf("DONE sent %v after a probe, want at least 1", v)
	}
}

func TestMetricsParkResultsAndKills(t *testing.T) {
	p, m := meteredPool(baseCfg)
	c, f := newParkable(t, p, "alice@example.com", "b1")
	f.noIdle.Store(true)
	if p.Park(c, false) {
		t.Fatal("parked without the IDLE reply")
	}
	if v := testutil.ToFloat64(m.Parks.WithLabelValues("b1", "timeout")); v != 1 {
		t.Errorf("parks{timeout} %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.Kills.WithLabelValues("b1", KillPark)); v != 1 {
		t.Errorf("kills{park} %v, want 1", v)
	}

	c2, _ := newParkable(t, p, "bob@example.com", "b2")
	c2.Created = time.Now().Add(-time.Hour)
	if p.Park(c2, false) {
		t.Fatal("parked past the TTL")
	}
	if v := testutil.ToFloat64(m.Parks.WithLabelValues("b2", "other")); v != 1 {
		t.Errorf("parks{other} %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.Kills.WithLabelValues("b2", KillTTL)); v != 1 {
		t.Errorf("kills{ttl} %v, want 1", v)
	}

	c3, f3 := newParkable(t, p, "carol@example.com", "b3")
	p.Park(c3, false)
	f3.send(t, "* BYE going away")
	waitFor(t, "the BYE kill", func() bool { return testutil.ToFloat64(m.Kills.WithLabelValues("b3", KillBye)) == 1 })
	if v := testutil.ToFloat64(m.Parked.WithLabelValues("b3")); v != 0 {
		t.Errorf("parked gauge %v after the kill, want 0", v)
	}

	c4, _ := newParkable(t, p, "dave@example.com", "b4")
	p.Park(c4, false)
	p.FlushBackend("b4", KillBackend)
	if v := testutil.ToFloat64(m.Kills.WithLabelValues("b4", KillBackend)); v != 1 {
		t.Errorf("kills{backend} %v, want 1", v)
	}
}

func TestMetricsAuthCacheExpiries(t *testing.T) {
	m := metrics.New()
	ac := NewAuthCache(time.Minute)
	ac.Metrics = m
	now := time.Now()
	ac.now = func() time.Time { return now }
	k := ac.Key("PLAIN", nil, []string{"x"})
	ac.Put(k, "alice@example.com", authclient.Reply{Kind: "OK"})
	now = now.Add(2 * time.Minute)
	if _, ok := ac.Get(k); ok {
		t.Fatal("expired entry returned")
	}
	if v := testutil.ToFloat64(m.AuthCacheExpiries); v != 1 {
		t.Errorf("expiries %v after Get of an expired entry, want 1", v)
	}
	k2 := ac.Key("PLAIN", nil, []string{"y"})
	ac.Put(k2, "bob@example.com", authclient.Reply{Kind: "OK"})
	now = now.Add(2 * time.Minute)
	ac.Put(ac.Key("PLAIN", nil, []string{"z"}), "carol@example.com", authclient.Reply{Kind: "OK"})
	if v := testutil.ToFloat64(m.AuthCacheExpiries); v != 2 {
		t.Errorf("expiries %v after Put's sweep, want 2", v)
	}
	now = now.Add(2 * time.Minute)
	ac.SetTTL(time.Hour)
	if v := testutil.ToFloat64(m.AuthCacheExpiries); v != 3 {
		t.Errorf("expiries %v after a longer TTL dropped an expired entry, want 3", v)
	}
}

// A reset that fails before its deadline is reset_failed, not timeout.
func TestMetricsParkResetFailed(t *testing.T) {
	p, m := meteredPool(baseCfg)
	c, f := newParkable(t, p, "alice@example.com", "b1")
	f.badUnselect.Store(true)
	if p.Park(c, true) {
		t.Fatal("parked after a BAD to UNSELECT")
	}
	if v := testutil.ToFloat64(m.Parks.WithLabelValues("b1", "reset_failed")); v != 1 {
		t.Errorf("parks{reset_failed} %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.Parks.WithLabelValues("b1", "timeout")); v != 0 {
		t.Errorf("parks{timeout} %v after a BAD, want 0", v)
	}
}

// Each way Park turns a connection away before or after the reset counts other.
func TestMetricsParkOtherResults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		before func(p *Pool)
	}{
		{"closed pool", func(p *Pool) { p.Close() }},
		{"cache off", func(p *Pool) { p.SetConfig(PoolConfig{}) }},
		{"flushed while out", func(p *Pool) { p.FlushBackend("b1", KillBackend) }},
		{"put refuses", func(p *Pool) { p.Current = func(string) (string, uint64, bool) { return "b1", 2, true } }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, m := meteredPool(baseCfg)
			c, _ := newParkable(t, p, "alice@example.com", "b1")
			tc.before(p)
			if p.Park(c, false) {
				t.Fatal("parked")
			}
			if v := testutil.ToFloat64(m.Parks.WithLabelValues("b1", "other")); v != 1 {
				t.Errorf("parks{other} %v, want 1", v)
			}
			want := 0.0
			if tc.name == "flushed while out" {
				want = 1
			}
			if v := testutil.ToFloat64(m.Kills.WithLabelValues("b1", KillBackend)); v != want {
				t.Errorf("kills{backend} %v, want %v", v, want)
			}
		})
	}
}
