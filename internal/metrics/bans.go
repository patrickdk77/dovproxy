package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
)

// The label values the ban metrics start at zero with.
var (
	banKinds     = []string{"user", "ip", "driveby"}
	banProtocols = []string{"imap", "pop3", "sieve", "submission"}
	banReasons   = []string{"tls_handshake", "timeout", "no_auth", "other"}
)

// Bans is the login bans' metrics. A nil *Bans counts nothing.
type Bans struct {
	Failures  *prometheus.CounterVec
	DriveBys  *prometheus.CounterVec
	Started   *prometheus.CounterVec
	Refusals  *prometheus.CounterVec
	KnownGood *prometheus.CounterVec
	active    *prometheus.Desc
	count     func() map[string]int
}

// NewBans makes the ban metrics in reg. active counts the bans that hold now by kind.
func NewBans(reg prometheus.Registerer, active func() map[string]int) *Bans {
	m := &Bans{
		Failures: counter("ban_failures_total", "Failed logins the ban rules counted, by kind: user for the user rule, ip for the address range rule. "+
			"One failed login counts once for each rule that counted it.", "kind"),
		DriveBys: counter("ban_drivebys_total", "Connections that ended with no login auth answered that the drive-by rule counted, by protocol and reason.",
			"protocol", "reason"),
		Started: counter("bans_started_total", "Bans started, by kind: user, ip or driveby, counted with Valkey on the proxy that started the ban, else on the cluster's leader, or without a cluster block on the proxy.", "kind"),
		Refusals: counter("ban_refusals_total", "Logins and connections a ban refused, by protocol and the ban's kind.",
			"protocol", "kind"),
		KnownGood: counter("ban_known_good_total", "Logins a ban would have refused that went on because the user is known good from the address, by protocol and the ban's kind.",
			"protocol", "kind"),
		active: prometheus.NewDesc(ns+"_bans_active", "Bans that hold now in this proxy's table, by kind.", []string{"kind"}, nil),
		count:  active,
	}
	for _, k := range banKinds {
		m.Started.WithLabelValues(k)
		if k != "driveby" {
			m.Failures.WithLabelValues(k)
		}
		for _, p := range banProtocols {
			m.Refusals.WithLabelValues(p, k)
			m.KnownGood.WithLabelValues(p, k)
		}
	}
	for _, p := range banProtocols {
		for _, r := range banReasons {
			m.DriveBys.WithLabelValues(p, r)
		}
	}
	reg.MustRegister(m.Failures, m.DriveBys, m.Started, m.Refusals, m.KnownGood, m)
	return m
}

func (m *Bans) Describe(ch chan<- *prometheus.Desc) { ch <- m.active }

func (m *Bans) Collect(ch chan<- prometheus.Metric) {
	n := map[string]int{}
	if m.count != nil {
		n = m.count()
	}
	for _, k := range banKinds {
		ch <- prometheus.MustNewConstMetric(m.active, prometheus.GaugeValue, float64(n[k]), k)
	}
}

func (m *Bans) Failure(kind string) {
	if m != nil {
		m.Failures.WithLabelValues(kind).Inc()
	}
}

func (m *Bans) DriveBy(proto, reason string) {
	if m != nil {
		m.DriveBys.WithLabelValues(proto, reason).Inc()
	}
}

func (m *Bans) Start(kind string) {
	if m != nil {
		m.Started.WithLabelValues(kind).Inc()
	}
}

func (m *Bans) Refused(proto, kind string) {
	if m != nil {
		m.Refusals.WithLabelValues(proto, kind).Inc()
	}
}

func (m *Bans) LetThrough(proto, kind string) {
	if m != nil {
		m.KnownGood.WithLabelValues(proto, kind).Inc()
	}
}
