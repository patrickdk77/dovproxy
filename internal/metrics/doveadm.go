package metrics

import "github.com/prometheus/client_golang/prometheus"

// Doveadm is the doveadm proxy's metrics. A nil *Doveadm counts nothing.
type Doveadm struct {
	Commands    *prometheus.CounterVec
	FanoutRuns  *prometheus.CounterVec
	FanoutUsers *prometheus.CounterVec
}

// NewDoveadm makes the doveadm proxy's metrics in reg.
func NewDoveadm(reg prometheus.Registerer) *Doveadm {
	m := &Doveadm{
		Commands: counter("doveadm_commands_total", "Doveadm commands from clients of the doveadm proxy, by command and result: ok, the doveadm exit code "+
			"(tempfail, nouser, notfound and the others), failed for a failure with no code, or refused for a command that names no user.",
			"cmd_name", "result"),
		FanoutRuns: counter("doveadm_fanout_runs_total", "Runs of one command over many users, by result: ok when no user failed, failed when one did, "+
			"error when the users could not be listed.", "result"),
		FanoutUsers: counter("doveadm_fanout_users_total", "Users of fan-out runs, by the result of the user's command, as in doveadm_commands_total; "+
			"nouser is a user that no longer exists, which the run skips.", "result"),
	}
	reg.MustRegister(m.Commands, m.FanoutRuns, m.FanoutUsers)
	return m
}

func (m *Doveadm) Command(name, result string) {
	if m != nil {
		m.Commands.WithLabelValues(name, result).Inc()
	}
}

func (m *Doveadm) FanoutRun(result string) {
	if m != nil {
		m.FanoutRuns.WithLabelValues(result).Inc()
	}
}

func (m *Doveadm) FanoutUser(result string) {
	if m != nil {
		m.FanoutUsers.WithLabelValues(result).Inc()
	}
}
