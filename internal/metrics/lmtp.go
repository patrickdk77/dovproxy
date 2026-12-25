package metrics

import "github.com/prometheus/client_golang/prometheus"

// lmtpMetrics count the LMTP proxy's transactions, recipients and backend sessions.
type lmtpMetrics struct {
	Transactions    *prometheus.CounterVec
	Recipients      *prometheus.CounterVec
	BackendSessions *prometheus.CounterVec
}

func (m *Proxy) registerLMTP() {
	m.LMTP = lmtpMetrics{
		Transactions: counter("lmtp_transactions_total", "LMTP transactions that ended, by result: delivered (every recipient), "+
			"partial, failed (no recipient), or aborted (no DATA or BDAT LAST).", "result"),
		Recipients: counter("lmtp_recipients_total", "LMTP recipients by result: notfound or tempfail from the userdb lookup, "+
			"refused by a reply, unreachable backend, delivered, or aborted with the transaction.", "result"),
		BackendSessions: counter("lmtp_backend_sessions_total", "LMTP sessions to backends that ended, by backend and result: ok, "+
			"refused (a reply of the backend ended the session), connect, connection_lost, bad_reply, timeout or aborted.", "backend", "result"),
	}
	m.Reg.MustRegister(m.LMTP.Transactions, m.LMTP.Recipients, m.LMTP.BackendSessions)
}

func (m *Proxy) LMTPTransaction(result string) {
	if m != nil {
		m.LMTP.Transactions.WithLabelValues(result).Inc()
	}
}

func (m *Proxy) LMTPRecipient(result string) {
	if m != nil {
		m.LMTP.Recipients.WithLabelValues(result).Inc()
	}
}

func (m *Proxy) LMTPBackendSession(backend, result string) {
	if m != nil {
		m.LMTP.BackendSessions.WithLabelValues(backend, result).Inc()
	}
}
