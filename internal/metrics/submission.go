package metrics

// SubmissionLogin counts a submission login auth accepted.
func (m *Proxy) SubmissionLogin(mode, result string) {
	if m == nil {
		return
	}
	m.SubmissionLogins.WithLabelValues(mode, result).Inc()
}

// SubmissionMessage counts the end of a message dovproxy relayed.
func (m *Proxy) SubmissionMessage(result string) {
	if m == nil {
		return
	}
	m.SubmissionMessages.WithLabelValues(result).Inc()
}
