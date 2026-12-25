package lmtp

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestLMTPMetrics(t *testing.T) {
	a, b := newFakeBackend(t, "dovecot-0"), newFakeBackend(t, "dovecot-1")
	b.dropAt = "RCPT"
	h := newHarness(t, threeRoutes, threeUsers, a, b)
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>", "RCPT TO:<nobody@example.com>", "RCPT TO:<bob@example.com>", "RCPT TO:<carol@example.com>")
	h.data("m\r\n.\r\n", 2)
	h.expect("MAIL FROM:<>", "250 2.1.0 OK\r\n")
	h.expect("RCPT TO:<alice@example.com>", "250 2.1.5 OK\r\n")
	h.expect("RSET", "250 2.0.0 OK\r\n")
	h.ud.temp = true
	h.expect("MAIL FROM:<>", "250 2.1.0 OK\r\n")
	h.cmd("RCPT TO:<alice@example.com>")
	h.expect("QUIT", "221 2.0.0 Bye\r\n")
	<-h.done
	m := h.metrics.LMTP
	for _, c := range []struct {
		name string
		got  float64
		want float64
	}{
		{"transactions delivered", testutil.ToFloat64(m.Transactions.WithLabelValues("delivered")), 1},
		{"transactions aborted", testutil.ToFloat64(m.Transactions.WithLabelValues("aborted")), 2},
		{"recipients delivered", testutil.ToFloat64(m.Recipients.WithLabelValues("delivered")), 2},
		{"recipients notfound", testutil.ToFloat64(m.Recipients.WithLabelValues("notfound")), 1},
		{"recipients unreachable", testutil.ToFloat64(m.Recipients.WithLabelValues("unreachable")), 1},
		{"recipients aborted", testutil.ToFloat64(m.Recipients.WithLabelValues("aborted")), 1},
		{"recipients tempfail", testutil.ToFloat64(m.Recipients.WithLabelValues("tempfail")), 1},
		{"dovecot-0 sessions ok", testutil.ToFloat64(m.BackendSessions.WithLabelValues("dovecot-0", "ok")), 2},
		{"dovecot-1 sessions lost", testutil.ToFloat64(m.BackendSessions.WithLabelValues("dovecot-1", "connection_lost")), 1},
	} {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
}

// Recipients answered 552 at the end of the data, and those of a backend that refused
// DATA, count as refused.
func TestLMTPRefusedCounts(t *testing.T) {
	a, b := newFakeBackend(t, "dovecot-0"), newFakeBackend(t, "dovecot-1")
	a.dataReply = "554 5.6.0 refused"
	h, d := setupHarness(t, threeRoutes, threeUsers, a, b)
	h.fc.st.LMTP.MailPlugins = []string{"quota"}
	h.fc.st.LMTP.QuotaMailSize = 20
	h.start(d)
	h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>")
	if got := h.data("m\r\n.\r\n", 1); got[0] != "554 5.6.0 <alice@example.com> refused\r\n" {
		t.Errorf("alice %q", got)
	}
	h.expect("MAIL FROM:<>", "250 2.1.0 OK\r\n")
	h.expect("RCPT TO:<bob@example.com>", "250 2.1.5 OK\r\n")
	if got := h.data("0123456789\r\n0123456789\r\n.\r\n", 1); got[0] != "552 5.2.3 Message size exceeds administrative limit\r\n" {
		t.Errorf("bob %q", got)
	}
	h.expect("QUIT", "221 2.0.0 Bye\r\n")
	<-h.done
	m := h.metrics.LMTP
	if n := testutil.ToFloat64(m.Recipients.WithLabelValues("refused")); n != 2 {
		t.Errorf("refused %v", n)
	}
	if n := testutil.ToFloat64(m.Recipients.WithLabelValues("unreachable")); n != 0 {
		t.Errorf("unreachable %v", n)
	}
}

// The recipients of a backend that refused MAIL count as refused.
func TestLMTPRefusedAtMail(t *testing.T) {
	a := newFakeBackend(t, "dovecot-0")
	a.mailReply = "550 5.7.1 not here"
	h := newHarness(t, threeRoutes, threeUsers, a)
	if rr := h.begin("MAIL FROM:<>", "RCPT TO:<alice@example.com>"); rr[0] != "550 5.7.1 <alice@example.com> not here\r\n" {
		t.Errorf("alice %q", rr[0])
	}
	h.expect("QUIT", "221 2.0.0 Bye\r\n")
	<-h.done
	m := h.metrics.LMTP
	if r, u := testutil.ToFloat64(m.Recipients.WithLabelValues("refused")), testutil.ToFloat64(m.Recipients.WithLabelValues("unreachable")); r != 1 || u != 0 {
		t.Errorf("refused %v, unreachable %v", r, u)
	}
}
