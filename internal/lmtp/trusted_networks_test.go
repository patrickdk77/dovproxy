package lmtp

import (
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"dovproxy/internal/doveconf"
)

// client_connection_is_trusted logs an entry of login_trusted_networks that is no
// network each time a check reaches it: when the connection starts, at LHLO, at XCLIENT
// and at a RCPT with XRCPTFORWARD. A check that an earlier entry answers logs nothing.
func TestBadTrustedNetworkIsLogged(t *testing.T) {
	const bad = "login_trusted_networks: Invalid network ''"
	for _, c := range []struct {
		name string
		nets string
		want int
	}{
		{"not reached", "198.51.100.0/24", 0},
		{"reached", "192.0.2.0/24", 4},
	} {
		h, d := setupHarness(t, threeRoutes, threeUsers, newFakeBackend(t, "dovecot-0"))
		var buf logBuf
		h.fc.log = slog.New(slog.NewTextHandler(&buf, nil))
		h.fc.st.LoginTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix(c.nets)}}
		h.fc.st.LMTP.TrustedNetworksError = bad
		h.start(d)
		h.begin("MAIL FROM:<>")
		if c.want > 0 {
			h.cmd("RCPT TO:<alice@example.com> XRCPTFORWARD=")
			h.cmd("RSET")
			h.cmd("XCLIENT ADDR=192.0.2.1")
		}
		h.expect("QUIT", "221 2.0.0 Bye\r\n")
		<-h.done
		if n := strings.Count(buf.String(), `level=ERROR msg="`+bad+`"`); n != c.want {
			t.Errorf("%s: %d log lines, want %d:\n%s", c.name, n, c.want, buf.String())
		}
	}
}

// Serve reads the settings with my_hostdomain, which the raw mail user's host name
// falls back to.
func TestSettingsGetHostDomain(t *testing.T) {
	h, d := setupHarness(t, nil, nil)
	h.start(d)
	h.reply()
	h.expect("QUIT", "221 2.0.0 Bye\r\n")
	<-h.done
	if h.fc.hostDomain != d.Hostname {
		t.Errorf("host domain %q, want %q", h.fc.hostDomain, d.Hostname)
	}
}
