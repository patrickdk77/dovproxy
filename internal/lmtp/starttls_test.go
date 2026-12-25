package lmtp

import (
	"net/netip"
	"testing"
)

// STARTTLS reads the TLS settings through the SMTP server connection's event, which an
// XCLIENT that went through changes: the client address becomes the one XCLIENT gave,
// and the local address joins it.
func TestStartTLSAddresses(t *testing.T) {
	for _, c := range []struct {
		name, xclient, remote string
		proxied               bool
	}{
		{"no XCLIENT", "", "198.51.100.3", false},
		{"XCLIENT with an address", "XCLIENT ADDR=203.0.113.9", "203.0.113.9", true},
		{"XCLIENT without one", "XCLIENT LOGIN=u", "198.51.100.3", true},
		{"a refused XCLIENT", "XCLIENT ADDR=x", "198.51.100.3", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, d := setupHarness(t, threeRoutes, threeUsers)
			h.fc.starttls = true
			h.fc.onStartTLS = func() { h.fc.tlsOn = true }
			h.start(d)
			h.reply()
			if c.xclient != "" {
				h.cmd(c.xclient)
			}
			h.expect("STARTTLS", "220 2.0.0 Begin TLS negotiation now.\r\n")
			h.cmd("NOOP")
			h.fc.mu.Lock()
			remote, proxied := h.fc.tlsRemote, h.fc.tlsXClient
			h.fc.mu.Unlock()
			if remote != netip.MustParseAddr(c.remote) || proxied != c.proxied {
				t.Errorf("StartTLS got %s, XCLIENT %v; want %s, %v", remote, proxied, c.remote, c.proxied)
			}
		})
	}
}
