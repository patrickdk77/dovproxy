package lmtp

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// client_create reads the settings before an ssl listener's TLS handshake starts: a read
// that fails closes the connection without one. A failed handshake gets no greeting.
func TestImplicitTLSAfterSettings(t *testing.T) {
	h, d := setupHarness(t, nil, nil)
	h.fc.settingsErr = map[string]error{"": errors.New("lmtp settings: x")}
	h.start(d)
	if g := h.reply(); !strings.HasPrefix(g, "<") {
		t.Errorf("failed read: %q", g)
	}
	<-h.done
	if h.fc.handshook {
		t.Error("handshake after a failed settings read")
	}

	h, d = setupHarness(t, nil, nil)
	h.start(d)
	if g := h.reply(); g != "220 lmtp.example.com Dovecot ready.\r\n" {
		t.Errorf("greeting %q", g)
	}
	h.fc.mu.Lock()
	if !h.fc.handshook || !h.fc.readFirst {
		t.Errorf("handshake %v, after the read %v", h.fc.handshook, h.fc.readFirst)
	}
	h.fc.mu.Unlock()

	h, d = setupHarness(t, nil, nil)
	h.fc.implicitFail = true
	h.start(d)
	if g := h.reply(); !strings.HasPrefix(g, "<") {
		t.Errorf("failed handshake: %q", g)
	}
}

// smtp_server_connection_sni_callback runs at every TLS handshake, so the settings are
// read again after STARTTLS and after an ssl listener's handshake when the client sends
// no server name, and a read that fails ends the session. A connection without TLS reads
// them once.
func TestTLSReadWithoutServerName(t *testing.T) {
	for _, c := range []struct {
		name               string
		implicit, starttls bool
		fail               bool
		reads              []string
	}{
		{name: "plain", reads: []string{""}},
		{name: "STARTTLS", starttls: true, reads: []string{"", "tls:"}},
		{name: "STARTTLS with a read that fails", starttls: true, fail: true, reads: []string{"", "tls:"}},
		{name: "ssl listener", implicit: true, reads: []string{"", "tls:"}},
	} {
		h, d := setupHarness(t, nil, nil)
		h.fc.tlsOn = c.implicit
		h.fc.starttls = c.starttls
		h.fc.onStartTLS = func() { h.fc.tlsOn = true }
		if c.fail {
			h.fc.settingsErr = map[string]error{"tls:": errors.New("lmtp settings: x")}
		}
		h.start(d)
		h.reply()
		if c.starttls {
			h.expect("STARTTLS", "220 2.0.0 Begin TLS negotiation now.\r\n")
		}
		g := h.cmd("NOOP")
		ok := strings.HasSuffix(g, "250 2.0.0 OK\r\n")
		if c.fail {
			// The NOOP can reach the server before it closes, and a close with the
			// NOOP unread resets the connection.
			ok = strings.HasSuffix(g, "<EOF>") || strings.HasSuffix(g, ": connection reset by peer>")
		}
		if !ok {
			t.Errorf("%s: NOOP %q", c.name, g)
		}
		h.fc.mu.Lock()
		if !slices.Equal(h.fc.reads, c.reads) {
			t.Errorf("%s: settings reads %q, want %q", c.name, h.fc.reads, c.reads)
		}
		h.fc.mu.Unlock()
	}
}
