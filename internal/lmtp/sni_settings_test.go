package lmtp

import (
	"slices"
	"testing"

	"dovproxy/internal/doveconf"
)

// namedSettings differ from lmtpSettings in every setting the session reads, and trust
// no one.
func namedSettings() *doveconf.Settings {
	return &doveconf.Settings{
		LoginGreeting: "Named greeting",
		LMTP: &doveconf.LMTPSettings{Hostname: "named.example.com", RecipientDelimiter: "_",
			Workarounds: []string{"whitespace-before-path"}, MailPlugins: []string{"quota"}, QuotaMailSize: 1000, MailUTF8: true},
	}
}

// client_connection_tls_sni_callback reads the settings again with the TLS server name.
// The greeting, recipient_delimiter and the trust check follow the new settings. The
// host name the backends get, the workarounds, SMTPUTF8, SIZE and XRCPTFORWARD stay as
// client_create set them.
func TestSettingsAfterTLSServerName(t *testing.T) {
	for _, implicit := range []bool{true, false} {
		a := newFakeBackend(t, "dovecot-0")
		h, d := setupHarness(t, threeRoutes, threeUsers, a)
		h.fc.named = map[string]*doveconf.Settings{"mx.example.com": namedSettings()}
		greeting := "220 lmtp.example.com Dovecot ready.\r\n"
		if implicit {
			h.fc.tlsOn, h.fc.sniName = true, "mx.example.com"
			greeting = "220 mx.example.com Named greeting\r\n"
		} else {
			h.fc.starttls = true
			h.fc.onStartTLS = func() { h.fc.tlsOn, h.fc.sniName = true, "mx.example.com" }
		}
		h.start(d)
		if g := h.reply(); g != greeting {
			t.Errorf("implicit %v: greeting %q", implicit, g)
		}
		if !implicit {
			h.expect("STARTTLS", "220 2.0.0 Begin TLS negotiation now.\r\n")
		}
		h.expect("LHLO postfix.example", "250-mx.example.com\r\n250-8BITMIME\r\n250-CHUNKING\r\n250-ENHANCEDSTATUSCODES\r\n250-PIPELINING\r\n250-SIZE\r\n250 XRCPTFORWARD\r\n")
		h.expect("XCLIENT ADDR=192.0.2.1", "550 5.7.14 You are not from trusted IP\r\n")
		h.expect("MAIL FROM:<x@y> SMTPUTF8", "555 5.5.4 Message requires SMTPUTF8, but next-hop server does not support that\r\n")
		h.expect("MAIL FROM:<>", "250 2.1.0 OK\r\n")
		h.expect("RCPT TO: <alice@example.com>", "501 5.5.4 Invalid TO: Unexpected whitespace before path\r\n")
		h.expect("RCPT TO:<alice_x@example.com>", "250 2.1.5 OK\r\n")
		h.ud.mu.Lock()
		user := h.ud.reqs[len(h.ud.reqs)-1].User
		h.ud.mu.Unlock()
		if user != "alice@example.com" {
			t.Errorf("implicit %v: lookup of %q, want the named recipient_delimiter's", implicit, user)
		}
		if !slices.Contains(a.got(), "LHLO lmtp.example.com") {
			t.Errorf("implicit %v: backend got %q, want the first settings' host name", implicit, a.got())
		}
		h.expect("QUIT", "221 2.0.0 Bye\r\n")
	}
}
