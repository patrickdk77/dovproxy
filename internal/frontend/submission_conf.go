package frontend

import (
	"strings"

	"dovproxy/internal/config"
	"dovproxy/internal/doveconf"
)

// NewSubmissionConfig builds what submission sessions use: from Dovecot's submission
// settings in backend and dovecot mode, and from dovproxy.yaml in own mode.
func NewSubmissionConfig(snap *doveconf.Snapshot, own *config.Submission) *SubmissionConfig {
	sc := &SubmissionConfig{Mode: snap.SubmissionMode}
	switch sc.Mode {
	case "":
		return nil
	case "own":
		sc.LoginMaxMailSize, sc.LoginCaps = own.MailSize, cap8BitMIME
		sc.MaxMailSize, sc.MaxRecipients = own.MailSize, own.Recipients
		r := own.Relay
		sc.Relay = RelayConfig{Host: r.Host, Port: r.Port, TLS: r.TLS, Verify: true, Trusted: r.Trusted,
			User: r.User, MasterUser: r.MasterUser, PasswordFile: r.PasswordFile}
		return sc
	}
	sub := snap.Submission
	sc.Hostname, sc.LoginHostname = sub.Hostname, sub.LoginHostname
	sc.LoginMaxMailSize = sub.LoginMaxMailSize
	// client_parse_backend_capabilities in submission-login: none set is 8BITMIME, and
	// SMTPUTF8 with mail_utf8_extensions.
	sc.LoginCaps, sc.LoginUTF8 = cap8BitMIME, sub.LoginMailUTF8
	if sc.LoginUTF8 {
		sc.LoginCaps |= capSMTPUTF8
	}
	if len(sub.LoginBackendCaps) > 0 {
		sc.LoginCaps, _ = ParseBackendCaps(sub.LoginBackendCaps)
	}
	for _, w := range sub.LoginWorkarounds {
		if strings.EqualFold(w, "exotic-backend") {
			sc.Exotic = true
		}
	}
	if sc.Mode != "dovecot" {
		return sc
	}
	sc.Dovecot, sc.AddReceived = true, sub.AddReceivedHeader
	sc.MaxMailSize, sc.MaxRecipients = sub.MaxMailSize, sub.MaxRecipients
	if len(sub.BackendCaps) > 0 {
		sc.BackendCaps, _ = ParseBackendCaps(sub.BackendCaps)
		sc.BackendCapsSet = true
	}
	tls := relayNone
	switch sub.RelaySSL {
	case "smtps":
		tls = relayImplicit
	case relayStartTLS:
		tls = relayStartTLS
	}
	sc.Relay = RelayConfig{Host: sub.RelayHost, Port: sub.RelayPort, TLS: tls, Verify: sub.RelaySSLVerify, Trusted: sub.RelayTrusted,
		User: sub.RelayUser, MasterUser: sub.RelayMasterUser, Password: sub.RelayPassword,
		ConnectTimeout: sub.RelayConnectTimeout, CommandTimeout: sub.RelayCommandTimeout}
	return sc
}
