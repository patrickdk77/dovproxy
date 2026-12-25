package frontend

import (
	"slices"
	"strings"
	"testing"

	"dovproxy/internal/doveconf"
)

// In backend mode submission-login's EHLO before login lists SMTPUTF8 after AUTH when
// mail_utf8_extensions is on and the backend capabilities have it, which they do by
// default with the setting on (client_parse_backend_capabilities, cmd_helo_reply).
func TestSubmissionEHLOListsSMTPUTF8(t *testing.T) {
	head := []string{"250-proxy.example", "250-8BITMIME", "250-AUTH PLAIN LOGIN SCRAM-SHA-256"}
	tail := []string{"250-BURL imap", "250-CHUNKING", "250-ENHANCEDSTATUSCODES", "250-SIZE", "250 PIPELINING"}
	with := slices.Concat(head, []string{"250-SMTPUTF8"}, tail)
	without := slices.Concat(head, tail)
	for _, c := range []struct {
		name string
		utf8 bool
		caps []string
		want []string
	}{
		{"on with the default capabilities", true, nil, with},
		{"off with the default capabilities", false, nil, without},
		{"on with capabilities that leave it out", true, []string{"8BITMIME"}, without},
		{"on with capabilities that name it", true, []string{"8BITMIME", "SMTPUTF8"}, with},
		{"off with capabilities that name it", false, []string{"8BITMIME", "smtputf8"}, without},
	} {
		h := newSubmHarness(t, "backend", submLn, relayEHLO, untrusted, func(_ *Deps, cfg *Config) {
			sub := *cfg.Snap.Submission
			sub.LoginMailUTF8, sub.LoginBackendCaps = c.utf8, c.caps
			sc := NewSubmissionConfig(&doveconf.Snapshot{SubmissionMode: "backend", Submission: &sub}, nil)
			sc.Hostname = cfg.Submission.Hostname
			cfg.Submission = sc
		})
		cl := h.dial()
		cl.line()
		cl.send("EHLO client.example\r\n")
		if got := cl.reply(); strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s: EHLO %q, want %q", c.name, got, c.want)
		}
	}
}
