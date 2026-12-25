package doveconf

import (
	"strings"
	"testing"
)

// mail_utf8_extensions = yes loads in backend mode, where submission-login honors it,
// and dovecot mode still refuses it.
func TestSubmissionMailUTF8InBackendMode(t *testing.T) {
	utf8 := func(v string) func(*FixtureRunner) {
		return func(fx *FixtureRunner) {
			fx.Out[submissionQuery] = []byte(strings.Replace(string(fx.Out[submissionQuery]), "mail_utf8_extensions = no", "mail_utf8_extensions = "+v, 1))
		}
	}
	for v, want := range map[string]bool{"yes": true, "no": false} {
		snap, _, err := loadSubmission(t, "sub-backend.txt", "", utf8(v))
		if err != nil || snap.Submission.LoginMailUTF8 != want {
			t.Errorf("backend mode with mail_utf8_extensions = %s: %v", v, err)
		}
	}
	if _, _, err := loadSubmission(t, "sub-dovecot.txt", "dovecot", utf8("yes")); err == nil ||
		err.Error() != "submission: mail_utf8_extensions = yes, which dovproxy does not honor" {
		t.Errorf("dovecot mode with mail_utf8_extensions = yes: %v", err)
	}
	if _, _, err := loadSubmission(t, "sub-backend.txt", "", utf8("maybe")); err == nil ||
		err.Error() != "submission: mail_utf8_extensions = maybe, which dovproxy does not honor" {
		t.Errorf("backend mode with mail_utf8_extensions = maybe: %v", err)
	}
}
