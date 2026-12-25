package frontend

import "testing"

// A trusted client's x-session-id or x-session-ext-id that holds CR or LF is ignored, as
// one that is too long is, so it never reaches the backend's ID line.
func TestSessionIDWithALineBreakIsIgnored(t *testing.T) {
	for _, key := range []string{idSessionID, idSessionExtID} {
		for _, v := range []string{"x\r\nP9 LOGOUT", "x\nP9 LOGOUT", "x\ry"} {
			f := &forwarded{}
			if f.set(key, v) || f.session != "" {
				t.Errorf("%s %q: taken as %q", key, v, f.session)
			}
		}
		f := &forwarded{}
		if !f.set(key, "sess1") || f.session != "sess1" {
			t.Errorf("%s sess1: taken as %q", key, f.session)
		}
	}
}
