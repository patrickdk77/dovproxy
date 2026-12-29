package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
)

// A bans block turns bans on for the logins, the admin API and the metrics, and the
// load reads auth_failure_delay for each protocol; a reload without it turns them off,
// and one with it on again.
func TestBansFollowTheConfig(t *testing.T) {
	tok := filepath.Join(t.TempDir(), "token")
	mustWriteFile(t, tok, []byte("admin-token\n"), 0o600)
	s, _ := meteredServer(t, "  token_file: "+tok+"\n", "bans:\n  reply: ban\n")
	t.Cleanup(s.stopBans)
	if d := s.deps.Load(); d.Bans != s.bans || !s.bans.On() || s.bans.Reply() != "ban" {
		t.Fatalf("bans after the first load: on %v reply %q", s.bans.On(), s.bans.Reply())
	}
	if d := s.fcfg.Load().AuthFailureDelay; len(d) != 1 || d["imap"] != 2*time.Second {
		t.Errorf("auth_failure_delay with bans on: %v", d)
	}
	h := s.adminAPI()
	get := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/bans", nil)
		req.Header.Set("Authorization", "Bearer admin-token")
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := get(); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("ban list: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := gathered(t, s.metrics.Reg, "dovproxy_bans_active", map[string]string{"kind": "user"}); !ok {
		t.Error("no dovproxy_bans_active series")
	}
	data, err := os.ReadFile(s.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	off := strings.Replace(string(data), "bans:\n  reply: ban\n", "", 1)
	mustWriteFile(t, s.ConfigPath, []byte(off), 0o600)
	if err := s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if s.bans.On() {
		t.Fatal("bans on after a reload without the block")
	}
	if d := s.fcfg.Load().AuthFailureDelay; d != nil {
		t.Errorf("auth_failure_delay read with bans off: %v", d)
	}
	if rec := get(); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "bans are off") {
		t.Errorf("ban list with bans off: %d %s", rec.Code, rec.Body.String())
	}
	mustWriteFile(t, s.ConfigPath, append([]byte(off), "bans:\n  reply: close\n"...), 0o600)
	if err := s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if !s.bans.On() || s.bans.Reply() != "close" || s.deps.Load().Bans != s.bans {
		t.Errorf("bans after a reload that adds the block: on %v reply %q", s.bans.On(), s.bans.Reply())
	}
}

type delayRunner map[string]string

func (r delayRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	out, ok := r[strings.Join(args, " ")]
	if !ok {
		return nil, errors.New("doveconf: Fatal: lab failure")
	}
	return []byte(out), nil
}

// auth_failure_delay is read for each protocol as doveconf prints it; a missing or
// broken value fails the load.
func TestAuthFailureDelay(t *testing.T) {
	snap := &doveconf.Snapshot{Protocols: []string{"imap", "pop3"}}
	r := delayRunner{"-P -f protocol=imap auth_failure_delay": "auth_failure_delay = 2 secs\n",
		"-P -f protocol=pop3 auth_failure_delay": "auth_failure_delay = 1 min\n"}
	d, runs, err := authFailureDelay(t.Context(), r, snap)
	if err != nil || runs != 2 || d["imap"] != 2*time.Second || d["pop3"] != time.Minute {
		t.Fatalf("delays %v runs %d: %v", d, runs, err)
	}
	for name, out := range map[string]string{"missing": "auth_failure_delay_x = 1 secs\n", "broken": "auth_failure_delay = soon\n"} {
		r["-P -f protocol=pop3 auth_failure_delay"] = out
		if _, _, err := authFailureDelay(t.Context(), r, snap); err == nil {
			t.Errorf("%s value: no error", name)
		}
	}
	delete(r, "-P -f protocol=pop3 auth_failure_delay")
	if _, _, err := authFailureDelay(t.Context(), r, snap); err == nil {
		t.Error("a failed run: no error")
	}
}
