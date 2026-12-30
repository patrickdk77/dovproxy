package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/bans"
	"dovproxy/internal/cluster"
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

// Without a cluster block, the valkey block puts the bans' table, counts and known-good
// pairs in Valkey, with the host name as the source of the bans it starts; without it
// they stay in memory. A reload that changes the block keeps the running client and
// says the change takes a restart.
func TestBansValkeyWithoutCluster(t *testing.T) {
	s, _ := meteredServer(t, "valkey:\n  addresses: [\"127.0.0.1:1\"]\n", "bans:\n  valkey:\n    prefix: \"mail:bans:\"\n")
	t.Cleanup(func() {
		s.stopBans()
		s.valkey.Close()
	})
	if s.valkey == nil || s.bansValkey == nil {
		t.Fatal("no Valkey with the valkey block")
	}
	if _, ok := s.bans.Table.(*cluster.BansValkeyTable); !ok {
		t.Errorf("table %T", s.bans.Table)
	}
	if s.bans.Counts != s.bansValkey || s.bans.Good != s.bansValkey {
		t.Errorf("counts %T, known good %T", s.bans.Counts, s.bans.Good)
	}
	if host, err := os.Hostname(); err != nil || s.bans.ID != host {
		t.Errorf("the bans' source %q, want the host name %q (%v)", s.bans.ID, host, err)
	}
	logs := &logBuf{}
	s.Log = slog.New(slog.NewTextHandler(logs, nil))
	k := s.valkey
	data, err := os.ReadFile(s.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, s.ConfigPath, []byte(strings.Replace(string(data), "127.0.0.1:1", "127.0.0.1:2", 1)), 0o600)
	if err := s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if s.valkey != k || logs.count("valkey changed; it takes effect on restart") != 1 {
		t.Errorf("a reload that changed the valkey block: same client %v", s.valkey == k)
	}

	m, _ := meteredServer(t, "bans:\n")
	t.Cleanup(m.stopBans)
	if m.valkey != nil || m.bansValkey != nil {
		t.Fatal("a Valkey without the valkey block")
	}
	if _, ok := m.bans.Table.(*bans.Local); !ok {
		t.Errorf("table without Valkey %T", m.bans.Table)
	}
	if _, ok := m.bans.Counts.(*bans.Memory); !ok {
		t.Errorf("counts without Valkey %T", m.bans.Counts)
	}
}

// With a cluster block, the valkey block puts the bans' table, counts and known-good
// pairs in Valkey; without it the bans and the pairs go through Raft and the counts
// stay in memory.
func TestBansValkeyWithCluster(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	s := clusterServer(t, authPath, "/run/dovecot-auth/auth-userdb", "valkey:\n  addresses: [\"127.0.0.1:1\"]\nbans:\n")
	t.Cleanup(func() {
		s.stopBans()
		s.valkey.Close()
	})
	if s.valkey == nil || s.bansValkey == nil {
		t.Fatal("no Valkey with the valkey block")
	}
	if _, ok := s.bans.Table.(*cluster.BansValkeyTable); !ok {
		t.Errorf("table with a cluster and the valkey block %T", s.bans.Table)
	}
	if s.bans.Counts != s.bansValkey || s.bans.Good != s.bansValkey || s.bans.ID != "p1" || s.bans.Leader != nil {
		t.Errorf("counts %T, known good %T, id %q, leader set %v", s.bans.Counts, s.bans.Good, s.bans.ID, s.bans.Leader != nil)
	}

	r := clusterServer(t, authPath, "/run/dovecot-auth/auth-userdb", "bans:\n")
	t.Cleanup(r.stopBans)
	if r.valkey != nil || r.bansValkey != nil {
		t.Fatal("a Valkey without the valkey block")
	}
	if r.bans.Table != r.cluster || r.bans.Good != r.cluster || r.bans.Leader == nil {
		t.Errorf("table %T, known good %T without the valkey block", r.bans.Table, r.bans.Good)
	}
	if _, ok := r.bans.Counts.(*bans.Memory); !ok {
		t.Errorf("counts without Valkey %T", r.bans.Counts)
	}
}
