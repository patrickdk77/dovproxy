package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/admin"
)

type opsCluster struct {
	ctlCluster
}

func (c *opsCluster) Backends(context.Context) ([]admin.BackendInfo, error) {
	c.note("backends")
	return []admin.BackendInfo{
		{ID: "dovecot-0", Address: "192.0.2.11", Weight: 1, Source: "config", Present: true, Admin: "active", Health: "up", Lease: "valid", Storage: "ok", Users: 12},
		{ID: "dovecot-1", Address: "192.0.2.12", Group: "archive", Weight: 2, Source: "cli", Present: true, Admin: "draining", Health: "down", Lease: "expired", Storage: "failing", Dead: true, DeadBy: "manual"},
	}, nil
}

func (c *opsCluster) BackendOp(_ context.Context, op, id string, req admin.BackendRequest) (admin.MovesResult, error) {
	c.note(fmt.Sprintf("%s %s %s %s %g %v", op, id, req.Address, req.Group, req.Weight, req.Flush))
	switch {
	case op == "drain" && req.Flush && id == "dovecot-2":
		return admin.MovesResult{Moves: []admin.PlannedMove{}, Skipped: []admin.SkippedMove{
			{User: "carol@example.net", From: id, Reason: "its database fields pin it to dovecot-2"},
			{User: "dave@example.net", From: id, Reason: "the move needs a copy from backend dovecot-2, which is confirmed dead"},
		}}, nil
	case op == "drain" && req.Flush || op == "flush":
		return admin.MovesResult{Moves: []admin.PlannedMove{{User: "alice@example.com", From: id, To: "dovecot-0"}}, Queued: 1}, nil
	case op == "confirm-dead" && id == "dovecot-3":
		return admin.MovesResult{Moves: []admin.PlannedMove{}, Note: "dovecot-3 is confirmed dead; its users move once its fence lease has been expired for two lease TTLs"}, nil
	}
	return admin.MovesResult{Moves: []admin.PlannedMove{}}, nil
}

func (c *opsCluster) MoveUser(_ context.Context, user, backend string) (admin.MoveInfo, error) {
	c.note("move " + user + " " + backend)
	return admin.MoveInfo{User: user, From: "dovecot-0", To: backend, Step: "queued", Created: time.Now()}, nil
}

func (c *opsCluster) KickUser(_ context.Context, user string) (admin.KickResult, error) {
	c.note("kick " + user)
	if user == "down@example.com" {
		return admin.KickResult{User: user, Error: "doveadm unreachable"}, nil
	}
	return admin.KickResult{User: user, Kicked: 2}, nil
}

func (c *opsCluster) Rebalance(_ context.Context, dryRun bool) (admin.MovesResult, error) {
	c.note(fmt.Sprintf("rebalance %v", dryRun))
	r := admin.MovesResult{Moves: []admin.PlannedMove{{User: "bob@example.com", From: "dovecot-0", To: "dovecot-1"}}, DryRun: dryRun}
	if !dryRun {
		r.Queued = 1
	}
	return r, nil
}

func newOpsEnv(t *testing.T) (*ctlEnv, *opsCluster) {
	c := &opsCluster{}
	e := &ctlEnv{}
	e.token = filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(e.token, []byte("ctl-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &admin.Server{TokenFile: func() string { return e.token }, Cluster: c, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	e.url = srv.URL
	return e, c
}

func TestCtlBackendCommands(t *testing.T) {
	e, c := newOpsEnv(t)
	cases := []struct {
		args []string
		call string
		want []string
		code int
	}{
		{[]string{"backend", "list"}, "backends", []string{"ID         ADDRESS     GROUP    WEIGHT  HEALTH", "dovecot-0  192.0.2.11  -        1       up",
			"dovecot-1  192.0.2.12  archive  2       down (dead: manual)  draining  expired  failing  0      cli"}, 0},
		{[]string{"backend", "add", "dovecot-2", "192.0.2.13", "-group", "archive", "-weight", "2"}, "add dovecot-2 192.0.2.13 archive 2 false", []string{"done"}, 0},
		{[]string{"backend", "remove", "dovecot-2"}, "remove dovecot-2   0 false", []string{"removed backend dovecot-2"}, 0},
		{[]string{"backend", "drain", "dovecot-1"}, "drain dovecot-1   0 false", []string{"done"}, 0},
		{[]string{"backend", "drain", "dovecot-1", "-flush"}, "drain dovecot-1   0 true", []string{"1 moves planned, 1 queued", "alice@example.com  dovecot-1  -> dovecot-0"}, 0},
		{[]string{"backend", "maintenance", "dovecot-1"}, "maintenance dovecot-1   0 false", []string{"done"}, 0},
		{[]string{"backend", "activate", "dovecot-1"}, "activate dovecot-1   0 false", []string{"done"}, 0},
		{[]string{"backend", "weight", "dovecot-1", "2.5"}, "weight dovecot-1   2.5 false", []string{"done"}, 0},
		{[]string{"backend", "confirm-dead", "dovecot-1"}, "confirm-dead dovecot-1   0 false", []string{"done"}, 0},
		{[]string{"backend", "flush-cache", "dovecot-1"}, "flush-cache dovecot-1   0 false", []string{"done"}, 0},
		{[]string{"flush", "dovecot-1"}, "flush dovecot-1   0 false", []string{"1 moves planned, 1 queued"}, 0},
		{[]string{"rebalance", "--dry-run"}, "rebalance true", []string{"1 users would move", "bob@example.com  dovecot-0  -> dovecot-1"}, 0},
		{[]string{"rebalance"}, "rebalance false", []string{"1 moves planned, 1 queued"}, 0},
		{[]string{"user", "move", "alice@example.com", "dovecot-1"}, "move alice@example.com dovecot-1", []string{"alice@example.com: move from dovecot-0 to dovecot-1 queued"}, 0},
		{[]string{"user", "kick", "alice@example.com"}, "kick alice@example.com", []string{"alice@example.com: 2 sessions kicked"}, 0},
		{[]string{"user", "kick", "down@example.com"}, "kick down@example.com", []string{"the backend kick failed: doveadm unreachable"}, 1},
		{[]string{"-json", "user", "kick", "down@example.com"}, "kick down@example.com", []string{`"error":"doveadm unreachable"`}, 1},
		{[]string{"backend", "drain", "dovecot-2", "-flush"}, "drain dovecot-2   0 true",
			[]string{"0 moves planned, 0 queued", "2 users stay where they are", "carol@example.net  dovecot-2  its database fields pin it to dovecot-2",
				"dave@example.net   dovecot-2  the move needs a copy from backend dovecot-2, which is confirmed dead"}, 0},
		{[]string{"backend", "confirm-dead", "dovecot-3"}, "confirm-dead dovecot-3   0 false", []string{"its users move once its fence lease has been expired"}, 0},
	}
	for _, tc := range cases {
		c.calls = nil
		code, out, errOut := e.run(t, "", tc.args...)
		if code != tc.code {
			t.Errorf("%v: exit %d, want %d: %s", tc.args, code, tc.code, errOut)
			continue
		}
		if tc.code == 0 && strings.Contains(out, "done") && len(tc.want) > 0 && tc.want[0] != "done" {
			t.Errorf("%v: says done:\n%s", tc.args, out)
		}
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Errorf("%v: output lacks %q:\n%s", tc.args, w, out)
			}
		}
		if !slices.Equal(c.calls, []string{tc.call}) {
			t.Errorf("%v: calls %q, want %q", tc.args, c.calls, tc.call)
		}
	}
}

func TestCtlBackendErrors(t *testing.T) {
	e, c := newOpsEnv(t)
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"backend", "list", "-flush"}, 1, "-flush goes with backend drain only"},
		{[]string{"user", "move", "a@example.com", "b", "--dry-run"}, 1, "-dry-run goes with rebalance only"},
		{[]string{"backend", "drain", "b", "-group", "x"}, 1, "-group and -weight go with backend add only"},
		{[]string{"backend", "weight", "b", "zero"}, 1, `weight "zero" is not a number greater than zero`},
		{[]string{"backend", "weight", "b", "0"}, 1, "not a number greater than zero"},
		{[]string{"backend", "frobnicate", "b"}, 2, "usage: dovproxyctl"},
		{[]string{"backend", "add", "b"}, 2, "usage: dovproxyctl"},
		{[]string{"user", "move", "a@example.com"}, 2, "usage: dovproxyctl"},
	} {
		c.calls = nil
		code, _, errOut := e.run(t, "", tc.args...)
		if code != tc.code || !strings.Contains(errOut, tc.want) {
			t.Errorf("%v: exit %d: %s", tc.args, code, errOut)
		}
		if len(c.calls) != 0 {
			t.Errorf("%v: sent %v", tc.args, c.calls)
		}
	}
}
