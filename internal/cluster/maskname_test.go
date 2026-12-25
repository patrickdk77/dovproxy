package cluster

import (
	"strings"
	"testing"
	"time"

	"dovproxy/internal/doveadm"
)

// With the doveadm client as the backends' admin, a move that kicks a user whose name
// doveadm kick and who refuse is refused when asked for and canceled when queued, with
// the client's reason. A failover off a dead backend kicks no one, so it runs.
func TestMovesOfAUserDoveadmCannotName(t *testing.T) {
	_, n, ls := manualLeader(t, func(o *Options) { o.Admin = doveadm.NewClient(nil) })
	ctx := t.Context()
	const mask, other = "a*b@example.com", "c?d@example.com"
	for _, u := range []string{mask, other} {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	want := "user " + mask + ": " + doveadm.ErrMaskName.Error()
	if _, err := n.leaderMove(ctx, MoveRequest{User: mask, To: "b2"}); err == nil || err.Error() != want {
		t.Fatalf("user move: %v, want %q", err, want)
	}
	if _, err := n.queueMoves(ctx, []MoveRequest{{User: mask, To: "b2", Reason: ReasonDrain}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	n.runMoves(ctx, ls, time.Now())
	if m, busy := n.fsm.Move(mask); busy {
		t.Fatalf("the drain's move stayed: %+v", m)
	}
	if a, _ := n.fsm.Get(mask); a.Backend != "b1" || a.State != StateActive {
		t.Fatalf("assignment after the cancel: %+v", a)
	}
	longDead(t, n, "b1")
	n.evalFailover(ctx, ls, time.Now())
	n.runMoves(ctx, ls, time.Now())
	for _, u := range []string{mask, other} {
		if m, busy := n.fsm.Move(u); !busy || m.Reason != ReasonFailover || !m.Running() {
			t.Errorf("%s: failover %+v, want it running", u, m)
		} else if !strings.HasPrefix(m.To, "b") {
			t.Errorf("%s: failover to %s", u, m.To)
		}
	}
}
