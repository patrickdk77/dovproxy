package cluster

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/route"
)

// RouteWant records the fields a login carried, and rebalance and drain -flush leave a
// user whose pin or group rules out the target where it is, listing it with the reason.
func TestBulkMovesKeepPinnedAndGroupedUsers(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	cands := candidates(n.fsm.BackendRows(), "", "")
	var names []string
	for i := 0; len(names) < 3; i++ {
		u := fmt.Sprintf("w%d@example.com", i)
		if to, _ := Pick(u, cands); to == "b2" {
			names = append(names, u)
		}
	}
	pinned, grouped, free := names[0], names[1], names[2]
	for _, u := range names {
		if _, err := n.Assign(ctx, u, "b1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := n.RouteWant(ctx, pinned, route.Want{Backend: "b1"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := n.RouteWant(ctx, free, route.Want{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "the fields RouteWant saw in the table", func() bool {
		w, ok := n.fsm.wantOf(pinned)
		_, freeOK := n.fsm.wantOf(free)
		return ok && w.Backend == "b1" && freeOK
	})
	if _, err := n.leaderWant(ctx, wantReq{User: grouped, Group: "archive"}); err != nil {
		t.Fatal(err)
	}
	idx := n.fsm.Applied()
	if _, _, err := n.RouteWant(ctx, pinned, route.Want{Backend: "b1"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if n.fsm.Applied() != idx {
		t.Fatal("a login with unchanged fields wrote them again")
	}
	dry, err := n.Rebalance(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	check := func(what string, res admin.MovesResult) {
		t.Helper()
		if len(res.Moves) != 1 || res.Moves[0].User != free {
			t.Fatalf("%s planned %+v, want %s only", what, res.Moves, free)
		}
		why := map[string]string{}
		for _, s := range res.Skipped {
			why[s.User] = s.Reason
		}
		if !strings.Contains(why[pinned], "pin it to b1") || !strings.Contains(why[grouped], `group "archive"`) || len(why) != 2 {
			t.Fatalf("%s skipped %+v", what, res.Skipped)
		}
	}
	check("rebalance --dry-run", dry)
	res, err := n.BackendOp(ctx, "drain", "b1", admin.BackendRequest{Flush: true})
	if err != nil {
		t.Fatal(err)
	}
	check("drain -flush", res)
	for _, u := range []string{pinned, grouped} {
		if _, ok := n.fsm.Move(u); ok {
			t.Fatalf("%s got a move", u)
		}
	}
}
