package cluster

import (
	"slices"
	"testing"
	"time"

	"dovproxy/internal/config"
)

func TestWatchCarriesTheDoveadmGrants(t *testing.T) {
	_, n, _ := manualLeader(t, func(o *Options) {
		o.Admin = &fakeAdmin{}
		o.Backends = []config.StaticBackend{{ID: "b1", Address: "192.0.2.11"}, {ID: "b2", Address: "192.0.2.12"},
			{ID: "m1", Address: "192.0.2.21"}, {ID: "m2", Address: "192.0.2.22"}, {ID: "q1", Address: "192.0.2.31"}}
	})
	layout(t, n, []string{"b1", "b2"}, []string{"m1"}, []string{"m2"}, []string{"q1"})
	commitClaim(t, n, "sb", "sm", "m2")
	commitClaim(t, n, "sm", "sb", "m1")
	listeners(t, n, []string{"b1", "b2"})
	ctx := t.Context()
	for u, b := range map[string]string{"carol@example.net": "b2", "mia@example.com": "m1", "max@example.com": "m2", "quinn@example.com": "q1", "dave@example.com": "q1"} {
		if _, err := n.Assign(ctx, u, b); err != nil {
			t.Fatal(err)
		}
	}
	users := func(r WatchResponse) []string {
		out := make([]string, 0, len(r.Users))
		for _, u := range r.Users {
			out = append(out, u.User+" "+u.Backend)
		}
		slices.Sort(out)
		return out
	}
	for id, want := range map[string][]string{
		"b1": nil,
		"m1": {"max@example.com m2", "mia@example.com m1"},
		"m2": {"max@example.com m2", "mia@example.com m1"},
		"q1": {"dave@example.com q1", "quinn@example.com q1"},
	} {
		r := n.fsm.agentView(id, 0)
		mirror := map[string][]string{"m1": {"m2"}, "m2": {"m1"}}[id]
		if !r.Reset || !slices.Equal(users(r), want) || !slices.Equal(r.Mirror, mirror) || len(r.Copies) != 0 {
			t.Errorf("%s's full list: users %v mirror %v copies %v, want users %v mirror %v", id, users(r), r.Mirror, r.Copies, want, mirror)
		}
	}
	const dave = "dave@example.com"
	if _, err := n.leaderMove(ctx, MoveRequest{User: dave, To: "b1"}); err != nil {
		t.Fatal(err)
	}
	idx := n.fsm.Applied()
	copies := func(step string) {
		t.Helper()
		a, _ := n.fsm.Get(dave)
		for _, id := range []string{"b1", "b2", "q1", "m1"} {
			r := n.fsm.agentView(id, idx)
			var want []AgentCopy
			if step != "" && (id == "b1" || id == "b2" || id == "q1" && step == StepSync) {
				want = []AgentCopy{{User: dave, To: "b1", Epoch: a.Epoch, Step: step}}
			}
			if r.Reset || !slices.Equal(r.Copies, want) {
				t.Errorf("%s at step %q: copies %+v, want %+v", id, step, r.Copies, want)
			}
		}
	}
	copies("")
	now := time.Now()
	step := func(op string) {
		t.Helper()
		if _, err := n.commitM(ctx, op, dave, moveCmd{At: now, Deadline: now.Add(time.Minute)}); err != nil {
			t.Fatalf("%s: %v", op, err)
		}
	}
	step(opMoveCopy)
	copies(StepCopy)
	step(opMoveStart)
	copies("")
	step(opMoveKick)
	copies("")
	step(opMoveSync)
	copies(StepSync)
	step(opMoveActivate)
	copies("")
}
