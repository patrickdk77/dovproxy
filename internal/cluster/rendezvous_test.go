package cluster

import (
	"fmt"
	"hash/fnv"
	"math"
	"slices"
	"testing"
)

func TestScoreIsWeightedRendezvous(t *testing.T) {
	h := fnv.New64a()
	_, _ = h.Write([]byte("b1\x00alice@example.com"))
	u := (float64(h.Sum64()>>11) + 0.5) / (1 << 53)
	if u <= 0 || u >= 1 {
		t.Fatalf("h = %v is outside (0,1)", u)
	}
	if got, want := score("alice@example.com", "b1", 2.5), -2.5/math.Log(u); got != want {
		t.Fatalf("score %v, want %v", got, want)
	}
}

func TestPickIgnoresCandidateOrder(t *testing.T) {
	a := []Candidate{{"b1", 1}, {"b2", 1}, {"b3", 2}}
	b := slices.Clone(a)
	slices.Reverse(b)
	for i := range 200 {
		u := fmt.Sprintf("user%d@example.com", i)
		x, _ := Pick(u, a)
		y, _ := Pick(u, b)
		if x != y {
			t.Fatalf("%s: %s and %s", u, x, y)
		}
	}
	if _, ok := Pick("alice@example.com", nil); ok {
		t.Fatal("a pick with no candidates")
	}
}

func TestPickFollowsWeights(t *testing.T) {
	cands := []Candidate{{"b1", 1}, {"b2", 3}}
	n := map[string]int{}
	const users = 20000
	for i := range users {
		id, _ := Pick(fmt.Sprintf("user%d@example.com", i), cands)
		n[id]++
	}
	if share := float64(n["b2"]) / users; math.Abs(share-0.75) > 0.02 {
		t.Fatalf("b2 got %.3f of the users with weight 3 against 1, want 0.75", share)
	}
}

// Removing a backend moves only that backend's users.
func TestPickMovesOnlyTheRemovedBackendsUsers(t *testing.T) {
	all := []Candidate{{"b1", 1}, {"b2", 1}, {"b3", 1}}
	for i := range 2000 {
		u := fmt.Sprintf("user%d@example.com", i)
		before, _ := Pick(u, all)
		after, _ := Pick(u, all[:2])
		if before != "b3" && before != after {
			t.Fatalf("%s moved from %s to %s when b3 left", u, before, after)
		}
	}
}
