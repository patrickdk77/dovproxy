package cluster

import (
	"hash/fnv"
	"math"
)

// Candidate is a backend that first contact may pick.
type Candidate struct {
	ID     string
	Weight float64
}

// score is weighted rendezvous hashing: -w/ln(h), with h the FNV-1a 64 hash of backend
// ID and user mapped into (0,1). The ID goes first: FNV-1a barely changes its high bits
// for a change in the last byte, so IDs that differ only there would score alike.
func score(user, id string, w float64) float64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(id))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(user))
	u := (float64(h.Sum64()>>11) + 0.5) / (1 << 53)
	return -w / math.Log(u)
}

// Pick returns the candidate with the highest score for user; a tie goes to the lower ID.
func Pick(user string, cands []Candidate) (string, bool) {
	best, bestScore := "", 0.0
	for _, c := range cands {
		s := score(user, c.ID, c.Weight)
		if best == "" || s > bestScore || (s == bestScore && c.ID < best) {
			best, bestScore = c.ID, s
		}
	}
	return best, best != ""
}
