package admin

import "time"

// StoragePools is the storage layout the cluster's table shows: the pools the fence
// agents' reports form, the mirrors the replicators' claims make, and every claim.
type StoragePools struct {
	Pools []PoolInfo `json:"pools,omitempty"`
	// Unpooled lists the backends whose fence agent has not reported; they get no new
	// users and no move targets them.
	Unpooled []string `json:"unpooled,omitempty"`
	// Waiting counts, for each backend in Unpooled, the queued moves from or to it,
	// which wait until its fence agent reports.
	Waiting     []AgentWait       `json:"waiting,omitempty"`
	Mirrors     []MirrorInfo      `json:"mirrors,omitempty"`
	Replicators []ReplicatorClaim `json:"replicators,omitempty"`
}

// AgentWait is a backend whose fence agent has not reported and the number of queued
// moves that wait for its report.
type AgentWait struct {
	Backend string `json:"backend"`
	Moves   int    `json:"moves"`
}

// PoolInfo is one storage pool, named for its lowest backend ID.
type PoolInfo struct {
	Name     string   `json:"name"`
	Backends []string `json:"backends"`
	Mirror   string   `json:"mirror,omitempty"`
}

// MirrorInfo is a pair of mirror pools and the two replicators that name each other,
// in the same order.
type MirrorInfo struct {
	Pools       [2]string `json:"pools"`
	Replicators [2]string `json:"replicators"`
}

// ReplicatorClaim is a replicator's last report and what it makes: mirror, one_sided,
// conflicting, or stale when the replicator stopped reporting, with the reason for
// the last three.
type ReplicatorClaim struct {
	Side     string    `json:"side"`
	Backends []string  `json:"backends"`
	Peer     string    `json:"peer"`
	Since    time.Time `json:"since,omitzero"`
	State    string    `json:"state"`
	Problem  string    `json:"problem,omitempty"`
}
