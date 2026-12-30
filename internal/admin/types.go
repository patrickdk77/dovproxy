// Package admin is the admin HTTP API under /api/v1/ on admin.listen, which dovproxyctl
// talks to. Every request needs the bearer token in admin.token_file; without a token
// file the API answers 404.
package admin

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

type Status struct {
	ID            string      `json:"id"`
	State         string      `json:"state"`
	Leader        string      `json:"leader"`
	LeaderAddress string      `json:"leader_address"`
	Term          uint64      `json:"term"`
	CommitIndex   uint64      `json:"commit_index"`
	AppliedIndex  uint64      `json:"applied_index"`
	Lease         Lease       `json:"lease"`
	Users         int         `json:"users"`
	Generation    uint64      `json:"generation"`
	Peers         []Peer      `json:"peers"`
	Leases        []LeaseInfo `json:"leases"`
	LeasesError   string      `json:"leases_error,omitempty"`
	StoragePools
}

// Lease is this proxy's routing lease.
type Lease struct {
	Valid  bool      `json:"valid"`
	Until  time.Time `json:"until,omitzero"`
	Reason string    `json:"reason,omitempty"`
}

// Peer is a Raft member, or a peer the configuration names that is not a member yet.
type Peer struct {
	ID       string `json:"id"`
	Address  string `json:"address"`
	Suffrage string `json:"suffrage,omitempty"`
	Member   bool   `json:"member"`
	Leader   bool   `json:"leader"`
}

// LeaseInfo is one proxy's lease as the leader saw its last renewal.
type LeaseInfo struct {
	ID      string    `json:"id"`
	Renewed time.Time `json:"renewed"`
	Until   time.Time `json:"until"`
	Index   uint64    `json:"index"`
	Valid   bool      `json:"valid"`
}

type User struct {
	User    string `json:"user"`
	Backend string `json:"backend"`
	Epoch   uint64 `json:"epoch"`
	State   string `json:"state"`
}

type AssignRequest struct {
	Backend string `json:"backend"`
}

// ImportRequest assigns Users, or with Userdb every user the auth-userdb iterate lists,
// to Backend. Users that already have an assignment keep it.
type ImportRequest struct {
	Backend string   `json:"backend"`
	Users   []string `json:"users,omitempty"`
	Userdb  bool     `json:"userdb,omitempty"`
}

// ImportBatch is the most users one import command carries.
const ImportBatch = 2000

// ImportResult counts the users an import assigned, the ones that already had an
// assignment, and those of them on another backend.
type ImportResult struct {
	Assigned  int `json:"assigned"`
	Already   int `json:"already"`
	Elsewhere int `json:"elsewhere"`
}

type UserList struct {
	Backend string   `json:"backend"`
	Users   []string `json:"users"`
}

type Error struct {
	Error string `json:"error"`
}

// Cluster is what the cluster commands call.
type Cluster interface {
	Status(ctx context.Context) (Status, error)
	Peers(ctx context.Context) ([]Peer, error)
	RemovePeer(ctx context.Context, id string) error
	User(ctx context.Context, user string) (User, bool, error)
	Assign(ctx context.Context, user, backend string) (User, error)
	// Import assigns users to backend in commands of at most ImportBatch users. With an
	// error, the result counts the commands done before it.
	Import(ctx context.Context, backend string, users []string) (ImportResult, error)
	Users(ctx context.Context, backend string) ([]string, error)
}

// StatusError is an error with the HTTP status the API answers it with.
type StatusError struct {
	Code int
	Msg  string
}

func (e *StatusError) Error() string { return e.Msg }

func BadRequest(f string, a ...any) error {
	return &StatusError{http.StatusBadRequest, fmt.Sprintf(f, a...)}
}

func NotFound(f string, a ...any) error {
	return &StatusError{http.StatusNotFound, fmt.Sprintf(f, a...)}
}

func Conflict(f string, a ...any) error {
	return &StatusError{http.StatusConflict, fmt.Sprintf(f, a...)}
}

func Unavailable(f string, a ...any) error {
	return &StatusError{http.StatusServiceUnavailable, fmt.Sprintf(f, a...)}
}

// BackendInfo is one backend in the cluster's table.
type BackendInfo struct {
	ID           string    `json:"id"`
	Address      string    `json:"address"`
	Group        string    `json:"group,omitempty"`
	Weight       float64   `json:"weight"`
	Source       string    `json:"source"`
	Present      bool      `json:"present"`
	Admin        string    `json:"admin"`
	Health       string    `json:"health"`
	HealthSince  time.Time `json:"health_since,omitzero"`
	Lease        string    `json:"lease"`
	LeaseSince   time.Time `json:"lease_since,omitzero"`
	Storage      string    `json:"storage"`
	StorageSince time.Time `json:"storage_since,omitzero"`
	Dead         bool      `json:"dead,omitempty"`
	DeadBy       string    `json:"dead_by,omitempty"`
	Users        int       `json:"users"`
}

// BackendRequest is the body of backend add, drain and weight.
type BackendRequest struct {
	ID      string  `json:"id,omitempty"`
	Address string  `json:"address,omitempty"`
	Group   string  `json:"group,omitempty"`
	Weight  float64 `json:"weight,omitempty"`
	Flush   bool    `json:"flush,omitempty"`
}

// MoveInfo is one user's move.
type MoveInfo struct {
	User      string    `json:"user"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	Reason    string    `json:"reason"`
	Step      string    `json:"step"`
	Epoch     uint64    `json:"epoch"`
	Created   time.Time `json:"created"`
	Deadline  time.Time `json:"deadline,omitzero"`
	NotBefore time.Time `json:"not_before,omitzero"`
	Tries     int       `json:"tries,omitempty"`
}

type MoveUserRequest struct {
	Backend string `json:"backend"`
}

// PlannedMove is a move rebalance or flush would make.
type PlannedMove struct {
	User string `json:"user"`
	From string `json:"from"`
	To   string `json:"to"`
}

// MovesResult is what a drain with flush, a flush or a rebalance did: the moves it
// planned and how many of them it queued, and the users it left where they are, with
// the reason. A dry run queues none. Note says what a backend command did when it is
// more than done.
type MovesResult struct {
	Moves   []PlannedMove `json:"moves"`
	Skipped []SkippedMove `json:"skipped,omitempty"`
	Queued  int           `json:"queued"`
	DryRun  bool          `json:"dry_run,omitempty"`
	Note    string        `json:"note,omitempty"`
}

// SkippedMove is a user a bulk move leaves on its backend, and why.
type SkippedMove struct {
	User   string `json:"user"`
	From   string `json:"from"`
	Reason string `json:"reason"`
}

type KickResult struct {
	User   string `json:"user"`
	Kicked int    `json:"kicked"`
	Error  string `json:"error,omitempty"`
}

// ClusterOps are the backend, move and kick commands.
type ClusterOps interface {
	Backends(ctx context.Context) ([]BackendInfo, error)
	// BackendOp runs add, remove, drain, maintenance, activate, weight, confirm-dead,
	// flush-cache or flush on a backend.
	BackendOp(ctx context.Context, op, id string, req BackendRequest) (MovesResult, error)
	MoveUser(ctx context.Context, user, backend string) (MoveInfo, error)
	KickUser(ctx context.Context, user string) (KickResult, error)
	Rebalance(ctx context.Context, dryRun bool) (MovesResult, error)
}
