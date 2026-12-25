package cluster

import (
	"context"
	"errors"

	"dovproxy/internal/route"
)

// BackendAdmin runs doveadm kick and who on a backend.
type BackendAdmin interface {
	// Kick disconnects every session of user on backend and returns how many it
	// kicked.
	Kick(ctx context.Context, backend route.Backend, user string) (int, error)
	// Who counts the user's processes on backend.
	Who(ctx context.Context, backend route.Backend, user string) (int, error)
}

var errNoAdmin = errors.New("no doveadm client to the backends")

type noAdmin struct{}

func (noAdmin) Kick(context.Context, route.Backend, string) (int, error) { return 0, errNoAdmin }
func (noAdmin) Who(context.Context, route.Backend, string) (int, error)  { return 0, errNoAdmin }

func (n *Node) admin() BackendAdmin {
	if n.o.Admin == nil {
		return noAdmin{}
	}
	return n.o.Admin
}

// nameRefuser is a BackendAdmin that refuses some user names before it connects, as the
// doveadm client refuses one that doveadm kick and who would read as a mask.
type nameRefuser interface {
	RefusedName(user string) error
}

// refusedName is the error the BackendAdmin's kick and who give user, or nil.
func (n *Node) refusedName(user string) error {
	if r, ok := n.admin().(nameRefuser); ok {
		return r.RefusedName(user)
	}
	return nil
}
