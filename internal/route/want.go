package route

import (
	"context"
	"errors"
)

// Want is what a user's database fields ask of routing.
type Want struct {
	// Backend pins the user to this backend ID. "" means no pin.
	Backend string
	// Group limits the user to backends in this group. "" means backends without a group.
	Group string
}

// ErrMoving means the user is being moved. Callers give the protocol's temp failure.
var ErrMoving = errors.New("route: user is being moved")

// ErrPinUnavailable means the pinned backend is unknown, down or in maintenance.
// Callers give the protocol's temp failure and never pick another backend.
var ErrPinUnavailable = errors.New("route: pinned backend unavailable")

// WantRouter routes a user while honoring Want.
//   - An unassigned user is assigned to Want.Backend, or by rendezvous over the up and
//     active backends in Want.Group.
//   - An assigned user whose backend differs from Want.Backend, or sits outside
//     Want.Group, gets a move to the right place requested and ErrMoving returned.
//   - Otherwise the user's assignment is returned with its epoch.
type WantRouter interface {
	RouteWant(ctx context.Context, user string, w Want) (Backend, uint64, error)
}
