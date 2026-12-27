package cluster

import (
	"context"
	"errors"
	"fmt"
	"time"

	"dovproxy/internal/route"
)

// movingWait is how long a login for a user being moved waits for the move before it
// gets a temp failure.
const movingWait = 5 * time.Second

var (
	errMaintenance = errors.New("the backend is in maintenance")
	errDown        = errors.New("the backend is down")
	errStorage     = errors.New("the backend's storage check fails")
)

var _ route.WantRouter = (*Node)(nil)

// RouteWant routes a login or delivery as Route does, honoring the user's database
// fields.
func (n *Node) RouteWant(ctx context.Context, user string, w route.Want) (route.Backend, uint64, error) {
	return n.route(ctx, user, &w)
}

// pinUsable reports whether a backend may take a user pinned to it: known, up, not in
// maintenance or removed, and with passing storage.
func pinUsable(r BackendRow) bool {
	return r.Health == HealthUp && r.Admin != AdminMaintenance && r.Admin != AdminRemoved && r.Storage != StorageFailing
}

func (n *Node) route(ctx context.Context, user string, w *route.Want) (route.Backend, uint64, error) {
	if ok, why := n.LeaseValid(); !ok {
		return route.Backend{}, 0, fmt.Errorf("%w: %s", ErrNoLease, why)
	}
	key := route.NormalizeUser(user)
	want := route.Want{}
	if w != nil {
		want = *w
		defer func() {
			if _, ok := n.fsm.Get(key); ok {
				n.noteWant(key, want)
			}
		}()
		if want.Backend != "" {
			r, ok := n.fsm.Backend(want.Backend)
			if a, _ := n.fsm.Get(key); !ok || !pinUsable(r) || !r.Present && a.Backend != want.Backend {
				return route.Backend{}, 0, fmt.Errorf("%w: %q", route.ErrPinUnavailable, want.Backend)
			}
		}
	}
	end := time.Now().Add(movingWait)
	for {
		idx := n.fsm.Applied()
		a, ok := n.fsm.Get(key)
		if !ok {
			var err error
			if a, err = n.firstContact(ctx, key, want); err != nil {
				return route.Backend{}, 0, err
			}
		}
		if m, moving := n.fsm.Move(key); a.State == StateActive && (!moving || m.Step != StepActivate) {
			if w != nil {
				if to, move := n.wantMove(key, a, want); move {
					if to == "" {
						return route.Backend{}, 0, fmt.Errorf("%w in group %q", errNoBackend, want.Group)
					}
					if r, _ := n.fsm.Backend(to); want.Backend != "" && r.Pool == "" {
						return route.Backend{}, 0, fmt.Errorf("%w: %q", route.ErrPinUnavailable, want.Backend)
					}
					if n.copiesFromDead(a.Backend, to, ReasonWant) || n.copyListener(a.Backend, to, ReasonWant) != nil {
						return n.resolve(a)
					}
					n.requestMove(ctx, key, to)
					return route.Backend{}, 0, route.ErrMoving
				}
			}
			return n.resolve(a)
		}
		left := time.Until(end)
		if left <= 0 {
			return route.Backend{}, 0, route.ErrMoving
		}
		n.fsm.waitAfter(ctx, idx, left)
		if ctx.Err() != nil {
			return route.Backend{}, 0, route.ErrMoving
		}
	}
}

// wantMove reports whether a's backend breaks want, and where the user goes: the
// pinned backend, or rendezvous over the want's group. The target is "" when the
// group has no backend to take the user.
func (n *Node) wantMove(user string, a Assignment, want route.Want) (string, bool) {
	if want.Backend != "" {
		return want.Backend, a.Backend != want.Backend
	}
	cur, ok := n.fsm.Backend(a.Backend)
	if ok && cur.Group == want.Group {
		return "", false
	}
	to, _ := Pick(user, candidates(n.fsm.BackendRows(), want.Group, ""))
	return to, true
}

// requestMove asks the leader to queue the user's move; a failed request leaves it to
// the next login.
func (n *Node) requestMove(ctx context.Context, user, to string) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	req := MoveRequest{User: user, To: to, Reason: ReasonWant}
	var resp moveResp
	err := n.onLeader(ctx, "/v1/move", req, &resp, false, 0, func() error {
		var err error
		resp, err = n.leaderMove(ctx, req)
		return err
	})
	if err != nil {
		n.log.Warn("could not request the move the user's database fields ask for", "user", user, "to", to, "err", err)
	}
}

// resolve gives the address of a's backend, or the temp failure its state calls for.
func (n *Node) resolve(a Assignment) (route.Backend, uint64, error) {
	r, ok := n.fsm.Backend(a.Backend)
	switch {
	case !ok || r.Admin == AdminRemoved:
		return route.Backend{}, 0, fmt.Errorf("%w %q", route.ErrUnknownBackend, a.Backend)
	case r.Admin == AdminMaintenance:
		return route.Backend{}, 0, fmt.Errorf("%s: %w", r.ID, errMaintenance)
	case r.Health != HealthUp:
		return route.Backend{}, 0, fmt.Errorf("%s: %w", r.ID, errDown)
	case r.Storage == StorageFailing:
		return route.Backend{}, 0, fmt.Errorf("%s: %w", r.ID, errStorage)
	}
	return backendOf(r), a.Epoch, nil
}
