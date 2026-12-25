package cluster

import (
	"context"
	"time"

	"dovproxy/internal/route"
)

const opWant = "want"

// wantRec is a user's database fields as RouteWant last saw them: the backend they pin
// the user to and the group they put the user in. Bulk moves leave a user where these
// rule out the target.
type wantRec struct {
	Backend string `json:"backend,omitempty"`
	Group   string `json:"group,omitempty"`
}

func recOf(w route.Want) wantRec { return wantRec{Backend: w.Backend, Group: w.Group} }

func (f *FSM) setWant(user string, w *wantRec) {
	if w != nil {
		f.wants[user] = *w
	}
}

// wantOf is the user's fields as RouteWant last recorded them, and whether it has.
func (f *FSM) wantOf(user string) (wantRec, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	w, ok := f.wants[route.NormalizeUser(user)]
	return w, ok
}

type wantReq struct {
	User    string `json:"user"`
	Backend string `json:"backend,omitempty"`
	Group   string `json:"group,omitempty"`
}

func (n *Node) leaderWant(ctx context.Context, req wantReq) (indexResp, error) {
	user := route.NormalizeUser(req.User)
	if user == "" {
		return indexResp{}, badRequest("no user")
	}
	rec := wantRec{Backend: req.Backend, Group: req.Group}
	if cur, ok := n.fsm.wantOf(user); ok && cur == rec {
		return indexResp{Index: n.fsm.Applied()}, nil
	}
	_, idx, err := n.apply(ctx, command{Op: opWant, User: user, W: &rec})
	return indexResp{Index: idx}, err
}

// noteWant records the fields a login of user carried when they differ from the
// table's record. It runs in the background, one at a time per user; a failure leaves
// it to the next login.
func (n *Node) noteWant(user string, w route.Want) {
	rec := recOf(w)
	if cur, ok := n.fsm.wantOf(user); ok && cur == rec {
		return
	}
	if _, busy := n.wantBusy.LoadOrStore(user, true); busy {
		return
	}
	go func() {
		defer n.wantBusy.Delete(user)
		ctx, cancel := context.WithTimeout(n.ctx, time.Second)
		defer cancel()
		req := wantReq{User: user, Backend: rec.Backend, Group: rec.Group}
		var resp indexResp
		err := n.onLeader(ctx, "/v1/want", req, &resp, false, 0, func() error {
			var err error
			resp, err = n.leaderWant(ctx, req)
			return err
		})
		if err != nil {
			n.log.Debug("could not record the user's database fields", "user", user, "err", err)
		}
	}()
}
