package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/route"
)

type leaseReq struct {
	ID string `json:"id"`
}

type leaseResp struct {
	CommitIndex uint64 `json:"commit_index"`
	TTLMillis   int64  `json:"ttl_ms"`
	// Expired is set on an agent's renewal while the table holds its lease as
	// expired and this leader holds no live lease of the agent's.
	Expired bool `json:"lease_expired,omitempty"`
}

type stateResp struct {
	ExistingState bool   `json:"existing_state"`
	LastTerm      uint64 `json:"last_term"`
	LastIndex     uint64 `json:"last_index"`
}

type assignReq struct {
	User    string `json:"user"`
	Backend string `json:"backend,omitempty"`
	Group   string `json:"group,omitempty"`
}

type assignResp struct {
	Assignment
	Index  uint64 `json:"index"`
	Result string `json:"result,omitempty"`
}

type importReq struct {
	Backend string   `json:"backend"`
	Users   []string `json:"users"`
}

type importResp struct {
	Assigned  int    `json:"assigned"`
	Already   int    `json:"already"`
	Elsewhere int    `json:"elsewhere"`
	Index     uint64 `json:"index"`
}

type removeReq struct {
	ID string `json:"id"`
}

type indexResp struct {
	Index uint64 `json:"index"`
}

// rpcErr is the body of every failed RPC. Code tells the caller what to do with it.
type rpcErr struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

const (
	codeNotLeader = "not_leader"
	codeNoBackend = "no_backend"
	codeBad       = "bad_request"
	codeNotFound  = "not_found"
	codeConflict  = "conflict"
)

func badRequest(msg string) error { return admin.BadRequest("%s", msg) }

func notFound(msg string) error { return admin.NotFound("%s", msg) }

const maxRPCBody = 64 << 20

func (n *Node) rpcHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/lease", func(w http.ResponseWriter, r *http.Request) {
		var req leaseReq
		n.serve(w, r, &req, func() (any, error) {
			if !n.isLeader() {
				return nil, errNotLeader
			}
			if req.ID == "" {
				return nil, badRequest("no id")
			}
			idx, ttl, err := n.leaderLease(r.Context(), req.ID)
			if err != nil {
				return nil, err
			}
			return leaseResp{CommitIndex: idx, TTLMillis: ttl.Milliseconds()}, nil
		})
	})
	mux.HandleFunc("GET /v1/raft-state", func(w http.ResponseWriter, r *http.Request) {
		n.serve(w, r, nil, func() (any, error) {
			select {
			case n.askOne <- struct{}{}:
				defer func() { <-n.askOne }()
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			pos, err := n.lastEntry()
			return stateResp{ExistingState: pos.index > 0, LastTerm: pos.term, LastIndex: pos.index}, err
		})
	})
	mux.HandleFunc("POST /v1/assign", func(w http.ResponseWriter, r *http.Request) {
		var req assignReq
		n.serve(w, r, &req, func() (any, error) {
			if !n.isLeader() {
				return nil, errNotLeader
			}
			return n.leaderAssign(context.WithoutCancel(r.Context()), route.NormalizeUser(req.User), route.Want{Backend: req.Backend, Group: req.Group})
		})
	})
	mux.HandleFunc("POST /v1/set", func(w http.ResponseWriter, r *http.Request) {
		var req assignReq
		n.serve(w, r, &req, func() (any, error) {
			if !n.isLeader() {
				return nil, errNotLeader
			}
			return n.leaderSet(context.WithoutCancel(r.Context()), route.NormalizeUser(req.User), req.Backend)
		})
	})
	mux.HandleFunc("POST /v1/import", func(w http.ResponseWriter, r *http.Request) {
		var req importReq
		n.serve(w, r, &req, func() (any, error) {
			if !n.isLeader() {
				return nil, errNotLeader
			}
			return n.leaderImport(context.WithoutCancel(r.Context()), req.Backend, req.Users)
		})
	})
	mux.HandleFunc("POST /v1/peer/remove", func(w http.ResponseWriter, r *http.Request) {
		var req removeReq
		n.serve(w, r, &req, func() (any, error) {
			if !n.isLeader() {
				return nil, errNotLeader
			}
			return n.leaderRemove(context.WithoutCancel(r.Context()), req.ID)
		})
	})
	mux.HandleFunc("GET /v1/leases", func(w http.ResponseWriter, r *http.Request) {
		n.serve(w, r, nil, func() (any, error) {
			if !n.isLeader() {
				return nil, errNotLeader
			}
			return n.leaseList(), nil
		})
	})
	n.moreRPC(mux)
	n.poolRPC(mux)
	n.jobRPC(mux)
	n.banRPC(mux)
	return mux
}

func (n *Node) serve(w http.ResponseWriter, r *http.Request, req any, do func() (any, error)) {
	w.Header().Set("Content-Type", "application/json")
	if req != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRPCBody)).Decode(req); err != nil {
			status, msg := http.StatusBadRequest, "bad request: "+err.Error()
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				status, msg = http.StatusRequestEntityTooLarge, fmt.Sprintf("the request body is over the limit of %d bytes", mbe.Limit)
			}
			n.writeDeadline(w, r)
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(rpcErr{Error: msg, Code: codeBad})
			return
		}
	}
	resp, err := do()
	if errors.Is(err, errNoAnswer) {
		// The write may have happened: the caller gets no answer, which it reads as a
		// lost one.
		panic(http.ErrAbortHandler)
	}
	if err != nil {
		e := rpcErr{Error: err.Error()}
		status := http.StatusInternalServerError
		var se *admin.StatusError
		switch {
		case errors.Is(err, errNotLeader), errors.Is(err, errNotStarted):
			status, e.Code = http.StatusConflict, codeNotLeader
		case errors.Is(err, errNoBackend):
			status, e.Code = http.StatusServiceUnavailable, codeNoBackend
		case errors.Is(err, errForbidden):
			status, e.Code = http.StatusForbidden, codeForbidden
		case errors.As(err, &se) && se.Code == http.StatusNotFound:
			status, e.Code = se.Code, codeNotFound
		case errors.As(err, &se) && se.Code == http.StatusConflict:
			status, e.Code = se.Code, codeConflict
		case errors.As(err, &se):
			status, e.Code = se.Code, codeBad
		}
		n.writeDeadline(w, r)
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(e)
		return
	}
	n.writeDeadline(w, r)
	_ = json.NewEncoder(w).Encode(resp)
}

// post sends req to the leader's RPC listener and decodes its answer into resp. A
// non-zero connectBy cuts the request if it has no connection to the leader by then.
func (n *Node) post(ctx context.Context, path string, req, resp any, connectBy time.Time) error {
	if n.client == nil {
		return errNoLeader
	}
	addr, err := n.leaderRPC()
	if err != nil {
		return err
	}
	return n.do(ctx, "leader", addr, path, req, resp, connectBy)
}

// notSent wraps the error of a request that failed before it had a connection to the
// peer, so the peer saw none of it.
type notSent struct{ error }

func (e notSent) Unwrap() error { return e.error }

var errConnectLimit = errors.New("no connection within one lease TTL")

var errAnswerLimit = errors.New("no answer within two lease TTLs")

// errOwnAnswerLimit is the cause of a request whose answer limit is its own, longer than
// two lease TTLs.
var errOwnAnswerLimit = errors.New("no answer within the request's own limit")

// do sends req to the RPC listener at addr of the peer that role names, or a GET without
// one, and decodes the answer into resp. A request that gets no answer wraps
// errNoAnswer, and also notSent when it never had a connection. A non-zero connectBy
// cuts a request that has no connection by then.
func (n *Node) do(ctx context.Context, role, addr, path string, req, resp any, connectBy time.Time) error {
	who := role + " " + addr
	method := http.MethodGet
	var body io.Reader
	if req != nil {
		b, err := json.Marshal(req)
		if err != nil {
			return err
		}
		method, body = http.MethodPost, bytes.NewReader(b)
	}
	var mu sync.Mutex
	conn := false
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) {
			mu.Lock()
			conn = false
			mu.Unlock()
		},
		GotConn: func(httptrace.GotConnInfo) {
			mu.Lock()
			conn = true
			mu.Unlock()
		},
	})
	if !connectBy.IsZero() {
		t := time.AfterFunc(time.Until(connectBy), func() {
			mu.Lock()
			defer mu.Unlock()
			if !conn {
				cancel(errConnectLimit)
			}
		})
		defer t.Stop()
	}
	hreq, err := http.NewRequestWithContext(ctx, method, "https://"+addr+path, body)
	if err != nil {
		return err
	}
	hreq.Header.Set("Content-Type", "application/json")
	res, err := n.client.Do(hreq)
	if err != nil {
		mu.Lock()
		sent := conn
		mu.Unlock()
		if !sent {
			err = notSent{err}
		}
		return fmt.Errorf("%s: %w: %w", who, errNoAnswer, err)
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxRPCBody))
	if err != nil {
		return fmt.Errorf("%s: %w: %w", who, errNoAnswer, err)
	}
	if res.StatusCode != http.StatusOK {
		var e rpcErr
		if json.Unmarshal(data, &e) != nil || e.Error == "" {
			return fmt.Errorf("%s: %s", who, res.Status)
		}
		switch e.Code {
		case codeNotLeader:
			detail, ok := strings.CutPrefix(e.Error, errNotLeader.Error())
			if !ok {
				detail = ": " + e.Error
			}
			return fmt.Errorf("%s: %w%s", who, errNotLeader, detail)
		case codeNoBackend:
			return fmt.Errorf("%w: %s", errNoBackend, e.Error)
		case codeNotFound:
			return notFound(e.Error)
		case codeConflict:
			return admin.Conflict("%s", e.Error)
		case codeBad:
			return badRequest(e.Error)
		}
		return fmt.Errorf("%s: %s", who, e.Error)
	}
	if resp == nil {
		return nil
	}
	if err := json.Unmarshal(data, resp); err != nil {
		return fmt.Errorf("%s: %w", who, err)
	}
	return nil
}

func (n *Node) leaseList() []admin.LeaseInfo {
	now := time.Now()
	n.lmu.Lock()
	defer n.lmu.Unlock()
	out := make([]admin.LeaseInfo, 0, len(n.leases))
	for id, l := range n.leases {
		out = append(out, admin.LeaseInfo{ID: id, Renewed: l.renewed, Until: l.until, Index: l.index, Valid: now.Before(l.until)})
	}
	sortLeases(out)
	return out
}
