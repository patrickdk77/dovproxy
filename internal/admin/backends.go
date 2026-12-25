package admin

import (
	"context"
	"net/http"
	"strconv"
)

// backendRoutes serves the backend, move and kick commands when the cluster has them.
func (s *Server) backendRoutes(mux *http.ServeMux, cl func(func(http.ResponseWriter, *http.Request)) http.HandlerFunc) {
	ops := func(h func(ClusterOps, http.ResponseWriter, *http.Request)) http.HandlerFunc {
		return cl(func(w http.ResponseWriter, r *http.Request) {
			o, ok := s.Cluster.(ClusterOps)
			if !ok {
				writeErr(w, NotFound("this proxy's cluster has no backend commands"))
				return
			}
			h(o, w, r)
		})
	}
	reply := func(w http.ResponseWriter, v any, err error) {
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, v)
	}
	mux.HandleFunc("GET /api/v1/backends", ops(func(o ClusterOps, w http.ResponseWriter, r *http.Request) {
		b, err := o.Backends(r.Context())
		if b == nil {
			b = []BackendInfo{}
		}
		reply(w, b, err)
	}))
	mux.HandleFunc("POST /api/v1/backends", ops(func(o ClusterOps, w http.ResponseWriter, r *http.Request) {
		var req BackendRequest
		if !decode(w, r, &req) {
			return
		}
		res, err := o.BackendOp(context.WithoutCancel(r.Context()), "add", req.ID, req)
		reply(w, res, err)
	}))
	mux.HandleFunc("DELETE /api/v1/backends/{id}", ops(func(o ClusterOps, w http.ResponseWriter, r *http.Request) {
		res, err := o.BackendOp(context.WithoutCancel(r.Context()), "remove", r.PathValue("id"), BackendRequest{})
		reply(w, res, err)
	}))
	mux.HandleFunc("POST /api/v1/backends/{id}/{op}", ops(func(o ClusterOps, w http.ResponseWriter, r *http.Request) {
		op := r.PathValue("op")
		switch op {
		case "drain", "maintenance", "activate", "weight", "confirm-dead", "flush-cache", "flush":
		default:
			writeErr(w, NotFound("unknown backend command %q", op))
			return
		}
		var req BackendRequest
		if r.ContentLength != 0 && !decode(w, r, &req) {
			return
		}
		res, err := o.BackendOp(context.WithoutCancel(r.Context()), op, r.PathValue("id"), req)
		reply(w, res, err)
	}))
	mux.HandleFunc("POST /api/v1/users/{user}/move", ops(func(o ClusterOps, w http.ResponseWriter, r *http.Request) {
		var req MoveUserRequest
		if !decode(w, r, &req) {
			return
		}
		m, err := o.MoveUser(context.WithoutCancel(r.Context()), r.PathValue("user"), req.Backend)
		reply(w, m, err)
	}))
	mux.HandleFunc("POST /api/v1/users/{user}/kick", ops(func(o ClusterOps, w http.ResponseWriter, r *http.Request) {
		k, err := o.KickUser(context.WithoutCancel(r.Context()), r.PathValue("user"))
		reply(w, k, err)
	}))
	mux.HandleFunc("POST /api/v1/rebalance", ops(func(o ClusterOps, w http.ResponseWriter, r *http.Request) {
		dry := false
		if q := r.URL.Query(); q.Has("dry_run") {
			v, err := strconv.ParseBool(q.Get("dry_run"))
			if err != nil {
				writeErr(w, BadRequest("dry_run %q is not true or false", q.Get("dry_run")))
				return
			}
			dry = v
		}
		res, err := o.Rebalance(context.WithoutCancel(r.Context()), dry)
		reply(w, res, err)
	}))
}
