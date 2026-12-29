package admin

import (
	"context"
	"net/http"
	"time"
)

// BanInfo is one ban. The counts are what started it; an admin's ban has none.
type BanInfo struct {
	Kind        string    `json:"kind"`
	Target      string    `json:"target"`
	Start       time.Time `json:"start"`
	Until       time.Time `json:"until"`
	Failures    int       `json:"failures,omitempty"`
	Users       int       `json:"users,omitempty"`
	Connections int       `json:"connections,omitempty"`
	Source      string    `json:"source,omitempty"`
}

// BanRequest is the body of ban add: Kind is ip or user, Target the address, network or
// user, and Duration how long the ban holds.
type BanRequest struct {
	Kind     string `json:"kind"`
	Target   string `json:"target"`
	Duration string `json:"duration"`
}

// BanRemoveResult counts the bans a ban remove ended.
type BanRemoveResult struct {
	Removed int `json:"removed"`
}

// Bans is what the ban commands call.
type Bans interface {
	List(ctx context.Context) ([]BanInfo, error)
	Add(ctx context.Context, kind, target, duration string) (BanInfo, error)
	Remove(ctx context.Context, kind, target string) (int, error)
}

func (s *Server) banRoutes(mux *http.ServeMux) {
	bans := func(h func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if s.Bans == nil {
				writeErr(w, NotFound("this proxy has no bans"))
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /api/v1/bans", bans(func(w http.ResponseWriter, r *http.Request) {
		l, err := s.Bans.List(r.Context())
		if err != nil {
			writeErr(w, err)
			return
		}
		if l == nil {
			l = []BanInfo{}
		}
		writeJSON(w, http.StatusOK, l)
	}))
	mux.HandleFunc("POST /api/v1/bans", bans(func(w http.ResponseWriter, r *http.Request) {
		var req BanRequest
		if !decode(w, r, &req) {
			return
		}
		b, err := s.Bans.Add(context.WithoutCancel(r.Context()), req.Kind, req.Target, req.Duration)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, b)
	}))
	mux.HandleFunc("DELETE /api/v1/bans/{kind}/{target...}", bans(func(w http.ResponseWriter, r *http.Request) {
		n, err := s.Bans.Remove(context.WithoutCancel(r.Context()), r.PathValue("kind"), r.PathValue("target"))
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, BanRemoveResult{Removed: n})
	}))
}
