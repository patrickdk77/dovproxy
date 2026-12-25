package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"dovproxy/internal/jobstate"
)

// JobInfo is one configured job with its next start, its run in progress, its last
// ended run, and how many scheduled starts it skipped because a run was still going.
type JobInfo struct {
	Name       string        `json:"name"`
	Schedule   string        `json:"schedule"`
	Timezone   string        `json:"timezone"`
	Command    []string      `json:"command"`
	Users      string        `json:"users"`
	PerBackend int           `json:"per_backend"`
	Next       time.Time     `json:"next,omitzero"`
	Current    *jobstate.Run `json:"current,omitempty"`
	Last       *jobstate.Run `json:"last,omitempty"`
	Skipped    int           `json:"skipped,omitempty"`
}

// Jobs is what the job commands call.
type Jobs interface {
	List(ctx context.Context) ([]JobInfo, error)
	Status(ctx context.Context, name string) (JobInfo, error)
	Start(ctx context.Context, name string) (*jobstate.Run, error)
	// History lists ended runs, newest first, of one job or with name "" of all.
	History(ctx context.Context, name string) ([]jobstate.Run, error)
}

// DoveadmRequest is a doveadm command run through the proxy: who and kick on every
// backend or on Backend, a command for User or for the users a mask in User or All
// selects, or with no user a command on Backend.
type DoveadmRequest struct {
	Backend string   `json:"backend,omitempty"`
	User    string   `json:"user,omitempty"`
	All     bool     `json:"all,omitempty"`
	Command []string `json:"command"`
}

// DoveadmResult is one user's or one backend's reply, one JSON line each in the
// answer. Status is "+" or "-" and the doveadm exit code's name; Error is a failure
// before any reply. A result with neither is a user a fan-out skipped, with the log line
// that says why.
type DoveadmResult struct {
	User    string   `json:"user,omitempty"`
	Backend string   `json:"backend,omitempty"`
	Values  []string `json:"values,omitempty"`
	Status  string   `json:"status,omitempty"`
	Log     string   `json:"log,omitempty"`
	Error   string   `json:"error,omitempty"`
}

func (s *Server) jobRoutes(mux *http.ServeMux) {
	jobs := func(h func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if s.Jobs == nil {
				writeErr(w, NotFound("this proxy runs without a cluster block, so it runs no jobs"))
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /api/v1/jobs", jobs(func(w http.ResponseWriter, r *http.Request) {
		l, err := s.Jobs.List(r.Context())
		if err != nil {
			writeErr(w, err)
			return
		}
		if l == nil {
			l = []JobInfo{}
		}
		writeJSON(w, http.StatusOK, l)
	}))
	mux.HandleFunc("GET /api/v1/jobs/{name}", jobs(func(w http.ResponseWriter, r *http.Request) {
		j, err := s.Jobs.Status(r.Context(), r.PathValue("name"))
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, j)
	}))
	mux.HandleFunc("POST /api/v1/jobs/{name}/run", jobs(func(w http.ResponseWriter, r *http.Request) {
		run, err := s.Jobs.Start(context.WithoutCancel(r.Context()), r.PathValue("name"))
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusAccepted, run)
	}))
	mux.HandleFunc("GET /api/v1/history", jobs(func(w http.ResponseWriter, r *http.Request) {
		h, err := s.Jobs.History(r.Context(), r.URL.Query().Get("job"))
		if err != nil {
			writeErr(w, err)
			return
		}
		if h == nil {
			h = []jobstate.Run{}
		}
		writeJSON(w, http.StatusOK, h)
	}))
	mux.HandleFunc("POST /api/v1/doveadm", func(w http.ResponseWriter, r *http.Request) {
		if s.Doveadm == nil {
			writeErr(w, NotFound("this proxy has no doveadm client"))
			return
		}
		var req DoveadmRequest
		if !decode(w, r, &req) {
			return
		}
		enc := json.NewEncoder(w)
		rc := http.NewResponseController(w)
		started := false
		start := func() {
			if !started {
				w.Header().Set("Content-Type", "application/x-ndjson")
				w.WriteHeader(http.StatusOK)
				_ = rc.Flush()
				started = true
			}
		}
		err := s.Doveadm(context.WithoutCancel(r.Context()), req, start, func(res DoveadmResult) {
			start()
			_ = enc.Encode(res)
			_ = rc.Flush()
		})
		switch {
		case err != nil && !started:
			writeErr(w, err)
		case err != nil:
			_ = enc.Encode(DoveadmResult{Error: err.Error()})
		case !started:
			start()
		}
	})
}
