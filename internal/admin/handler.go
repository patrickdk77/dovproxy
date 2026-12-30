package admin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"dovproxy/internal/config"
)

const maxBody = 64 << 20

// Server serves the API.
type Server struct {
	// TokenFile returns the running admin.token_file; "" turns the API off.
	TokenFile func() string
	// Cluster is nil when the proxy runs without a cluster block.
	Cluster Cluster
	// Userdb calls fn for every user the auth-userdb iterate lists; nil when the proxy
	// has no userdb client.
	Userdb func(ctx context.Context, fn func(user string) error) error
	Reload func() error
	Drain  func()
	Log    *slog.Logger
	// Jobs is nil without a cluster block.
	Jobs Jobs
	// Doveadm runs a doveadm command and gives each result to emit; nil when the
	// proxy has no doveadm client. It calls accepted once the request passes its
	// checks, before the command runs; an error before that is the request's answer.
	Doveadm func(ctx context.Context, req DoveadmRequest, accepted func(), emit func(DoveadmResult)) error
	// Bans lists, adds and removes bans.
	Bans Bans
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	var se *StatusError
	if errors.As(err, &se) {
		code = se.Code
	}
	writeJSON(w, code, Error{Error: err.Error()})
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	cl := func(h func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if s.Cluster == nil {
				writeErr(w, NotFound("this proxy runs without a cluster block"))
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /api/v1/status", cl(func(w http.ResponseWriter, r *http.Request) {
		st, err := s.Cluster.Status(r.Context())
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, st)
	}))
	mux.HandleFunc("GET /api/v1/peers", cl(func(w http.ResponseWriter, r *http.Request) {
		p, err := s.Cluster.Peers(r.Context())
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	}))
	mux.HandleFunc("DELETE /api/v1/peers/{id}", cl(func(w http.ResponseWriter, r *http.Request) {
		if err := s.Cluster.RemovePeer(context.WithoutCancel(r.Context()), r.PathValue("id")); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, struct{}{})
	}))
	mux.HandleFunc("GET /api/v1/users/{user}", cl(func(w http.ResponseWriter, r *http.Request) {
		u, ok, err := s.Cluster.User(r.Context(), r.PathValue("user"))
		if err == nil && !ok {
			err = NotFound("user %s has no assignment", u.User)
		}
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, u)
	}))
	mux.HandleFunc("PUT /api/v1/users/{user}", cl(func(w http.ResponseWriter, r *http.Request) {
		var req AssignRequest
		if !decode(w, r, &req) {
			return
		}
		u, err := s.Cluster.Assign(context.WithoutCancel(r.Context()), r.PathValue("user"), req.Backend)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, u)
	}))
	mux.HandleFunc("POST /api/v1/import", cl(func(w http.ResponseWriter, r *http.Request) {
		var req ImportRequest
		if !decode(w, r, &req) {
			return
		}
		ctx := context.WithoutCancel(r.Context())
		var res ImportResult
		var err error
		switch {
		case req.Userdb && len(req.Users) > 0:
			writeErr(w, BadRequest("an import takes a user list or the userdb, not both"))
			return
		case req.Userdb && s.Userdb == nil:
			writeErr(w, Unavailable("this proxy has no auth-userdb client"))
			return
		case req.Userdb:
			res, err = s.importUserdb(ctx, req.Backend)
		default:
			res, err = s.Cluster.Import(ctx, req.Backend, req.Users)
		}
		if err != nil {
			writeErr(w, fmt.Errorf("assigned %d users before the failure: %w", res.Assigned, err))
			return
		}
		writeJSON(w, http.StatusOK, res)
	}))
	mux.HandleFunc("GET /api/v1/backends/{backend}/users", cl(func(w http.ResponseWriter, r *http.Request) {
		b := r.PathValue("backend")
		users, err := s.Cluster.Users(r.Context(), b)
		if err != nil {
			writeErr(w, err)
			return
		}
		if users == nil {
			users = []string{}
		}
		writeJSON(w, http.StatusOK, UserList{Backend: b, Users: users})
	}))
	s.backendRoutes(mux, cl)
	mux.HandleFunc("POST /api/v1/reload", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Reload(); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, struct{}{})
	})
	mux.HandleFunc("POST /api/v1/proxy/drain", func(w http.ResponseWriter, r *http.Request) {
		go s.Drain()
		writeJSON(w, http.StatusAccepted, struct{}{})
	})
	s.jobRoutes(mux)
	s.banRoutes(mux)
	return s.auth(mux)
}

// importUserdb imports the users the auth-userdb iterate lists into backend, ImportBatch
// at a time as the iterate goes. With an error, the result counts the batches done
// before it.
func (s *Server) importUserdb(ctx context.Context, backend string) (ImportResult, error) {
	var out ImportResult
	var ierr error
	batch := make([]string, 0, ImportBatch)
	flush := func() error {
		res, err := s.Cluster.Import(ctx, backend, batch)
		out.Assigned += res.Assigned
		out.Already += res.Already
		out.Elsewhere += res.Elsewhere
		batch = make([]string, 0, ImportBatch)
		ierr = err
		return err
	}
	err := s.Userdb(ctx, func(u string) error {
		if batch = append(batch, u); len(batch) < ImportBatch {
			return nil
		}
		return flush()
	})
	if ierr != nil {
		return out, ierr
	}
	if err != nil {
		return out, Unavailable("auth-userdb iterate: %v", err)
	}
	if len(batch) > 0 {
		return out, flush()
	}
	return out, nil
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(v); err != nil {
		writeErr(w, BadRequest("bad request body: %v", err))
		return false
	}
	return true
}

// auth answers 404 without a token file and 401 without the token in it.
func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := s.TokenFile()
		if path == "" {
			http.NotFound(w, r)
			return
		}
		want, err := config.ReadSecret(path)
		if err != nil {
			s.Log.Error("admin API refused a request: admin.token_file is unreadable", "err", err)
			writeErr(w, &StatusError{http.StatusInternalServerError, "admin.token_file is unreadable"})
			return
		}
		scheme, got, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		a, b := sha256.Sum256([]byte(got)), sha256.Sum256([]byte(want))
		if !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare(a[:], b[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="dovproxy"`)
			writeErr(w, &StatusError{http.StatusUnauthorized, "a valid bearer token is required"})
			return
		}
		next.ServeHTTP(w, r)
	})
}
