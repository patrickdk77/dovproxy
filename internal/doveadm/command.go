package doveadm

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"dovproxy/internal/fanout"
	"dovproxy/internal/route"
)

// Request is a doveadm command an admin sends through the proxy.
type Request struct {
	// Backend names the backend for a command that names no user, or limits who and
	// kick to one backend.
	Backend string
	// User is one user, or a mask with '*' or '?' that fans out.
	User string
	// All fans out over every user.
	All bool
	// Args are the command's words and arguments.
	Args []string
	// Accepted, when set, is called once the request passes the checks that answer
	// with a RequestError, before the command makes any lookup or backend call.
	Accepted func()
}

// Result is one user's or one backend's reply. Error is a failure before any reply. A
// result with neither Status nor Error is a user a fan-out skipped, with its log line.
type Result struct {
	User    string
	Backend string
	Values  []string
	Status  string
	Log     string
	Error   string
}

// RequestError is a request the proxy refuses before running anything.
type RequestError string

func (e RequestError) Error() string { return string(e) }

// Command runs req: who and kick on every backend, a user's command on the user's
// backend, a mask or all users through the fan-out, and a command that names no user
// on the backend req names. emit gets each result as it comes; its calls do not
// overlap.
func (c *Client) Command(ctx context.Context, req Request, emit func(Result)) error {
	cfg := c.config()
	if cfg == nil {
		return ErrNoConfig
	}
	if len(req.Args) == 0 || req.Args[0] == "" {
		return RequestError("no command given")
	}
	backends := cfg.backends()
	var named *route.Backend
	if req.Backend != "" {
		i := slices.IndexFunc(backends, func(b route.Backend) bool { return b.ID == req.Backend })
		if i < 0 {
			return RequestError(fmt.Sprintf("backend %q is not configured", req.Backend))
		}
		named = &backends[i]
	}
	accepted := func() {
		if req.Accepted != nil {
			req.Accepted()
		}
	}
	mask := req.All || strings.ContainsAny(req.User, "*?")
	switch name := req.Args[0]; {
	case name == cmdWho || name == cmdKick:
		if req.User != "" || req.All {
			return RequestError(name + " takes its user mask as an argument, not with -u or -A")
		}
		bs := backends
		if named != nil {
			bs = []route.Backend{*named}
		}
		accepted()
		c.everyBackend(ctx, bs, req.Args, emit)
		return nil
	case req.User == "" && !req.All:
		if named == nil {
			return RequestError("a command that names no user needs --backend")
		}
		accepted()
		if err := noUserCrashCheck(req.Args); err != nil {
			emit(Result{Status: "-USAGE", Log: string(usageLog(err.Error()))})
			return nil
		}
		emit(c.result(ctx, nil, *named, "", req.Args))
		return nil
	case named != nil:
		return RequestError("a user's command goes to the user's backend; leave out --backend")
	}
	name, rest, ok := cfg.Commands.Split(req.Args)
	if !ok {
		return RequestError(fmt.Sprintf("%q is not a mail command, so it names no user", strings.Join(req.Args, " ")))
	}
	cmd, _, many, err := checkUserArgs(append([]string{name}, rest...), name, rest)
	if err == nil && many {
		return RequestError("a command for one user may not select users with -A or -F")
	}
	accepted()
	if err != nil {
		emit(Result{User: req.User, Status: "-USAGE", Log: string(usageLog(err.Error()))})
		return nil
	}
	if !mask {
		canon, lerr := cfg.lookupUser(ctx, req.User, netip.AddrPort{}, netip.AddrPort{}, nil)
		if errors.Is(lerr, ErrNoUser) {
			emit(Result{User: req.User, Status: "-NOUSER", Log: string(cmdLog("", req.User, cmd, ErrNoUser.Error()))})
			return nil
		} else if lerr != nil {
			emit(Result{User: req.User, Error: lerr.Error()})
			return nil
		}
		b, rerr := RouteCanon(ctx, cfg.Router, canon)
		var done func()
		if rerr == nil {
			var ok bool
			if done, ok = cfg.InFlight.HoldAt(cfg.Router, canon.User, b); !ok {
				rerr = route.ErrMoving
			}
		}
		if rerr != nil {
			emit(Result{User: req.User, Error: "no route: " + rerr.Error()})
			return nil
		}
		res := c.result(ctx, cfg.Commands, b, req.User, req.Args)
		done()
		emit(res)
		return nil
	}
	m := req.User
	if req.All {
		m = ""
	}
	var known []string
	if cfg.Known != nil {
		known = cfg.Known()
	}
	users, err := fanout.Users(ctx, cfg.Users, known, m)
	if err != nil {
		return fmt.Errorf("listing the users: %w", err)
	}
	// Each user is looked up first, in order, as doveadm_mail_all_users does: a user
	// the userdb does not know is skipped with its log line, a failed lookup stops the
	// run there, and the others route by the user the reply names. A user whose name is
	// a mask is skipped before its lookup.
	router := canonRouter{ctx: ctx, r: cfg.Router, users: map[string]Canon{}}
	var run []string
	for _, u := range users {
		if MaskName(u) {
			c.log.Warn("doveadm: user skipped: "+MaskNameReason, "user", u)
			emit(Result{User: u, Log: "\x03doveadm(" + u + "): dovproxy: user skipped: " + MaskNameReason + "\n"})
			continue
		}
		canon, err := cfg.lookupUser(ctx, u, netip.AddrPort{}, netip.AddrPort{}, nil)
		if errors.Is(err, ErrNoUser) {
			emit(Result{User: u, Log: string(skipLog(u, cmd))})
			continue
		} else if err != nil {
			emit(Result{User: u, Error: err.Error()})
			break
		}
		router.users[u] = canon
		run = append(run, u)
	}
	fanout.Run(ctx, fanout.Options[Result]{Router: router, PerBackend: FanoutPerBackend,
		Hold: func(user string, b route.Backend) (func(), bool) {
			return cfg.InFlight.HoldAt(cfg.Router, router.users[user].User, b)
		},
		Do: func(ctx context.Context, user string, b route.Backend) (Result, error) {
			return c.result(ctx, cfg.Commands, b, user, req.Args), nil
		}}, run, func(r fanout.Result[Result]) {
		if r.Err != nil {
			emit(Result{User: r.User, Backend: r.Backend, Error: r.Err.Error()})
			return
		}
		emit(r.Value)
	})
	return nil
}

func (c *Client) result(ctx context.Context, cmds *Commands, b route.Backend, user string, args []string) Result {
	out := Result{User: user, Backend: b.ID}
	r, err := c.RunWith(ctx, cmds, b, user, args)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	out.Values, out.Status, out.Log = r.Values, r.Status, string(r.Log)
	return out
}

// everyBackend runs who or kick on each backend at once and emits the results in
// config order. kick's count, which comes after its reply, is its one value.
func (c *Client) everyBackend(ctx context.Context, bs []route.Backend, args []string, emit func(Result)) {
	results := make([]Result, len(bs))
	var wg sync.WaitGroup
	for i, b := range bs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out := Result{Backend: b.ID}
			rep, val, err := c.do(ctx, b, Line("", args), args[0] == cmdKick, args[0] != cmdKick)
			switch {
			case err != nil:
				out.Error = err.Error()
			case args[0] == cmdKick && rep.status == "+":
				out.Status, out.Log = rep.status, string(rep.logs)
				if _, perr := strconv.ParseUint(string(val), 10, 64); perr != nil {
					out.Error = fmt.Sprintf("kick sent %q, not a count", val)
				} else {
					out.Values = []string{string(val)}
				}
			default:
				out.Values, out.Status, out.Log = values(rep.out), rep.status, string(rep.logs)
			}
			results[i] = out
		}()
	}
	wg.Wait()
	for _, r := range results {
		emit(r)
	}
}
