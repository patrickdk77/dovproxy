package frontend

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"dovproxy/internal/authclient"
	"dovproxy/internal/cache"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
	"dovproxy/internal/userfields"
)

// resolveHost looks up a host field's name; nil uses the default resolver.
var resolveHost func(ctx context.Context, host string) ([]netip.Addr, error)

// decideFields reads the fields; tests replace it.
var decideFields = userfields.Decide

// loginPorts are the login processes' default_port, a direct host's port when the
// fields name none, and loginSSLPorts their default_ssl_port, the port with ssl.
// managesieve-login and submission-login set no default_ssl_port, so their port with
// ssl is 0.
var (
	loginPorts    = map[string]uint16{protoIMAP: 143, protoPOP3: 110, protoSieve: 4190, protoSubmission: 587}
	loginSSLPorts = map[string]uint16{protoIMAP: 993, protoPOP3: 995, protoSieve: 0, protoSubmission: 0}
)

// target is where a login that auth accepted goes, from the user's fields.
type target struct {
	f userfields.Result
	// key is the routing key, the destuser lowercased.
	key string
	// b and epoch are the backend routing gave and its epoch; b is empty for a direct
	// host.
	b     route.Backend
	epoch uint64
	// done ends the count of the login in Logins that routing b started.
	done func()
}

func (t *target) direct() bool { return t.f.Direct.IsValid() }

// cacheable reports whether the session cache may serve this login: the fields leave it
// on, and the backend session belongs to the user auth named, routed by that name, on a
// routed backend.
func (t *target) cacheable(user string) bool {
	return !t.f.NoSessionCache && !t.direct() && strings.EqualFold(t.f.DestUser, user) && t.key == route.NormalizeUser(user)
}

// refusal is a login the user's fields refuse, which the client gets as a failed login.
type refusal struct{ f *authFail }

func (r *refusal) Error() string { return r.f.text }

// errUserdb is a userdb lookup after a successful auth that found no user or failed.
var errUserdb = errors.New("userdb lookup failed")

// userdbFailure is errUserdb with the text the client gets: a FAIL's reason, or
// postLoginFailMsg.
type userdbFailure struct{ text string }

func (e *userdbFailure) Error() string { return errUserdb.Error() }

func (e *userdbFailure) Unwrap() error { return errUserdb }

// errWantUnhonored is a router without RouteWant whose route is not the backend or
// group the fields ask for.
var errWantUnhonored = errors.New("the route is not the backend or group the user's fields ask for")

// postLoginFailMsg is LOGIN_REQUEST_ERRMSG_INTERNAL_FAILURE, which the post-login
// process sends when the userdb lookup after login finds no user or fails.
const postLoginFailMsg = "Internal error occurred. Refer to server log for more information."

// afterAuth gets the userdb reply of the login auth accepted, reads its fields with the
// passdb fields, and routes by the user the userdb reply names, as LMTP and doveadm
// do. A *refusal error is a refusal the client gets as a failed login; errUserdb ends
// the session; a *tempError is the login proxy's temp failure.
func (s *Session) afterAuth(ctx context.Context, user string) (*target, error) {
	var backends []route.Backend
	if s.d.Backends != nil {
		backends = s.d.Backends()
	}
	env := userfields.Env{User: user, Backends: backends, Port: loginPorts[s.ln.Proto], SSLPort: loginSSLPorts[s.ln.Proto],
		Local: s.local, RealLocal: s.realLocal.Addr(), ProxySelf: s.cfg.ProxySelf[s.ln.Proto], Resolve: resolveHost}
	pass := userfields.FromAuth(s.passdbFields)
	var (
		udb     cache.Userdb
		res     userfields.Result
		err     error
		decided bool
	)
	if s.d.Userdb != nil && slices.ContainsFunc(s.passdbFields, func(p authclient.Param) bool { return p.Key == "proxy" }) {
		// Auth keeps no request for an OK with proxy. One bound for a host outside
		// the backends goes on its passdb fields, as Dovecot's login proxy does; one
		// bound for a backend looks the user up.
		res, err = decideFields(ctx, pass, env)
		decided = err != nil || res.Direct.IsValid()
	}
	if !decided {
		if udb, err = s.loginUserdb(ctx, user); err != nil {
			return nil, err
		}
	}
	if s.cachePut != nil {
		s.cachePut(udb)
		s.cachePut = nil
	}
	if !decided {
		res, err = decideFields(ctx, userfields.Merge(pass, userfields.FromAuth(udb.Fields)), env)
	}
	for _, w := range res.Warnings {
		s.log.Warn(w, "user", user)
	}
	if fe := (*userfields.Error)(nil); errors.As(err, &fe) {
		s.log.Error("login refused: "+fe.Error(), "user", user)
		switch fe.Kind {
		case userfields.Invalid:
			return nil, &refusal{&authFail{res: resTempFail, text: authTempMsg, user: user}}
		case userfields.Lookup:
			f := tempFail()
			f.user = user
			return nil, &refusal{f}
		case userfields.Credentials:
			return nil, &refusal{&authFail{res: resAuthFailed, text: authFailedMsg, user: user}}
		}
		return nil, &tempError{fe.Msg}
	} else if err != nil {
		s.log.Error("login refused: "+err.Error(), "user", user)
		return nil, &tempError{err.Error()}
	}
	if res.Nologin {
		text := res.Reason
		if !res.HasReason {
			text = "Login disabled for this user"
		}
		s.dropCached(user)
		s.d.Metrics.Nologin(s.ln.Proto)
		return nil, &refusal{&authFail{res: resLoginDisabled, text: text, user: user}}
	}
	if s.proxyTTL <= 1 {
		s.log.Error("login refused: " + errProxyLoop.Error())
		return nil, errProxyLoop
	}
	s.noSessionCache = res.NoSessionCache
	s.destUser = res.DestUser
	key := res.DestUser
	if udb.User != "" && strings.EqualFold(res.DestUser, user) {
		key = udb.User
	}
	t := &target{f: res, key: route.NormalizeUser(key)}
	if t.direct() {
		return t, nil
	}
	want, plain := res.Want, false
	if !strings.EqualFold(res.DestUser, user) {
		// The destuser's mailstore routes by the destuser's own fields and name. Without
		// a userdb to ask, it routes where it is, so no login asks to move it.
		want, plain = route.Want{}, s.d.Userdb == nil
		if !plain {
			name, w, ferr := s.destFields(ctx, res.DestUser, env)
			if ferr != nil {
				return nil, ferr
			}
			want, t.key = w, route.NormalizeUser(name)
		}
	}
	if plain {
		t.b, t.epoch, err = s.routePlain(t.key)
	} else {
		t.b, t.epoch, err = s.routeWant(ctx, t.key, want)
	}
	if err == nil {
		var ok bool
		if t.done, ok = s.d.Logins.HoldAt(s.d.Router, t.key, t.b); !ok {
			err = route.ErrMoving
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, route.ErrMoving):
			s.log.Warn("login refused: the user is being moved", "user", user, "key", t.key)
		case errors.Is(err, route.ErrPinUnavailable), errors.Is(err, errWantUnhonored):
			s.log.Warn("login refused: the backend the user's fields ask for is unavailable", "user", user, "key", t.key,
				"want_backend", want.Backend, "want_group", want.Group, "err", err)
		default:
			s.log.Warn("login refused: no usable route", "user", user, "key", t.key, "err", err)
		}
		return nil, &tempError{"no route"}
	}
	if len(res.Ignored) > 0 {
		reach := "in plaintext"
		if s.d.Dialer != nil && s.d.Dialer.TLS.Load().Config(t.b.ID) != nil {
			reach = "over TLS"
		}
		for _, f := range res.Ignored {
			s.log.Debug("field "+f+" ignored: the login goes to a backend, which dovproxy reaches "+reach, "user", user)
		}
	}
	return t, nil
}

// loginUserdb gets the userdb reply of the login, as Dovecot's post-login process
// does: a master REQUEST for the request auth kept after its OK, whose reply is the
// userdb lookup of that request. A login the auth cache accepted has the reply of its
// entry. Without a master socket auth is told to drop the request, and the user is
// looked up over the userdb socket, as LMTP and doveadm look users up; so is the user
// of an OK with proxy, which auth keeps no request for. A user the lookup does not
// find, or a failed lookup, is a *userdbFailure.
func (s *Session) loginUserdb(ctx context.Context, user string) (cache.Userdb, error) {
	if s.authFromCache {
		return s.cachedUserdb, nil
	}
	if req := s.authReq; req != nil && s.d.Master != nil {
		s.authReq = nil
		cpid, id, cookie, spid := req.Login()
		rep, err := s.d.Master.Login(ctx, userdb.LoginRequest{ClientPID: cpid, AuthID: id, Cookie: cookie, ServerPID: spid})
		if err == nil || errors.Is(err, userdb.ErrNotFound) || errors.Is(err, userdb.ErrFail) {
			// Auth forgot the request when it read the REQUEST.
			req.Done()
		} else {
			// The REQUEST got no reply and may never have reached auth, so auth is
			// told to forget the request now rather than at its own timeout.
			req.Drop()
		}
		if err != nil {
			return cache.Userdb{}, s.userdbErr(user, "authenticated user", err)
		}
		return fromUserdb(rep), nil
	}
	s.dropAuthReq()
	if s.d.Userdb == nil {
		return cache.Userdb{}, nil
	}
	rep, err := s.lookupUser(ctx, user, "authenticated user")
	if err != nil {
		return cache.Userdb{}, err
	}
	return fromUserdb(rep), nil
}

func fromUserdb(rep *userdb.Reply) cache.Userdb {
	u := cache.Userdb{User: rep.User, Fields: make([]authclient.Param, 0, len(rep.Fields))}
	for _, f := range rep.Fields {
		u.Fields = append(u.Fields, authclient.Param{Key: f.Key, Value: f.Value})
	}
	return u
}

// destFields looks the destuser up and reads its own fields as its own login would:
// the destuser's mailstore routes by their Want and by the user the reply names.
func (s *Session) destFields(ctx context.Context, dest string, env userfields.Env) (string, route.Want, error) {
	rep, err := s.lookupUser(ctx, dest, "destuser")
	if err != nil {
		return "", route.Want{}, err
	}
	env.User = dest
	res, err := decideFields(ctx, userfields.FromUserdb(rep.Fields), env)
	for _, w := range res.Warnings {
		s.log.Warn(w, "user", dest)
	}
	if err != nil {
		s.log.Error("login refused: the destuser's fields: "+err.Error(), "user", dest)
		return "", route.Want{}, &tempError{"destuser fields"}
	}
	return rep.User, res.Want, nil
}

// userdbErr logs a failed userdb lookup of name and gives the *userdbFailure the client
// gets.
func (s *Session) userdbErr(name, what string, err error) error {
	if errors.Is(err, userdb.ErrNotFound) {
		s.log.Error("login refused: "+what+" not found from userdb", "user", name)
		return &userdbFailure{postLoginFailMsg}
	}
	s.log.Error("login refused: userdb lookup failed", "user", name, "err", err)
	if fe := (*userdb.FailError)(nil); errors.As(err, &fe) {
		return &userdbFailure{fe.Reason}
	}
	return &userdbFailure{postLoginFailMsg}
}

// lookupUser looks name up in the userdb with the session's protocol and addresses.
// A user it does not find, or a failed lookup, is a *userdbFailure.
func (s *Session) lookupUser(ctx context.Context, name, what string) (*userdb.Reply, error) {
	rep, err := s.d.Userdb.Lookup(ctx, userdb.Request{User: name, Service: s.ln.Proto,
		RemoteIP: s.client.Addr(), LocalIP: s.local.Addr(), RemotePort: s.client.Port(), LocalPort: s.local.Port()})
	if err != nil {
		return nil, s.userdbErr(name, what, err)
	}
	return rep, nil
}

// routePlain routes key with the router's plain route, which asks for no move.
func (s *Session) routePlain(key string) (route.Backend, uint64, error) {
	if er, ok := s.d.Router.(route.EpochRouter); ok {
		return er.RouteEpoch(key)
	}
	b, err := s.d.Router.Route(key)
	return b, 0, err
}

// routeWant routes key with the router's RouteWant, or else with its plain route,
// which must then be the backend and group w asks for: no other backend is picked.
func (s *Session) routeWant(ctx context.Context, key string, w route.Want) (route.Backend, uint64, error) {
	if wr, ok := s.d.Router.(route.WantRouter); ok {
		return wr.RouteWant(ctx, key, w)
	}
	b, epoch, err := s.routePlain(key)
	if err == nil && (w.Backend != "" && b.ID != w.Backend || w.Group != "") {
		err = errWantUnhonored
	}
	return b, epoch, err
}

// afterAuthLine is the reply to a login that afterAuth refused, and whether the
// session ends with it. ok is false for the errors connectBackend also gives.
func (s *Session) afterAuthLine(tag string, err error) (line string, end, ok bool) {
	if r := (*refusal)(nil); errors.As(err, &r) {
		f := r.f
		s.failed(f)
		s.log.Info("authentication failed", "mech", s.authMech, "user", f.user, "reason", f.res.String())
		switch s.ln.Proto {
		case protoIMAP:
			return imapFailLine(tag, f), false, true
		case protoPOP3:
			return pop3FailLine(f), false, true
		case protoSubmission:
			return smtpFailLine(f), false, true
		}
		return sieveFailLine(f), false, true
	}
	if errors.Is(err, errUserdb) {
		s.d.Metrics.TempFailure(s.ln.Proto, "auth")
		text := postLoginFailMsg
		if uf := (*userdbFailure)(nil); errors.As(err, &uf) {
			text = uf.text
		}
		switch s.ln.Proto {
		case protoIMAP:
			return tag + " NO [UNAVAILABLE] " + text + "\r\n", true, true
		case protoPOP3:
			return "-ERR [SYS/TEMP] " + text + "\r\n", true, true
		case protoSubmission:
			return smtpReply(454, "4.7.0", text), true, true
		}
		return sieveReply("NO", "", text), true, true
	}
	return "", false, false
}
