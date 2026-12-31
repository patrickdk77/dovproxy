package frontend

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/backend"
	"dovproxy/internal/cache"
	"dovproxy/internal/route"
)

// heldIdle is CLIENT_IDLE_TIMEOUT_MSECS of the imap process: how long a session that
// logged in may wait for its first command.
var heldIdle = 30 * time.Minute

// internalErrorBye is what Dovecot's imap process sends after a login whose mail
// process could not start (MAIL_ERRSTR_CRITICAL_MSG).
const internalErrorBye = "* BYE Internal error occurred. Refer to server log for more information.\r\n"

const ownWrite = 5 * time.Second

// cacheSource reports whether the client that connected is in cache.sources. An
// address a trusted client forwards in ID or XCLIENT does not count.
func (s *Session) cacheSource() bool {
	a := s.source.Unmap()
	for _, p := range s.d.CacheSources {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// authCache is the auth cache when it applies to this session.
func (s *Session) authCache() *cache.AuthCache {
	if s.d.AuthCache == nil || s.d.AuthCache.TTL() <= 0 || !s.cacheSource() {
		return nil
	}
	return s.d.AuthCache
}

// sessionCacheOn reports whether this IMAP login uses the session cache.
func (s *Session) sessionCacheOn(t *target, user string) bool {
	return t.cacheable(user) && s.sessionCacheApplies()
}

// sessionCacheApplies reports whether this IMAP login would use the session cache
// without the user's fields.
func (s *Session) sessionCacheApplies() bool {
	if s.ln.Proto != protoIMAP || s.d.Pool == nil || !s.d.Pool.Config().On() || !s.cacheSource() {
		return false
	}
	_, ok := s.d.Router.(route.EpochRouter)
	return ok
}

// cacheFields are the auth request's fields that go into the auth cache key: all of
// them except the ones that change on every connection.
func (s *Session) cacheFields() []string {
	var out []string
	for _, p := range s.authParams() {
		switch p.Key {
		case "session", "rport", "real_rport":
			continue
		}
		if p.Flag {
			out = append(out, p.Key)
		} else {
			out = append(out, p.Key+"="+p.Value)
		}
	}
	return out
}

// authCached runs a login with one of the cache's mechanisms. It runs the login with
// auth as the uncached path does, relaying auth's own challenges, and checks the cache
// once it holds the client's whole credential: a hit cancels the auth request and
// replays the cached OK, a miss continues it. A credential the client sent whole as the
// initial response skips auth on a hit.
func (s *Session) authCached(ctx context.Context, ac *cache.AuthCache, mech string, ir *string, io saslIO) (string, *authFail, error) {
	need, steps := saslSteps(mech, ir)
	cached := func() (authclient.Reply, bool) {
		rep, udb, ok := ac.GetLogin(ac.Key(mech, s.cacheFields(), steps))
		// An entry stored before a reload that added or removed the sockets holds
		// another userdb reply than a miss now gets.
		ok = ok && (udb.User != "") == (s.d.Master != nil || s.d.Userdb != nil)
		if ok {
			s.d.Stats.AuthHit()
			s.authFromCache = true
			s.cachedUserdb = udb
			s.answered("OK")
		} else {
			s.d.Stats.AuthMiss()
		}
		s.d.Metrics.AuthCacheLookup(ok)
		return rep, ok
	}
	if len(steps) == need {
		if rep, ok := cached(); ok {
			user, f := s.authOK(rep, nil)
			return user, f, nil
		}
	}
	s.d.Stats.AuthCall()
	s.authStart = time.Now()
	req, rep, err := s.auth().Start(ctx, mech, s.authParams(), ir)
	if err != nil {
		s.log.Warn("auth request failed", "err", err)
		return "", tempFail(), nil
	}
	for {
		rep = withoutPass(rep)
		switch rep.Kind {
		case "OK":
			s.answered("OK")
			user, f := s.authOK(rep, req)
			// Only a reply to the whole credential is cached, with the userdb reply
			// the login's lookup gets, unless a failed login dropped the user since
			// this OK. A reply with proxy is never cached, since whether its host is
			// a backend can change before the next login.
			if f == nil && len(steps) == need && rep.Data == "" && !rep.Has("nologin") && !rep.Has("proxy") {
				k, okRep, m := ac.Key(mech, s.cacheFields(), steps), rep, ac.Mark()
				s.cachePut = func(udb cache.Userdb) { ac.PutLogin(k, user, okRep, udb, m) }
			}
			return user, f, nil
		case "FAIL":
			s.answered("FAIL")
			return "", s.authFAIL(rep), nil
		case "CONT":
		default:
			return "", tempFail(), nil
		}
		if err := io.challenge(rep.Data); err != nil {
			req.Cancel()
			return "", nil, errClientGone
		}
		resp, f, err := io.response()
		if err != nil {
			req.Cancel()
			return "", nil, errClientGone
		}
		if f != nil {
			req.Cancel()
			return "", f, nil
		}
		resp, _, _ = strings.Cut(resp, "\x00")
		if resp == "*" {
			req.Cancel()
			return "", &authFail{res: resAborted, text: abortedMsg}, nil
		}
		if !isBase64(resp) {
			req.Cancel()
			return "", &authFail{res: resAuthFailedReason, text: badBase64Msg}, nil
		}
		steps = append(steps, resp)
		if len(steps) == need {
			if crep, ok := cached(); ok {
				req.Cancel()
				user, f := s.authOK(crep, nil)
				return user, f, nil
			}
		}
		rep, err = req.Continue(ctx, resp)
		if err != nil {
			s.log.Warn("auth request failed", "err", err)
			return "", tempFail(), nil
		}
	}
}

// saslSteps is how many client responses make a credential of mech whole, as the auth
// cache counts them, and the ones the initial response gives: two for LOGIN, the user
// and the password, and one for the others. An empty initial response is no LOGIN
// step: the mechanism asks for the user.
func saslSteps(mech string, ir *string) (int, []string) {
	need := 1
	if mech == mechLOGIN {
		need = 2
	}
	var steps []string
	if ir != nil && (mech != mechLOGIN || *ir != "") {
		steps = append(steps, *ir)
	}
	return need, steps
}

// dropCached drops user's auth cache entries and parked connections after a refused
// login.
func (s *Session) dropCached(user string) {
	if user == "" {
		return
	}
	s.d.Metrics.AuthCacheDropped("login", s.d.AuthCache.DropUser(user))
	if s.d.Pool != nil {
		s.d.Pool.DropUser(user, cache.KillLogin)
	}
}

// loginSource is the client address, local address and port, local name, transport,
// proxy TTL and retained client ID that connectBackend's login sends.
func (s *Session) loginSource() cache.Source {
	return cache.Source{Client: s.client.Addr(), Local: s.local, LocalName: s.localName, TLS: s.endClientTLS(),
		ProxyTTL: s.proxyTTL - 1, ClientID: derefOr(s.clientID)}
}

// imapCachedLogin follows a cache-source IMAP login. With a connection parked for the
// user it answers the login with that connection's login reply and holds the backend
// pick until the first command; without one it dials at once.
func (s *Session) imapCachedLogin(ctx context.Context, tag, user string, tg *target) bool {
	key, b, epoch := tg.key, tg.b, tg.epoch
	if s.proxyTTL > 1 {
		if reply, ok := s.d.Pool.LoginReply(user, b.ID, b.Address, epoch, s.loginSource()); ok {
			tg.done()
			return s.imapHold(ctx, tag, user, key, b, epoch, reply, tg)
		}
	}
	pc := s.d.Pool.Reserve(s.id, user, derefOr(s.virtualUserOrig), b.ID, epoch)
	res, nb, err := s.connectBackend(ctx, user, tg)
	if err != nil {
		pc.Close()
		return s.imapBackendFail(tag, err)
	}
	if s.direct {
		// A redirect led to a host outside the backends, which the session cache keeps
		// nothing for.
		pc.Close()
		if err := s.imapLoginReply(tag, res.Reply, res.Caps); err != nil {
			_ = res.Conn.Close()
			return true
		}
		s.splice(res, nb, user, newTracker(true))
		return true
	}
	pc.Attach(cachedReply(res), s.loginSource(), res.Conn, res.Reader)
	s.d.Stats.SessionMiss()
	s.d.Metrics.Checkout(nb.ID, "none")
	if err := s.imapLoginReply(tag, res.Reply, res.Caps); err != nil {
		pc.Close()
		s.d.Metrics.Park(nb.ID, "other")
		return true
	}
	t := newIMAPTrack()
	t.parkable = s.sameRoute(key, nb, b, epoch)
	t.firstPending = true
	s.cachedSplice(pc, res, nb, user, key, t, "miss")
	return true
}

// sameRoute reports that key still routes to b at epoch, as it did before a dial that
// reached got: only then can the connection park.
func (s *Session) sameRoute(key string, got, b route.Backend, epoch uint64) bool {
	cur, ep, err := s.d.Router.(route.EpochRouter).RouteEpoch(key)
	return err == nil && got == b && cur == b && ep == epoch
}

// imapHold is a login that a parked connection may serve. The client already has the
// login reply; its first command picks the connection by ENABLE set.
func (s *Session) imapHold(ctx context.Context, tag, user, key string, b route.Backend, epoch uint64, reply string, tg *target) bool {
	s.mu.Lock()
	if s.kicked || s.bye.Load() {
		s.mu.Unlock()
		return s.imapBackendFail(tag, &tempError{"session ending"})
	}
	s.user, s.route, s.phase = key, b, phaseHeld
	s.mu.Unlock()
	if err := s.heldLoginReply(tag, reply); err != nil {
		return true
	}
	defer s.loggedIn(user, b, "cache", "held", "auth_cache", s.authFromCache)()
	s.out.setProgress(clientOutputTimeout)
	_ = s.conn.SetWriteDeadline(time.Time{})
	if err := s.conn.SetReadDeadline(time.Now().Add(heldIdle)); err != nil {
		return true
	}
	line, err := peekLine(s.r)
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			_ = s.writeBy("* BYE Disconnected for inactivity.\r\n", time.Now().Add(noticeWait))
		}
		return true
	}
	came := time.Now()
	line = bytes.Clone(line)
	_ = s.conn.SetReadDeadline(time.Time{})
	ctag, name, args, simple := splitCommand(line)
	if name == kwLOGOUT && simple && args == "" {
		_, _ = s.r.Discard(len(line))
		s.d.Stats.SessionHit()
		s.d.Metrics.Checkout(b.ID, "hit")
		s.d.Metrics.IMAPCommand("LOGOUT", "answered")
		_ = s.writeBy("* BYE Logging out\r\n"+ctag+" "+timed("OK Logout completed.", came), time.Now().Add(ownWrite))
		return true
	}
	t := newIMAPTrack()
	want := ""
	var enableArgs []string
	miss := missNone
	if name == kwENABLE {
		if simple && args != "" {
			enableArgs = strings.Split(args, " ")
			want = enableKey(enableArgs)
		} else {
			t.parkable = false
			miss = "enable"
		}
	}
	var pc *cache.Conn
	// One checkout_timeout covers the whole pick; the connections it leaves untried are
	// closed as failed checkouts.
	end := time.Now().Add(s.d.Pool.Config().CheckoutTimeout)
	for t.parkable {
		c := s.d.Pool.Take(user, derefOr(s.virtualUserOrig), b.ID, b.Address, epoch, want, reply, s.loginSource())
		if c == nil {
			break
		}
		if cerr := c.Checkout(time.Until(end)); cerr != nil {
			s.log.Info("a parked backend connection failed its checkout", "conn", c.ID, "user", user, "backend", b.ID, "err", cerr)
			continue
		}
		pc = c
		break
	}
	if pc == nil && t.parkable && s.d.Pool.EnableMismatch(user, b.ID, b.Address, epoch, want, reply, s.loginSource()) {
		miss = "enable"
	}
	if pc != nil {
		cur, ep, routeErr := s.d.Router.(route.EpochRouter).RouteEpoch(key)
		if routeErr != nil || cur.ID != b.ID {
			pc.Close()
			s.d.Metrics.Park(b.ID, "other")
			if routeErr != nil {
				s.d.Metrics.Checkout(b.ID, "none")
			} else {
				s.d.Metrics.Checkout(b.ID, "epoch")
			}
			_ = s.writeBy(internalErrorBye, time.Now().Add(ownWrite))
			return true
		}
		if cur != b || ep != epoch {
			// The backend has a new address, or only the generation moved: the parked
			// connection goes, and a fresh dial to the same backend serves the client.
			pc.Close()
			pc = nil
			miss = "address"
			if ep != epoch {
				miss = "epoch"
			}
		}
	}
	if pc != nil {
		s.d.Stats.SessionHit()
		s.d.Metrics.Checkout(b.ID, "hit")
		s.d.Metrics.Reused(b.ID, pc.ParkedFor())
		res := &backend.Result{Conn: pc.NetConn(), Reader: pc.Reader(), Reply: pc.Reply, Trusted: true}
		t.firstPending = false
		t.enableArgs = enableArgs
		t.enableKey, t.enabled = pc.EnableKey, pc.Enabled
		if name == kwENABLE {
			// The connection already ran this ENABLE: answer it as a fresh one would.
			_, _ = s.r.Discard(len(line))
			out := ""
			if en := enabledReply(enableArgs, pc.Enabled); en != "" {
				out = "* ENABLED " + en + "\r\n"
			}
			s.d.Metrics.IMAPCommand("ENABLE", "answered")
			if s.writeBy(out+ctag+" "+timed("OK Enabled.", came), time.Now().Add(ownWrite)) != nil {
				pc.Close()
				s.d.Metrics.Park(b.ID, "other")
				return true
			}
		}
		s.cachedSplice(pc, res, b, user, key, t, "hit")
		return true
	}
	b0, ep0, rerr := s.routeWant(ctx, key, tg.f.Want)
	var done func()
	if rerr == nil {
		var ok bool
		if done, ok = s.d.Logins.HoldAt(s.d.Router, key, b0); !ok {
			rerr = route.ErrMoving
		}
	}
	if rerr != nil {
		s.log.Warn("closed the session: no usable route for the held login", "user", user, "err", rerr)
		_ = s.writeBy(internalErrorBye, time.Now().Add(ownWrite))
		return true
	}
	pc = s.d.Pool.Reserve(s.id, user, derefOr(s.virtualUserOrig), b0.ID, ep0)
	nt := *tg
	nt.b, nt.epoch, nt.done = b0, ep0, done
	res, nb, err := s.connectBackend(ctx, user, &nt)
	if err != nil {
		pc.Close()
		_ = s.writeBy(internalErrorBye, time.Now().Add(ownWrite))
		return true
	}
	if s.direct {
		s.log.Warn("closed the session: the backend redirected the login to a host outside the backends, after the client got a parked connection's login reply", "user", user, "addr", nb.Address)
		_ = res.Conn.Close()
		pc.Close()
		_ = s.writeBy(internalErrorBye, time.Now().Add(ownWrite))
		return true
	}
	pc.Attach(cachedReply(res), s.loginSource(), res.Conn, res.Reader)
	if cachedReply(res) != reply {
		s.log.Warn("closed the session: the backend's login reply differs from the parked one the client got", "user", user, "backend", nb.ID)
		pc.Close()
		s.d.Metrics.Park(nb.ID, "other")
		s.d.Pool.DropUser(user, cache.KillReply)
		_ = s.writeBy(internalErrorBye, time.Now().Add(ownWrite))
		return true
	}
	s.d.Stats.SessionMiss()
	s.d.Metrics.Checkout(nb.ID, miss)
	if !s.sameRoute(key, nb, b0, ep0) {
		t.parkable = false
	}
	t.firstPending = true
	s.cachedSplice(pc, res, nb, user, key, t, "miss")
	return true
}

// timed ends a tagged reply that dovproxy writes itself after login the way the imap
// process ends its own (client_cmd_append_timing_stats): " (<run> + <wait> secs)." in
// place of the final period, each in milliseconds rounded up. dovproxy's own work takes
// under a millisecond, so run is 0.001 and wait is the rest of the time since the
// command came.
func timed(text string, came time.Time) string {
	ms := int64((time.Since(came) + time.Millisecond - 1) / time.Millisecond)
	wait := max(ms-1, 0)
	return fmt.Sprintf("%s (0.001 + %d.%03d secs).\r\n", strings.TrimSuffix(text, "."), wait/1000, wait%1000)
}

// peekLine returns the next line from r without taking it, or as much as the buffer
// holds when it has no line end.
func peekLine(r *bufio.Reader) ([]byte, error) {
	for {
		buf, _ := r.Peek(r.Buffered())
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			return buf[:i+1], nil
		}
		if r.Buffered() >= r.Size() {
			return buf, nil
		}
		if _, err := r.Peek(r.Buffered() + 1); err != nil {
			return nil, err
		}
	}
}

// splitCommand reads a whole command line. simple is true when the line ended, has no
// literal, and every argument is an atom.
func splitCommand(line []byte) (tag, name, args string, simple bool) {
	if len(line) == 0 || line[len(line)-1] != '\n' {
		return "", "", "", false
	}
	l := strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
	tag, rest, _ := strings.Cut(l, " ")
	if !validTag(tag) {
		return "", "", "", false
	}
	name, args, _ = strings.Cut(rest, " ")
	name = asciiUpper(name)
	simple = true
	if args != "" {
		for _, a := range strings.Split(args, " ") {
			if !isAtom(a) {
				simple = false
			}
		}
	}
	return tag, name, args, simple
}

// validTag follows IMAP's tag: astring characters other than '+'.
func validTag(t string) bool {
	if t == "" {
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`(){%*"\+`, c) >= 0 {
			return false
		}
	}
	return true
}

func isAtom(a string) bool {
	if a == "" {
		return false
	}
	for i := 0; i < len(a); i++ {
		c := a[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`(){%*"\]`, c) >= 0 {
			return false
		}
	}
	return true
}

// enableKey is an ENABLE set: the capabilities in upper case, sorted, once each.
func enableKey(args []string) string {
	u := make([]string, 0, len(args))
	for _, a := range args {
		u = append(u, asciiUpper(a))
	}
	slices.Sort(u)
	return strings.Join(slices.Compact(u), " ")
}

// enabledReply is cmd_enable's list for a repeat of an ENABLE that turned on enabled:
// the requested names that are on, in request order and in upper case, a name as often
// as the request repeats it, since client_enable is true for a feature already on.
func enabledReply(args, enabled []string) string {
	var out []string
	for _, a := range args {
		if u := asciiUpper(a); slices.Contains(enabled, u) {
			out = append(out, u)
		}
	}
	return strings.Join(out, " ")
}

type pendKind int

const (
	pSelect pendKind = iota + 1
	pUnselect
	pEnable
	pCompress
)

// imapTrack is what a cache-source session knows of its backend connection's state. A
// connection parks only when every command was understood.
type imapTrack struct {
	mu          sync.Mutex
	outstanding map[string]int
	pending     map[string]pendKind
	// firstPending is true until the first command after login; only that one may be
	// ENABLE, so the connection's ENABLE set is known.
	firstPending bool
	enableTag    string
	enableArgs   []string
	enableKey    string
	enabled      []string
	selected     bool
	parkable     bool
	// why is the first reason the metrics name that made the connection unparkable.
	why        string
	expectDone bool
	// openTag is a command still coming in after a literal.
	openTag string
	// literal holds the open commands that carried a literal, true for APPEND.
	literal   map[string]bool
	clientRaw atomic.Bool
	logout    bool
	logoutTag string
	logoutAt  time.Time
	// logoutLine is the held LOGOUT as the client sent it.
	logoutLine []byte
	// parking: the response side took the connection for parking; answered: the client
	// got its LOGOUT reply; passed: the response side sent the held LOGOUT to the
	// backend; clientGone: the client side ended.
	parking    bool
	answered   bool
	passed     bool
	clientGone bool
}

func newIMAPTrack() *imapTrack {
	return &imapTrack{outstanding: map[string]int{}, pending: map[string]pendKind{}, literal: map[string]bool{}, parkable: true}
}

type cmdAction int

const (
	cmdForward cmdAction = iota
	cmdRawAfter
	cmdLogout
)

// literalCmds are the commands Dovecot 2.4.5's imap process starts with
// client_read_args(cmd, 0, 0, ...), so it reads every argument of the line, a literal
// included, or ends the command with BAD, and APPEND, which reads its literals with its
// own parser and ends with OK only when it read them all. Every other command may leave
// a literal unread (cmd_noop reads no arguments; cmd_delete reads one and skips the rest
// of the line), so its bytes would be commands to Dovecot.
var literalCmds = map[string]bool{"SELECT": true, "EXAMINE": true, "SEARCH": true, "FETCH": true, "STORE": true, "LIST": true,
	"LSUB": true, "XLIST": true, "SORT": true, "THREAD": true, "ID": true, "GETMETADATA": true, "UID SEARCH": true,
	"UID FETCH": true, "UID STORE": true, "UID SORT": true, "UID THREAD": true, "APPEND": true}

// onCommand takes the first line of a client command, with literal set when the line
// ends in one and bareCR when it has a CR other than right before its LF.
func (t *imapTrack) onCommand(head []byte, literal, truncated, bareCR bool) (cmdAction, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	line, whole := strings.CutSuffix(string(head), "\n")
	if whole {
		line = strings.TrimSuffix(line, "\r")
	}
	if t.expectDone {
		t.expectDone = false
		if asciiUpper(line) == "DONE" && !literal {
			return cmdForward, false
		}
		t.parkable = false
		return cmdRawAfter, false
	}
	tag, rest, _ := strings.Cut(line, " ")
	if !validTag(tag) || rest == "" || truncated && !strings.Contains(rest, " ") || bareCR {
		if bareCR {
			t.refuse("raw_cr")
		}
		t.parkable = false
		t.firstPending = false
		return cmdRawAfter, false
	}
	name, args, _ := strings.Cut(rest, " ")
	name = asciiUpper(name)
	if t.outstanding[tag] > 0 {
		t.parkable = false
	}
	first := t.firstPending
	t.firstPending = false
	if name == kwLOGOUT && !literal && args == "" && t.parkable && !t.clientRaw.Load() {
		t.logout, t.logoutTag, t.logoutAt, t.logoutLine = true, tag, time.Now(), bytes.Clone(head)
		return cmdLogout, false
	}
	t.outstanding[tag]++
	if literal {
		full := name
		if sub, _, _ := strings.Cut(args, " "); name == "UID" {
			full += " " + asciiUpper(sub)
		}
		if !literalCmds[full] {
			t.parkable = false
			return cmdRawAfter, false
		}
		t.openTag = tag
		t.literal[tag] = full == "APPEND"
	}
	isEnable := false
	switch name {
	case "SELECT", "EXAMINE":
		t.pending[tag] = pSelect
	case "UNSELECT", "CLOSE":
		t.pending[tag] = pUnselect
	case kwENABLE:
		isEnable = true
		simple := !literal && !truncated && args != ""
		for _, a := range strings.Split(args, " ") {
			simple = simple && isAtom(a)
		}
		if first && simple {
			t.pending[tag] = pEnable
			t.enableTag = tag
			t.enableArgs = strings.Split(args, " ")
		} else {
			t.parkable = false
		}
	case "COMPRESS":
		t.pending[tag] = pCompress
		t.refuse("compress_notify")
		return cmdRawAfter, false
	case kwNOTIFY:
		t.refuse("compress_notify")
	case "IDLE":
		t.expectDone = true
	}
	return cmdForward, isEnable
}

// refuse makes the connection unparkable for why, which the metrics keep when it is the
// first reason. The caller holds t.mu.
func (t *imapTrack) refuse(why string) {
	if t.parkable {
		t.why = why
	}
	t.parkable = false
}

// refusal is the park result of a session that did not park.
func (t *imapTrack) refusal() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return cmp.Or(t.why, "other")
}

// commandDone marks the end of the command whose first line came last.
func (t *imapTrack) commandDone() {
	t.mu.Lock()
	t.openTag = ""
	t.mu.Unlock()
}

// modseqWords enable CONDSTORE on a Dovecot connection without ENABLE.
var modseqWords = [][]byte{[]byte("CONDSTORE"), []byte("QRESYNC"), []byte("CHANGEDSINCE"), []byte("MODSEQ")}

// scanModseq keeps a connection out of the cache when a command may have turned on
// CONDSTORE that its ENABLE set does not have.
func (t *imapTrack) scanModseq(b []byte) {
	u := []byte(asciiUpper(string(b)))
	for _, w := range modseqWords {
		if bytes.Contains(u, w) {
			t.mu.Lock()
			if !slices.ContainsFunc(t.enableArgs, func(a string) bool {
				a = asciiUpper(a)
				return a == "CONDSTORE" || a == "QRESYNC"
			}) {
				t.parkable = false
			}
			t.mu.Unlock()
			return
		}
	}
}

// onResponse takes one whole response line, without its literals, and returns true
// when the backend's stream turns compressed after it.
func (t *imapTrack) onResponse(head []byte) bool {
	line := strings.TrimSuffix(strings.TrimSuffix(string(head), "\n"), "\r")
	t.mu.Lock()
	defer t.mu.Unlock()
	if strings.HasPrefix(line, "+") {
		return false
	}
	if rest, ok := strings.CutPrefix(line, "* "); ok || line == "*" {
		word, args, _ := strings.Cut(rest, " ")
		switch asciiUpper(word) {
		case "BYE":
			t.parkable = false
		case "ENABLED":
			if t.enableTag != "" && t.outstanding[t.enableTag] > 0 && args != "" {
				for _, a := range strings.Split(args, " ") {
					t.enabled = append(t.enabled, asciiUpper(a))
				}
			}
		}
		return false
	}
	tag, rest, _ := strings.Cut(line, " ")
	status, _, _ := strings.Cut(rest, " ")
	status = asciiUpper(status)
	if t.outstanding[tag] == 0 {
		t.parkable = false
		return false
	}
	if t.outstanding[tag]--; t.outstanding[tag] == 0 {
		delete(t.outstanding, tag)
	}
	if status == "BAD" {
		t.parkable = false
	}
	if tag == t.openTag {
		// The command ended before its literal came: stop following the client.
		t.openTag = ""
		t.parkable = false
		t.clientRaw.Store(true)
	}
	if app, ok := t.literal[tag]; ok {
		// An APPEND that read all of its literals ends with OK.
		delete(t.literal, tag)
		if app && status != "OK" {
			t.parkable = false
		}
	}
	kind := t.pending[tag]
	delete(t.pending, tag)
	switch kind {
	case pSelect:
		switch status {
		case "OK":
			t.selected = true
		case "NO":
			t.selected = false
		}
	case pUnselect:
		if status == "OK" {
			t.selected = false
		}
	case pEnable:
		if status == "OK" {
			t.enableKey = enableKey(t.enableArgs)
		} else {
			t.parkable = false
		}
		t.enableTag = ""
	case pCompress:
		return status == "OK"
	}
	return false
}

// logoutReady reports a LOGOUT that every earlier command has answered.
func (t *imapTrack) logoutReady() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.logout && len(t.outstanding) == 0
}

// respParser follows the backend's response stream: line starts, literals and the
// first part of every response line.
type respParser struct {
	t         *imapTrack
	lineStart bool
	remain    int64
	head      []byte
	headDone  bool
	tail      []byte
	raw       bool
}

const maxHead = 1024

func appendCap(dst, src []byte, max int) []byte {
	if room := max - len(dst); room > 0 {
		dst = append(dst, src[:min(len(src), room)]...)
	}
	return dst
}

func appendTail(tail, seg []byte) []byte {
	tail = append(tail, seg...)
	if len(tail) > 32 {
		tail = append(tail[:0], tail[len(tail)-32:]...)
	}
	return tail
}

func (p *respParser) feed(b []byte) {
	for len(b) > 0 && !p.raw {
		if p.remain > 0 {
			n := min(int64(len(b)), p.remain)
			p.remain -= n
			b = b[n:]
			continue
		}
		i := bytes.IndexByte(b, '\n')
		seg := b
		if i >= 0 {
			seg = b[:i+1]
		}
		b = b[len(seg):]
		if !p.headDone {
			p.head = appendCap(p.head, seg, maxHead)
		}
		p.tail = appendTail(p.tail, seg)
		p.lineStart = false
		if i < 0 {
			continue
		}
		if n, ok := trailingLiteral(p.tail[:len(p.tail)-1]); ok {
			p.remain = n
			p.headDone = true
			p.tail = p.tail[:0]
			continue
		}
		p.raw = p.t.onResponse(p.head)
		p.head, p.headDone, p.tail, p.lineStart = p.head[:0], false, p.tail[:0], true
	}
}

// safe reports a response boundary.
func (p *respParser) safe() bool { return !p.raw && p.lineStart && p.remain == 0 }

// cacheCommands copies the client's commands to the backend and follows them. It
// returns logout true when it held back a LOGOUT for the session cache.
func (s *Session) cacheCommands(t *imapTrack, r *bufio.Reader, w io.Writer) (bool, error) {
	var head, tail, carry []byte
	var remain int64
	lineStart, inCmd, firstLine, isEnable, bareCR, heldCR := true, false, false, false, false, false
	for {
		if t.clientRaw.Load() {
			_, err := io.Copy(w, r)
			return false, err
		}
		if remain > 0 {
			n, err := io.CopyN(w, r, remain)
			remain -= n
			if err != nil {
				return false, err
			}
			lineStart = false
			continue
		}
		seg, err := r.ReadSlice('\n')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			if len(seg) > 0 {
				_, _ = w.Write(seg)
			}
			return false, err
		}
		full := err == nil
		if lineStart && !inCmd {
			head, carry, firstLine, isEnable, bareCR, heldCR = head[:0], carry[:0], true, false, false, false
		}
		if firstLine {
			head = appendCap(head, seg, maxHead)
			body := seg
			if full {
				body = body[:len(body)-1]
			}
			bareCR = bareCR || heldCR && len(body) > 0
			heldCR = !full && bytes.HasSuffix(body, []byte("\r"))
			bareCR = bareCR || bytes.IndexByte(bytes.TrimSuffix(body, []byte("\r")), '\r') >= 0
		}
		tail = appendTail(tail, seg)
		lineStart = full
		action := cmdForward
		if full {
			end := bytes.TrimSuffix(tail, []byte("\n"))
			n, lit := trailingLiteral(end)
			if firstLine {
				firstLine = false
				action, isEnable = t.onCommand(head, lit, len(head) >= maxHead, bareCR)
			}
			if lit {
				remain, inCmd = n, true
			} else {
				inCmd = false
				t.commandDone()
				// Dovecot may read a literal here that trailingLiteral does not take for
				// one, such as {} or a size padded past the tail.
				if bytes.HasSuffix(bytes.TrimSuffix(end, []byte("\r")), []byte("}")) {
					t.mu.Lock()
					t.parkable = false
					t.mu.Unlock()
					if action == cmdForward {
						action = cmdRawAfter
					}
				}
			}
		}
		if !isEnable {
			// A word may start in the segment before this one.
			t.scanModseq(append(carry, seg...))
		}
		carry = append(carry[:0], seg[max(0, len(seg)-16):]...)
		if full {
			tail = tail[:0]
		}
		if action == cmdLogout {
			return true, nil
		}
		if _, err := w.Write(seg); err != nil {
			return false, err
		}
		if action == cmdRawAfter {
			t.clientRaw.Store(true)
		}
	}
}

// cachedSplice is the splice of a cache-source session. It follows both streams, answers
// the client's LOGOUT itself and parks the connection when every command was
// understood; otherwise it is a plain splice that closes both ends. A LOGOUT it held
// for a session that turned unparkable goes to the backend as the client sent it.
func (s *Session) cachedSplice(pc *cache.Conn, res *backend.Result, b route.Backend, user, key string, t *imapTrack, how string) {
	defer s.loggedIn(user, b, "cache", how, "conn", pc.ID, "auth_cache", s.authFromCache)()
	s.mu.Lock()
	if s.bye.Load() || s.kicked {
		s.mu.Unlock()
		pc.Close()
		s.d.Metrics.Park(b.ID, "other")
		return
	}
	s.phase = phaseSpliced
	s.backend = res.Conn
	s.mu.Unlock()
	s.out.setProgress(clientOutputTimeout)
	_ = s.conn.SetDeadline(time.Time{})
	toBackend := &progressConn{Conn: res.Conn, d: backendProgress(res.Conn, s.d.Dialer.Keepalive.UserTimeout)}
	_ = toBackend.Conn.SetWriteDeadline(time.Time{})
	done := make(chan struct{})
	// decided closes when the response side answers the held LOGOUT, sends it to the
	// backend, or stops.
	decided := make(chan struct{})
	decide := sync.OnceFunc(func() { close(decided) })
	go func() {
		defer close(done)
		logout, _ := s.cacheCommands(t, s.r, toBackend)
		if !logout {
			_ = res.Conn.Close()
			return
		}
		t.mu.Lock()
		if !t.parking && !t.passed {
			// Wake the response side, which may sit in a read with nothing outstanding.
			_ = res.Conn.SetReadDeadline(time.Unix(1, 0))
		}
		t.mu.Unlock()
		// What the client sends after the LOGOUT stays in s.r until the response side
		// decides. The client may give up before every reply came: then nothing parks.
		gone := false
	wait:
		for {
			select {
			case <-decided:
				break wait
			default:
			}
			n := s.r.Buffered()
			if n >= s.r.Size() {
				// The client sent a buffer's worth after its LOGOUT: it goes to the
				// backend now, as in a plain splice, unless the connection parks.
				t.mu.Lock()
				if !t.parking && !t.passed {
					t.parkable, t.logout, t.passed = false, false, true
					_, _ = toBackend.Write(t.logoutLine)
				}
				passed := t.passed
				t.mu.Unlock()
				if !passed {
					<-decided
				}
				break
			}
			if _, err := s.r.Peek(n + 1); err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					// The response side's wake after it sent the LOGOUT.
					<-decided
					break
				}
				gone = true
				break
			}
		}
		t.mu.Lock()
		t.clientGone = t.clientGone || gone
		passed, answered := t.passed, t.answered
		t.mu.Unlock()
		switch {
		case passed:
			_ = s.raw.SetReadDeadline(time.Time{})
			_, _ = io.Copy(toBackend, s.r)
			_ = res.Conn.Close()
		case answered:
			_, _ = io.Copy(io.Discard, s.r)
		default:
			_ = res.Conn.Close()
		}
	}()
	rp := &respParser{t: t, lineStart: true}
	ctr := newTracker(true)
	ctr.imap = true
	defer ctr.close()
	buf := make([]byte, 32*1024)
	sendBye, park := false, false
read:
	for {
		n, err := res.Reader.Read(buf)
		if n > 0 {
			rp.feed(buf[:n])
			ctr.feed(buf[:n])
			if _, werr := s.conn.Write(buf[:n]); werr != nil {
				break
			}
		}
		switch {
		case s.bye.Load():
			if !ctr.deflating() && rp.safe() || ctr.deflating() && ctr.safe() {
				sendBye = true
				break read
			}
			end := time.Unix(0, s.byeAt.Load()).Add(byeFollow)
			if !time.Now().Before(end) {
				break read
			}
			_ = res.Conn.SetReadDeadline(end)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				continue
			}
		case rp.safe() && t.logoutReady():
			t.mu.Lock()
			switch {
			case t.clientGone:
			case t.parkable:
				t.parking = true
				t.answered = true
				park = true
			default:
				// Dovecot answers the LOGOUT, or ends the session itself. The wake ends
				// the client side's wait, which may hold bytes that follow the LOGOUT.
				t.logout = false
				t.passed = true
				_, _ = toBackend.Write(t.logoutLine)
				_ = s.raw.SetReadDeadline(time.Unix(1, 0))
			}
			passed := t.passed
			t.mu.Unlock()
			if park || passed {
				decide()
			}
			if park {
				break read
			}
			if passed && errors.Is(err, os.ErrDeadlineExceeded) {
				_ = res.Conn.SetReadDeadline(time.Time{})
				if s.bye.Load() {
					_ = res.Conn.SetReadDeadline(time.Unix(1, 0))
				}
				continue
			}
		case errors.Is(err, os.ErrDeadlineExceeded):
			_ = res.Conn.SetReadDeadline(time.Time{})
			if s.bye.Load() || rp.safe() && t.logoutReady() {
				_ = res.Conn.SetReadDeadline(time.Unix(1, 0))
			}
			continue
		}
		if err != nil {
			break
		}
	}
	decide()
	if park {
		_ = res.Conn.SetReadDeadline(time.Time{})
		t.mu.Lock()
		tag, parkable, selected, came := t.logoutTag, t.parkable, t.selected, t.logoutAt
		pc.EnableKey, pc.Enabled = t.enableKey, slices.Clone(t.enabled)
		t.mu.Unlock()
		s.d.Metrics.IMAPCommand("LOGOUT", "answered")
		// The client gets its LOGOUT reply even when a drain began since, as Bye writes.
		s.wmu.Lock()
		_ = s.conn.SetWriteDeadline(time.Now().Add(ownWrite))
		_, _ = io.WriteString(s.conn, "* BYE Logging out\r\n"+tag+" "+timed("OK Logout completed.", came))
		s.wmu.Unlock()
		_ = s.raw.Close()
		<-done
		s.mu.Lock()
		kicked := s.kicked
		// The connection is the pool's or closed from here on.
		s.backend = nil
		s.mu.Unlock()
		cur, ep, err := s.d.Router.(route.EpochRouter).RouteEpoch(key)
		parked := false
		if parkable && !kicked && !s.bye.Load() && err == nil && cur == b && ep == pc.Epoch {
			pc.Address = b.Address
			parked = s.d.Pool.Park(pc, selected)
		} else {
			pc.Close()
			s.d.Metrics.Park(b.ID, t.refusal())
		}
		s.log.Info("disconnected", "user", user, "backend", b.ID, "conn", pc.ID, "parked", parked)
		return
	}
	if sendBye {
		_ = s.conn.SetWriteDeadline(time.Now().Add(ownWrite))
		_, _ = s.conn.Write(ctr.bye(byeLine(s.ln.Proto, true)))
	}
	_ = res.Conn.Close()
	_ = s.raw.Close()
	<-done
	pc.Close()
	s.d.Metrics.Park(b.ID, t.refusal())
	s.log.Info("disconnected", "user", user, "backend", b.ID, "conn", pc.ID, "parked", false)
}
