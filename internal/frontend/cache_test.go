package frontend

import (
	"bufio"
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/cache"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
)

// cacheAuth is a fake auth server for the cache tests: PLAIN, LOGIN, XOAUTH2 and a
// stand-in SCRAM-SHA-256, against passwords the test can change.
type cacheAuth struct {
	mu      sync.Mutex
	pass    map[string]string
	extra   map[string]string
	auths   int
	cancels int
	fields  []string
	// rename gives a login name the user an OK reply names, as a passdb that changes
	// the name only when the password matches does.
	rename map[string]string
	// format gives the name auth_username_format makes of a login name. A FAIL names
	// it and carries the login name in original_user, as Dovecot does when they differ.
	format map[string]string
	// refuseBegin fails every request at AUTH, before any challenge, as Dovecot auth
	// does without a client certificate it requires.
	refuseBegin bool
	// userdb holds the fields of each user's master REQUEST reply, tab-separated, and
	// userdbName the name the reply gives where it is not the user's.
	userdb     map[string]string
	userdbName map[string]string
	// onUserdb runs once, before the next REQUEST reply.
	onUserdb func()
	logins
}

func (a *cacheAuth) userdbFields(user string) (string, string) {
	a.mu.Lock()
	f := a.onUserdb
	a.onUserdb = nil
	a.mu.Unlock()
	if f != nil {
		f()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return cmp.Or(a.userdbName[user], user), a.userdb[user]
}

var (
	loginUserPrompt = b64("Username:")
	loginPassPrompt = b64("Password:")
)

func (a *cacheAuth) canceled() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cancels
}

func (a *cacheAuth) setPass(user, pass string) {
	a.mu.Lock()
	a.pass[user] = pass
	a.mu.Unlock()
}

func (a *cacheAuth) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.auths
}

func (a *cacheAuth) verdict(id, user, pass string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p, ok := a.pass[user]; ok && p == pass {
		ex := ""
		if e := a.extra[user]; e != "" {
			ex = "\t" + e
		}
		if r := a.rename[user]; r != "" {
			return "OK\t" + id + "\tuser=" + r + "\toriginal_user=" + user + ex + "\n"
		}
		return "OK\t" + id + "\tuser=" + user + ex + "\n"
	}
	if f := a.format[user]; f != "" {
		return "FAIL\t" + id + "\tuser=" + f + "\toriginal_user=" + user + "\n"
	}
	return "FAIL\t" + id + "\tuser=" + user + "\n"
}

func serveCacheAuth(t *testing.T, a *cacheAuth) string {
	path := filepath.Join(t.TempDir(), "auth-client")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				if _, err := io.WriteString(c, "VERSION\t1\t4\nMECH\tPLAIN\tplaintext\nMECH\tLOGIN\tplaintext\nMECH\tXOAUTH2\nMECH\tOAUTHBEARER\n"+
					"MECH\tSCRAM-SHA-256\tmutual-auth\nSPID\t1\nCUID\t1\nCOOKIE\t"+loginCookie+"\nDONE\n"); err != nil {
					return
				}
				r := bufio.NewReader(c)
				state := map[string][]string{}
				var cpid string
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					f := strings.Split(strings.TrimSuffix(l, "\n"), "\t")
					if f[0] == "CPID" && len(f) > 1 {
						cpid = f[1]
					}
					if len(f) < 2 {
						continue
					}
					id := f[1]
					switch f[0] {
					case "AUTH":
						a.mu.Lock()
						a.auths++
						a.fields = f[3:]
						refuse := a.refuseBegin
						a.mu.Unlock()
						if refuse {
							if _, err := io.WriteString(c, "FAIL\t"+id+"\treason=Client didn't present valid SSL certificate\n"); err != nil {
								return
							}
							continue
						}
						mech := f[2]
						resp, has := "", false
						for _, kv := range f[3:] {
							if v, ok := strings.CutPrefix(kv, "resp="); ok {
								resp, has = authclient.Unescape(v), true
							}
						}
						state[id] = []string{mech}
						if has {
							state[id] = append(state[id], resp)
						}
					case "CONT":
						state[id] = append(state[id], f[2])
					case "CANCEL":
						a.mu.Lock()
						a.cancels++
						a.mu.Unlock()
						delete(state, id)
						continue
					default:
						continue
					}
					st := state[id]
					mech, steps := st[0], st[1:]
					dec := func(s string) string { b, _ := base64.StdEncoding.DecodeString(s); return string(b) }
					var out string
					switch mech {
					case "PLAIN":
						if len(steps) == 0 {
							out = "CONT\t" + id + "\t\n"
							break
						}
						p := strings.Split(dec(steps[0]), "\x00")
						if len(p) != 3 {
							out = "FAIL\t" + id + "\n"
							break
						}
						out = a.verdict(id, p[1], p[2])
					case "LOGIN":
						switch {
						case len(steps) == 0 || len(steps) == 1 && steps[0] == "":
							state[id] = []string{mech}
							out = "CONT\t" + id + "\t" + loginUserPrompt + "\n"
						case len(steps) == 1 && strings.Contains(dec(steps[0]), " "):
							// auth_username_chars has no space: LOGIN fails at the name.
							out = "FAIL\t" + id + "\tuser=" + dec(steps[0]) + "\n"
						case len(steps) == 1:
							out = "CONT\t" + id + "\t" + loginPassPrompt + "\n"
						default:
							out = a.verdict(id, dec(steps[0]), dec(steps[1]))
						}
					case "XOAUTH2":
						if len(steps) == 0 {
							out = "CONT\t" + id + "\t\n"
							break
						}
						kv := strings.Split(dec(steps[0]), "\x01")
						u := strings.TrimPrefix(kv[0], "user=")
						tok := ""
						if len(kv) > 1 {
							tok = strings.TrimPrefix(kv[1], "auth=Bearer ")
						}
						out = a.verdict(id, u, tok)
					case "SCRAM-SHA-256":
						if len(steps) < 2 {
							out = "CONT\t" + id + "\tc2VydmVy\n"
						} else {
							out = a.verdict(id, "alice@example.com", "lab-alice-pass")
						}
					}
					if rest, ok := strings.CutPrefix(out, "OK\t"+id+"\tuser="); ok {
						u, _, _ := strings.Cut(strings.TrimSuffix(rest, "\n"), "\t")
						a.add(cpid, id, u)
					}
					if _, err := io.WriteString(c, out); err != nil {
						return
					}
				}
			}()
		}
	}()
	return path
}

// imapFake is a backend that answers what the session cache uses the way Dovecot does.
type imapFake struct {
	mu        sync.Mutex
	conns     int
	ended     int
	lines     []string
	stallDone atomic.Bool
	open      []net.Conn
	// capExtra goes into the login reply's CAPABILITY, so logins can get different
	// replies; refuseLogin refuses the master login; slowLogin and slowDone delay the
	// login reply and the IDLE's tagged OK.
	capExtra    atomic.Value
	refuseLogin atomic.Bool
	slowLogin   atomic.Int64
	slowDone    atomic.Int64
	// onLogin runs before the reply to the master login; redirect, when set, is the
	// imap URL its REFERRAL names.
	onLogin  atomic.Value
	redirect atomic.Value
}

func (f *imapFake) all() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.lines...)
}

func (f *imapFake) nconns() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns
}

// has counts lines on connection n (0 for any) that end with s.
func (f *imapFake) has(n int, s string) int {
	k := 0
	for _, l := range f.all() {
		c, line, _ := strings.Cut(l, ": ")
		if (n == 0 || c == "c"+strconv.Itoa(n)) && strings.HasSuffix(line, s) {
			k++
		}
	}
	return k
}

func startIMAPFake(t *testing.T) (*imapFake, int) {
	return startIMAPFakeOn(t, "127.0.0.1:0")
}

func startIMAPFakeOn(t *testing.T, addr string) (*imapFake, int) {
	f := &imapFake{}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		f.mu.Lock()
		for _, c := range f.open {
			_ = c.Close()
		}
		f.mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns++
			n := f.conns
			f.open = append(f.open, c)
			f.mu.Unlock()
			go f.serve(c, n)
		}
	}()
	return f, ln.Addr().(*net.TCPAddr).Port
}

func (f *imapFake) serve(c net.Conn, n int) {
	defer func() {
		_ = c.Close()
		f.mu.Lock()
		f.ended++
		f.mu.Unlock()
	}()
	r := bufio.NewReader(c)
	raw := func(s string) {
		if _, err := io.WriteString(c, s); err != nil {
			_ = c.Close()
		}
	}
	send := func(s string) { raw(s + "\r\n") }
	send("* OK [CAPABILITY IMAP4rev1 SASL-IR ID ENABLE IDLE] ready")
	enabled := map[string]bool{}
	idleTag := ""
	selected := false
	bad := 0
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		l = strings.TrimRight(l, "\r\n")
		f.mu.Lock()
		f.lines = append(f.lines, "c"+strconv.Itoa(n)+": "+l)
		f.mu.Unlock()
		if l == "DONE" {
			time.Sleep(time.Duration(f.slowDone.Load()))
			if !f.stallDone.Load() {
				send(idleTag + " OK Idle completed.")
			}
			idleTag = ""
			continue
		}
		if idleTag != "" {
			// cmd_idle ends IDLE on any other line.
			send(idleTag + " BAD Expected DONE.")
			idleTag = ""
			continue
		}
		tag, rest, _ := strings.Cut(l, " ")
		cmd, args, _ := strings.Cut(rest, " ")
		// imap_parser_read_next_atom ends the name at a CR too.
		cmd, _, _ = strings.Cut(cmd, "\r")
		switch strings.ToUpper(cmd) {
		case "ID":
			send("* ID NIL")
			send(tag + " OK Trusted ID completed.")
		case "AUTHENTICATE":
			if h, _ := f.onLogin.Load().(func()); h != nil {
				h()
			}
			time.Sleep(time.Duration(f.slowLogin.Load()))
			if u, _ := f.redirect.Load().(string); u != "" {
				send(tag + " NO [REFERRAL " + u + "] Go there")
				continue
			}
			if f.refuseLogin.Load() {
				send(tag + " NO [AUTHENTICATIONFAILED] Authentication failed.")
				continue
			}
			extra, _ := f.capExtra.Load().(string)
			send(tag + " OK [CAPABILITY IMAP4rev1 ENABLE IDLE UNSELECT CONDSTORE QRESYNC" + extra + "] Logged in")
		case "ENABLE":
			// cmd_enable lists every name client_enable takes, one already on too.
			var on []string
			for _, a := range strings.Fields(args) {
				u := strings.ToUpper(a)
				if u == "QRESYNC" || u == "CONDSTORE" || u == "UTF8=ACCEPT" {
					enabled[u] = true
					on = append(on, u)
				}
			}
			if len(on) > 0 {
				send("* ENABLED " + strings.Join(on, " "))
			}
			send(tag + " OK Enabled.")
		case "SELECT", "EXAMINE":
			if braceInAtom.MatchString(args) {
				// is_valid_atom_char refuses the brace. The pause lets the session hold
				// the LOGOUT that follows before the BAD comes.
				time.Sleep(200 * time.Millisecond)
				send(tag + " BAD Error in IMAP command " + strings.ToUpper(cmd) + ": Invalid characters in atom")
				continue
			}
			selected = true
			send("* 2 EXISTS")
			send(tag + " OK [READ-WRITE] Select completed.")
		case "UNSELECT", "CLOSE":
			selected = false
			send(tag + " OK Unselect completed.")
		case "CHECK":
			if selected {
				send(tag + " OK Check completed.")
			} else {
				send(tag + " BAD No mailbox selected.")
			}
		case "DELETE":
			name, _, _ := strings.Cut(args, " ")
			send(tag + " NO [NONEXISTENT] Mailbox doesn't exist: " + name)
		case "LIST":
			// client_read_args reads every literal, then the rest of the line.
			extra := false
			for {
				size, plus, ok := fakeLiteral(args)
				if !ok {
					break
				}
				if !plus {
					send("+ OK")
				}
				if _, err := io.CopyN(io.Discard, r, int64(size)); err != nil {
					return
				}
				rest, _ := r.ReadString('\n')
				args = strings.TrimRight(rest, "\r\n")
				extra = args != ""
			}
			if extra {
				send(tag + " BAD Error in IMAP command LIST: Extra arguments.")
				continue
			}
			send(tag + " OK List completed.")
		case "IDLE":
			idleTag = tag
			send("+ idling")
		case "NOOP", "NOTIFY":
			send(tag + " OK " + cmd + " completed.")
		case "SLOW":
			time.Sleep(300 * time.Millisecond)
			send("* 1 FETCH (FLAGS ())")
			send(tag + " OK Slow completed.")
		case "STUCK":
		case "FETCHLIT":
			lit := tag + " OK fake\r\n"
			raw("* 1 FETCH (BODY[] {" + strconv.Itoa(len(lit)) + "}\r\n" + lit + ")\r\n")
			send(tag + " OK Fetch completed.")
		case "APPEND":
			if strings.HasSuffix(args, "{999}") {
				send(tag + " NO [TOOBIG] Too big.")
				continue
			}
			i := strings.LastIndexByte(args, '{')
			size, _ := strconv.Atoi(strings.Trim(args[i+1:], "{}+"))
			if !strings.HasSuffix(args, "+}") {
				send("+ OK")
			}
			if _, err := io.CopyN(io.Discard, r, int64(size)); err != nil {
				return
			}
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			if strings.HasPrefix(args, "NOSUCH ") {
				// A missing mailbox: Dovecot eats a non-synchronizing literal and says NO.
				send(tag + " NO [TRYCREATE] Mailbox doesn't exist: NOSUCH")
				continue
			}
			send(tag + " OK Append completed.")
		case "SEARCH", "UID":
			// A literal ends the line: read it and the rest of the line, as
			// client_read_args does.
			rest := ""
			if i := strings.LastIndexByte(args, '{'); i >= 0 && strings.HasSuffix(args, "}") {
				size, _ := strconv.Atoi(strings.Trim(args[i+1:], "{}+"))
				if !strings.HasSuffix(args, "+}") {
					send("+ OK")
				}
				if _, err := io.CopyN(io.Discard, r, int64(size)); err != nil {
					return
				}
				rest, _ = r.ReadString('\n')
			}
			if strings.Contains(rest, "BADARG") {
				send(tag + " BAD Error in IMAP command SEARCH: Unknown argument BADARG")
				continue
			}
			send("* SEARCH")
			send(tag + " OK Search completed.")
		case "COMPRESS":
			send(tag + " OK DEFLATE active")
		case "UNASKED":
			send("zz OK not asked for")
			send(tag + " OK done")
		case "BYENOW":
			// The pause lets the session hold a LOGOUT that follows before the BYE.
			time.Sleep(200 * time.Millisecond)
			send("* BYE going away")
			send(tag + " OK done")
		case "PARTIAL":
			raw(tag + " OK done\r\n* BY")
		case "SPLIT":
			raw(tag + " OK done\r\n* 3 EXI")
			time.Sleep(300 * time.Millisecond)
			raw("STS\r\n")
		case "LOGOUT":
			send("* BYE Logging out")
			send(tag + " OK Logout completed.")
			return
		default:
			// The twentieth unknown command ends the session, as Dovecot's bad_counter
			// does when no command in between succeeded. The pauses let the session
			// hold a LOGOUT that follows before the BAD, and put the BYE in a read of
			// its own.
			if bad++; bad == 20 {
				time.Sleep(200 * time.Millisecond)
				send(tag + " BAD Error in IMAP command.")
				time.Sleep(200 * time.Millisecond)
				send("* BYE Too many invalid IMAP commands.")
				return
			}
			send(tag + " BAD Error in IMAP command.")
		}
	}
}

// braceInAtom is a { after another character of an argument.
var braceInAtom = regexp.MustCompile(`[^ (]\{`)

// fakeLiteral reads a literal marker at the end of s as imap_parser_read_literal does:
// any number of digits, none too.
func fakeLiteral(s string) (size int, plus, ok bool) {
	i := strings.LastIndexByte(s, '{')
	if i < 0 || !strings.HasSuffix(s, "}") {
		return 0, false, false
	}
	num, plus := strings.CutSuffix(s[i+1:len(s)-1], "+")
	for _, c := range num {
		if c < '0' || c > '9' {
			return 0, false, false
		}
	}
	size, _ = strconv.Atoi(num)
	return size, plus, true
}

type cacheEnv struct {
	smu      sync.Mutex
	sessions []*Session
	h        *harness
	auth     *cacheAuth
	be       *imapFake
	port     int
	pool     *cache.Pool
	ac       *cache.AuthCache
	stats    *cache.Stats
	router   *route.Static
	// master records the REQUESTs the master socket got.
	master *recorder
}

var cacheUsers = map[string]string{"alice@example.com": "b1", "bob@example.com": "b1", "nocache@example.com": "b1"}

func newCacheEnv(t *testing.T, authTTL time.Duration, pcfg cache.PoolConfig, moreSources ...string) *cacheEnv {
	return newCacheEnvOpts(t, authTTL, pcfg, moreSources)
}

func newCacheEnvOpts(t *testing.T, authTTL time.Duration, pcfg cache.PoolConfig, moreSources []string, opts ...func(*Deps, *Config)) *cacheEnv {
	e := &cacheEnv{auth: &cacheAuth{pass: map[string]string{"alice@example.com": "lab-alice-pass", "bob@example.com": "lab-bob-pass",
		"nocache@example.com": "pw"}, extra: map[string]string{"nocache@example.com": "dovproxy_session_cache=no"}}}
	be, port := startIMAPFake(t)
	e.be, e.port = be, port
	e.stats = &cache.Stats{}
	e.ac = cache.NewAuthCache(authTTL)
	e.pool = cache.NewPool(pcfg, slog.New(slog.NewTextHandler(io.Discard, nil)), e.stats)
	authPath := serveCacheAuth(t, e.auth)
	masterPath, masterRec := fakeMaster(t, &e.auth.logins, "1", e.auth.userdbFields)
	e.master = masterRec
	e.h = newHarness(t, "imap", cacheUsers, append([]func(*Deps, *Config){func(d *Deps, c *Config) {
		c.BackendPorts["imap"] = port
		d.Auth = &authclient.Client{Path: authPath, Timeout: 5 * time.Second}
		d.Master = &userdb.Client{Path: masterPath, Timeout: 5 * time.Second}
		d.CacheSources = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
		for _, src := range moreSources {
			d.CacheSources = append(d.CacheSources, netip.MustParsePrefix(src))
		}
		d.AuthCache = e.ac
		d.Pool = e.pool
		d.Stats = e.stats
		e.router = d.Router.(*route.Static)
		d.Track = func(s *Session) func() {
			e.smu.Lock()
			e.sessions = append(e.sessions, s)
			e.smu.Unlock()
			return nil
		}
		e.pool.Current = func(u string) (string, uint64, bool) {
			b, ep, err := e.router.RouteEpoch(u)
			return b.ID, ep, err == nil
		}
	}}, opts...)...)
	t.Cleanup(e.pool.Close)
	return e
}

var poolCfg = cache.PoolConfig{TTL: time.Minute, MaxIdlePerUser: 4, MaxIdle: 100, CheckoutTimeout: 300 * time.Millisecond,
	ProbeInterval: time.Hour, ProbeTimeout: time.Second}

// last is the newest session.
func (e *cacheEnv) last() *Session {
	e.smu.Lock()
	defer e.smu.Unlock()
	return e.sessions[len(e.sessions)-1]
}

func (e *cacheEnv) login(t *testing.T, src, user, pass string) *client {
	t.Helper()
	c := e.h.dialFrom(src)
	c.line()
	c.send("1 LOGIN " + user + " " + pass + "\r\n")
	if l := c.line(); !strings.HasPrefix(l, "1 OK [CAPABILITY ") {
		t.Fatalf("login: %q", l)
	}
	return c
}

func (c *client) cmd(line, tag string) []string {
	c.t.Helper()
	c.send(line + "\r\n")
	return c.until(tag + " ")
}

func TestAuthCacheSkipsAuthForCacheSources(t *testing.T) {
	e := newCacheEnv(t, time.Minute, cache.PoolConfig{}, "127.0.0.2/32")
	for range 3 {
		c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
		c.cmd("2 NOOP", "2")
		testClose(t, c.c)
	}
	if n := e.auth.count(); n != 1 {
		t.Fatalf("auth saw %d requests for three logins with one credential, want 1", n)
	}
	st := e.stats.Snapshot()
	if st.AuthHits != 2 || st.AuthMisses != 1 || st.AuthCalls != 1 {
		t.Fatalf("counts %+v", st)
	}
	// Every login still reached the backend: the auth cache is not the session cache.
	if e.be.nconns() != 3 {
		t.Fatalf("%d backend logins, want 3", e.be.nconns())
	}
	// The key covers the request's fields, not only the credential: another cache
	// source with the same credential gets its own entry.
	before := e.auth.count()
	for range 2 {
		testClose(t, e.login(t, "127.0.0.2", "alice@example.com", "lab-alice-pass").c)
	}
	if n := e.auth.count() - before; n != 1 {
		t.Fatalf("a second cache source made %d auth requests for two logins, want 1", n)
	}
	// A client outside cache.sources goes to auth every time.
	before = e.auth.count()
	for range 2 {
		testClose(t, e.login(t, "127.0.0.3", "alice@example.com", "lab-alice-pass").c)
	}
	if n := e.auth.count() - before; n != 2 {
		t.Fatalf("a source outside cache.sources made %d auth requests for two logins, want 2", n)
	}
}

func TestAuthCacheMechanisms(t *testing.T) {
	e := newCacheEnv(t, time.Minute, cache.PoolConfig{})
	run := func(steps func(c *client)) {
		c := e.h.dialFrom("127.0.0.1")
		c.line()
		steps(c)
		testClose(t, c.c)
	}
	plainIR := func(c *client) {
		c.send("a AUTHENTICATE PLAIN " + b64("\x00alice@example.com\x00lab-alice-pass") + "\r\n")
		if l := c.line(); !strings.HasPrefix(l, "a OK ") {
			t.Fatalf("PLAIN: %q", l)
		}
	}
	plainNoIR := func(c *client) {
		c.send("a AUTHENTICATE PLAIN\r\n")
		if l := c.line(); l != "+ " {
			t.Fatalf("PLAIN challenge %q", l)
		}
		c.send(b64("\x00alice@example.com\x00lab-alice-pass") + "\r\n")
		if l := c.line(); !strings.HasPrefix(l, "a OK ") {
			t.Fatalf("PLAIN: %q", l)
		}
	}
	login := func(ir bool) func(c *client) {
		return func(c *client) {
			if ir {
				c.send("a AUTHENTICATE LOGIN " + b64("bob@example.com") + "\r\n")
			} else {
				c.send("a AUTHENTICATE LOGIN\r\n")
				if l := c.line(); l != "+ "+loginUserPrompt {
					t.Fatalf("LOGIN first challenge %q", l)
				}
				c.send(b64("bob@example.com") + "\r\n")
			}
			if l := c.line(); l != "+ "+loginPassPrompt {
				t.Fatalf("LOGIN password challenge %q", l)
			}
			c.send(b64("lab-bob-pass") + "\r\n")
			if l := c.line(); !strings.HasPrefix(l, "a OK ") {
				t.Fatalf("LOGIN: %q", l)
			}
		}
	}
	xoauth := func(c *client) {
		c.send("a AUTHENTICATE XOAUTH2 " + b64("user=alice@example.com\x01auth=Bearer lab-alice-pass\x01\x01") + "\r\n")
		if l := c.line(); !strings.HasPrefix(l, "a OK ") {
			t.Fatalf("XOAUTH2: %q", l)
		}
	}
	scram := func(c *client) {
		c.send("a AUTHENTICATE SCRAM-SHA-256 " + b64("n,,n=alice,r=x") + "\r\n")
		if l := c.line(); l != "+ c2VydmVy" {
			t.Fatalf("SCRAM challenge %q", l)
		}
		c.send(b64("c=biws,r=x,p=y") + "\r\n")
		if l := c.line(); !strings.HasPrefix(l, "a OK ") {
			t.Fatalf("SCRAM: %q", l)
		}
	}
	// A credential the client sent whole as the initial response skips auth on a hit;
	// any other login starts with auth, which sends the challenges, and a hit cancels it.
	for _, tc := range []struct {
		name           string
		f              func(*client)
		want, canceled int
	}{
		{"PLAIN with initial response", plainIR, 1, 0},
		{"PLAIN without, the same credential", plainNoIR, 2, 2},
		{"LOGIN with initial response", login(true), 2, 1},
		{"LOGIN without, the same credential", login(false), 2, 2},
		{"XOAUTH2", xoauth, 1, 0},
		{"SCRAM-SHA-256", scram, 2, 0},
	} {
		before, cb := e.auth.count(), e.auth.canceled()
		run(tc.f)
		run(tc.f)
		waitUntil(t, func() bool { return e.auth.canceled()-cb >= tc.canceled })
		if n, c := e.auth.count()-before, e.auth.canceled()-cb; n != tc.want || c != tc.canceled {
			t.Errorf("%s: two logins made %d auth requests and %d cancels, want %d and %d", tc.name, n, c, tc.want, tc.canceled)
		}
	}
}

// Auth sees the request before the client sends its credential, as with
// Dovecot, so a name or request auth refuses at the first step is refused there.
func TestAuthCacheAuthGoesFirst(t *testing.T) {
	e := newCacheEnv(t, time.Minute, cache.PoolConfig{})
	// Fill the cache for PLAIN.
	testClose(t, e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass").c)
	t.Run("LOGIN name refused at step one", func(t *testing.T) {
		c := e.h.dialFrom("127.0.0.1")
		c.line()
		c.send("a AUTHENTICATE LOGIN\r\n")
		if l := c.line(); l != "+ "+loginUserPrompt {
			t.Fatalf("first challenge %q", l)
		}
		c.send(b64("bad user") + "\r\n")
		if l := c.line(); !strings.HasPrefix(l, "a NO ") {
			t.Fatalf("after a name auth refuses: %q, want NO before any password prompt", l)
		}
	})
	t.Run("request refused before any challenge", func(t *testing.T) {
		e.auth.mu.Lock()
		e.auth.refuseBegin = true
		e.auth.mu.Unlock()
		defer func() {
			e.auth.mu.Lock()
			e.auth.refuseBegin = false
			e.auth.mu.Unlock()
		}()
		for _, mech := range []string{"PLAIN", "XOAUTH2", "LOGIN"} {
			c := e.h.dialFrom("127.0.0.1")
			c.line()
			c.send("a AUTHENTICATE " + mech + "\r\n")
			if l := c.line(); !strings.HasPrefix(l, "a NO ") {
				t.Errorf("%s refused by auth at AUTH: %q, want NO with no challenge", mech, l)
			}
			testClose(t, c.c)
		}
	})
	t.Run("a hit cancels the request auth started", func(t *testing.T) {
		before, cb := e.auth.count(), e.auth.canceled()
		c := e.h.dialFrom("127.0.0.1")
		c.line()
		c.send("a AUTHENTICATE PLAIN\r\n")
		if l := c.line(); l != "+ " {
			t.Fatalf("challenge %q", l)
		}
		c.send(b64("\x00alice@example.com\x00lab-alice-pass") + "\r\n")
		if l := c.line(); !strings.HasPrefix(l, "a OK ") {
			t.Fatalf("cached login: %q", l)
		}
		waitUntil(t, func() bool { return e.auth.canceled() == cb+1 })
		if e.auth.count() != before+1 {
			t.Fatalf("%d auth requests, want 1", e.auth.count()-before)
		}
	})
}

func TestAuthCacheTTLAndOff(t *testing.T) {
	e := newCacheEnv(t, 300*time.Millisecond, cache.PoolConfig{})
	testClose(t, e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass").c)
	testClose(t, e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass").c)
	if n := e.auth.count(); n != 1 {
		t.Fatalf("%d auth requests inside the TTL, want 1", n)
	}
	time.Sleep(350 * time.Millisecond)
	testClose(t, e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass").c)
	if n := e.auth.count(); n != 2 {
		t.Fatalf("%d auth requests after the TTL, want 2", n)
	}
	e.ac.SetTTL(0)
	testClose(t, e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass").c)
	testClose(t, e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass").c)
	if n := e.auth.count(); n != 4 {
		t.Fatalf("auth.ttl 0: %d auth requests in all, want 4", n)
	}
}

func TestPasswordChangeAndFailedLogin(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.cmd("2 LOGOUT", "2")
	waitUntil(t, func() bool { return e.pool.Len() == 1 })
	e.auth.setPass("alice@example.com", "new-pass")
	// Inside auth.ttl the old password still works, from the cache.
	c = e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.cmd("2 LOGOUT", "2")
	if n := e.auth.count(); n != 1 {
		t.Fatalf("%d auth requests, want 1", n)
	}
	// A failed login for the user drops the user's entries and parked connections.
	c = e.h.dialFrom("127.0.0.1")
	c.line()
	c.send("1 LOGIN alice@example.com wrong\r\n")
	if l := c.line(); !strings.HasPrefix(l, "1 NO ") {
		t.Fatalf("wrong password: %q", l)
	}
	waitUntil(t, func() bool { return e.pool.Len() == 0 })
	if e.stats.Snapshot().Kills[cache.KillLogin] != 1 {
		t.Fatal("the failed login did not kill the parked connection")
	}
	c.send("2 LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); !strings.HasPrefix(l, "2 NO ") {
		t.Fatalf("the old password works after a failed login: %q", l)
	}
	c.send("3 LOGIN alice@example.com new-pass\r\n")
	if l := c.line(); !strings.HasPrefix(l, "3 OK ") {
		t.Fatalf("new password: %q", l)
	}
}

// parkOne logs alice in, enables QRESYNC, selects INBOX and logs out, which parks the
// connection.
func (e *cacheEnv) parkOne(t *testing.T) {
	t.Helper()
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	if got := c.cmd("2 ENABLE QRESYNC", "2"); got[0] != "* ENABLED QRESYNC" {
		t.Fatalf("ENABLE: %q", got)
	}
	c.cmd("3 SELECT INBOX", "3")
	got := c.cmd("4 LOGOUT", "4")
	if len(got) != 2 || got[0] != "* BYE Logging out" || !timedRx("4 OK Logout completed").MatchString(got[1]) {
		t.Fatalf("LOGOUT: %q", got)
	}
	if _, err := c.tryLine(time.Second); !errors.Is(err, io.EOF) {
		t.Fatalf("client not closed after LOGOUT: %v", err)
	}
	waitUntil(t, func() bool { return e.pool.Len() == 1 })
}

func TestSessionCacheParksAndReuses(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.parkOne(t)
	if e.be.has(1, " LOGOUT") != 0 {
		t.Fatal("the LOGOUT reached the backend")
	}
	if e.be.has(1, " UNSELECT") != 1 || e.be.has(1, " IDLE") != 1 {
		t.Fatalf("parking ran %q", e.be.all())
	}
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	// The login reply is the parked connection's, and the pick waits for the first command.
	time.Sleep(100 * time.Millisecond)
	if e.be.has(1, "DONE") != 0 || e.be.nconns() != 1 {
		t.Fatal("the backend pick did not wait for the first command")
	}
	got := c.cmd("2 ENABLE qresync", "2")
	if len(got) != 2 || got[0] != "* ENABLED QRESYNC" || !timedRx("2 OK Enabled").MatchString(got[1]) {
		t.Fatalf("ENABLE on a parked connection: %q", got)
	}
	if e.be.has(1, "DONE") != 1 || e.be.has(1, "2 ENABLE QRESYNC") != 1 || e.be.has(1, "2 ENABLE qresync") != 0 {
		t.Fatalf("checkout: %q", e.be.all())
	}
	if got := c.cmd("3 NOOP", "3"); got[0] != "3 OK NOOP completed." {
		t.Fatalf("NOOP: %q", got)
	}
	if e.be.nconns() != 1 || e.be.has(1, "3 NOOP") != 1 {
		t.Fatal("the second session did not run on the parked connection")
	}
	c.cmd("4 LOGOUT", "4")
	waitUntil(t, func() bool { return e.pool.Len() == 1 })
	st := e.stats.Snapshot()
	if st.SessionHits != 1 || st.SessionMisses != 1 || st.Parks != 2 {
		t.Fatalf("counts %+v", st)
	}
}

func TestSessionCacheEnableGroups(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.parkOne(t)
	// Another ENABLE set dials a new connection and leaves the parked one.
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	if got := c.cmd("2 ENABLE CONDSTORE", "2"); got[0] != "* ENABLED CONDSTORE" {
		t.Fatalf("ENABLE CONDSTORE: %q", got)
	}
	if e.be.nconns() != 2 || e.be.has(1, "DONE") != 0 {
		t.Fatal("a connection with another ENABLE set was used")
	}
	c.cmd("3 LOGOUT", "3")
	waitUntil(t, func() bool { return e.pool.Len() == 2 })
	// No ENABLE first: neither parked connection fits.
	c = e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.cmd("2 NOOP", "2")
	if e.be.nconns() != 3 {
		t.Fatal("a session without ENABLE got a connection with one")
	}
	// ENABLE after the first command keeps the connection out of the cache.
	c.cmd("3 ENABLE UTF8=ACCEPT", "3")
	c.cmd("4 LOGOUT", "4")
	if e.be.has(3, "4 LOGOUT") != 1 {
		t.Fatal("LOGOUT of an unparkable session did not go to the backend")
	}
	time.Sleep(100 * time.Millisecond)
	if e.pool.Len() != 2 {
		t.Fatalf("%d parked, want 2", e.pool.Len())
	}
	// The same ENABLE set with a name repeated matches, and the reply lists the name as
	// often as the request does, as cmd_enable does.
	c = e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	if got := c.cmd("2 ENABLE QRESYNC QRESYNC", "2"); got[0] != "* ENABLED QRESYNC QRESYNC" || !timedRx("2 OK Enabled").MatchString(got[1]) {
		t.Fatalf("repeat ENABLE: %q", got)
	}
	if e.be.nconns() != 3 {
		t.Fatal("dialed instead of reusing")
	}
}

func TestSessionCacheNeverParks(t *testing.T) {
	cases := []struct {
		name string
		run  func(c *client)
	}{
		{"COMPRESS", func(c *client) { c.cmd("2 COMPRESS DEFLATE", "2"); c.cmd("3 LOGOUT", "3") }},
		{"NOTIFY", func(c *client) { c.cmd("2 NOTIFY SET (selected MessageNew)", "2"); c.cmd("3 LOGOUT", "3") }},
		{"client leaves without LOGOUT", func(c *client) { c.cmd("2 NOOP", "2"); testClose(c.t, c.c) }},
		{"client leaves while a command runs", func(c *client) {
			c.send("2 STUCK\r\n3 LOGOUT\r\n")
			time.Sleep(100 * time.Millisecond)
			testClose(c.t, c.c)
		}},
		{"implicit CONDSTORE", func(c *client) { c.cmd("2 SELECT INBOX (CONDSTORE)", "2"); c.cmd("3 LOGOUT", "3") }},
		{"a line that is no command", func(c *client) { c.send("+x NOOP\r\n"); c.cmd("3 LOGOUT", "3") }},
		{"literal the backend refused", func(c *client) { c.cmd("2 APPEND INBOX {999}", "2"); c.cmd("3 LOGOUT", "3") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newCacheEnv(t, time.Minute, poolCfg)
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			tc.run(c)
			waitUntil(t, e.be.allEnded)
			if e.pool.Len() != 0 || e.stats.Snapshot().Parks != 0 {
				t.Fatal("parked")
			}
		})
	}
}

// allEnded reports that every backend connection the fake accepted has ended.
func (f *imapFake) allEnded() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns > 0 && f.ended == f.conns
}

func TestSessionCacheFieldTurnsItOff(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	c := e.login(t, "127.0.0.1", "nocache@example.com", "pw")
	c.cmd("2 LOGOUT", "2")
	waitUntil(t, func() bool { return e.be.has(1, "2 LOGOUT") == 1 })
	if e.pool.Len() != 0 {
		t.Fatal("dovproxy_session_cache=no parked the connection")
	}
	for _, v := range []string{"dovproxy_session_cache=NO", "dovproxy_session_cache=bogus"} {
		e.auth.mu.Lock()
		e.auth.extra["alice@example.com"] = v
		e.auth.mu.Unlock()
		e.ac.SetTTL(0)
		e.ac.SetTTL(time.Minute)
		c = e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
		c.cmd("2 LOGOUT", "2")
		time.Sleep(50 * time.Millisecond)
		if e.pool.Len() != 0 {
			t.Fatalf("%s parked the connection", v)
		}
	}
	e.auth.mu.Lock()
	e.auth.extra["alice@example.com"] = "dovproxy_session_cache=yes"
	e.auth.mu.Unlock()
	e.ac.SetTTL(0)
	e.ac.SetTTL(time.Minute)
	c = e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.cmd("2 LOGOUT", "2")
	waitUntil(t, func() bool { return e.pool.Len() == 1 })
}

func TestSessionCacheOnlyForSources(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	c := e.login(t, "127.0.0.2", "alice@example.com", "lab-alice-pass")
	c.cmd("2 LOGOUT", "2")
	waitUntil(t, func() bool { return e.be.has(1, "2 LOGOUT") == 1 })
	if e.pool.Len() != 0 {
		t.Fatal("a client outside cache.sources parked a connection")
	}
}

func TestCheckoutFailureDialsFresh(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.parkOne(t)
	e.be.stallDone.Store(true)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	start := time.Now()
	got := c.cmd("2 ENABLE QRESYNC", "2")
	if d := time.Since(start); d < 250*time.Millisecond {
		t.Fatalf("answered in %v, before the checkout timeout", d)
	}
	if got[0] != "* ENABLED QRESYNC" || e.be.nconns() != 2 || e.be.has(2, "2 ENABLE QRESYNC") != 1 {
		t.Fatalf("after a failed checkout: %q, %d connections", got, e.be.nconns())
	}
	if e.stats.Snapshot().Kills[cache.KillCheckout] != 1 {
		t.Fatal("not counted as a checkout kill")
	}
	st := e.stats.Snapshot()
	if st.SessionHits != 0 || st.SessionMisses != 2 {
		t.Fatalf("counts %+v", st)
	}
}

func TestEpochChangeRetiresParked(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.parkOne(t)
	e.router.Set(cacheUsers, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.cmd("2 ENABLE QRESYNC", "2")
	if e.be.nconns() != 2 || e.be.has(1, "DONE") != 0 {
		t.Fatal("a connection parked under the old epoch was used")
	}
}

func TestLogoutWaitsForEarlierReplies(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.send("2 SLOW\r\n3 FETCHLIT\r\n4 LOGOUT\r\n")
	got := c.until("4 ")
	want := []string{"* 1 FETCH (FLAGS ())", "2 OK Slow completed.", "* 1 FETCH (BODY[] {11}", "3 OK fake", ")", "3 OK Fetch completed.", "* BYE Logging out"}
	if len(got) != len(want)+1 || strings.Join(got[:len(want)], "|") != strings.Join(want, "|") || !timedRx("4 OK Logout completed").MatchString(got[len(want)]) {
		t.Fatalf("got %q\nwant %q and the LOGOUT reply", got, want)
	}
	waitUntil(t, func() bool { return e.pool.Len() == 1 })
}

func TestLiteralsAndIdle(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.send("2 APPEND INBOX {11}\r\n")
	if l := c.line(); l != "+ OK" {
		t.Fatalf("APPEND: %q", l)
	}
	c.send("9 LOGOUT\r\nx\r\n")
	if l := c.line(); l != "2 OK Append completed." {
		t.Fatalf("APPEND: %q", l)
	}
	c.cmd("3 APPEND INBOX {11+}\r\n9 LOGOUT\r\nx", "3")
	c.send("4 IDLE\r\n")
	if l := c.line(); l != "+ idling" {
		t.Fatalf("IDLE: %q", l)
	}
	c.cmd("DONE", "4")
	c.cmd("5 LOGOUT", "5")
	waitUntil(t, func() bool { return e.pool.Len() == 1 })
	if e.be.has(1, "5 LOGOUT") != 0 || e.be.has(1, "DONE") != 1 {
		t.Fatalf("backend saw %q", e.be.all())
	}
}

func TestHeldSession(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.parkOne(t)
	// LOGOUT as the first command needs no backend connection.
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	got := c.cmd("2 LOGOUT", "2")
	time.Sleep(100 * time.Millisecond)
	if got[0] != "* BYE Logging out" || e.be.has(1, "DONE") != 0 || e.pool.Len() != 1 || e.be.nconns() != 1 {
		t.Fatalf("LOGOUT while held: %q, %d backend connections", got, e.be.nconns())
	}
	// Drain while held: the client gets the mail process's BYE.
	c = e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	s := e.last()
	time.Sleep(50 * time.Millisecond)
	s.Bye()
	if l := c.line(); l != "* BYE Server shutting down." {
		t.Fatalf("drain while held: %q", l)
	}
	// A route change while held closes the session.
	c = e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	s = e.last()
	time.Sleep(50 * time.Millisecond)
	e.router.Set(map[string]string{"alice@example.com": "b2"}, []route.Backend{{ID: "b1", Address: "127.0.0.1"}, {ID: "b2", Address: "127.0.0.1"}})
	if !s.CheckRoute(e.router) {
		t.Fatal("route change ignored while held")
	}
	if _, err := c.tryLine(time.Second); err == nil {
		t.Fatal("session open after its route changed")
	}
}

func TestHeldInactivity(t *testing.T) {
	old := heldIdle
	heldIdle = 200 * time.Millisecond
	t.Cleanup(func() { heldIdle = old })
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.parkOne(t)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	if l, _ := c.tryLine(2 * time.Second); l != "* BYE Disconnected for inactivity." {
		t.Fatalf("held client that sends nothing: %q", l)
	}
	if e.pool.Len() != 1 {
		t.Fatal("the parked connection was used")
	}
}

func timedRx(prefix string) *regexp.Regexp {
	return regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + ` \(\d+\.\d{3} \+ \d+\.\d{3} secs\)\.$`)
}

// A parked connection is one account's session. With a passdb that keeps case,
// Alice@example.com and alice@example.com are two accounts, and neither gets the
// other's parked connection.
func TestSessionCacheExactUser(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.auth.setPass("Alice@example.com", "upper-pass")
	c := e.login(t, "127.0.0.1", "Alice@example.com", "upper-pass")
	c.cmd("2 LOGOUT", "2")
	waitUntil(t, func() bool { return e.pool.Len() == 1 })
	c = e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.cmd("2 NOOP", "2")
	if e.be.nconns() != 2 || e.be.has(1, "DONE") != 0 || e.be.has(2, "2 NOOP") != 1 {
		t.Fatalf("alice ran on Alice's parked connection: %q", e.be.all())
	}
}

// The connection a held login gets has the login reply the client already
// has. A parked connection whose reply differs is not taken.
func TestHeldReplyMustMatch(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.parkOne(t)
	// A second connection, newest, with another login reply and no ENABLE.
	e.be.capExtra.Store(" XNEW")
	nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", "127.0.0.1:"+strconv.Itoa(e.port))
	if err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(nc)
	if _, err := r.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(nc, "x AUTHENTICATE PLAIN\r\n"); err != nil {
		t.Fatal(err)
	}
	reply, _ := r.ReadString('\n')
	reply = strings.TrimPrefix(strings.TrimRight(reply, "\r\n"), "x ")
	b, ep, _ := e.router.RouteEpoch("alice@example.com")
	pc := e.pool.Reserve("direct", "alice@example.com", "", b.ID, ep)
	pc.Attach(reply, e.last().loginSource(), nc, r)
	pc.Address = b.Address
	if !e.pool.Park(pc, false) {
		t.Fatal("park failed")
	}
	c := e.h.dialFrom("127.0.0.1")
	c.line()
	c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); !strings.Contains(l, " XNEW]") {
		t.Fatalf("login reply %q", l)
	}
	c.cmd("2 ENABLE QRESYNC", "2")
	if e.be.has(1, "DONE") != 0 || e.be.nconns() != 3 {
		t.Fatalf("a connection with another login reply served the client: %q", e.be.all())
	}
}

// A routing load that leaves the user's backend alone while a held login's
// checkout runs closes the parked connection, and a fresh dial serves the client.
func TestHeldEpochOnlyChange(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.parkOne(t)
	e.be.slowDone.Store(int64(150 * time.Millisecond))
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.send("2 ENABLE QRESYNC\r\n")
	waitUntil(t, func() bool { return e.be.has(1, "DONE") == 1 })
	e.router.Set(cacheUsers, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	got := c.until("2 ")
	if got[0] != "* ENABLED QRESYNC" || !strings.HasPrefix(got[1], "2 OK ") || e.be.nconns() != 2 {
		t.Fatalf("after a reload during the checkout: %q, %d backend connections", got, e.be.nconns())
	}
}

// A miss parks only under the route and epoch it dialed with. A route that
// moves and comes back during the backend login keeps the connection out.
func TestMissParksOnlyUnderDialEpoch(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.be.slowLogin.Store(int64(200 * time.Millisecond))
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(80 * time.Millisecond)
		e.router.Set(map[string]string{"alice@example.com": "b2"}, []route.Backend{{ID: "b1", Address: "127.0.0.1"}, {ID: "b2", Address: "127.0.0.1"}})
		e.router.Set(cacheUsers, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
	}()
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	<-done
	c.cmd("2 LOGOUT", "2")
	waitUntil(t, e.be.allEnded)
	if e.pool.Len() != 0 {
		t.Fatal("parked a connection whose route moved and came back during its login")
	}
}

// An OK with nologin refuses the login, and drops the user's auth cache
// entries and parked connections as a FAIL does.
func TestNologinDropsCaches(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.parkOne(t)
	e.auth.mu.Lock()
	e.auth.extra["alice@example.com"] = "nologin\treason=disabled"
	e.auth.mu.Unlock()
	c := e.h.dialFrom("127.0.0.2")
	c.line()
	c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); !strings.HasPrefix(l, "1 NO ") {
		t.Fatalf("nologin: %q", l)
	}
	waitUntil(t, func() bool { return e.pool.Len() == 0 })
	if e.stats.Snapshot().Kills[cache.KillLogin] != 1 {
		t.Fatal("not a login kill")
	}
	before := e.auth.count()
	c = e.h.dialFrom("127.0.0.1")
	c.line()
	c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); !strings.HasPrefix(l, "1 NO ") || e.auth.count() != before+1 {
		t.Fatalf("a cache source still logs in from the auth cache after nologin: %q", l)
	}
}

// A backend that refuses the user's master login drops the user's parked
// connections.
func TestBackendRefusalDropsParked(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.parkOne(t)
	e.be.refuseLogin.Store(true)
	c := e.h.dialFrom("127.0.0.2")
	c.line()
	c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); !strings.HasPrefix(l, "1 NO ") {
		t.Fatalf("refused backend login: %q", l)
	}
	waitUntil(t, func() bool { return e.pool.Len() == 0 })
	if e.stats.Snapshot().Kills[cache.KillLogin] != 1 {
		t.Fatal("not a login kill")
	}
}

// One checkout_timeout covers the whole pick. With every parked connection
// stuck, the client waits about one timeout and the untried ones are closed too.
func TestCheckoutBudget(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	cs := make([]*client, 0, 3)
	for range 3 {
		c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
		c.cmd("2 ENABLE QRESYNC", "2")
		cs = append(cs, c)
	}
	for _, c := range cs {
		c.cmd("3 LOGOUT", "3")
	}
	waitUntil(t, func() bool { return e.pool.Len() == 3 })
	e.be.stallDone.Store(true)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	start := time.Now()
	got := c.cmd("2 ENABLE QRESYNC", "2")
	took := time.Since(start)
	if got[0] != "* ENABLED QRESYNC" {
		t.Fatalf("ENABLE: %q", got)
	}
	if took > 2*poolCfg.CheckoutTimeout {
		t.Fatalf("the pick took %v, more than checkout_timeout %v", took, poolCfg.CheckoutTimeout)
	}
	waitUntil(t, func() bool { return e.stats.Snapshot().Kills[cache.KillCheckout] == 3 && e.pool.Len() == 0 })
}

// cpuTime is the process's user and system time.
func cpuTime(t *testing.T) time.Duration {
	t.Helper()
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// A held LOGOUT whose backend stream sits in the middle of a line waits for the
// rest without spinning.
func TestHeldLogoutDoesNotSpin(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.send("2 PARTIAL\r\n")
	if l := c.line(); l != "2 OK done" {
		t.Fatalf("PARTIAL: %q", l)
	}
	c.send("3 LOGOUT\r\n")
	time.Sleep(100 * time.Millisecond)
	cpu0, wall0 := cpuTime(t), time.Now()
	time.Sleep(500 * time.Millisecond)
	if used, wall := cpuTime(t)-cpu0, time.Since(wall0); used > wall/2 {
		t.Fatalf("the session used %v of CPU in %v while it waited", used, wall)
	}
}

// The rules that keep a connection out of the cache.
func TestSessionCacheKeepOut(t *testing.T) {
	long := "2 FETCH 1 (" + strings.Repeat("X", 1023-len("2 FETCH 1 (")) + "MODSEQ)"
	cases := []struct {
		name string
		run  func(c *client)
	}{
		{"tag reused while open", func(c *client) { c.send("2 STUCK\r\n2 NOOP\r\n"); c.until("2 "); c.cmd("3 LOGOUT", "3") }},
		{"tagged reply for no open tag", func(c *client) { c.cmd("2 UNASKED", "2"); c.cmd("3 LOGOUT", "3") }},
		{"BYE", func(c *client) { c.cmd("2 BYENOW", "2"); c.cmd("3 LOGOUT", "3") }},
		{"IDLE ended by another line", func(c *client) {
			c.send("2 IDLE\r\n")
			c.line()
			c.cmd("XDONE", "2")
			c.cmd("3 LOGOUT", "3")
		}},
		{"MODSEQ split over two reads", func(c *client) { c.cmd(long, "2"); c.cmd("3 LOGOUT", "3") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newCacheEnv(t, time.Minute, poolCfg)
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			tc.run(c)
			testClose(t, c.c)
			waitUntil(t, e.be.allEnded)
			if e.pool.Len() != 0 || e.stats.Snapshot().Parks != 0 {
				t.Fatal("parked")
			}
		})
	}
}

// A held login whose fresh dial fails, or gets another login reply than the
// one the client has, ends with the mail process's internal error BYE.
func TestHeldLoginFailures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		breakIt func(e *cacheEnv)
	}{
		{"fresh dial refused", func(e *cacheEnv) { e.be.refuseLogin.Store(true) }},
		{"another login reply", func(e *cacheEnv) { e.be.capExtra.Store(" XNEW") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newCacheEnv(t, time.Minute, poolCfg)
			e.parkOne(t)
			e.be.stallDone.Store(true)
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			tc.breakIt(e)
			c.send("2 ENABLE QRESYNC\r\n")
			if l := c.line(); l != strings.TrimSuffix(internalErrorBye, "\r\n") {
				t.Fatalf("got %q", l)
			}
		})
	}
}

// A literal marker counts as a literal only where Dovecot's imap process reads
// one. In this stream Dovecot runs a NOOP that never reads its {38}, then the
// SELECT and an APPEND whose literal swallows two NOOPs, so the tagged replies balance
// while dovproxy would believe INBOX was never selected. The CHECK and DELETE streams
// balance the same way.
func TestLiteralOnlyWhereDovecotReadsOne(t *testing.T) {
	hidden := "b SELECT INBOX\r\nc APPEND INBOX {17+}\r\nX\r\nb NOOP\r\nc NOOP\r\nd NOOP\r\ne LOGOUT\r\n"
	cases := []struct {
		name, send string
		parks      bool
	}{
		{"hidden literal stream", "a NOOP {38}\r\n" + hidden, false},
		{"literal after a command that reads no arguments", "s SELECT INBOX\r\na CHECK {38}\r\n" + hidden, false},
		{"literal past the arguments DELETE reads", "a DELETE foo {38}\r\n" + hidden, false},
		{"BAD for a command with a literal", "2 SEARCH TEXT {5+}\r\nhello BADARG\r\n3 LOGOUT\r\n", false},
		{"literal in UID SEARCH", "2 UID SEARCH TEXT {5+}\r\nhello\r\n3 LOGOUT\r\n", true},
		{"APPEND", "2 APPEND INBOX {11+}\r\n9 LOGOUT\r\nx\r\n3 LOGOUT\r\n", true},
		{"APPEND that ends with NO", "2 APPEND NOSUCH {3+}\r\nabc\r\n3 LOGOUT\r\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newCacheEnv(t, time.Minute, poolCfg)
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			c.send(tc.send)
			if _, err := c.tryLine(time.Second); err != nil {
				t.Fatal(err)
			}
			time.Sleep(200 * time.Millisecond)
			testClose(t, c.c)
			if tc.parks {
				waitUntil(t, func() bool { return e.pool.Len() == 1 })
				return
			}
			waitUntil(t, e.be.allEnded)
			if e.pool.Len() != 0 || e.stats.Snapshot().Parks != 0 {
				t.Fatalf("parked; the backend saw %q", e.be.all())
			}
		})
	}
}

// Cache.sources matches the client that connected, not an address a trusted
// client forwards in ID.
func TestCacheSourceIgnoresForwardedAddress(t *testing.T) {
	trust := func(_ *Deps, cfg *Config) {
		for _, st := range cfg.Snap.AllSettings() {
			st.LoginTrustedNetworks = []doveconf.Network{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}}
		}
	}
	e := newCacheEnvOpts(t, time.Minute, poolCfg, nil, trust)
	for _, tc := range []struct {
		src, fwd string
		parks    bool
	}{{"127.0.0.2", "127.0.0.1", false}, {"127.0.0.1", "192.0.2.9", true}} {
		before := e.stats.Snapshot().Parks
		c := e.h.dialFrom(tc.src)
		c.line()
		c.cmd(`a ID ("x-originating-ip" "`+tc.fwd+`")`, "a")
		c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
		c.until("1 ")
		c.cmd("2 LOGOUT", "2")
		time.Sleep(150 * time.Millisecond)
		if parked := e.stats.Snapshot().Parks > before; parked != tc.parks {
			t.Errorf("from %s forwarding %s: parked %v, want %v", tc.src, tc.fwd, parked, tc.parks)
		}
	}
}

// Once the session hands its backend connection to the pool it forgets it,
// and a drain after that touches nothing.
func TestParkedConnectionLeavesSession(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.parkOne(t)
	s := e.last()
	s.mu.Lock()
	b := s.backend
	s.mu.Unlock()
	if b != nil {
		t.Fatal("the session still holds the connection it parked")
	}
	s.Bye()
}

// Dovecot reads {} as a literal of size 0, and a size with any number of leading
// zeros. A line that ends in } and that dovproxy does not take for a literal makes the
// session unparkable and raw, so Dovecot answers the LOGOUT.
func TestUnreadLiteralMarkerGoesRaw(t *testing.T) {
	t.Run("empty size", func(t *testing.T) {
		e := newCacheEnv(t, time.Minute, poolCfg)
		c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
		c.send("2 LIST \"\" {}\r\n3 NOOP\r\n4 LOGOUT\r\n")
		var got []string
		for {
			l, err := c.tryLine(2 * time.Second)
			if err != nil {
				t.Fatalf("no LOGOUT reply after %q: %v", got, err)
			}
			got = append(got, l)
			if strings.HasPrefix(l, "4 ") {
				break
			}
		}
		if got[0] != "+ OK" || !strings.HasPrefix(got[1], "2 BAD ") || got[len(got)-1] != "4 OK Logout completed." {
			t.Fatalf("got %q", got)
		}
		waitUntil(t, e.be.allEnded)
		if e.stats.Snapshot().Parks != 0 {
			t.Fatal("parked")
		}
	})
	t.Run("size padded past the tail", func(t *testing.T) {
		z := strings.Repeat("0", 40)
		e := newCacheEnv(t, time.Minute, poolCfg)
		c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
		c.send("1 LIST \"\" {" + z + "14}\r\nc LIST {18+}\r\n\r\nb SELECT INBOX\r\nc APPEND INBOX {" + z + "6+}\r\nb NOOP\r\ne LOGOUT\r\n")
		got := c.until("e ")
		if !slices.Contains(got, "b OK [READ-WRITE] Select completed.") {
			t.Fatalf("got %q", got)
		}
		waitUntil(t, e.be.allEnded)
		if e.pool.Len() != 0 || e.stats.Snapshot().Parks != 0 {
			t.Fatalf("parked; the backend saw %q", e.be.all())
		}
	})
}

// A drop reaches a connection that a session holds when it runs, so the
// session does not park it at LOGOUT.
func TestDropReachesConnectionsInUse(t *testing.T) {
	failedLogin := func(e *cacheEnv) {
		c := e.h.dialFrom("127.0.0.2")
		c.line()
		c.send("1 LOGIN alice@example.com wrong-pass\r\n")
		if l := c.line(); !strings.HasPrefix(l, "1 NO ") {
			e.h.t.Fatalf("wrong password: %q", l)
		}
	}
	for _, tc := range []struct {
		name   string
		hit    bool
		drop   func(e *cacheEnv)
		reason string
	}{
		{"failed login, fresh connection", false, failedLogin, cache.KillLogin},
		{"failed login, parked connection", true, failedLogin, cache.KillLogin},
		{"backend flush", false, func(e *cacheEnv) { e.pool.FlushBackend("b1", cache.KillBackend) }, cache.KillBackend},
		{"user kick, parked connection", true, func(e *cacheEnv) { e.pool.DropUser("alice@example.com", cache.KillKick) }, cache.KillKick},
		{"another backend", false, func(e *cacheEnv) { e.pool.FlushBackend("b2", cache.KillBackend) }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newCacheEnv(t, time.Minute, poolCfg)
			if tc.hit {
				e.parkOne(t)
			}
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			c.cmd("2 ENABLE QRESYNC", "2")
			if tc.hit && e.be.has(1, "DONE") != 1 {
				t.Fatal("the login did not take the parked connection")
			}
			tc.drop(e)
			c.cmd("3 LOGOUT", "3")
			if tc.reason == "" {
				waitUntil(t, func() bool { return e.pool.Len() == 1 })
				return
			}
			waitUntil(t, func() bool { return e.stats.Snapshot().Kills[tc.reason] == 1 })
			if e.pool.Len() != 0 || e.pool.Out() != 0 {
				t.Fatalf("%d parked, %d out", e.pool.Len(), e.pool.Out())
			}
		})
	}
}

// Every way a session ends its backend connection takes it out of the pool's
// set of connections out of the pool, parked or not.
func TestOutSetEmptiesOnEveryPath(t *testing.T) {
	moveAlice := func(e *cacheEnv) {
		e.router.Set(map[string]string{"alice@example.com": "b2", "bob@example.com": "b1"},
			[]route.Backend{{ID: "b1", Address: "127.0.0.1"}, {ID: "b2", Address: "127.0.0.1"}})
	}
	cases := []struct {
		name string
		run  func(t *testing.T, e *cacheEnv)
	}{
		{"miss, parked", func(t *testing.T, e *cacheEnv) {
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			c.cmd("2 LOGOUT", "2")
			waitUntil(t, func() bool { return e.pool.Len() == 1 })
		}},
		{"hit, parked", func(t *testing.T, e *cacheEnv) {
			e.parkOne(t)
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			c.cmd("2 ENABLE QRESYNC", "2")
			c.cmd("3 LOGOUT", "3")
			waitUntil(t, func() bool { return e.stats.Snapshot().Parks == 2 && e.pool.Len() == 1 })
		}},
		{"client gone", func(t *testing.T, e *cacheEnv) {
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			c.cmd("2 NOOP", "2")
			testClose(t, c.c)
			waitUntil(t, e.be.allEnded)
		}},
		{"unparkable", func(t *testing.T, e *cacheEnv) {
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			c.cmd("2 NOTIFY NONE", "2")
			c.cmd("3 LOGOUT", "3")
			waitUntil(t, e.be.allEnded)
		}},
		{"route moved during a held LOGOUT", func(t *testing.T, e *cacheEnv) {
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			c.send("2 SLOW\r\n3 LOGOUT\r\n")
			time.Sleep(100 * time.Millisecond)
			moveAlice(e)
			c.until("3 ")
			waitUntil(t, e.be.allEnded)
		}},
		{"checkout failed", func(t *testing.T, e *cacheEnv) {
			e.parkOne(t)
			e.be.stallDone.Store(true)
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			c.cmd("2 ENABLE QRESYNC", "2")
			testClose(t, c.c)
			waitUntil(t, func() bool { return e.stats.Snapshot().Kills[cache.KillCheckout] == 1 })
			waitUntil(t, e.be.allEnded)
		}},
		{"backend moved during the checkout", func(t *testing.T, e *cacheEnv) {
			e.parkOne(t)
			e.be.slowDone.Store(int64(150 * time.Millisecond))
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			c.send("2 ENABLE QRESYNC\r\n")
			waitUntil(t, func() bool { return e.be.has(1, "DONE") == 1 })
			moveAlice(e)
			if l := c.line(); l != strings.TrimSuffix(internalErrorBye, "\r\n") {
				t.Fatalf("got %q", l)
			}
			waitUntil(t, e.be.allEnded)
		}},
		{"generation moved during the checkout", func(t *testing.T, e *cacheEnv) {
			e.parkOne(t)
			e.be.slowDone.Store(int64(150 * time.Millisecond))
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			c.send("2 ENABLE QRESYNC\r\n")
			waitUntil(t, func() bool { return e.be.has(1, "DONE") == 1 })
			e.router.Set(cacheUsers, []route.Backend{{ID: "b1", Address: "127.0.0.1"}})
			c.until("2 ")
			testClose(t, c.c)
			waitUntil(t, e.be.allEnded)
		}},
		{"client gone before the ENABLE reply", func(t *testing.T, e *cacheEnv) {
			e.parkOne(t)
			e.be.slowDone.Store(int64(200 * time.Millisecond))
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			c.send("2 ENABLE QRESYNC\r\n")
			time.Sleep(50 * time.Millisecond)
			if err := c.c.(*net.TCPConn).SetLinger(0); err != nil {
				t.Fatal(err)
			}
			testClose(t, c.c)
			waitUntil(t, e.be.allEnded)
		}},
		{"drain during the backend login of a miss", func(t *testing.T, e *cacheEnv) {
			e.be.slowLogin.Store(int64(300 * time.Millisecond))
			c := e.h.dialFrom("127.0.0.1")
			c.line()
			c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
			waitUntil(t, func() bool { return e.be.nconns() == 1 })
			e.last().Bye()
			waitUntil(t, e.be.allEnded)
		}},
		{"drain during the fresh dial of a held login", func(t *testing.T, e *cacheEnv) {
			e.parkOne(t)
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			e.be.slowLogin.Store(int64(300 * time.Millisecond))
			c.send("2 NOOP\r\n")
			waitUntil(t, func() bool { return e.be.nconns() == 2 })
			e.last().Bye()
			waitUntil(t, func() bool {
				e.be.mu.Lock()
				defer e.be.mu.Unlock()
				return e.be.ended == 1
			})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newCacheEnv(t, time.Minute, poolCfg)
			tc.run(t, e)
			waitUntil(t, func() bool { return e.pool.Out() == 0 })
		})
	}
}

// A held login whose fresh dial gets another login reply drops the user's
// parked connections, so the next login gets the new reply.
func TestHeldReplyMismatchDropsUser(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.parkOne(t)
	e.be.capExtra.Store(" XNEW")
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	c.send("2 NOOP\r\n")
	if l := c.line(); l != strings.TrimSuffix(internalErrorBye, "\r\n") {
		t.Fatalf("got %q", l)
	}
	waitUntil(t, func() bool { return e.pool.Len() == 0 })
	if k := e.stats.Snapshot().Kills; k[cache.KillReply] != 1 || k[cache.KillLogin] != 0 {
		t.Fatalf("kills %v, want one for reply", k)
	}
	c = e.h.dialFrom("127.0.0.1")
	c.line()
	c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
	if l := c.line(); !strings.Contains(l, " XNEW]") {
		t.Fatalf("login reply %q", l)
	}
	if got := c.cmd("2 NOOP", "2"); got[0] != "2 OK NOOP completed." {
		t.Fatalf("NOOP: %q", got)
	}
}

// A parked connection serves only logins from the client address, local
// address and port, local name and transport that its backend login sent.
func TestSessionCacheKeysBySource(t *testing.T) {
	t.Run("another client address dials its own", func(t *testing.T) {
		e := newCacheEnv(t, time.Minute, poolCfg, "127.0.0.2/32")
		e.parkOne(t)
		c := e.login(t, "127.0.0.2", "alice@example.com", "lab-alice-pass")
		c.cmd("2 ENABLE QRESYNC", "2")
		if e.be.has(1, "DONE") != 0 || e.be.nconns() != 2 {
			t.Fatalf("a login from 127.0.0.2 ran on the connection parked from 127.0.0.1: %q", e.be.all())
		}
		c = e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
		c.cmd("2 ENABLE QRESYNC", "2")
		if e.be.has(1, "DONE") != 1 {
			t.Fatal("a login from 127.0.0.1 did not take its own parked connection")
		}
	})
	t.Run("another source's login reply", func(t *testing.T) {
		e := newCacheEnv(t, time.Minute, poolCfg, "127.0.0.2/32")
		e.parkOne(t)
		e.be.capExtra.Store(" XNEW")
		c := e.login(t, "127.0.0.2", "alice@example.com", "lab-alice-pass")
		c.send("2 NOOP\r\n")
		if l := c.line(); l != "2 OK NOOP completed." {
			t.Fatalf("NOOP: %q", l)
		}
	})
}

// A drop while the backend login runs
// reaches the connection, which is in the parking set before the login goes out.
func TestDropDuringBackendLogin(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.be.onLogin.Store(func() { e.pool.DropUser("alice@example.com", cache.KillKick) })
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	e.be.onLogin.Store(func() {})
	c.cmd("2 ENABLE QRESYNC", "2")
	c.cmd("3 LOGOUT", "3")
	waitUntil(t, func() bool { return e.stats.Snapshot().Kills[cache.KillKick] == 1 })
	if e.pool.Len() != 0 || e.pool.Out() != 0 {
		t.Fatalf("%d parked, %d out", e.pool.Len(), e.pool.Out())
	}
}

// A held LOGOUT of a session that turned unparkable goes to the backend as the
// client sent it, and the client's stream after it follows. Dovecot answers it or ends
// the session itself.
func TestHeldLogoutGoesToBackendWhenUnparkable(t *testing.T) {
	t.Run("BYE after the LOGOUT was held", func(t *testing.T) {
		e := newCacheEnv(t, time.Minute, poolCfg)
		c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
		c.send("2 BYENOW\r\nc LOGOUT\r\n")
		got := c.until("c ")
		if want := []string{"* BYE going away", "2 OK done", "* BYE Logging out", "c OK Logout completed."}; !slices.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
		if e.be.has(1, "c LOGOUT") != 1 {
			t.Fatalf("the backend got %q", e.be.all())
		}
	})
	t.Run("a literal marker inside an atom", func(t *testing.T) {
		e := newCacheEnv(t, time.Minute, poolCfg)
		c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
		c.send("a SELECT x{6+}\r\nb IDLE\r\nc LOGOUT\r\n")
		got := c.until("b BAD")
		want := []string{"a BAD Error in IMAP command SELECT: Invalid characters in atom", "+ idling", "b BAD Expected DONE."}
		if !slices.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
		if got := c.cmd("d NOOP", "d"); !slices.Equal(got, []string{"d OK NOOP completed."}) {
			t.Fatalf("NOOP after the LOGOUT: %q", got)
		}
		c.cmd("e LOGOUT", "e")
		if _, err := c.tryLine(time.Second); !errors.Is(err, io.EOF) {
			t.Fatalf("client not closed after LOGOUT: %v", err)
		}
		if e.pool.Len() != 0 {
			t.Fatal("the session parked its connection")
		}
		waitUntil(t, func() bool { return e.pool.Out() == 0 })
	})
	// The client's commands after the LOGOUT follow it: a few bytes that wait for the
	// response side, and a buffer's worth, which goes as soon as it came.
	for _, n := range []int{1, 150} {
		t.Run(fmt.Sprintf("%d commands after the LOGOUT", n), func(t *testing.T) {
			e := newCacheEnv(t, time.Minute, poolCfg)
			c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
			var after strings.Builder
			for i := range n {
				fmt.Fprintf(&after, "d%d NOOP\r\n", i)
			}
			c.send("a SELECT x{6+}\r\nb IDLE\r\nc LOGOUT\r\n" + after.String())
			want := []string{"a BAD Error in IMAP command SELECT: Invalid characters in atom", "+ idling", "b BAD Expected DONE."}
			for i := range n {
				want = append(want, fmt.Sprintf("d%d OK NOOP completed.", i))
			}
			if got := c.until(fmt.Sprintf("d%d ", n-1)); !slices.Equal(got, want) {
				t.Fatalf("got %q, want %q", got, want)
			}
			if e.pool.Len() != 0 {
				t.Fatal("the session parked its connection")
			}
		})
	}
	t.Run("a client that leaves after a buffer's worth", func(t *testing.T) {
		e := newCacheEnv(t, time.Minute, poolCfg)
		c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
		c.send("a STUCK\r\nc LOGOUT\r\n" + strings.Repeat("d NOOP\r\n", 150))
		testClose(t, c.c)
		waitUntil(t, func() bool { return e.be.allEnded() && e.pool.Out() == 0 })
	})
}

// Any BAD reply makes the session unparkable, so the held LOGOUT goes to
// the backend when Dovecot's BYE for too many bad commands comes in a read after the
// twentieth BAD.
func TestHeldLogoutAfterBADGoesToBackend(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	c := e.login(t, "127.0.0.1", "alice@example.com", "lab-alice-pass")
	var cmds strings.Builder
	var want []string
	for i := 1; i <= 20; i++ {
		fmt.Fprintf(&cmds, "t%d FOO\r\n", i)
		want = append(want, fmt.Sprintf("t%d BAD Error in IMAP command.", i))
	}
	want = append(want, "* BYE Too many invalid IMAP commands.")
	c.send(cmds.String() + "c LOGOUT\r\n")
	var got []string
	for {
		l, err := c.tryLine(5 * time.Second)
		if err != nil {
			break
		}
		got = append(got, l)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	waitUntil(t, func() bool { return e.pool.Out() == 0 })
	if e.pool.Len() != 0 {
		t.Fatal("the session parked its connection")
	}
}

// With imap_id_retain on, a parked
// connection serves only logins whose retained client ID matches its backend login's.
func TestSessionCacheKeysByClientID(t *testing.T) {
	e := newCacheEnvOpts(t, time.Minute, poolCfg, nil, func(_ *Deps, c *Config) {
		for _, st := range c.Snap.AllSettings() {
			st.IMAPIDRetain = true
		}
	})
	login := func(id string) *client {
		c := e.h.dialFrom("127.0.0.1")
		c.line()
		if id != "" {
			c.cmd("0 ID ("+id+")", "0")
		}
		c.send("1 LOGIN alice@example.com lab-alice-pass\r\n")
		if l := c.line(); !strings.HasPrefix(l, "1 OK [CAPABILITY ") {
			t.Fatalf("login: %q", l)
		}
		return c
	}
	c := login(`"name" "a"`)
	c.cmd("2 ENABLE QRESYNC", "2")
	c.cmd("3 LOGOUT", "3")
	waitUntil(t, func() bool { return e.pool.Len() == 1 })
	for i, id := range []string{`"name" "b"`, ""} {
		c = login(id)
		c.cmd("2 ENABLE QRESYNC", "2")
		if e.be.has(1, "DONE") != 0 || e.be.nconns() != 2+i {
			t.Fatalf("a login with ID (%s) ran on the connection parked with name a: %q", id, e.be.all())
		}
		testClose(t, c.c)
	}
	c = login(`"name" "a"`)
	c.cmd("2 ENABLE QRESYNC", "2")
	if e.be.has(1, "DONE") != 1 {
		t.Fatal("a login with the same ID did not take the parked connection")
	}
}

// A held login for a client that sent CAPABILITY before login gets the parked reply's
// capabilities untagged and the OK without them, as a Dovecot backend answers such a
// client's login through imap-login.
func TestHeldReplyAfterCapability(t *testing.T) {
	e := newCacheEnv(t, time.Minute, poolCfg)
	e.parkOne(t)
	c := e.h.dialFrom("127.0.0.1")
	c.line()
	c.cmd("0 CAPABILITY", "0")
	got := c.cmd("1 LOGIN alice@example.com lab-alice-pass", "1")
	if len(got) != 2 || !strings.HasPrefix(got[0], "* CAPABILITY IMAP4rev1 ") || got[1] != "1 OK Logged in" {
		t.Fatalf("held login after CAPABILITY: %q", got)
	}
	if e.be.nconns() != 1 {
		t.Errorf("%d backend connections, want the parked one", e.be.nconns())
	}
}
