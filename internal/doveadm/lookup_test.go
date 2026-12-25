package doveadm

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/route"
	"dovproxy/internal/userdb"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

const tpyoLine = "x\tproxy-ttl=5\t" + tpyo + "\tmailbox list\t--"

// A per-user command for a user the userdb does not know gets the doveadm server's
// answer, NOUSER and its log line, and never reaches the router, so the user gets no
// assignment. A failed lookup is a temp failure.
func TestTCPUnknownUser(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.dial(t)
	c.login(4)
	c.send("\t\tOPTION\tlog-passthrough\n")
	c.send(tpyoLine + "\n")
	c.expect(hdr + "\x03\xfe\x00L\x04doveadm(127.0.0.1," + tpyo + "): cmd mailbox list: User doesn't exist\n" + toMain + "\n-NOUSER\n")
	c.send(mailboxListLine + "\n")
	c.expect("INBOX\t\n+\n")
	if r := tp.routes.routed(); slices.Contains(r, tpyo) {
		t.Errorf("the unknown user reached the router: %q", r)
	}
	if got := append(a.got(), b.got()...); !slices.Equal(got, []string{mailboxListLine}) {
		t.Errorf("the backends got %q", got)
	}
	reqs := tp.udb.requests()
	proxyPort := tp.ln.Addr().(interface{ AddrPort() netip.AddrPort }).AddrPort().Port()
	if len(reqs) != 2 || reqs[0].User != tpyo || reqs[0].Service != "doveadm" || reqs[0].LocalIP.String() != "127.0.0.1" ||
		reqs[0].LocalPort != proxyPort || reqs[0].RemoteIP.String() != "127.0.0.1" || reqs[0].RemotePort == 0 {
		t.Errorf("lookups %+v, proxy port %d", reqs, proxyPort)
	}

	tp.udb.setFail(true)
	c = tp.dial(t)
	c.login(4)
	c.send("x\tproxy-ttl=5\tbob@example.com\tmailbox list\t--\n")
	c.expect(hdr + "\n-TEMPFAIL\n")
	if r := tp.routes.routed(); slices.Contains(r, "bob@example.com") {
		t.Errorf("a user whose lookup failed reached the router: %q", r)
	}
}

// Over HTTP an unknown user gets exit code 67 and no route, in a request of its own or
// in a user file, where the fan-out skips it.
func TestHTTPUnknownUser(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	out := tp.post(t, `[["mailboxList",{"user":"`+tpyo+`"},"u"],["mailboxList",{"user":"alice@example.com"},"a"]]`)
	if want := `[["error",{"type":"exitCode","exitCode":67},"u"],["doveadmResponse",[{"mailbox":"INBOX"},{"mailbox":"a"}],"a"]]`; out != want {
		t.Errorf("one user:\n got %s\nwant %s", out, want)
	}
	out = tp.post(t, `[["mailboxList",{"userFile":"alice@example.com\n`+tpyo+`\n"},"f"]]`)
	if want := `[["doveadmResponse",[{"username":"alice@example.com","mailbox":"INBOX"},{"username":"alice@example.com","mailbox":"a"}],"f"]]`; out != want {
		t.Errorf("user file:\n got %s\nwant %s", out, want)
	}
	if r := tp.routes.routed(); slices.Contains(r, tpyo) {
		t.Errorf("the unknown user reached the router: %q", r)
	}
	for _, p := range append(a.posts(), b.posts()...) {
		if strings.Contains(p, tpyo) {
			t.Errorf("a backend got %s", p)
		}
	}
	reqs := tp.udb.requests()
	if len(reqs) != 4 || reqs[0].User != tpyo || reqs[0].Service != "doveadm" || reqs[0].LocalIP.String() != "127.0.0.1" || reqs[0].RemotePort == 0 {
		t.Errorf("lookups %+v", reqs)
	}
	tp.udb.setFail(true)
	if out := tp.post(t, `[["mailboxList",{"user":"bob@example.com"},"b"]]`); out != `[["error",{"type":"exitCode","exitCode":75},"b"]]` {
		t.Errorf("failed lookup: %s", out)
	}
	if out := tp.post(t, `[["mailboxList",{"userFile":"bob@example.com"},"f"]]`); out != `[["error",{"type":"exitCode","exitCode":75},"f"]]` {
		t.Errorf("failed lookup in a user file: %s", out)
	}
	if r := tp.routes.routed(); slices.Contains(r, "bob@example.com") {
		t.Errorf("a user whose lookup failed reached the router: %q", r)
	}
}

// dovproxyctl doveadm -u for an unknown user: NOUSER with Dovecot's log line, no route.
func TestCommandUnknownUser(t *testing.T) {
	a, b := commandBackends()
	tp := newTestProxy(t, map[string]string{"bob@example.com": "mail2"}, a, b)
	c := tp.p.Client()
	r, err := runCommand(t, c, Request{User: tpyo, Args: []string{"mailbox", "list"}})
	if err != nil || len(r) != 1 || r[0].User != tpyo || r[0].Status != "-NOUSER" || r[0].Backend != "" ||
		r[0].Log != "\x04doveadm("+tpyo+"): cmd mailbox list: User doesn't exist\n" {
		t.Fatalf("unknown user: %+v %v", r, err)
	}
	if rt := tp.routes.routed(); len(rt) != 0 {
		t.Errorf("routed %q", rt)
	}
	if reqs := tp.udb.requests(); len(reqs) != 1 || reqs[0].Service != "doveadm" || reqs[0].LocalIP.IsValid() || reqs[0].RemoteIP.IsValid() {
		t.Errorf("lookups %+v", reqs)
	}
	tp.udb.setFail(true)
	r, err = runCommand(t, c, Request{User: "bob@example.com", Args: []string{"mailbox", "list"}})
	if err != nil || len(r) != 1 || !strings.HasPrefix(r[0].Error, "User lookup failed: ") {
		t.Fatalf("failed lookup: %+v %v", r, err)
	}
	if rt := tp.routes.routed(); len(rt) != 0 {
		t.Errorf("routed %q", rt)
	}
}

// save's message comes after its line, and the doveadm server reads it whole before it
// looks the user up. An answer that never reaches a backend drops the message, so its
// lines are not read as commands.
func TestTCPSaveInputDroppedBeforeAnEarlyAnswer(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.dial(t)
	c.login(4)
	for _, user := range []string{tpyo, "nobody@example.net"} {
		c.send("x\tproxy-ttl=5\t" + user + "\tsave\t-m\tINBOX\nSubject: x\r\n\r\n..body\r\n.\r\n" + mailboxListLine + "\n")
	}
	c.expect(hdr + "\n-NOUSER\nINBOX\t\n+\n\n-TEMPFAIL\nINBOX\t\n+\n")
	if got := a.got(); !slices.Equal(got, []string{mailboxListLine, mailboxListLine}) {
		t.Errorf("mail1 got %q", got)
	}
}

// The lookup carries the forward fields of the command line's x field, as
// doveadm_mail_cmd_extra_fields_parse reads them.
func TestTCPForwardFields(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.dial(t)
	c.login(4)
	x := tabEscape("proxy-ttl=5\tforward=a=b\tforward=tab\x01t\tforward\tother=x")
	c.send("x\t" + x + "\talice@example.com\tmailbox list\n")
	c.expect(hdr + "INBOX\t\n+\n")
	c.send("\talice@example.com\tmailbox list\n")
	c.expect("INBOX\t\n+\n")
	reqs := tp.udb.requests()
	if len(reqs) != 2 || !slices.Equal(reqs[0].ForwardFields, []string{"a=b", "tab\t", ""}) || reqs[1].ForwardFields != nil {
		t.Errorf("lookups %+v", reqs)
	}
}

// A per-user command routes by the user the userdb reply names, over TCP, over HTTP for
// one user and for a user file, and through dovproxyctl. The backend gets the name the
// client sent, and looks it up itself.
func TestCommandsRouteByTheReplysUser(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	tp.udb.set(func(f *fakeUserdb) { f.canon = map[string]string{"bobby@example.com": "bob@example.com"} })
	if out := tp.post(t, `[["mailboxList",{"user":"Bobby@example.com"},"b"]]`); out != `[["doveadmResponse",[{"mailbox":"INBOX"},{"mailbox":"bb"}],"b"]]` {
		t.Errorf("one user: %s", out)
	}
	if out := tp.post(t, `[["mailboxList",{"userFile":"bobby@example.com\nalice@example.com"},"f"]]`); out !=
		`[["doveadmResponse",[{"username":"bobby@example.com","mailbox":"INBOX"},{"username":"bobby@example.com","mailbox":"bb"},`+
			`{"username":"alice@example.com","mailbox":"INBOX"},{"username":"alice@example.com","mailbox":"a"}],"f"]]` {
		t.Errorf("user file: %s", out)
	}
	if p := b.posts(); len(p) != 2 || !strings.Contains(p[0], `"Bobby@example.com"`) || !strings.Contains(p[1], `"bobby@example.com"`) {
		t.Errorf("mail2 got %q", p)
	}

	ta, tb := twoBackends()
	tt := newTestProxy(t, testUsers, ta, tb)
	tt.udb.set(func(f *fakeUserdb) { f.canon = map[string]string{"bobby@example.com": "bob@example.com"} })
	c := tt.dial(t)
	c.login(4)
	c.send("x\tproxy-ttl=5\tBobby@example.com\tmailbox list\n")
	c.expect(hdr + "\n-NOUSER\n")
	if got := tb.got(); !slices.Equal(got, []string{"x\tproxy-ttl=5\tBobby@example.com\tmailbox list"}) {
		t.Errorf("mail2 got %q", got)
	}
	r, err := runCommand(t, tt.p.Client(), Request{User: "bobby@example.com", Args: []string{"mailbox", "list"}})
	if err != nil || len(r) != 1 || r[0].Backend != "mail2" || r[0].User != "bobby@example.com" {
		t.Errorf("dovproxyctl: %+v %v", r, err)
	}
	for _, rt := range [][]string{tp.routes.routed(), tt.routes.routed()} {
		for _, u := range rt {
			if strings.EqualFold(u, "bobby@example.com") {
				t.Errorf("routed by the client's name: %q", rt)
			}
		}
	}
}

// Every per-user command routes by RouteWant with the backend and group the userdb
// reply's fields ask for: over TCP, over HTTP for one user and for a user file, and
// through dovproxyctl.
func TestCommandsRouteWithTheFieldsWant(t *testing.T) {
	want := route.Want{Backend: "mail2", Group: "g2"}
	fields := map[string][]userdb.Field{"bob@example.com": {{Key: "dovproxy_backend", Value: "mail2"}, {Key: "dovproxy_group", Value: "g2"}}}
	seen := map[*recordingRouter]int{}
	check := func(what string, r *recordingRouter) {
		t.Helper()
		w := r.wanted()
		if len(w) <= seen[r] || w[len(w)-1] != want {
			t.Errorf("%s: wants %+v after %d, want more ending in %+v", what, w, seen[r], want)
		}
		seen[r] = len(w)
	}
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	tp.udb.set(func(f *fakeUserdb) { f.fields = fields })
	tp.post(t, `[["mailboxList",{"user":"bob@example.com"},"b"]]`)
	check("HTTP", tp.routes)
	tp.post(t, `[["mailboxList",{"userFile":"bob@example.com"},"f"]]`)
	check("HTTP user file", tp.routes)

	ta, tb := twoBackends()
	tt := newTestProxy(t, testUsers, ta, tb)
	tt.udb.set(func(f *fakeUserdb) { f.fields = fields })
	c := tt.dial(t)
	c.login(4)
	c.send("\tbob@example.com\tmailbox list\n")
	for end := time.Now().Add(5 * time.Second); len(tt.routes.wanted()) == 0 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
	}
	check("TCP", tt.routes)
	if _, err := runCommand(t, tt.p.Client(), Request{User: "bob@example.com", Args: []string{"mailbox", "list"}}); err != nil {
		t.Fatal(err)
	}
	check("dovproxyctl", tt.routes)
}

// A user file's lookups stop at the first that fails, as doveadm_mail_all_users stops:
// the users before it run, the users after it are neither looked up nor run, and the
// answer is EX_TEMPFAIL.
func TestHTTPUserFileStopsAtAFailedLookup(t *testing.T) {
	a, b := httpBackends()
	users := maps.Clone(testUsers)
	users["erin@example.com"] = "mail2"
	tp := newHTTPProxy(t, users, a, b)
	tp.udb.set(func(f *fakeUserdb) { f.failUser = "carol@example.net" })
	out := tp.post(t, `[["mailboxList",{"userFile":"alice@example.com\n`+tpyo+`\nbob@example.com\ncarol@example.net\ndave@example.com\nerin@example.com"},"f"]]`)
	if out != `[["error",{"type":"exitCode","exitCode":75},"f"]]` {
		t.Errorf("answer %s", out)
	}
	looked := make([]string, 0, len(tp.udb.requests()))
	for _, r := range tp.udb.requests() {
		looked = append(looked, r.User)
	}
	if want := []string{"alice@example.com", tpyo, "bob@example.com", "carol@example.net"}; !slices.Equal(looked, want) {
		t.Errorf("looked up %q, want %q", looked, want)
	}
	var ran []string
	for _, p := range append(a.posts(), b.posts()...) {
		for _, u := range []string{"alice", "bob", "carol", "dave", "erin"} {
			if strings.Contains(p, `"`+u+`@`) {
				ran = append(ran, u)
			}
		}
	}
	if slices.Sort(ran); !slices.Equal(ran, []string{"alice", "bob"}) {
		t.Errorf("ran for %q, want alice and bob", ran)
	}
}

// A line whose proxy-ttl is 1 or less gets the answer doveadm_mail_server_user gives a
// command it would proxy once the userdb knows the user: -TEMPFAIL with its log line,
// after one for each proxy-ttl value read as invalid, and no backend. The stock dsync
// client sends dsync-server that way. A user the userdb does not know still gets
// NOUSER, a message is dropped first, and a proxy-ttl that does not parse leaves the
// one before it.
func TestTCPProxyTTLAtItsLimit(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, inputUsers(), a, b)
	c := tp.dial(t)
	c.login(4)
	c.send("\t\tOPTION\tlog-passthrough\n")
	logs := func(user, cmd string, msgs ...string) string {
		out := "\x03\xfe\x00L"
		for _, m := range msgs {
			out += "\x04doveadm(127.0.0.1," + user + "): cmd " + cmd + ": " + m + "\n"
		}
		return out + toMain
	}
	const ttl = "TTL reached zero - proxies appear to be looping?"
	c.send("x\tproxy-ttl=1\talice@example.com\tdsync-server\t-ualice@example.com\n")
	c.expect(hdr + logs("alice@example.com", "dsync-server", ttl) + "\n-TEMPFAIL\n")
	c.send("x\tproxy-ttl=0\tbob@example.com\tmailbox list\n")
	c.expect(logs("bob@example.com", "mailbox list", "Invalid proxy-ttl value: 0", ttl) + "\n-TEMPFAIL\n")
	c.send("x\t" + tabEscape("proxy-ttl=1\tproxy-ttl=+3") + "\talice@example.com\tmailbox list\n")
	c.expect(logs("alice@example.com", "mailbox list", "Invalid proxy-ttl value: +3", ttl) + "\n-TEMPFAIL\n")
	c.send("x\tproxy-ttl=1\t" + tpyo + "\tmailbox list\n")
	c.expect(logs(tpyo, "mailbox list", "User doesn't exist") + "\n-NOUSER\n")
	c.send("x\tproxy-ttl=1\tinput@example.com\tsave\nSubject: x\r\n\r\n" + smuggled + "\r\n.\r\n")
	c.expect(logs("input@example.com", "save", ttl) + "\n-TEMPFAIL\n")
	pass := []string{"x\tproxy-ttl=abc\talice@example.com\tmailbox list", "x\tproxy-ttl=2\talice@example.com\tmailbox list"}
	for _, l := range pass {
		c.send(l + "\n")
		c.expect("INBOX\t\n+\n")
	}
	if got := append(a.got(), b.got()...); !slices.Equal(got, pass) {
		t.Errorf("the backends got %q", got)
	}
	if r := tp.routes.routed(); !slices.Equal(r, []string{"alice@example.com", "alice@example.com"}) {
		t.Errorf("routed %q", r)
	}
	noSmuggledLine(t, a, b)
}

// Each proxy-ttl value read as invalid goes to the proxy's own log once per command, as
// the doveadm server logs it when it reads the extra fields: for a command that goes to
// a backend and for one the proxy answers. An input that times out comes before the
// fields are read and logs none.
func TestTCPInvalidProxyTTLInTheProxyLog(t *testing.T) {
	setVar(t, &inputTimeout, 300*time.Millisecond)
	a, b := twoBackends()
	var buf syncBuffer
	testLogOut = &buf
	tp := newTestProxy(t, inputUsers(), a, b)
	testLogOut = nil
	c := tp.dial(t)
	c.login(4)
	c.send("x\tproxy-ttl=abc\talice@example.com\tmailbox list\n")
	c.expect(hdr + "INBOX\t\n+\n")
	c.send("x\tproxy-ttl=def\t" + tpyo + "\tmailbox list\n")
	c.expect("\n-NOUSER\n")
	c.send("x\tproxy-ttl=ghi\t" + tpyo + "\tsave\nSubject: x\r\n")
	c.expect("\n-TEMPFAIL\n")
	out := buf.String()
	for v, n := range map[string]int{"abc": 1, "def": 1, "ghi": 0} {
		if got := strings.Count(out, "Invalid proxy-ttl value: "+v); got != n {
			t.Errorf("%s logged %d times, want %d:\n%s", v, got, n, out)
		}
	}
}

// Every fan-out looks each listed user up first, in order, as doveadm_mail_all_users
// does: a user the userdb does not know is skipped with its log line and never reaches
// the router, the others route by the user the reply names, and a failed lookup stops
// the run there. A name with '*' or '?' is skipped before any lookup, since doveadm
// takes it as a mask; a client's own command line passes such a name on.
func TestFanoutsLookUpEachUser(t *testing.T) {
	a, b := httpBackends()
	users := maps.Clone(testUsers)
	users["a*b@example.com"] = "mail1"
	tp := newHTTPProxy(t, users, a, b)
	tp.udb.set(func(f *fakeUserdb) { f.canon = map[string]string{"bobby@example.com": "bob@example.com"} })
	db, _ := userdbWith(t, "bobby@example.com", tpyo, "x?y@example.com", "carol@example.net")
	nc := *tp.cfg
	nc.Users = db
	tp.p.SetConfig(&nc)
	row := func(u, box string) string {
		return `{"username":"` + u + `","mailbox":"INBOX"},{"username":"` + u + `","mailbox":"` + box + `"}`
	}
	out := tp.post(t, `[["mailboxList",{"allUsers":true},"m"]]`)
	if want := `[["doveadmResponse",[` + row("alice@example.com", "a") + "," + row("bob@example.com", "bb") + "," + row("bobby@example.com", "bb") + "," +
		row("carol@example.net", "a") + "," + row("dave@example.com", "a") + `],"m"]]`; out != want {
		t.Errorf("all users:\n got %s\nwant %s", out, want)
	}
	looked := make([]string, 0, len(tp.udb.requests()))
	for _, r := range tp.udb.requests() {
		looked = append(looked, r.User)
	}
	if want := []string{"alice@example.com", "bob@example.com", "bobby@example.com", "carol@example.net", "dave@example.com", tpyo}; !slices.Equal(looked, want) {
		t.Errorf("looked up %q, want %q", looked, want)
	}
	skipped := func(routed, posts []string) {
		t.Helper()
		for _, u := range routed {
			if u == tpyo || u == "bobby@example.com" || MaskName(u) {
				t.Errorf("routed %q", routed)
			}
		}
		for _, p := range posts {
			if strings.Contains(p, tpyo) || strings.Contains(p, "a*b@") || strings.Contains(p, "x?y@") {
				t.Errorf("posted %s", p)
			}
		}
	}
	skipped(tp.routes.routed(), append(a.posts(), b.posts()...))
	if p := b.posts(); len(p) != 2 || !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, `"bobby@example.com"`) }) {
		t.Errorf("mail2 got %q", p)
	}

	r, err := runCommand(t, tp.p.Client(), Request{All: true, Args: []string{"mailbox", "list"}})
	got := map[string]Result{}
	for _, x := range r {
		got[x.User] = x
	}
	if err != nil || len(r) != 8 || got[tpyo].Log != "\x02doveadm("+tpyo+"): cmd mailbox list: User no longer exists, skipping\n" ||
		got["a*b@example.com"].Log != "\x03doveadm(a*b@example.com): dovproxy: user skipped: "+MaskNameReason+"\n" ||
		got["x?y@example.com"].Status != "" || got["x?y@example.com"].Error != "" || got["bobby@example.com"].Backend != "mail2" || got["dave@example.com"].Backend != "mail1" {
		t.Errorf("dovproxyctl -A: %+v %v", r, err)
	}
	skipped(tp.routes.routed(), nil)

	tp.udb.set(func(f *fakeUserdb) { f.failUser = "carol@example.net"; f.reqs = nil })
	if out := tp.post(t, `[["mailboxList",{"user":"*"},"f"]]`); out != `[["error",{"type":"exitCode","exitCode":75},"f"]]` {
		t.Errorf("a failed lookup: %s", out)
	}
	r, err = runCommand(t, tp.p.Client(), Request{User: "*", Args: []string{"mailbox", "list"}})
	users2 := make([]string, 0, len(r))
	for _, x := range r {
		users2 = append(users2, x.User)
		if x.User == "carol@example.net" && !strings.HasPrefix(x.Error, "User lookup failed: ") {
			t.Errorf("carol: %+v", x)
		}
	}
	if slices.Sort(users2); err != nil || !slices.Equal(users2, []string{"a*b@example.com", "alice@example.com", "bob@example.com", "bobby@example.com", "carol@example.net"}) {
		t.Errorf("dovproxyctl after a failed lookup: %+v %v", r, err)
	}
	count := func(lines []string, user string) int {
		n := 0
		for _, l := range lines {
			if strings.Contains(l, `"`+user+`"`) || strings.Contains(l, "\t"+user+"\t") {
				n++
			}
		}
		return n
	}
	posts, lines := append(a.posts(), b.posts()...), append(a.got(), b.got()...)
	for _, u := range []string{"carol@example.net", "dave@example.com"} {
		if count(posts, u) != 1 || count(lines, u) != 1 {
			t.Errorf("%s ran %d times over HTTP and %d over TCP, want once each, before the failed lookups", u, count(posts, u), count(lines, u))
		}
	}
	if count(posts, "alice@example.com") != 2 || count(lines, "alice@example.com") != 2 {
		t.Errorf("alice ran %d times over HTTP and %d over TCP", count(posts, "alice@example.com"), count(lines, "alice@example.com"))
	}

	ta, tb := twoBackends()
	tt := newTestProxy(t, users, ta, tb)
	c := tt.dial(t)
	c.login(4)
	c.send("x\tproxy-ttl=5\ta*b@example.com\tmailbox list\n")
	c.expect(hdr + "\n-NOUSER\n")
	if got := ta.got(); !slices.Equal(got, []string{"x\tproxy-ttl=5\ta*b@example.com\tmailbox list"}) {
		t.Errorf("a client's own line with a mask name: mail1 got %q", got)
	}
}

// Under extra_mail_commands [quota] the log lines the proxy writes in the doveadm
// server's place name quota get, the command the server finds, as the prefix
// doveadm_cmdline_run sets does: an invalid proxy-ttl and the limit it reaches, a user
// the userdb does not know, and a user of a mask that is skipped. The TCP proxy counts
// quota get too.
func TestLogLinesNameTheCommand(t *testing.T) {
	a, b := commandBackends()
	tp := newTestProxy(t, map[string]string{"alice@example.com": "mail1", tpyo: "mail1"}, a, b)
	nc := *tp.cfg
	nc.Commands = NewCommands([]string{"quota"})
	nc.Users, _ = userdbWith(t, tpyo)
	tp.p.SetConfig(&nc)
	logs := func(user string, msgs ...string) string {
		out := "\x03\xfe\x00L"
		for _, m := range msgs {
			out += "\x04doveadm(127.0.0.1," + user + "): cmd quota get: " + m + "\n"
		}
		return out + toMain
	}
	c := tp.dial(t)
	c.login(4)
	c.send("\t\tOPTION\tlog-passthrough\n")
	c.send("x\tproxy-ttl=0\talice@example.com\tquota\tget\n")
	c.expect(hdr + logs("alice@example.com", "Invalid proxy-ttl value: 0", "TTL reached zero - proxies appear to be looping?") + "\n-TEMPFAIL\n")
	c.send("\t" + tpyo + "\tquota\tget\n")
	c.expect(logs(tpyo, "User doesn't exist") + "\n-NOUSER\n")
	c.send("\talice@example.com\tquota\tget\t--trans-flags=-1\n")
	c.expect("\x03\xfe\x00L\x04doveadm(127.0.0.1): doveadm: Invalid parameter: Invalid number: -1\n" + toMain + "\n-USAGE\n")
	c.send("\talice@example.com\tquota\tget\t-A\n")
	c.expect("\x03\xfe\x00L\x04doveadm(127.0.0.1,alice@example.com): dovproxy: a command for one user may not select users with -A or -F\n" + toMain + "\n-USAGE\n")
	m := tp.p.Metrics.Commands
	for _, result := range []string{"tempfail", "nouser", "usage", "refused"} {
		if n := testutil.ToFloat64(m.WithLabelValues("quota get", result)); n != 1 {
			t.Errorf("%v quota get %s", n, result)
		}
	}
	cl := tp.p.Client()
	r, err := runCommand(t, cl, Request{User: tpyo, Args: []string{"quota", "get"}})
	if err != nil || len(r) != 1 || r[0].Log != "\x04doveadm("+tpyo+"): cmd quota get: User doesn't exist\n" {
		t.Errorf("ctl doveadm: %+v %v", r, err)
	}
	r, err = runCommand(t, cl, Request{User: "t*", Args: []string{"quota", "get"}})
	if err != nil || len(r) != 1 || r[0].Log != "\x02doveadm("+tpyo+"): cmd quota get: User no longer exists, skipping\n" {
		t.Errorf("ctl doveadm for a mask: %+v %v", r, err)
	}
	if got := append(a.got(), b.got()...); len(got) != 0 {
		t.Errorf("the backends got %q", got)
	}
}
