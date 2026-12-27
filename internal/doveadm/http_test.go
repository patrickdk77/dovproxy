package doveadm

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/userdb"
	"dovproxy/internal/userdb/userdbtest"
)

// userdbWith is a fake auth-userdb socket that lists names, and a client of it.
func userdbWith(t *testing.T, names ...string) (*userdb.Client, *userdbtest.Server) {
	t.Helper()
	m := map[string]userdb.Reply{}
	for _, n := range names {
		m[n] = userdb.Reply{User: n}
	}
	srv := userdbtest.NewServer(t, m)
	return &userdb.Client{Path: srv.Path, Timeout: 5 * time.Second}, srv
}

// httpFake answers like the doveadm HTTP API: mailboxList rows for the user, who and
// kick rows of its own, and exit code 67 for nosuch@example.com.
func httpFake(name string) func(string) string {
	return func(cmd string) string {
		id := cmd[strings.LastIndex(cmd, ",")+1 : len(cmd)-1]
		switch {
		case strings.HasPrefix(cmd, `["who"`):
			return `["doveadmResponse",[{"username":"` + name + `@example.com","connections":"1","service":"imap","pids":"(1)","ips":"(192.0.2.1)"}],` + id + `]`
		case strings.HasPrefix(cmd, `["kick"`):
			return `["doveadmResponse",[{"count":"` + fmt.Sprint(len(name)) + `"}],` + id + `]`
		case strings.Contains(cmd, `"nosuch@example.com"`):
			return `["error",{"type":"exitCode","exitCode":67},` + id + `]`
		case strings.Contains(cmd, `"fail@example.com"`):
			return `["error",{"type":"exitCode","exitCode":68},` + id + `]`
		}
		return `["doveadmResponse",[{"mailbox":"INBOX"},{"mailbox":"` + name + `"}],` + id + `]`
	}
}

func httpBackends() (*fakeBackend, *fakeBackend) {
	a := &fakeBackend{addr: "127.0.0.2", password: "secret-2", tcp: mailboxes, http: httpFake("a")}
	b := &fakeBackend{addr: "127.0.0.3", password: "secret-3", tcp: mailboxes, http: httpFake("bb")}
	return a, b
}

func newHTTPProxy(t *testing.T, users map[string]string, fakes ...*fakeBackend) *testProxy {
	t.Helper()
	return newServingProxy(t, true, users, fakes...)
}

type testResponse struct {
	StatusCode int
	Header     http.Header
	Close      bool
}

func (tp *testProxy) do(t *testing.T, method, path, auth, body string) (testResponse, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, "http://"+tp.ln.Addr().String()+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return testResponse{StatusCode: resp.StatusCode, Header: resp.Header, Close: resp.Close}, string(b)
}

var (
	basicOK = "Basic " + base64.StdEncoding.EncodeToString([]byte("doveadm:"+clientPass))
	keyOK   = "X-Dovecot-API " + base64.StdEncoding.EncodeToString([]byte(clientKey))
)

func (tp *testProxy) post(t *testing.T, body string) string {
	t.Helper()
	resp, out := tp.do(t, http.MethodPost, "/doveadm/v1", basicOK, body)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("POST %s: %d %q %s", body, resp.StatusCode, resp.Header.Get("Content-Type"), out)
	}
	return out
}

func TestHTTPAuthentication(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	challenge := []string{"X-Dovecot-API", `Basic Realm="doveadm"`}
	for _, c := range []struct {
		auth string
		ok   bool
	}{
		{basicOK, true},
		{keyOK, true},
		{"basic " + base64.StdEncoding.EncodeToString([]byte("doveadm:"+clientPass)), true},
		{"Basic " + base64.StdEncoding.EncodeToString([]byte("doveadm:wrong")), false},
		{"Basic " + base64.StdEncoding.EncodeToString([]byte("admin:"+clientPass)), false},
		{"X-Dovecot-API " + base64.StdEncoding.EncodeToString([]byte("wrong")), false},
		{"X-Dovecot-API " + base64.StdEncoding.EncodeToString([]byte(globalKey)), false},
		{"Bearer abc", false},
		{"Ba\u017fic " + base64.StdEncoding.EncodeToString([]byte("doveadm:"+clientPass)), false},
		{"Basic", false},
		{"Basic a b", false},
		{"", false},
	} {
		resp, body := tp.do(t, http.MethodPost, "/doveadm/v1", c.auth, `[]`)
		if c.ok {
			if resp.StatusCode != http.StatusOK || body != "[]" {
				t.Errorf("%q: %d %q", c.auth, resp.StatusCode, body)
			}
			continue
		}
		if resp.StatusCode != http.StatusUnauthorized || body != "" || !slices.Equal(resp.Header.Values("WWW-Authenticate"), challenge) ||
			resp.Header.Get("Content-Type") != "" {
			t.Errorf("%q: %d %q %q", c.auth, resp.StatusCode, body, resp.Header.Values("WWW-Authenticate"))
		}
		if len(a.posts())+len(b.posts()) != 0 {
			t.Fatalf("%q reached a backend", c.auth)
		}
	}
	nc := *tp.cfg
	nc.Secrets = func(local, _ netip.Addr) Secrets {
		if local.IsValid() {
			return Secrets{APIKey: clientKey}
		}
		return Secrets{}
	}
	tp.p.SetConfig(&nc)
	if resp, body := tp.do(t, http.MethodPost, "/doveadm/v1", keyOK, `[]`); resp.StatusCode != http.StatusInternalServerError || body != "Internal Server Error\r\n" {
		t.Errorf("no password and no global API key: %d %q", resp.StatusCode, body)
	}
	nc.Secrets = func(local, _ netip.Addr) Secrets {
		if local.IsValid() {
			return Secrets{Password: clientPass, APIKey: clientKey}
		}
		return Secrets{}
	}
	tp.p.SetConfig(&nc)
	resp, _ := tp.do(t, http.MethodPost, "/doveadm/v1", "Bearer x", `[]`)
	if resp.StatusCode != http.StatusUnauthorized || !slices.Equal(resp.Header.Values("WWW-Authenticate"), []string{`Basic Realm="doveadm"`}) {
		t.Errorf("no global API key: %d %q", resp.StatusCode, resp.Header.Values("WWW-Authenticate"))
	}
	if got, body := tp.do(t, http.MethodPost, "/doveadm/v1", keyOK, `[]`); got.StatusCode != http.StatusOK || body != "[]" {
		t.Errorf("the connection's API key with no global one: %d %q", got.StatusCode, body)
	}
	nc.Secrets = func(local, _ netip.Addr) Secrets { return Secrets{APIKey: clientKey} }
	tp.p.SetConfig(&nc)
	resp, _ = tp.do(t, http.MethodPost, "/doveadm/v1", basicOK, `[]`)
	if resp.StatusCode != http.StatusUnauthorized || !slices.Equal(resp.Header.Values("WWW-Authenticate"), []string{"X-Dovecot-API"}) {
		t.Errorf("Basic with no password: %d %q", resp.StatusCode, resp.Header.Values("WWW-Authenticate"))
	}
}

// The proxy reads the Authorization header as http_auth_parse_credentials does and logs
// a failed authentication for each header that parses: a scheme alone or before any
// byte other than a space, a scheme with auth-params, and a scheme with a token68. A
// header that does not parse logs nothing. Each line is the one Dovecot 2.4.5 logged.
func TestHTTPAuthenticationLogLines(t *testing.T) {
	a, b := httpBackends()
	var logs syncBuffer
	testLogOut = &logs
	tp := newHTTPProxy(t, testUsers, a, b)
	testLogOut = nil
	const (
		basic = `Invalid authentication attempt to HTTP API (using Basic authentication scheme)" rip=127.0.0.1`
		key   = `Invalid authentication attempt to HTTP API (using X-Dovecot-API authentication scheme)" rip=127.0.0.1`
	)
	unsupported := func(scheme string) string {
		return `Unsupported authentication scheme to HTTP API" rip=127.0.0.1 scheme=` + scheme
	}
	for _, c := range []struct{ auth, want string }{
		{"Basic", basic},
		{"Basic realm=x", basic},
		{`Basic realm="a b"`, basic},
		{`Basic realm="a\"b"`, basic},
		{"Basic\tYWJj", basic},
		{"Basic a=b, c=d", basic},
		{"Basic a=b,,c=d", basic},
		{"Basic a = b", basic},
		{"Basic  YWJj", basic},
		{"Basic YWJj=x", basic},
		{"X-Dovecot-API", key},
		{"Bearer", unsupported("Bearer")},
		{"Bearer,x", unsupported("Bearer")},
		{"Ba\u017fic YWJj", unsupported("Ba")},
		{`Basic realm="a`, ""},
		{`Basic realm="a\`, ""},
		{"Basic abc def", ""},
		{"Basic a=b,", ""},
		{"Basic YWJj==, x", ""},
		{"Basic ,a=b", ""},
		{"Bearer abc def", ""},
		{"@", ""},
	} {
		before := len(logs.String())
		if resp, _ := tp.do(t, http.MethodGet, "/", c.auth, ""); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%q: %d", c.auth, resp.StatusCode)
		}
		var got []string
		for _, l := range strings.Split(logs.String()[before:], "\n") {
			if _, m, ok := strings.Cut(l, `msg="doveadm http: `); ok && strings.Contains(m, "authentication") {
				got = append(got, m)
			}
		}
		if want := []string{c.want}; c.want == "" && len(got) != 0 || c.want != "" && !slices.Equal(got, want) {
			t.Errorf("%q: logged %q, want %q", c.auth, got, c.want)
		}
	}
}

func TestHTTPEndpoints(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	resp, body := tp.do(t, http.MethodGet, "/", basicOK, "")
	if resp.StatusCode != http.StatusOK || body != mounts || !resp.Close {
		t.Errorf("GET /: %d %q %v", resp.StatusCode, body, resp.Header)
	}
	resp, body = tp.do(t, http.MethodGet, "/nope", "", "")
	if resp.StatusCode != http.StatusNotFound || body != "Path Not Found\r\n" || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("GET /nope: %d %q", resp.StatusCode, body)
	}
	resp, body = tp.do(t, http.MethodOptions, "/anything", "", "")
	if resp.StatusCode != http.StatusOK || body != "" {
		t.Errorf("OPTIONS: %d %q", resp.StatusCode, body)
	}
	resp, body = tp.do(t, http.MethodGet, "/doveadm/v1", keyOK, "")
	if resp.StatusCode != http.StatusOK || body != `[{"command":"fake","parameters":[]}]` {
		t.Errorf("GET /doveadm/v1: %d %q", resp.StatusCode, body)
	}
}

func TestHTTPPerUser(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, map[string]string{"alice@example.com": "mail1", "bob@example.com": "mail2", "nosuch@example.com": "mail1"}, a, b)
	out := tp.post(t, `[["mailboxList",{"user":"alice@example.com"},"t1"],["mailboxList",{"user":"BOB@example.com","mailboxMask":["*"]},"t2"]]`)
	if want := `[["doveadmResponse",[{"mailbox":"INBOX"},{"mailbox":"a"}],"t1"],["doveadmResponse",[{"mailbox":"INBOX"},{"mailbox":"bb"}],"t2"]]`; out != want {
		t.Errorf("got  %s\nwant %s", out, want)
	}
	if got := a.posts(); !slices.Equal(got, []string{`[["mailboxList",{"user":"alice@example.com"},"t1"]]`}) {
		t.Errorf("mail1 got %q", got)
	}
	if got := b.posts(); !slices.Equal(got, []string{`[["mailboxList",{"user":"BOB@example.com","mailboxMask":["*"]},"t2"]]`}) {
		t.Errorf("mail2 got %q", got)
	}
	if want, got := "Basic "+base64.StdEncoding.EncodeToString([]byte("doveadm:secret-2")), a.authHeaders(); len(got) == 0 || got[0] != want {
		t.Errorf("mail1 got %q", got)
	}
	out = tp.post(t, `[["mailboxList",{"user":"nobody@example.com"},"t3"],["reload",{},"t4"],["mailboxList",{"user":"nosuch@example.com"},"t5"],["reload",{},"t6"]]`)
	if want := `[["error",{"type":"exitCode","exitCode":75},"t3"],["error",{"type":"unknownMethod","exitCode":75},"t4"],` +
		`["error",{"type":"exitCode","exitCode":67},"t5"],["error",{"type":"unknownMethod","exitCode":67},"t6"]]`; out != want {
		t.Errorf("got  %s\nwant %s", out, want)
	}
}

func TestHTTPBadRequests(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	for body, want := range map[string]string{
		`{"a":1}`:              "JSON parse error: Root is not an array",
		`[1]`:                  "Command must be a JSON array",
		`[[1,{},"a"]]`:         "Command name must be a string",
		`[["who",[],"a"]]`:     "Parameters must be contained in a JSON object",
		`[["who",{},1]]`:       "Command ID must be a string",
		`[["who",{}]]`:         "Command ID must be a string",
		`[["who",{},"a","b"]]`: "Unexpected JSON element at end of command",
		`[["mailboxList",{"user":"a@example.com","user":"b@example.com"},"a"]]`: "Parameter `user' is duplicated",
		`[["mailboxList",{"allUsers":true,"all-users":true},"a"]]`:              "Parameter `all-users' is duplicated",
	} {
		resp, out := tp.do(t, http.MethodPost, "/doveadm/v1", basicOK, body)
		if resp.StatusCode != http.StatusBadRequest || out != want+"\r\n" {
			t.Errorf("%s: %d %q, want %q", body, resp.StatusCode, out, want)
		}
	}
	if len(a.posts())+len(b.posts()) != 0 {
		t.Errorf("a bad request reached a backend")
	}
}

func TestHTTPFanout(t *testing.T) {
	a, b := httpBackends()
	a.delay = 50 * time.Millisecond
	users := map[string]string{"bob@example.com": "mail2", "carol@example.net": "mail1", "zed@example.com": "mail2",
		"other@example.org": "mail2", "nosuch@example.com": "mail1"}
	listed := make([]string, 0, 9)
	for i := range 9 {
		u := fmt.Sprintf("u%d@example.com", i)
		listed = append(listed, u)
		users[u] = "mail1"
	}
	tp := newHTTPProxy(t, users, a, b)
	db, srv := userdbWith(t, append(listed, "bob@example.com", "carol@example.net", "other@example.org", "nosuch@example.com")...)
	nc := *tp.cfg
	nc.Users = db
	tp.p.SetConfig(&nc)
	out := tp.post(t, `[["mailboxList",{"user":"*.com","mailboxMask":["*"]},"m"]]`)
	rows := make([]string, 0, 2+2*len(listed)+2)
	rows = append(rows, `{"username":"bob@example.com","mailbox":"INBOX"}`, `{"username":"bob@example.com","mailbox":"bb"}`)
	for _, u := range listed {
		rows = append(rows, `{"username":"`+u+`","mailbox":"INBOX"}`, `{"username":"`+u+`","mailbox":"a"}`)
	}
	rows = append(rows, `{"username":"zed@example.com","mailbox":"INBOX"}`, `{"username":"zed@example.com","mailbox":"bb"}`)
	if want := `[["doveadmResponse",[` + strings.Join(rows, ",") + `],"m"]]`; out != want {
		t.Errorf("got  %s\nwant %s", out, want)
	}
	if n := a.peakRunning(); n != FanoutPerBackend {
		t.Errorf("mail1 ran %d at once, want %d", n, FanoutPerBackend)
	}
	reached := map[string]int{}
	for _, p := range append(a.posts(), b.posts()...) {
		i := strings.Index(p, `"user":"`)
		reached[p[i+8:strings.Index(p[i+8:], `"`)+i+8]]++
		if !strings.Contains(p, `"mailboxMask":["*"],"user":`) {
			t.Errorf("post %s", p)
		}
	}
	for _, u := range append(listed, "bob@example.com", "zed@example.com", "nosuch@example.com") {
		if reached[u] != 1 {
			t.Errorf("%s reached %d times", u, reached[u])
		}
	}
	if len(reached) != 12 {
		t.Errorf("reached %v", reached)
	}
	if got := srv.Requests(); !slices.Equal(got, []string{"LIST\t1\tuser=*.com"}) {
		t.Errorf("auth-userdb got %q", got)
	}
	out = tp.post(t, `[["mailboxList",{"allUsers":true},"all"]]`)
	if strings.Count(out, `"mailbox":"INBOX"`) != 13 || !strings.Contains(out, `{"username":"other@example.org","mailbox":"INBOX"}`) {
		t.Errorf("all users: %s", out)
	}
	if got := srv.Requests(); got[len(got)-1] != "LIST\t1\tuser=*" {
		t.Errorf("all users listed with %q", got[len(got)-1])
	}
	out = tp.post(t, `[["mailboxList",{"userFile":"zed@example.com\nbob@example.com\n"},"f"]]`)
	if want := `[["doveadmResponse",[{"username":"zed@example.com","mailbox":"INBOX"},{"username":"zed@example.com","mailbox":"bb"},` +
		`{"username":"bob@example.com","mailbox":"INBOX"},{"username":"bob@example.com","mailbox":"bb"}],"f"]]`; out != want {
		t.Errorf("user file: %s", out)
	}
	srv.Fail(true)
	if out := tp.post(t, `[["mailboxList",{"user":"*"},"x"]]`); out != `[["error",{"type":"exitCode","exitCode":75},"x"]]` {
		t.Errorf("listing failed: %s", out)
	}
}

func TestHTTPFanoutBackendFailsMidway(t *testing.T) {
	a, b := httpBackends()
	b.failAfter = 2
	users := map[string]string{}
	listed := make([]string, 0, 8)
	for i := range 8 {
		u := fmt.Sprintf("u%d@example.com", i)
		listed = append(listed, u)
		users[u] = []string{"mail1", "mail2"}[i%2]
	}
	tp := newHTTPProxy(t, users, a, b)
	nc := *tp.cfg
	nc.Users, _ = userdbWith(t, append(listed, "fail@example.com")...)
	tp.p.SetConfig(&nc)
	out := tp.post(t, `[["mailboxList",{"allUsers":true},"m"],["mailboxList",{"user":"u0@example.com"},"n"]]`)
	if want := `[["error",{"type":"exitCode","exitCode":75},"m"],["doveadmResponse",[{"mailbox":"INBOX"},{"mailbox":"a"}],"n"]]`; out != want {
		t.Errorf("got  %s\nwant %s", out, want)
	}
	if len(a.posts()) != 5 || len(b.posts()) != 4 {
		t.Errorf("mail1 got %d posts, mail2 %d; the run must reach every user", len(a.posts()), len(b.posts()))
	}
	users["fail@example.com"] = "mail1"
	tp.router.Set(users, nc.Backends())
	b.failAfter = 0
	nc.Users, _ = userdbWith(t, "u0@example.com", "fail@example.com")
	tp.p.SetConfig(&nc)
	if out := tp.post(t, `[["mailboxList",{"user":"*"},"m"]]`); out != `[["error",{"type":"exitCode","exitCode":68},"m"]]` {
		t.Errorf("a user's own failure: %s", out)
	}
}

func TestHTTPWhoAndKick(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	out := tp.post(t, `[["who",{},"w"],["kick",{"mask":["*"]},"k"]]`)
	want := `[["doveadmResponse",[{"username":"a@example.com","connections":"1","service":"imap","pids":"(1)","ips":"(192.0.2.1)"},` +
		`{"username":"bb@example.com","connections":"1","service":"imap","pids":"(1)","ips":"(192.0.2.1)"}],"w"],["doveadmResponse",[{"count":"3"}],"k"]]`
	if out != want {
		t.Errorf("got  %s\nwant %s", out, want)
	}
	if len(a.posts()) != 2 || len(b.posts()) != 2 {
		t.Errorf("posts %q %q", a.posts(), b.posts())
	}
	b.failAfter = 2
	if out := tp.post(t, `[["who",{},"w"]]`); out != `[["error",{"type":"exitCode","exitCode":75},"w"]]` {
		t.Errorf("a backend down: %s", out)
	}
}

// The doveadm server runs each command of a request once it has read it, so an error in
// a later command, or after the last one, ends the request with its 400 after the
// commands before it ran. Within a command a parameter's error comes before the ID's.
func TestHTTPCommandsRunBeforeALaterError(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	first := `[["mailboxCreate",{"user":"bob@example.com","mailbox":["Side"]},"c"],`
	posts := 0
	for _, c := range []struct {
		rest, text string
		ran        int
	}{
		{`["mailboxList",{"user":"bob@example.com"}]]`, "Command ID must be a string", 1},
		{`["mailboxList",{"user":"bob@example.com"},"l"]] x`, "JSON parse error: Spurious data at end of JSON text", 2},
		{`["mailboxList",{"user":"bob@example.com"},"l"]]]`, "JSON parse error: Spurious data at end of JSON text", 2},
		{`["mailboxList",{"user": bob},"l"]]`, "JSON parse error: Expected value, but encountered 'b'", 1},
		{`["mailboxList",{"user":"a@example.com","user":"b@example.com"},5]]`, "Parameter `user' is duplicated", 1},
		{`["mailboxList",{"user":"bob@example.com"},"l"]`, "JSON parse error: Encountered end of input inside array", 2},
	} {
		resp, body := tp.do(t, http.MethodPost, "/doveadm/v1", basicOK, first+c.rest)
		if resp.StatusCode != http.StatusBadRequest || body != c.text+"\r\n" {
			t.Errorf("%s: %d %q, want 400 %q", c.rest, resp.StatusCode, body, c.text)
		}
		p := b.posts()
		if len(p) != posts+c.ran || !strings.Contains(p[posts], `"mailboxCreate"`) {
			t.Errorf("%s: the backend got %q", c.rest, p[posts:])
		}
		posts = len(p)
	}
}
