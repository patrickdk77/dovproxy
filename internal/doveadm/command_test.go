package doveadm

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"testing"

	"dovproxy/internal/userdb"
)

func commandBackends() (*fakeBackend, *fakeBackend) {
	reply := func(backend string) func(string) []string {
		return func(line string) []string {
			f := strings.Split(line, "\t")
			switch {
			case len(f) >= 3 && f[2] == "who":
				return []string{backend + "-user@example.com\t1\timap\t(7)\t(192.0.2.9)\t\n+\n"}
			case len(f) >= 3 && f[2] == "kick":
				if backend == "mail1" {
					return []string{"\n+\n", "2\t"}
				}
				return []string{"\n+\n1\t"}
			case len(f) >= 3 && f[1] == "" && f[2] == "process":
				return []string{"anvil\t" + backend + "\t\n+\n"}
			case len(f) >= 3 && f[1] != "":
				return []string{f[1] + "@" + backend + "\t\n+\n"}
			}
			return []string{"\n-\n"}
		}
	}
	a := &fakeBackend{addr: "127.0.0.31", password: "a-secret"}
	a.tcp = reply("mail1")
	b := &fakeBackend{addr: "127.0.0.32", password: "b-secret"}
	b.tcp = reply("mail2")
	return a, b
}

func runCommand(t *testing.T, c *Client, req Request) ([]Result, error) {
	t.Helper()
	var out []Result
	err := c.Command(t.Context(), req, func(r Result) { out = append(out, r) })
	return out, err
}

// dovproxyctl doveadm: who and kick on every backend, a user's command on the user's
// backend, a mask through the fan-out, and a command that names no user only with a
// backend.
func TestCommandRouting(t *testing.T) {
	a, b := commandBackends()
	users := map[string]string{"alice@example.com": "mail1", "bob@example.com": "mail2", "zed@example.org": "mail2"}
	tp := newTestProxy(t, users, a, b)
	db, _ := userdbWith(t, "carol@example.com", "bob@example.com")
	nc := *tp.cfg
	nc.Users = db
	tp.p.SetConfig(&nc)
	users["carol@example.com"] = "mail1"
	tp.router.Set(users, nc.Backends())
	c := tp.p.Client()

	who, err := runCommand(t, c, Request{Args: []string{"who"}})
	if err != nil || len(who) != 2 || who[0].Backend != "mail1" || who[1].Backend != "mail2" ||
		who[1].Values[0] != "mail2-user@example.com" || who[0].Status != "+" {
		t.Fatalf("who: %+v %v", who, err)
	}
	kick, err := runCommand(t, c, Request{Args: []string{"kick", "x@example.com"}})
	if err != nil || len(kick) != 2 || !slices.Equal(kick[0].Values, []string{"2"}) || !slices.Equal(kick[1].Values, []string{"1"}) {
		t.Fatalf("kick: %+v %v", kick, err)
	}
	one, err := runCommand(t, c, Request{Backend: "mail2", Args: []string{"kick", "x@example.com"}})
	if err != nil || len(one) != 1 || one[0].Backend != "mail2" {
		t.Fatalf("kick on one backend: %+v %v", one, err)
	}
	r, err := runCommand(t, c, Request{User: "bob@example.com", Args: []string{"mailbox", "list"}})
	if err != nil || len(r) != 1 || r[0].Backend != "mail2" || !slices.Equal(r[0].Values, []string{"bob@example.com@mail2"}) {
		t.Fatalf("one user: %+v %v", r, err)
	}
	fan, err := runCommand(t, c, Request{User: "*.com", Args: []string{"purge"}})
	sort.Slice(fan, func(i, j int) bool { return fan[i].User < fan[j].User })
	if err != nil || len(fan) != 3 || fan[0].User != "alice@example.com" || fan[0].Backend != "mail1" ||
		fan[1].User != "bob@example.com" || fan[2].User != "carol@example.com" || fan[2].Values[0] != "carol@example.com@mail1" {
		t.Fatalf("mask: %+v %v", fan, err)
	}
	all, err := runCommand(t, c, Request{All: true, Args: []string{"purge"}})
	if err != nil || len(all) != 4 {
		t.Fatalf("all users: %+v %v", all, err)
	}
	srv, err := runCommand(t, c, Request{Backend: "mail1", Args: []string{"process", "status", "anvil"}})
	if err != nil || len(srv) != 1 || srv[0].Backend != "mail1" || !slices.Equal(srv[0].Values, []string{"anvil", "mail1"}) {
		t.Fatalf("server-wide: %+v %v", srv, err)
	}
	if got := a.got(); !slices.Contains(got, "\t\tprocess\tstatus\tanvil") || slices.Contains(b.got(), "\t\tprocess\tstatus\tanvil") {
		t.Errorf("the server-wide command reached %q and %q", got, b.got())
	}
	var re RequestError
	for _, req := range []Request{
		{Args: []string{"process", "status"}},
		{Backend: "mail9", Args: []string{"reload"}},
		{Backend: "mail1", User: "bob@example.com", Args: []string{"purge"}},
		{User: "bob@example.com", Args: []string{"who"}},
		{},
	} {
		if _, err := runCommand(t, c, req); !errors.As(err, &re) {
			t.Errorf("%+v: %v", req, err)
		}
	}
}

// dovproxyctl doveadm's request is accepted once it passes the checks that refuse it,
// before the command looks a user up or reaches a backend, so the admin API can send
// its answer's header then.
func TestCommandAcceptedBeforeTheLookup(t *testing.T) {
	a, b := commandBackends()
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.p.Client()
	for _, req := range []Request{
		{User: "alice@example.com", Args: []string{"mailbox", "list"}},
		{User: tpyo, Args: []string{"mailbox", "list", "-Z"}},
		{Args: []string{"who"}},
		{Backend: "mail1", Args: []string{"process", "status"}},
	} {
		lookups, conns := -1, -1
		req.Accepted = func() { lookups, conns = len(tp.udb.requests()), a.connCount()+b.connCount() }
		before := a.connCount() + b.connCount()
		if _, err := runCommand(t, c, req); err != nil || lookups != 0 || conns != before {
			t.Errorf("%v: accepted after %d lookups and %d connections of %d: %v", req.Args, lookups, conns, before, err)
		}
		tp.udb.set(func(f *fakeUserdb) { f.reqs = nil })
	}
	for _, req := range []Request{
		{Args: []string{"process", "status"}},
		{User: "alice@example.com", Args: []string{"reload"}},
		{User: "alice@example.com", Args: []string{"mailbox", "list", "-A"}},
	} {
		called := false
		req.Accepted = func() { called = true }
		if _, err := runCommand(t, c, req); err == nil || called {
			t.Errorf("%v: %v, accepted %v", req.Args, err, called)
		}
	}
}

// reloadUserdb calls reload before each lookup, as a reload that lands while a command
// looks its users up.
type reloadUserdb struct {
	UserLookup
	reload func()
}

func (r reloadUserdb) Lookup(ctx context.Context, req userdb.Request) (*userdb.Reply, error) {
	r.reload()
	return r.UserLookup.Lookup(ctx, req)
}

// A ctl doveadm command for a user or a mask sends the line it checked with the config
// it started with. Under extra_mail_commands [dict set f] the line is dict set f in one
// field, which names no command on the server. A reload to [dict] while the command
// looks its users up would split it as dict set with the filter f and the timestamp 5,
// which stops the server. Client.RunWith, which a job's run calls with the mail
// commands of its own load, splits by those commands whatever the config says.
func TestCommandSplitsByTheConfigItStartedWith(t *testing.T) {
	a, b := commandBackends()
	tp := newTestProxy(t, testUsers, a, b)
	args := []string{"dict", "set", "f", "-t", "5", "shared/k", "v"}
	old := NewCommands([]string{"dict set f"})
	next := *tp.cfg
	next.Commands = NewCommands([]string{"dict"})
	if err := next.Commands.CheckUserCommand(args); !isCrash(err) {
		t.Fatalf("under [dict]: %v", err)
	}
	start := *tp.cfg
	start.Commands = old
	start.Users, _ = userdbWith(t, "alice@example.com")
	start.Userdb = reloadUserdb{tp.udb, func() { tp.p.SetConfig(&next) }}
	c := tp.p.Client()
	for _, u := range []string{"alice@example.com", "a*"} {
		tp.p.SetConfig(&start)
		if r, err := runCommand(t, c, Request{User: u, Args: args}); err != nil || len(r) != 1 || r[0].Status != "+" {
			t.Errorf("%s: %+v %v", u, r, err)
		}
	}
	if r, err := c.RunWith(t.Context(), old, next.Backends()[0], "alice@example.com", args); err != nil || r.Status != "+" {
		t.Errorf("RunWith: %+v %v", r, err)
	}
	want := "\talice@example.com\tdict set f\t-t\t5\tshared/k\tv"
	if got := append(a.got(), b.got()...); !slices.Equal(got, []string{want, want, want}) {
		t.Errorf("the backends got %q", got)
	}
}
