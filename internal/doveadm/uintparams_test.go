package doveadm

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// Every parameter of the table is an integer of its command's parameter table, with
// the same option letter, and trans-flags is one of every mail command, the plugins'
// commands included.
func TestUintParamTable(t *testing.T) {
	check := func(cmd string, c cmdParams, u uintParam) {
		t.Helper()
		i := slices.IndexFunc(c.params, func(p param) bool { return p.name == u.name })
		if i < 0 || c.params[i].typ != pInt64 || c.params[i].short != u.short {
			t.Errorf("%s: %s is not an integer parameter with the letter %q", cmd, u.name, u.short)
		}
	}
	for _, tables := range []map[string]cmdParams{mailCommandParams, pluginMailParams} {
		for name, c := range tables {
			for _, u := range mailCommonUint {
				check(name, c, u)
			}
		}
	}
	for name, us := range commandUint {
		c, ok := mailCommandParams[name]
		if !ok {
			t.Errorf("%s is not a built-in mail command", name)
			continue
		}
		for _, u := range us {
			check(name, c, u)
		}
	}
	if len(mailCommonUint) != 1 || len(commandUint) != 7 {
		t.Errorf("%d common and %d commands", len(mailCommonUint), len(commandUint))
	}
}

// The plugins' command line tables are the commands of the plugin recording, with the
// same parameters of the same types in the same order.
func TestPluginMailParams(t *testing.T) {
	if len(pluginMailParams) != len(pluginCommands) {
		t.Errorf("%d tables for %d recorded commands", len(pluginMailParams), len(pluginCommands))
	}
	for _, rc := range pluginCommands {
		def, ok := pluginMailParams[strings.ReplaceAll(rc.name, "-", " ")]
		if !ok {
			t.Errorf("%s has no table", rc.name)
			continue
		}
		var got []param
		for _, p := range def.params {
			got = append(got, param{name: p.name, typ: p.typ})
		}
		if !slices.Equal(got, rc.params.params) {
			t.Errorf("%s: %+v, recorded %+v", rc.name, got, rc.params.params)
		}
	}
}

// On a command line, the last value of a parameter that a uint getter asserts against
// gets the usage error of a number the parse refuses, for a built-in command and for a
// plugin's command whose table the proxy has. A value refused before it is not checked
// again, and a plugin's own options are read by its table.
func TestUintParamsInCheckUserArgs(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
		want string
		many bool
	}{
		{"mailbox list", []string{"--trans-flags=-1"}, "Invalid parameter: Invalid number: -1", false},
		{"mailbox list", []string{"--trans-flags", "4294967296"}, "Invalid parameter: Invalid number: 4294967296", false},
		{"mailbox list", []string{"--trans-flags=4294967295"}, "", false},
		{"mailbox list", []string{"--trans-flags=-1", "--trans-flags=0"}, "", false},
		{"mailbox list", []string{"--trans-flags=0", "-A", "--trans-flags=-1"}, "Invalid parameter: Invalid number: -1", false},
		{"index", []string{"-n", "4294967296", "INBOX"}, "Invalid parameter: Invalid number: 4294967296", false},
		{"index", []string{"-n", "4294967296", "-n", "1", "INBOX"}, "", false},
		{"index", []string{"-n", "1", "-n", "4294967296", "INBOX"}, "Invalid parameter: Invalid number: 4294967296", false},
		{"index", []string{"-n", "-1", "INBOX"}, "Invalid parameter: Cannot be negative: -1", false},
		{"index", []string{"-n", "4294967295", "INBOX"}, "", false},
		{"mailbox update", []string{"-V", "4294967296", "INBOX"}, "Invalid parameter: Invalid number: 4294967296", false},
		{"mailbox update", []string{"-N", "4294967296", "INBOX"}, "Invalid parameter: Invalid number: 4294967296", false},
		{"mailbox update", []string{"-R", "4294967296", "INBOX"}, "Invalid parameter: Invalid number: 4294967296", false},
		{"mailbox update", []string{"-H", "9223372036854775807", "-P", "9223372036854775807", "INBOX"}, "", false},
		{"save", []string{"-U", "4294967296"}, "Invalid parameter: Invalid number: 4294967296", false},
		{"sync", []string{"-l", "4294967296", "tcp:x"}, "Invalid parameter: Invalid number: 4294967296", false},
		{"backup", []string{"-T", "4294967296", "tcp:x"}, "Invalid parameter: Invalid number: 4294967296", false},
		{"dsync-server", []string{"-T", "4294967296"}, "Invalid parameter: Invalid number: 4294967296", false},
		{"purge", []string{"--trans-flags=-2", "-A"}, "Invalid parameter: Invalid number: -2", false},
		{"quota get", []string{"--trans-flags=-1"}, "Invalid parameter: Invalid number: -1", false},
		{"quota get", []string{"--trans-flags=1"}, "", false},
		{"fts rescan", []string{"--trans-flags=4294967296"}, "Invalid parameter: Invalid number: 4294967296", false},
		{"acl get", []string{"-m", "--trans-flags=4294967296", "INBOX"}, "Invalid parameter: Invalid number: 4294967296", false},
		{"fts tokenize", []string{"-l", "--trans-flags=-1", "text"}, "", false},
		{"acl get", []string{"INBOX", "--all-users"}, "", true},
		{"acl get", []string{"--", "INBOX", "-A"}, "Extraneous arguments found: -A", false},
		{"acl get", []string{"-Z", "INBOX"}, "Unexpected or incomplete option: -Z", false},
		{"example get", []string{"--trans-flags=-1"}, "", false},
	} {
		_, _, many, err := checkUserArgs(append([]string{c.name}, c.args...), c.name, c.args)
		if errText(err) != c.want || many != c.many {
			t.Errorf("%s %q: %q %t, want %q %t", c.name, c.args, errText(err), many, c.want, c.many)
		}
	}
}

// The TCP proxy answers such a line with USAGE and sends nothing to a backend; a line
// whose last value fits goes to the user's backend.
func TestTCPUintParams(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	nc := *tp.cfg
	nc.Commands = NewCommands([]string{"quota get"})
	tp.p.SetConfig(&nc)
	c := tp.dial(t)
	c.login(4)
	first := hdr
	for _, l := range []string{
		"x\tproxy-ttl=5\talice@example.com\tmailbox list\t--trans-flags=-1",
		"x\tproxy-ttl=5\talice@example.com\tindex\t-n\t4294967296\tINBOX",
		"x\tproxy-ttl=5\talice@example.com\tindex\t-n\t1\t-n\t4294967296\tINBOX",
		"x\tproxy-ttl=5\talice@example.com\tquota get\t--trans-flags=-1",
		"x\tproxy-ttl=5\talice@example.com\tquota\tget\t--trans-flags=4294967296",
	} {
		c.send(l + "\n")
		c.expect(first + "\n-USAGE\n")
		first = ""
	}
	if got := append(a.got(), b.got()...); len(got) != 0 {
		t.Fatalf("the backends got %q", got)
	}
	ok := []string{
		"x\tproxy-ttl=5\talice@example.com\tindex\t-n\t4294967296\t-n\t1\tINBOX",
		"x\tproxy-ttl=5\talice@example.com\tquota get\t--trans-flags=-1\t--trans-flags=1",
	}
	for _, l := range ok {
		c.send(l + "\n")
		c.expect("INBOX\t\n+\n")
	}
	if got := a.got(); !slices.Equal(got, ok) {
		t.Errorf("mail1 got %q", got)
	}
	if u := testutil.ToFloat64(tp.p.Metrics.Commands.WithLabelValues("index", "usage")); u != 2 {
		t.Errorf("index usage %v, want 2", u)
	}
}

// dovproxyctl doveadm gives such a command a USAGE result with its error, for a user or
// with no user, and a job with one does not load. A command with no user whose
// arguments do not parse goes to the backend, which answers them.
func TestCommandAndJobUintParams(t *testing.T) {
	a, b := commandBackends()
	tp := newTestProxy(t, testUsers, a, b)
	nc := *tp.cfg
	nc.Commands = NewCommands([]string{"quota get"})
	tp.p.SetConfig(&nc)
	c := tp.p.Client()
	for _, c2 := range []struct {
		args []string
		v    string
	}{
		{[]string{"index", "-n", "4294967296", "INBOX"}, "4294967296"},
		{[]string{"quota", "get", "--trans-flags=-1"}, "-1"},
	} {
		r, err := runCommand(t, c, Request{User: "alice@example.com", Args: c2.args})
		if err != nil || len(r) != 1 || r[0].Status != "-USAGE" || r[0].Log != string(usageLog("Invalid parameter: Invalid number: "+c2.v)) {
			t.Errorf("%q: %+v %v", c2.args, r, err)
		}
	}
	for _, args := range [][]string{
		{"mailbox", "list", "--trans-flags=-1"},
		{"index", "-n", "4294967296", "INBOX"},
		{"acl", "get", "--trans-flags=-1", "INBOX"},
	} {
		r, err := runCommand(t, c, Request{Backend: "mail1", Args: args})
		if err != nil || len(r) != 1 || r[0].Status != "-USAGE" || !strings.Contains(r[0].Log, "Invalid parameter: Invalid number: ") {
			t.Errorf("no user, %q: %+v %v", args, r, err)
		}
	}
	if got := append(a.got(), b.got()...); len(got) != 0 {
		t.Fatalf("the backends got %q", got)
	}
	r, err := runCommand(t, c, Request{User: "alice@example.com", Args: []string{"index", "-n", "4294967296", "-n", "1", "INBOX"}})
	if err != nil || len(r) != 1 || r[0].Status != "+" {
		t.Errorf("the last value fits: %+v %v", r, err)
	}
	for _, args := range [][]string{
		{"index", "-n", "4294967296", "-n", "1", "INBOX"},
		{"index", "-Z", "--trans-flags=-1", "INBOX"},
		{"example", "get", "--trans-flags=-1"},
	} {
		if r, err := runCommand(t, c, Request{Backend: "mail1", Args: args}); err != nil || len(r) != 1 || r[0].Status != "-" {
			t.Errorf("no user, %q: %+v %v", args, r, err)
		}
	}
	if got := append(a.got(), b.got()...); len(got) != 4 {
		t.Errorf("the backends got %q", got)
	}
	cmds := NewCommands([]string{"quota get", "example get"})
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"index", "-n", "1", "-n", "4294967296", "INBOX"}, "Invalid parameter: Invalid number: 4294967296"},
		{[]string{"index", "-n", "4294967296", "-n", "1", "INBOX"}, ""},
		{[]string{"quota", "get", "--trans-flags=-1"}, "Invalid parameter: Invalid number: -1"},
		{[]string{"quota", "get", "-Z"}, "Unexpected or incomplete option: -Z"},
		{[]string{"quota", "get", "--trans-flags=4294967295"}, ""},
		{[]string{"example", "get", "--trans-flags=-1"}, ""},
	} {
		if err := cmds.CheckUserCommand(c.args); errText(err) != c.want {
			t.Errorf("%q: %q, want %q", c.args, errText(err), c.want)
		}
	}
}

// Over HTTP such a value gets invalidRequest once the command passes
// doveadm_allowed_commands, and reaches no backend. The server's parser reads on after
// it, as after any number it takes, so what comes after gets the server's answer to it.
func TestHTTPUintParams(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	tp.cfg.Commands = NewCommands([]string{"quota get", "example get"})
	invalid := `[["error",{"type":"invalidRequest","exitCode":0},"t"]]`
	for _, body := range []string{
		`[["index",{"user":"bob@example.com","maxRecent":-1,"mailboxMask":["INBOX"]},"t"]]`,
		`[["index",{"user":"bob@example.com","maxRecent":4294967296,"mailboxMask":["INBOX"]},"t"]]`,
		`[["mailboxList",{"user":"bob@example.com","transFlags":-1},"t"]]`,
		`[["mailboxList",{"user":"bob@example.com","transFlags":"4294967296"},"t"]]`,
		`[["mailboxList",{"allUsers":true,"transFlags":-1},"t"]]`,
		`[["mailboxList",{"transFlags":-1},"t"]]`,
		`[["mailboxCacheDecision",{"user":"bob@example.com","lastUsed":-1,"all":true,"mailbox":["INBOX"]},"t"]]`,
		`[["mailboxUpdate",{"user":"bob@example.com","minHighestModseq":-1,"mailbox":"INBOX"},"t"]]`,
		`[["mailboxUpdate",{"user":"bob@example.com","minHighestPvtModseq":-1,"mailbox":"INBOX"},"t"]]`,
		`[["mailboxUpdate",{"user":"bob@example.com","uidValidity":4294967296,"mailbox":"INBOX"},"t"]]`,
		`[["save",{"user":"bob@example.com","uid":4294967296,"file":"x"},"t"]]`,
		`[["sync",{"user":"bob@example.com","timeout":-1,"destination":["tcp:x"]},"t"]]`,
		`[["quotaGet",{"user":"bob@example.com","transFlags":-1},"t"]]`,
		`[["exampleGet",{"user":"bob@example.com","transFlags":4294967296},"t"]]`,
	} {
		if out := tp.post(t, body); out != invalid {
			t.Errorf("%s: %s", body, out)
		}
	}
	if n := len(a.posts()) + len(b.posts()); n != 0 {
		t.Fatalf("the backends got %d requests", n)
	}
	for _, body := range []string{
		`[["index",{"user":"bob@example.com","maxRecent":4294967295,"mailboxMask":["INBOX"]},"t"]]`,
		`[["mailboxList",{"user":"bob@example.com","transFlags":4294967295},"t"]]`,
		`[["mailboxUpdate",{"user":"bob@example.com","minHighestModseq":9223372036854775807,"mailbox":"INBOX"},"t"]]`,
	} {
		if out := tp.post(t, body); out != `[["doveadmResponse",[{"mailbox":"INBOX"},{"mailbox":"bb"}],"t"]]` {
			t.Errorf("%s: %s", body, out)
		}
	}
	if n := len(b.posts()); n != 3 {
		t.Errorf("mail2 got %d requests, want 3", n)
	}
	if out := tp.post(t, `[["mailboxList",{"user":"`+tpyo+`"},"m"],["index",{"user":"bob@example.com","maxRecent":-1},"t"]]`); out != `[["error",{"type":"exitCode","exitCode":67},"m"],["error",{"type":"invalidRequest","exitCode":67},"t"]]` {
		t.Errorf("after a command: %s", out)
	}
	if u := testutil.ToFloat64(tp.p.Metrics.Commands.WithLabelValues("index", "usage")); u != 3 {
		t.Errorf("index usage %v, want 3", u)
	}

	for _, c := range []struct{ body, want string }{
		{`[["index",{"user":"bob@example.com","maxRecent":4294967296,"user":"x"},"t"]]`, "Parameter `user' is duplicated"},
		{`[["index",{"user":"bob@example.com","maxRecent":4294967296,"queue":"x"},"t"]]`, "Parameter `queue' must be `true' or `false', not `x'"},
		{`[["index",{"user":"bob@example.com","maxRecent":4294967296`, ""},
		{`[["index",{"user":"bob@example.com","maxRecent":4294967296,"a":1`, "JSON parse error: Encountered end of input inside object"},
	} {
		if _, err := readRequest(c.body); errText(err) != c.want {
			t.Errorf("%s: got %q, want %q", c.body, errText(err), c.want)
		}
	}
	if out := tp.post(t, `[["index",{"user":"bob@example.com","maxRecent":4294967296,"a":"b"},"t"]]`); out != invalid {
		t.Errorf("then an unknown parameter: %s", out)
	}

	nc := *tp.cfg
	inner := nc.Secrets
	nc.Secrets = func(local, remote netip.Addr) Secrets {
		s := inner(local, remote)
		s.Allowed = []string{"mailbox list"}
		return s
	}
	tp.p.SetConfig(&nc)
	if out := tp.post(t, `[["index",{"user":"bob@example.com","maxRecent":-1,"mailboxMask":["INBOX"]},"t"]]`); out != `[["error",{"type":"unAuthorized","exitCode":0},"t"]]` {
		t.Errorf("a command outside doveadm_allowed_commands: %s", out)
	}
	if out := tp.post(t, `[["mailboxList",{"user":"bob@example.com","transFlags":-1},"t"]]`); out != invalid {
		t.Errorf("an allowed command: %s", out)
	}
	if n := len(a.posts()) + len(b.posts()); n != 3 {
		t.Errorf("the backends got %d requests, want 3", n)
	}
}

// A built-in command that is no mail command keeps the parameters servercommands.json
// lists for it when doveadm.extra_mail_commands names it, so an object or an array for
// one of them never reaches a backend.
func TestHTTPListedCommandNamedAsAMailCommand(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	for _, c := range []struct{ extra, body string }{
		{"who", `[["who",{"passdbField":{}},"t"]]`},
		{"stats dump", `[["statsDump",{"fields":{},"user":"bob@example.com"},"t"]]`},
		{"stats dump", `[["statsDump",{"user":"bob@example.com"},"t"]]`},
	} {
		nc := *tp.cfg
		nc.Commands = NewCommands([]string{c.extra})
		tp.p.SetConfig(&nc)
		if out := tp.post(t, c.body); out != `[["error",{"type":"invalidRequest","exitCode":0},"t"]]` {
			t.Errorf("%s: %s", c.body, out)
		}
	}
	if n := len(a.posts()) + len(b.posts()); n != 0 {
		t.Errorf("the backends got %d requests", n)
	}
}
