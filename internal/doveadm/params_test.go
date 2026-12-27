package doveadm

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// Every built-in mail command has its parameter table, and every table is a built-in
// mail command's.
func TestMailCommandTables(t *testing.T) {
	if got, want := slices.Sorted(maps.Keys(mailCommandParams)), slices.Sorted(slices.Values(builtinMailCommands)); !slices.Equal(got, want) {
		t.Errorf("tables %q\nmail commands %q", got, want)
	}
	for name, def := range mailCommandParams {
		for i, p := range def.params {
			if i < len(mailCommon) && p != mailCommon[i] {
				t.Errorf("%s: parameter %d is %+v, not the common %+v", name, i, p, mailCommon[i])
			}
			if (p.flags&fKeyValue != 0) != (p.key != "") {
				t.Errorf("%s: %s has key %q and flags %x", name, p.name, p.key, p.flags)
			}
		}
	}
}

// A command line's arguments are parsed as doveadm_cmdline_run parses them. Each error
// text is what Dovecot 2.4.5's doveadm server logged for the same arguments.
func TestParseArgs(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		args []string
		err  string
		set  []string
	}{
		{"mailbox list", []string{"-Z"}, "Unexpected or incomplete option: -Z", nil},
		{"mailbox list", []string{"--zzz"}, "Unexpected or incomplete option: -", nil},
		{"mailbox list", []string{"--subscriptions=yes"}, "Unexpected or incomplete option: -s", nil},
		{"mailbox list", []string{"--u"}, "Unexpected or incomplete option: -", nil},
		{"mailbox list", []string{"-\xc3"}, "Unexpected or incomplete option: -\xc3", nil},
		{"mailbox list", []string{"--subs"}, "", []string{"subscriptions"}},
		{"mailbox list", []string{"-uA"}, "", []string{"user"}},
		{"mailbox list", []string{"-s", "--", "-Z"}, "", []string{"subscriptions", "mailbox-mask"}},
		{"mailbox list", []string{"INBOX", "-s", "Sent"}, "", []string{"subscriptions", "mailbox-mask"}},
		{"mailbox list", []string{"-A"}, "", []string{"all-users"}},
		{"mailbox list", []string{"-sA7"}, "", []string{"subscriptions", "all-users", "mutf7"}},
		{"mailbox list", []string{"--user-file=/tmp/u"}, "", []string{"user-file"}},
		{"save", []string{"-U", "abc"}, "Invalid parameter: Invalid number: abc", nil},
		{"save", []string{"-U", "-5"}, "Invalid parameter: Cannot be negative: -5", nil},
		{"save", []string{"-U", "+5"}, "Invalid parameter: Invalid number: +5", nil},
		{"save", []string{"-m"}, "Unexpected or incomplete option: -m", nil},
		{"save", []string{"--mailbox"}, "Unexpected or incomplete option: -m", nil},
		{"save", []string{"-m", "INBOX", "-U", "7"}, "", []string{"mailbox", "uid"}},
		{"save", []string{"/tmp/message"}, "", []string{"file"}},
		{"save", []string{"--trans-flags", "x"}, "Invalid parameter: Invalid number: x", nil},
		{"mailbox rename", []string{"a", "b", "c"}, "Extraneous arguments found: c", nil},
		{"mailbox rename", []string{"a", "b"}, "", []string{"mailbox", "new-name"}},
		{"mail dict inc", []string{"f", "k", "notnum", "x"}, "Invalid parameter: notnum x", nil},
		{"mail dict inc", []string{"f", "k", "-3"}, "Unexpected or incomplete option: -3", nil},
		{"mail dict inc", []string{"f", "k", "--", "-3"}, "", []string{"filter-name", "key", "difference"}},
		{"copy", []string{"Archive", "user", "bob@example.com", "all"}, "", []string{"destination-mailbox", "source-user", "query"}},
		{"copy", []string{"Archive", "all", "user", "bob@example.com"}, "", []string{"destination-mailbox", "query"}},
		{"backup", []string{"tcp:192.0.2.1", "-f"}, "", []string{"destination"}},
		{"backup", []string{"-f", "tcp:192.0.2.1"}, "", []string{"full-sync", "destination"}},
		{"backup", []string{"-l", "-1", "x"}, "Invalid parameter: Cannot be negative: -1", nil},
		{"purge", []string{"x"}, "Extraneous arguments found: x", nil},
		{"sieve put", []string{"-a", "main"}, "", []string{"activate", "scriptname"}},
		{"sieve rename", []string{"a"}, "", []string{"oldname"}},
	} {
		a, err := mailCommandParams[c.cmd].parseValues(c.args)
		set := a.names()
		got := ""
		if err != nil {
			got = err.Error()
		}
		if got != c.err {
			t.Errorf("%s %q: error %q, want %q", c.cmd, c.args, got, c.err)
			continue
		}
		if c.err == "" && !slices.Equal(slices.Sorted(maps.Keys(set)), slices.Sorted(slices.Values(c.set))) {
			t.Errorf("%s %q: set %q, want %q", c.cmd, c.args, slices.Sorted(maps.Keys(set)), c.set)
		}
	}
}

// Over TCP a parameter the doveadm server refuses gets its -USAGE and log line before
// any lookup, for a user the userdb does not know as for one it knows, and save's
// message is not read, as the doveadm server reads it only after the parse.
func TestTCPParameterCheckBeforeLookup(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.dial(t)
	c.login(4)
	c.send("\t\tOPTION\tlog-passthrough\n")
	usage := func(msg string) string {
		return "\x03\xfe\x00L\x04doveadm(127.0.0.1): doveadm: " + msg + "\n" + toMain + "\n-USAGE\n"
	}
	first := true
	for _, user := range []string{tpyo, "alice@example.com"} {
		for _, l := range []struct{ args, msg string }{
			{"mailbox list\t-Z", "Unexpected or incomplete option: -Z"},
			{"mailbox list\t--zzz", "Unexpected or incomplete option: -"},
			{"mailbox list\t--subscriptions=yes", "Unexpected or incomplete option: -s"},
			{"save\t-U\tabc", "Invalid parameter: Invalid number: abc"},
			{"mailbox\trename\ta\tb\tc", "Extraneous arguments found: c"},
		} {
			c.send("\t" + user + "\t" + l.args + "\n")
			want := usage(l.msg)
			if first {
				want, first = hdr+want, false
			}
			c.expect(want)
		}
	}
	c.send("\t" + tpyo + "\tsave\t-U\tabc\n" + mailboxListLine + "\n")
	c.expect(usage("Invalid parameter: Invalid number: abc") + "INBOX\t\n+\n")
	if reqs := tp.udb.requests(); len(reqs) != 1 || reqs[0].User != "alice@example.com" {
		t.Errorf("lookups %+v, want only the last line's", reqs)
	}
	if got := append(a.got(), b.got()...); !slices.Equal(got, []string{mailboxListLine}) {
		t.Errorf("the backends got %q", got)
	}
	c.send("\t" + tpyo + "\tmailbox list\t--subs\n")
	c.expect("\x03\xfe\x00L\x04doveadm(127.0.0.1," + tpyo + "): cmd mailbox list: User doesn't exist\n" + toMain + "\n-NOUSER\n")
}

// Over HTTP each command's parameters are checked as the doveadm server's parser checks
// them, after the commands before it ran and before its user is looked up. The texts
// and results are what Dovecot 2.4.5 answered for the same requests. A number or null
// as the user names the user "7" or "null"; the tests' userdb knows both, and the
// routing table neither.
func TestHTTPParameterCheckBeforeLookup(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	for _, c := range []struct{ body, text string }{
		{`[["mailboxList",{"user":"` + tpyo + `","subscriptions":"yes"},"m"]]`, "Parameter `subscriptions' must be `true' or `false', not `yes'"},
		{`[["mailboxList",{"user":"alice@example.com","subscriptions":1},"m"]]`, "Parameter `subscriptions' must be `true' or `false', not `1'"},
		{`[["mailboxList",{"user":"alice@example.com","allUsers":"no"},"m"]]`, "Parameter `all-users' must be `true' or `false', not `no'"},
		{`[["mailboxList",{"user":"` + tpyo + `","user":"x"},"m"]]`, "Parameter `user' is duplicated"},
		{`[["save",{"user":"` + tpyo + `","uid":"abc","uid":"1"},"s"]]`, "Parameter `uid' is duplicated"},
		{`[["mailboxList",{"user":"` + tpyo + `","mailboxMask":5},"m"]]`, "Parameter `mailbox-mask' must be string or array"},
		{`[["mailboxList",{"user":"` + tpyo + `","mailboxMask":["a",5]},"m"]]`, "Command parameter array can only containstring values"},
		{`[["mailboxList",{"userFile":5},"m"]]`, "Parameter `user-file' must be a string"},
	} {
		resp, body := tp.do(t, http.MethodPost, "/doveadm/v1", basicOK, c.body)
		if resp.StatusCode != http.StatusBadRequest || body != c.text+"\r\n" {
			t.Errorf("%s: %d %q, want 400 %q", c.body, resp.StatusCode, body, c.text)
		}
	}
	if reqs := tp.udb.requests(); len(reqs) != 0 {
		t.Errorf("lookups %+v", reqs)
	}
	for _, c := range []struct{ body, want string }{
		{`[["mailboxList",{"user":"` + tpyo + `","zzz":"1"},"m"]]`, `[["error",{"type":"invalidRequest","exitCode":0},"m"]]`},
		{`[["mailboxList",{"user":"` + tpyo + `","zzz":"1","user":"x"},"m"]]`, `[["error",{"type":"invalidRequest","exitCode":0},"m"]]`},
		{`[["save",{"user":"` + tpyo + `","uid":"abc"},"s"]]`, `[["error",{"type":"invalidRequest","exitCode":0},"s"]]`},
		{`[["mailboxList",{"user":"` + tpyo + `"},"a"],["mailboxList",{"user":"` + tpyo + `","zzz":"1"},"m"]]`,
			`[["error",{"type":"exitCode","exitCode":67},"a"],["error",{"type":"invalidRequest","exitCode":67},"m"]]`},
		{`[["mailboxList",{"user":7},"m"]]`, `[["error",{"type":"exitCode","exitCode":75},"m"]]`},
		{`[["mailboxList",{"user":null},"m"]]`, `[["error",{"type":"exitCode","exitCode":75},"m"]]`},
		{`[["mailboxList",{"user":"alice@example.com","subscriptions":true},"m"]]`, `[["doveadmResponse",[{"mailbox":"INBOX"},{"mailbox":"a"}],"m"]]`},
	} {
		if out := tp.post(t, c.body); out != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.body, out, c.want)
		}
	}
	looked := make([]string, 0, len(tp.udb.requests()))
	for _, r := range tp.udb.requests() {
		looked = append(looked, r.User)
	}
	if want := []string{tpyo, "7", "null", "alice@example.com"}; !slices.Equal(looked, want) {
		t.Errorf("looked up %q, want %q", looked, want)
	}
	resp, body := tp.do(t, http.MethodPost, "/doveadm/v1", basicOK,
		`[["mailboxCreate",{"user":"bob@example.com","mailbox":["Side"]},"c"],["mailboxList",{"user":"`+tpyo+`","subscriptions":"yes"},"m"]]`)
	if resp.StatusCode != http.StatusBadRequest || !strings.HasPrefix(body, "Parameter `subscriptions'") {
		t.Errorf("a refusal after a command: %d %q", resp.StatusCode, body)
	}
	if p := b.posts(); len(p) != 1 || !strings.Contains(p[0], `"mailboxCreate"`) {
		t.Errorf("the command before the refusal did not run: %q", p)
	}
}

// dovproxyctl doveadm gets -USAGE with the doveadm server's log line for a parameter
// the server refuses, before the lookup and before a fan-out lists its users.
func TestCommandParameterCheckBeforeLookup(t *testing.T) {
	a, b := commandBackends()
	tp := newTestProxy(t, testUsers, a, b)
	c := tp.p.Client()
	for _, req := range []Request{
		{User: tpyo, Args: []string{"mailbox", "list", "-Z"}},
		{User: "alice@example.com", Args: []string{"mailbox", "list", "-Z"}},
		{All: true, Args: []string{"mailbox", "list", "-Z"}},
	} {
		r, err := runCommand(t, c, req)
		if err != nil || len(r) != 1 || r[0].User != req.User || r[0].Status != "-USAGE" ||
			r[0].Log != "\x04doveadm: Unexpected or incomplete option: -Z\n" {
			t.Errorf("%+v: %+v %v", req, r, err)
		}
	}
	if reqs := tp.udb.requests(); len(reqs) != 0 {
		t.Errorf("lookups %+v", reqs)
	}
	if got := append(a.got(), b.got()...); len(got) != 0 {
		t.Errorf("the backends got %q", got)
	}
	if _, err := runCommand(t, c, Request{User: "alice@example.com", Args: []string{"mailbox", "list", "-sA"}}); err == nil ||
		err.Error() != "a command for one user may not select users with -A or -F" {
		t.Errorf("-A for one user: %v", err)
	}
	if r, err := runCommand(t, c, Request{User: "alice@example.com", Args: []string{"mailbox", "list", "-uA"}}); err != nil || len(r) != 1 || r[0].Status != "+" {
		t.Errorf("-u with A as its value: %+v %v", r, err)
	}
}

// The proxy's own refusal of a parameter counts as usage over TCP and over HTTP, as a
// backend's -USAGE does.
func TestParameterRefusalCountsAsUsage(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	if resp, _ := tp.do(t, http.MethodPost, "/doveadm/v1", basicOK, `[["mailboxList",{"user":"alice@example.com","subscriptions":"yes"},"m"]]`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status %d", resp.StatusCode)
	}
	tp.post(t, `[["mailboxList",{"user":"alice@example.com","zzz":"1"},"m"]]`)
	ta, tb := twoBackends()
	tt := newTestProxy(t, testUsers, ta, tb)
	c := tt.dial(t)
	c.login(4)
	c.send("x\tproxy-ttl=5\talice@example.com\tmailbox list\t-Z\n")
	c.expect(hdr + "\n-USAGE\n")
	for p, want := range map[*testProxy]float64{tp: 2, tt: 1} {
		m := p.p.Metrics.Commands
		if u, r := testutil.ToFloat64(m.WithLabelValues("mailbox list", "usage")), testutil.ToFloat64(m.WithLabelValues("mailbox list", "refused")); u != want || r != 0 {
			t.Errorf("usage %v, want %v; refused %v", u, want, r)
		}
	}
	if resp, _ := tp.do(t, http.MethodPost, "/doveadm/v1", basicOK, `[["who",{"separateConnections":"x"},"w"]]`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("who: status %d", resp.StatusCode)
	}
	tp.post(t, `[["reload",{"a":"b"},"r"]]`)
	m := tp.p.Metrics.Commands
	for _, name := range []string{"who", "other"} {
		if u := testutil.ToFloat64(m.WithLabelValues(name, "usage")); u != 1 {
			t.Errorf("%s: usage %v, want 1", name, u)
		}
	}
}
