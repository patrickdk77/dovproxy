package doveadm

import (
	"math"
	"slices"
	"strconv"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// Each row of commandUint is checked where its command's preinit or init reads it, and
// the mail dict commands' timestamp is an integer with the letter t.
func TestGetterStepsFollowTheTable(t *testing.T) {
	for cmd, rows := range commandUint {
		for _, u := range rows {
			over := "-1"
			if u.max == math.MaxUint32 {
				over = "4294967296"
			}
			for _, v := range []string{"-1", over} {
				err := initCheck(cmd, argValues{v: map[string][]string{u.name: {v}}})
				if !isCrash(err) || err.Error() != "Invalid parameter: Invalid number: "+v {
					t.Errorf("%s %s %s: %v", cmd, u.name, v, err)
				}
			}
			if err := initCheck(cmd, argValues{v: map[string][]string{u.name: {strconv.FormatInt(u.max, 10)}}}); isCrash(err) {
				t.Errorf("%s %s at its maximum: %v", cmd, u.name, err)
			}
		}
	}
	for _, cmd := range []string{"mail dict set", "mail dict unset", "mail dict inc"} {
		ps := mailCommandParams[cmd].params
		i := slices.IndexFunc(ps, func(p param) bool { return p.name == dictTimestampParam.name })
		if i < 0 || ps[i].typ != pInt64 || ps[i].short != dictTimestampParam.short {
			t.Errorf("%s has no integer timestamp with the letter t", cmd)
		}
	}
}

// Each value that stops the doveadm server's process is refused on every path: a TCP
// or ctl doveadm line for a user (checkUserArgs), a ctl doveadm line with no user, a
// job's command, and an HTTP command. doveadm.extra_mail_commands names quota get and
// the dict commands with spaces, by the first word of their names, or with dashes.
// Under each of them a line is read by the command's table. The HTTP API finds no
// command by a first word, and refuses it as an unknown one.
func TestEveryCrashOnEveryPath(t *testing.T) {
	rows := []struct {
		line []string
		body string
	}{
		{[]string{"mailbox", "list", "--trans-flags=4294967296"}, `["mailboxList",{"user":"bob@example.com","transFlags":-1},"t"]`},
		{[]string{"quota", "get", "--trans-flags=-1"}, `["quotaGet",{"user":"bob@example.com","transFlags":4294967296},"t"]`},
		{[]string{"sync", "-l", "4294967296", "tcp:x"}, `["sync",{"user":"bob@example.com","lockTimeout":-1,"destination":["tcp:x"]},"t"]`},
		{[]string{"sync", "-T", "4294967296", "tcp:x"}, `["sync",{"user":"bob@example.com","timeout":4294967296,"destination":["tcp:x"]},"t"]`},
		{[]string{"backup", "-l", "4294967296", "tcp:x"}, `["backup",{"user":"bob@example.com","lockTimeout":4294967296,"destination":["tcp:x"]},"t"]`},
		{[]string{"backup", "-T", "4294967296", "tcp:x"}, `["backup",{"user":"bob@example.com","timeout":-1,"destination":["tcp:x"]},"t"]`},
		{[]string{"dsync-server", "-T", "4294967296"}, `["dsyncServer",{"user":"bob@example.com","timeout":-1},"t"]`},
		{[]string{"index", "-n", "4294967296", "INBOX"}, `["index",{"user":"bob@example.com","maxRecent":-1,"mailboxMask":"INBOX"},"t"]`},
		{nil, `["mailboxCacheDecision",{"user":"bob@example.com","lastUsed":-1,"all":true,"mailbox":["INBOX"]},"t"]`},
		{[]string{"mailbox", "update", "-V", "4294967296", "INBOX"}, `["mailboxUpdate",{"user":"bob@example.com","uidValidity":-1,"mailbox":"INBOX"},"t"]`},
		{[]string{"mailbox", "update", "-N", "4294967296", "INBOX"}, `["mailboxUpdate",{"user":"bob@example.com","minNextUid":4294967296,"mailbox":"INBOX"},"t"]`},
		{[]string{"mailbox", "update", "-R", "4294967296", "INBOX"}, `["mailboxUpdate",{"user":"bob@example.com","minFirstRecentUid":-1,"mailbox":"INBOX"},"t"]`},
		{[]string{"mailbox", "update", "--min-next-uid", "1", "--min-first-recent-uid", "4294967295", "INBOX"},
			`["mailboxUpdate",{"user":"bob@example.com","minNextUid":1,"minFirstRecentUid":4294967295,"mailbox":"INBOX"},"t"]`},
		{nil, `["mailboxUpdate",{"user":"bob@example.com","minHighestModseq":-1,"mailbox":"INBOX"},"t"]`},
		{nil, `["mailboxUpdate",{"user":"bob@example.com","minHighestPvtModseq":-1,"mailbox":"INBOX"},"t"]`},
		{[]string{"save", "-U", "4294967296", "/etc/hostname"}, `["save",{"user":"bob@example.com","uid":-1,"file":"x"},"t"]`},
		{[]string{"mail", "fs", "put", "-h", "0011", "--no-userdb-lookup", "x", "/etc/hostname", "p"}, `["mailFsPut",{"user":"bob@example.com","hash":"0011","filterName":"x","inputPath":"/etc/hostname","path":"p"},"t"]`},
		{[]string{"mail", "dict", "set", "-t", "5", "f", "shared/k", "v"}, `["mailDictSet",{"user":"bob@example.com","timestamp":-1,"filterName":"f","key":"shared/k","value":"v"},"t"]`},
		{[]string{"mail", "dict", "unset", "-t", "0", "f", "priv/k"}, `["mailDictUnset",{"user":"bob@example.com","timestamp":999999999,"filterName":"f","key":"priv/k"},"t"]`},
		{[]string{"mail", "dict", "inc", "-t", "999999999", "f", "shared/n", "1"}, `["mailDictInc",{"user":"bob@example.com","timestamp":0,"filterName":"f","key":"shared/n","difference":1},"t"]`},
		{[]string{"dict", "set", "-t", "5", "f", "shared/k", "v"}, `["dictSet",{"user":"bob@example.com","timestamp":5,"filterName":"f","key":"shared/k","value":"v"},"t"]`},
		{[]string{"dict", "unset", "-u", "bob@example.com", "-t", "0", "f", "priv/k"}, `["dictUnset",{"user":"bob@example.com","timestamp":-1,"filterName":"f","key":"priv/k"},"t"]`},
		{[]string{"dict", "inc", "-t", "999999999", "f", "shared/n", "1"}, `["dictInc",{"timestamp":0,"filterName":"f","key":"shared/n","difference":1},"t"]`},
	}
	for _, cf := range []struct {
		extra []string
		http  bool
	}{
		{append([]string{"quota get"}, dictCommandNames...), true},
		{[]string{"quota", "dict"}, false},
		{[]string{"quota-get", "dict-set", "dict-unset", "dict-inc"}, true},
	} {
		cmds := NewCommands(cf.extra)
		for _, c := range rows {
			if c.line != nil {
				if err := noUserCrashCheck(c.line); !isCrash(err) {
					t.Errorf("no user, %q: %v", c.line, err)
				}
				name, rest, ok := cmds.Split(c.line)
				if !ok {
					t.Errorf("%q: %q is no mail command", cf.extra, c.line)
				}
				if err := cmds.CheckUserCommand(c.line); !isCrash(err) {
					t.Errorf("%q, a job, %q: %v", cf.extra, c.line, err)
				}
				line := append([]string{name}, rest...)
				if _, _, _, err := checkUserArgs(c.line, name, rest); !isCrash(err) {
					t.Errorf("%q, a TCP line for a user, %q: %v", cf.extra, c.line, err)
				}
				if _, _, _, err := checkUserArgs(line, name, rest); !isCrash(err) {
					t.Errorf("%q, a ctl doveadm line for a user, %q: %v", cf.extra, line, err)
				}
			}
			rd, err := newRequestReader([]byte("["+c.body+"]"), cmds, "192.0.2.1")
			if err != nil {
				t.Fatal(err)
			}
			hc, _, err := rd.next()
			if err != nil || hc.known && (hc.invalid || hc.crash == crashNone) || !hc.known && cf.http {
				t.Errorf("%q, HTTP %s: %+v %v", cf.extra, c.body, hc, err)
			}
		}
	}
}

// A check that Dovecot runs before a getter refuses first, so the TCP proxy and
// dovproxyctl doveadm send the line on for the backend to answer, a job gets that
// check's error, and HTTP sends the body on. Over HTTP a command that names no user
// stops after the common parameters and the preinit, before the init.
func TestGetterAfterEarlierChecks(t *testing.T) {
	cmds := NewCommands(nil)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"sync", "-O", "\\Bogus", "-l", "4294967296", "tcp:x"}, "Invalid system flag given for -O parameter: '\\Bogus'"},
		{[]string{"backup", "-O", "a b", "-T", "4294967296", "tcp:x"}, "-O parameter doesn't support multiple flags currently"},
		{[]string{"sync", "-g", "abc", "-l", "4294967296", "tcp:x"}, "Invalid -g parameter: abc"},
		{[]string{"sync", "-l", "4294967296", "-t", "bogus", "tcp:x"}, "Invalid parameter: Invalid number: 4294967296"},
		{[]string{"sync", "-I", "1q", "-l", "4294967296", "tcp:x"}, "Invalid parameter: Invalid number: 4294967296"},
		{[]string{"sync", "-t", "bogus", "-T", "4294967296", "tcp:x"}, "Invalid -t parameter: bogus"},
		{[]string{"sync", "-e", "bogus", "-T", "4294967296", "tcp:x"}, "Invalid -e parameter: bogus"},
		{[]string{"sync", "-I", "1q", "-T", "4294967296", "tcp:x"}, "Invalid -I parameter '1q': Invalid size: 1q"},
		{[]string{"sync", "-T", "4294967296"}, "Invalid parameter: Invalid number: 4294967296"},
		{[]string{"mailbox", "update", "-V", "4294967296", "--mailbox-guid", "zz", "INBOX"}, "doveadm mailbox update " + mailCommandUsage["mailbox update"]},
		{[]string{"mailbox", "update", "-g", "00112233445566778899aabbccddeeff", "-V", "4294967296", "INBOX"}, "Invalid parameter: Invalid number: 4294967296"},
		{[]string{"index", "-n", "4294967296"}, "Invalid parameter: Invalid number: 4294967296"},
		{[]string{"save", "-r", "notadate", "-U", "4294967296", "/etc/hostname"}, "Invalid parameter: Invalid number: 4294967296"},
	} {
		if err := cmds.CheckUserCommand(c.args); errText(err) != c.want {
			t.Errorf("a job, %q: %q, want %q", c.args, errText(err), c.want)
		}
	}

	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	tc := tp.dial(t)
	tc.login(4)
	tc.send("x\tproxy-ttl=5\talice@example.com\tsync\t-l\t4294967296\t-t\tbogus\ttcp:x\n")
	tc.expect(hdr + "\n-USAGE\n")
	sent := []string{
		"x\tproxy-ttl=5\talice@example.com\tsync\t-O\t\\Bogus\t-l\t4294967296\ttcp:x",
		"x\tproxy-ttl=5\talice@example.com\tsync\t-t\tbogus\t-T\t4294967296\ttcp:x",
		"x\tproxy-ttl=5\talice@example.com\tmailbox update\t--mailbox-guid\tzz\t-V\t4294967296\tINBOX",
	}
	for _, l := range sent {
		tc.send(l + "\n")
		tc.expect("INBOX\t\n+\n")
	}
	if got := append(a.got(), b.got()...); !slices.Equal(got, sent) {
		t.Errorf("the backends got %q", got)
	}

	ca, cb := commandBackends()
	cp := newTestProxy(t, testUsers, ca, cb)
	cc := cp.p.Client()
	r, err := runCommand(t, cc, Request{User: "alice@example.com", Args: []string{"mailbox", "update", "--mailbox-guid", "zz", "-V", "4294967296", "INBOX"}})
	if err != nil || len(r) != 1 || r[0].Status != "+" {
		t.Errorf("for a user: %+v %v", r, err)
	}
	r, err = runCommand(t, cc, Request{Backend: "mail1", Args: []string{"sync", "-g", "abc", "-T", "4294967296", "tcp:x"}})
	if err != nil || len(r) != 1 || r[0].Status != "-" {
		t.Errorf("no user: %+v %v", r, err)
	}
	r, err = runCommand(t, cc, Request{Backend: "mail1", Args: []string{"sync", "-T", "4294967296", "tcp:x"}})
	if err != nil || len(r) != 1 || r[0].Status != "-USAGE" || r[0].Log != string(usageLog("Invalid parameter: Invalid number: 4294967296")) {
		t.Errorf("no user, the getter: %+v %v", r, err)
	}
	if got := append(ca.got(), cb.got()...); len(got) != 2 {
		t.Errorf("the backends got %q", got)
	}

	ha, hb := httpBackends()
	hp := newHTTPProxy(t, testUsers, ha, hb)
	invalid := `[["error",{"type":"invalidRequest","exitCode":0},"t"]]`
	noUser := `[["error",{"type":"unknownMethod","exitCode":0},"t"]]`
	forwarded := `[["doveadmResponse",[{"mailbox":"INBOX"},{"mailbox":"bb"}],"t"]]`
	for _, c := range []struct{ body, want string }{
		{`[["mailboxUpdate",{"user":"bob@example.com","mailboxGuid":"zz","uidValidity":-1,"mailbox":"INBOX"},"t"]]`, forwarded},
		{`[["sync",{"user":"bob@example.com","syncFlags":"\\Bogus","lockTimeout":-1,"destination":["tcp:x"]},"t"]]`, forwarded},
		{`[["sync",{"user":"bob@example.com","syncSinceTime":"bogus","timeout":-1,"destination":["tcp:x"]},"t"]]`, forwarded},
		{`[["sync",{"user":"bob@example.com","lockTimeout":-1,"syncSinceTime":"bogus","destination":["tcp:x"]},"t"]]`, invalid},
		{`[["sync",{"lockTimeout":-1,"destination":["tcp:x"]},"t"]]`, invalid},
		{`[["backup",{"timeout":4294967296,"destination":["tcp:x"]},"t"]]`, invalid},
		{`[["sync",{"syncSinceTime":"bogus","timeout":-1,"destination":["tcp:x"]},"t"]]`, noUser},
		{`[["index",{"maxRecent":-1,"mailboxMask":["INBOX"]},"t"]]`, noUser},
		{`[["dsyncServer",{"timeout":-1},"t"]]`, noUser},
		{`[["mailboxCacheDecision",{"user":"bob@example.com","decision":"bogus","lastUsed":-1,"mailbox":["INBOX"]},"t"]]`, invalid},
		{`[["mailboxUpdate",{"uidValidity":-1,"mailbox":"INBOX"},"t"]]`, noUser},
		{`[["index",{"user":"","maxRecent":-1,"mailboxMask":["INBOX"]},"t"]]`, invalid},
		{`[["index",{"user":"b*","maxRecent":-1,"mailboxMask":["INBOX"]},"t"]]`, invalid},
		{`[["index",{"allUsers":true,"maxRecent":-1,"mailboxMask":["INBOX"]},"t"]]`, invalid},
		{`[["index",{"allUsers":false,"maxRecent":-1,"mailboxMask":["INBOX"]},"t"]]`, noUser},
	} {
		if out := hp.post(t, c.body); out != c.want {
			t.Errorf("%s: %s, want %s", c.body, out, c.want)
		}
	}
	if n := len(ha.posts()) + len(hb.posts()); n != 3 {
		t.Errorf("the backends got %d requests, want 3", n)
	}
}

// mail fs put with a hash and getopt's optarg NULL, as a command line leaves it after an
// option without a value and an HTTP request always does, crashes the doveadm server's
// process in its init, after the check of its paths and, over HTTP, after a command with
// no user stops. Every path refuses it.
func TestMailFsPutHashOnEachPath(t *testing.T) {
	crash := []string{"mail", "fs", "put", "-h", "0011", "--no-userdb-lookup", "x", "/etc/hostname", "p"}
	cmds := NewCommands(nil)
	for _, c := range []struct {
		args []string
		want string
	}{
		{crash, errCrash},
		{[]string{"mail", "fs", "put", "-h", "0011", "--no-userdb-lookup", "x", "/etc/hostname"}, "doveadm mail fs put " + mailCommandUsage["mail fs put"]},
		{[]string{"mail", "fs", "put", "-h", "0011", "x", "/etc/hostname", "p"}, ""},
	} {
		if err := cmds.CheckUserCommand(c.args); errText(err) != c.want {
			t.Errorf("a job, %q: %q, want %q", c.args, errText(err), c.want)
		}
	}

	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	tc := tp.dial(t)
	tc.login(4)
	tc.send("x\tproxy-ttl=5\talice@example.com\tmail fs put\t-h\t0011\t--no-userdb-lookup\tx\t/etc/hostname\tp\n")
	tc.expect(hdr + "\n-USAGE\n")
	sent := []string{
		"x\tproxy-ttl=5\talice@example.com\tmail fs put\t-h\t0011\tx\t/etc/hostname\tp",
		"x\tproxy-ttl=5\talice@example.com\tmail fs put\t-h\t0011\t--no-userdb-lookup\tx\t/etc/hostname",
	}
	for _, l := range sent {
		tc.send(l + "\n")
		tc.expect("INBOX\t\n+\n")
	}
	if got := append(a.got(), b.got()...); !slices.Equal(got, sent) {
		t.Errorf("the backends got %q", got)
	}
	if u := testutil.ToFloat64(tp.p.Metrics.Commands.WithLabelValues("mail fs put", "usage")); u != 1 {
		t.Errorf("usage %v, want 1", u)
	}

	ca, cb := commandBackends()
	cp := newTestProxy(t, testUsers, ca, cb)
	cc := cp.p.Client()
	for _, req := range []Request{{User: "alice@example.com", Args: crash}, {Backend: "mail1", Args: crash}} {
		r, err := runCommand(t, cc, req)
		if err != nil || len(r) != 1 || r[0].Status != "-USAGE" || r[0].Log != string(usageLog(errCrash)) {
			t.Errorf("%+v: %+v %v", req, r, err)
		}
	}
	if got := append(ca.got(), cb.got()...); len(got) != 0 {
		t.Errorf("the backends got %q", got)
	}

	ha, hb := httpBackends()
	hp := newHTTPProxy(t, testUsers, ha, hb)
	invalid := `[["error",{"type":"invalidRequest","exitCode":0},"t"]]`
	forwarded := `[["doveadmResponse",[{"mailbox":"INBOX"},{"mailbox":"bb"}],"t"]]`
	for _, c := range []struct{ body, want string }{
		{`[["mailFsPut",{"user":"bob@example.com","hash":"0011","filterName":"x","inputPath":"/etc/hostname","path":"p"},"t"]]`, invalid},
		{`[["mailFsPut",{"user":"bob@example.com","hash":"","filterName":"x","inputPath":"/etc/hostname","path":"p"},"t"]]`, invalid},
		{`[["mailFsPut",{"user":"","hash":"0011","filterName":"x","inputPath":"/etc/hostname","path":"p"},"t"]]`, invalid},
		{`[["mailFsPut",{"hash":"0011","filterName":"x","inputPath":"/etc/hostname","path":"p"},"t"]]`, `[["error",{"type":"unknownMethod","exitCode":0},"t"]]`},
		{`[["mailFsPut",{"user":"bob@example.com","hash":"0011","filterName":"x","inputPath":"/etc/hostname"},"t"]]`, forwarded},
		{`[["mailFsPut",{"user":"bob@example.com","filterName":"x","inputPath":"/etc/hostname","path":"p"},"t"]]`, forwarded},
	} {
		if out := hp.post(t, c.body); out != c.want {
			t.Errorf("%s: %s, want %s", c.body, out, c.want)
		}
	}
	if n := len(ha.posts()) + len(hb.posts()); n != 2 {
		t.Errorf("the backends got %d requests, want 2", n)
	}
}

// A mail dict set, unset or inc timestamp below 1000000000 fails dict.c's assertion in
// the command's run, after the filter name and the key prefix checks. Every path
// refuses it with the usage error of a number the parse does not take, or over HTTP
// with invalidRequest.
func TestDictTimestampOnEachPath(t *testing.T) {
	cmds := NewCommands(nil)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"mail", "dict", "set", "-t", "5", "f", "shared/k", "v"}, "Invalid parameter: Invalid number: 5"},
		{[]string{"mail", "dict", "set", "-t", "0", "f", "priv/k", "v"}, "Invalid parameter: Invalid number: 0"},
		{[]string{"mail", "dict", "set", "-t", "999999999", "f", "shared/k", "v"}, "Invalid parameter: Invalid number: 999999999"},
		{[]string{"mail", "dict", "set", "-t", "1000000000", "f", "shared/k", "v"}, ""},
		{[]string{"mail", "dict", "set", "-t", "5", "-t", "1000000000", "f", "shared/k", "v"}, ""},
		{[]string{"mail", "dict", "set", "-t", "-1", "f", "shared/k", "v"}, "Invalid parameter: Cannot be negative: -1"},
		{[]string{"mail", "dict", "set", "-t", "5", "f", "k", "v"}, ""},
		{[]string{"mail", "dict", "set", "-t", "5", "f", "shared/k"}, "doveadm mail dict set " + mailCommandUsage["mail dict set"]},
		{[]string{"mail", "dict", "unset", "-t", "5", "f", "shared/k"}, "Invalid parameter: Invalid number: 5"},
		{[]string{"mail", "dict", "unset", "-t", "5", "f", "private/k"}, ""},
		{[]string{"mail", "dict", "inc", "-t", "5", "f", "shared/n", "1"}, "Invalid parameter: Invalid number: 5"},
		{[]string{"mail", "dict", "inc", "-t", "5", "f", "shared/n"}, "doveadm mail dict inc " + mailCommandUsage["mail dict inc"]},
	} {
		if err := cmds.CheckUserCommand(c.args); errText(err) != c.want {
			t.Errorf("a job, %q: %q, want %q", c.args, errText(err), c.want)
		}
	}

	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	tc := tp.dial(t)
	tc.login(4)
	tc.send("x\tproxy-ttl=5\talice@example.com\tmail dict set\t-t\t5\tf\tshared/k\tv\n")
	tc.expect(hdr + "\n-USAGE\n")
	sent := []string{
		"x\tproxy-ttl=5\talice@example.com\tmail dict set\t-t\t1000000000\tf\tshared/k\tv",
		"x\tproxy-ttl=5\talice@example.com\tmail dict set\t-t\t5\tf\tk\tv",
	}
	for _, l := range sent {
		tc.send(l + "\n")
		tc.expect("INBOX\t\n+\n")
	}
	if got := append(a.got(), b.got()...); !slices.Equal(got, sent) {
		t.Errorf("the backends got %q", got)
	}

	ca, cb := commandBackends()
	cp := newTestProxy(t, testUsers, ca, cb)
	cc := cp.p.Client()
	for _, req := range []Request{
		{User: "alice@example.com", Args: []string{"mail", "dict", "unset", "-t", "7", "f", "shared/k"}},
		{Backend: "mail1", Args: []string{"mail", "dict", "inc", "-t", "7", "f", "shared/n", "1"}},
	} {
		r, err := runCommand(t, cc, req)
		if err != nil || len(r) != 1 || r[0].Status != "-USAGE" || r[0].Log != string(usageLog("Invalid parameter: Invalid number: 7")) {
			t.Errorf("%+v: %+v %v", req, r, err)
		}
	}
	if got := append(ca.got(), cb.got()...); len(got) != 0 {
		t.Errorf("the backends got %q", got)
	}

	ha, hb := httpBackends()
	hp := newHTTPProxy(t, testUsers, ha, hb)
	invalid := `[["error",{"type":"invalidRequest","exitCode":0},"t"]]`
	forwarded := `[["doveadmResponse",[{"mailbox":"INBOX"},{"mailbox":"bb"}],"t"]]`
	set := func(params string) string {
		return `[["mailDictSet",{"user":"bob@example.com",` + params + `},"t"]]`
	}
	for _, c := range []struct{ body, want string }{
		{set(`"timestamp":5,"filterName":"f","key":"shared/k","value":"v"`), invalid},
		{set(`"timestamp":-1,"filterName":"f","key":"shared/k","value":"v"`), invalid},
		{set(`"timestamp":-5000000000,"filterName":"f","key":"shared/k","value":"v"`), invalid},
		{set(`"timestamp":"999999999","filterName":"f","key":"priv/k","value":"v"`), invalid},
		{set(`"timestamp":1000000000,"filterName":"f","key":"shared/k","value":"v"`), forwarded},
		{set(`"timestamp":5,"key":"shared/k","value":"v"`), forwarded},
		{set(`"timestamp":5,"filterName":"f","key":"k","value":"v"`), forwarded},
		{set(`"timestamp":5,"filterName":"f","key":"shared/k"`), forwarded},
		{`[["mailDictSet",{"timestamp":5,"filterName":"f","key":"shared/k","value":"v"},"t"]]`, `[["error",{"type":"unknownMethod","exitCode":0},"t"]]`},
		{`[["mailDictUnset",{"user":"bob@example.com","timestamp":-1,"filterName":"f","key":"shared/k"},"t"]]`, invalid},
		{`[["mailDictInc",{"user":"bob@example.com","timestamp":0,"filterName":"f","key":"shared/n","difference":1},"t"]]`, invalid},
	} {
		if out := hp.post(t, c.body); out != c.want {
			t.Errorf("%s: %s, want %s", c.body, out, c.want)
		}
	}
	if n := len(ha.posts()) + len(hb.posts()); n != 4 {
		t.Errorf("the backends got %d requests, want 4", n)
	}
}
