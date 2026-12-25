package doveadm

import (
	"slices"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

var dictCommandNames = []string{"dict set", "dict unset", "dict inc"}

// The tables of dict set, unset and inc have the parameters Dovecot 2.4.5's command
// list gives them, with the same names and types in the same order, and the timestamp
// is an unsigned integer with the letter t.
func TestDictCommandTables(t *testing.T) {
	if len(dictCommandParams) != len(dictCommandNames) {
		t.Errorf("%d tables", len(dictCommandParams))
	}
	for _, name := range dictCommandNames {
		def, ok := dictCommandParams[name]
		listed, listedOK := listedCommand(name)
		if !ok || !listedOK {
			t.Errorf("%s: table %t, listed %t", name, ok, listedOK)
			continue
		}
		var got []param
		for _, p := range def.params {
			got = append(got, param{name: p.name, typ: p.typ})
		}
		if !slices.Equal(got, listed.params) {
			t.Errorf("%s: %+v\nlisted %+v", name, got, listed.params)
		}
		i := slices.IndexFunc(def.params, func(p param) bool { return p.name == dictTimestampParam.name })
		if i < 0 || def.params[i].short != dictTimestampParam.short || def.params[i].flags&fUnsigned == 0 {
			t.Errorf("%s has no unsigned timestamp with the letter t", name)
		}
	}
}

// dict set, unset and inc, which are no mail commands, take their user from their own
// user parameter and fail dict.c's assertion on a timestamp below 1000000000 in their
// run, after their test for their parameters and cmd_dict_init's filter name, key and
// user checks. Wherever such a line or body can reach a backend, the proxy refuses it
// with the replies it gives the mail dict commands, and leaves the earlier checks to the
// backend. ctl doveadm's no-user path does so whether or not
// doveadm.extra_mail_commands names them, and HTTP does so when it names them with
// dashes too.
func TestDictCommandTimestampOnEachPath(t *testing.T) {
	cmds := NewCommands(dictCommandNames)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"dict", "set", "-t", "5", "f", "shared/k", "v"}, "Invalid parameter: Invalid number: 5"},
		{[]string{"dict", "set", "-t", "999999999", "-e", "5", "f", "shared/k", "v"}, "Invalid parameter: Invalid number: 999999999"},
		{[]string{"dict", "set", "-t", "1000000000", "f", "shared/k", "v"}, ""},
		{[]string{"dict", "set", "-t", "5", "-t", "1000000000", "f", "shared/k", "v"}, ""},
		{[]string{"dict", "set", "-t", "-1", "f", "shared/k", "v"}, "Invalid parameter: Cannot be negative: -1"},
		{[]string{"dict", "set", "-t", "5", "f", "shared/k"}, "dict set: Missing parameters"},
		{[]string{"dict", "set", "-t", "5", "f", "k", "v"}, "Key must begin with 'priv/' or 'shared/': k"},
		{[]string{"dict", "set", "-t", "5", "f", "priv/k", "v"}, "-u must be specified for priv/ keys"},
		{[]string{"dict", "set", "-u", "", "-t", "5", "f", "priv/k", "v"}, "-u must be specified for priv/ keys"},
		{[]string{"dict", "set", "-u", "bob@example.com", "-t", "5", "f", "priv/k", "v"}, "Invalid parameter: Invalid number: 5"},
		{[]string{"dict", "set", "-A", "-t", "5", "f", "shared/k", "v"}, "Unexpected or incomplete option: -A"},
		{[]string{"dict", "unset", "-t", "5", "f", "shared/k"}, "Invalid parameter: Invalid number: 5"},
		{[]string{"dict", "unset", "-t", "5", "f"}, "dict unset: Missing key"},
		{[]string{"dict", "inc", "-t", "0", "f", "shared/n", "1"}, "Invalid parameter: Invalid number: 0"},
		{[]string{"dict", "inc", "-t", "5", "f", "shared/n"}, "dict-inc: Missing parameters"},
		{[]string{"dict", "inc", "-t", "5", "f", "shared/n", "x"}, "Invalid parameter: x"},
		{[]string{"dict", "inc", "-u", "bob@example.com", "-t", "5", "f", "priv/n", "1"}, "Invalid parameter: Invalid number: 5"},
		{[]string{"dict", "set", "-e", "-1", "-t", "1000000000", "f", "shared/k", "v"}, "Invalid parameter: Cannot be negative: -1"},
	} {
		if err := cmds.CheckUserCommand(c.args); errText(err) != c.want {
			t.Errorf("a job, %q: %q, want %q", c.args, errText(err), c.want)
		}
	}

	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	nc := *tp.cfg
	nc.Commands = cmds
	tp.p.SetConfig(&nc)
	tc := tp.dial(t)
	tc.login(4)
	first := hdr
	for _, l := range []string{
		"x\tproxy-ttl=5\talice@example.com\tdict set\t-t\t5\tf\tshared/k\tv",
		"x\tproxy-ttl=5\talice@example.com\tdict\tunset\t-t\t5\tf\tshared/k",
		"x\tproxy-ttl=5\talice@example.com\tdict inc\t-u\tbob@example.com\t-t\t0\tf\tpriv/n\t1",
	} {
		tc.send(l + "\n")
		tc.expect(first + "\n-USAGE\n")
		first = ""
	}
	sent := []string{
		"x\tproxy-ttl=5\talice@example.com\tdict set\t-t\t1000000000\tf\tshared/k\tv",
		"x\tproxy-ttl=5\talice@example.com\tdict set\t-t\t5\tf\tpriv/k\tv",
		"x\tproxy-ttl=5\talice@example.com\tdict set\t-t\t5\tf\tshared/k",
		"x\tproxy-ttl=5\talice@example.com\tdict unset\t-t\t5\tf\tk",
	}
	for _, l := range sent {
		tc.send(l + "\n")
		tc.expect("INBOX\t\n+\n")
	}
	if got := append(a.got(), b.got()...); !slices.Equal(got, sent) {
		t.Errorf("the backends got %q", got)
	}
	for _, name := range dictCommandNames {
		if u := testutil.ToFloat64(tp.p.Metrics.Commands.WithLabelValues(name, "usage")); u != 1 {
			t.Errorf("%s usage %v, want 1", name, u)
		}
	}

	ca, cb := commandBackends()
	cp := newTestProxy(t, testUsers, ca, cb)
	cc := cp.p.Client()
	refused := func(req Request, v string) {
		t.Helper()
		r, err := runCommand(t, cc, req)
		if err != nil || len(r) != 1 || r[0].Status != "-USAGE" || r[0].Log != string(usageLog("Invalid parameter: Invalid number: "+v)) {
			t.Errorf("%+v: %+v %v", req, r, err)
		}
	}
	refused(Request{Backend: "mail1", Args: []string{"dict", "inc", "-t", "5", "f", "shared/n", "1"}}, "5")
	refused(Request{Backend: "mail1", Args: []string{"dict", "set", "-u", "bob@example.com", "-t", "7", "f", "priv/k", "v"}}, "7")
	for _, args := range [][]string{
		{"dict", "set", "-t", "5", "f", "priv/k", "v"},
		{"dict", "set", "-t", "1000000000", "f", "shared/k", "v"},
	} {
		r, err := runCommand(t, cc, Request{Backend: "mail1", Args: args})
		if err != nil || len(r) != 1 || r[0].Status != "-" {
			t.Errorf("no user, %q: %+v %v", args, r, err)
		}
	}
	ncc := *cp.cfg
	ncc.Commands = cmds
	cp.p.SetConfig(&ncc)
	refused(Request{User: "alice@example.com", Args: []string{"dict", "set", "-t", "5", "f", "shared/k", "v"}}, "5")
	refused(Request{User: "a*", Args: []string{"dict", "unset", "-t", "999999999", "f", "shared/k"}}, "999999999")
	if got := append(ca.got(), cb.got()...); len(got) != 2 {
		t.Errorf("the backends got %q", got)
	}

	ha, hb := httpBackends()
	hp := newHTTPProxy(t, testUsers, ha, hb)
	nh := *hp.cfg
	nh.Commands = cmds
	hp.p.SetConfig(&nh)
	invalid := `[["error",{"type":"invalidRequest","exitCode":0},"t"]]`
	noUser := `[["error",{"type":"unknownMethod","exitCode":0},"t"]]`
	forwarded := `[["doveadmResponse",[{"mailbox":"INBOX"},{"mailbox":"bb"}],"t"]]`
	set := func(params string) string { return `[["dictSet",{` + params + `},"t"]]` }
	for _, c := range []struct{ body, want string }{
		{set(`"user":"bob@example.com","timestamp":5,"filterName":"f","key":"shared/k","value":"v"`), invalid},
		{set(`"timestamp":5,"filterName":"f","key":"shared/k","value":"v"`), invalid},
		{set(`"user":"","timestamp":-1,"filterName":"f","key":"shared/k","value":"v"`), invalid},
		{set(`"user":"b*","timestamp":5,"filterName":"f","key":"shared/k","value":"v"`), invalid},
		{set(`"user":"bob@example.com","timestamp":999999999,"filterName":"f","key":"priv/k","value":"v"`), invalid},
		{`[["dictUnset",{"user":"bob@example.com","timestamp":-1,"filterName":"f","key":"shared/k"},"t"]]`, invalid},
		{`[["dictInc",{"user":"bob@example.com","timestamp":0,"filterName":"f","key":"shared/n","difference":1},"t"]]`, invalid},
		{set(`"user":"","timestamp":5,"filterName":"f","key":"priv/k","value":"v"`), noUser},
		{set(`"timestamp":5,"filterName":"f","key":"priv/k","value":"v"`), noUser},
		{set(`"user":"bob@example.com","timestamp":1000000000,"filterName":"f","key":"shared/k","value":"v"`), forwarded},
		{set(`"user":"bob@example.com","timestamp":5,"key":"shared/k","value":"v"`), forwarded},
		{set(`"user":"bob@example.com","timestamp":5,"filterName":"f","key":"k","value":"v"`), forwarded},
		{set(`"user":"bob@example.com","timestamp":5,"filterName":"f","key":"shared/k"`), forwarded},
		{`[["dictUnset",{"user":"bob@example.com","timestamp":5,"filterName":"f"},"t"]]`, forwarded},
	} {
		if out := hp.post(t, c.body); out != c.want {
			t.Errorf("%s: %s, want %s", c.body, out, c.want)
		}
	}
	nh.Commands = NewCommands([]string{"dict-set", "dict-unset", "dict-inc"})
	hp.p.SetConfig(&nh)
	for _, body := range []string{
		set(`"user":"bob@example.com","timestamp":5,"filterName":"f","key":"shared/k","value":"v"`),
		`[["dictUnset",{"user":"bob@example.com","timestamp":-1,"filterName":"f","key":"shared/k"},"t"]]`,
		`[["dictInc",{"user":"bob@example.com","timestamp":0,"filterName":"f","key":"shared/n","difference":1},"t"]]`,
	} {
		if out := hp.post(t, body); out != invalid {
			t.Errorf("named with dashes, %s: %s, want %s", body, out, invalid)
		}
	}
	if n := len(ha.posts()) + len(hb.posts()); n != 5 {
		t.Errorf("the backends got %d requests, want 5", n)
	}
}
