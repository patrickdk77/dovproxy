package doveadm

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// separated is name with each space and dash in it a space or a dash, in every way.
func separated(name string) []string {
	out := []string{name}
	for i := 0; i < len(name); i++ {
		if name[i] != ' ' && name[i] != '-' {
			continue
		}
		for _, s := range out {
			b := []byte(s)
			b[i] = ' ' + '-' - b[i]
			out = append(out, string(b))
		}
	}
	return out
}

// extraSpellings are the names doveadm.extra_mail_commands takes for the command name:
// its words joined by spaces or dashes, and the words its name begins with, joined the
// same ways.
func extraSpellings(name string) []string {
	out := separated(name)
	for i := 0; i < len(name); i++ {
		if name[i] == ' ' || name[i] == '-' {
			out = append(out, separated(name[:i])...)
		}
	}
	return out
}

// groupings are the command lines the doveadm server finds the command name in: its
// words in fields, each field one word or more.
func groupings(name string) [][]string {
	words := strings.Split(name, " ")
	var out [][]string
	for m := 0; m < 1<<(len(words)-1); m++ {
		g := []string{words[0]}
		for i, w := range words[1:] {
			if m&(1<<i) != 0 {
				g[len(g)-1] += " " + w
			} else {
				g = append(g, w)
			}
		}
		out = append(out, g)
	}
	return out
}

// httpNames are the names the HTTP API finds the command name by: camel case, and its
// words joined by spaces or dashes.
func httpNames(name string) []string {
	words := strings.FieldsFunc(name, func(r rune) bool { return r == ' ' || r == '-' })
	camel := words[0]
	for _, w := range words[1:] {
		camel += strings.ToUpper(w[:1]) + w[1:]
	}
	return append(separated(name), camel)
}

// Each spelling of a command the proxy has a table for that doveadm.extra_mail_commands
// takes finds that table on every path where a line or a body reaches a backend's
// doveadm server as that command. A line the proxy takes as a mail command, the
// spelling or the spelling with its dashes as spaces, is read by the table, so --zzz,
// an option no table has, gets the parse's usage error; any other line is no mail
// command for the proxy and is refused, on the TCP proxy, ctl doveadm for a user and
// for a mask, and the jobs. A body is read by the table, so a value that crashes the
// server is refused; a body that names no mail command is refused as an unknown one.
func TestExtraCommandSpellingsFindTheirTables(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	ca, cb := commandBackends()
	cp := newTestProxy(t, testUsers, ca, cb)
	cc := cp.p.Client()
	usage := "Unexpected or incomplete option: -"
	for _, cmd := range lineCommands.names {
		t.Run(cmd, func(t *testing.T) {
			_, builtin := mailCommandParams[cmd]
			body := `"user":"bob@example.com","transFlags":4294967296`
			if def, ok := dictCommandParams[cmd]; ok {
				body = `"user":"bob@example.com","timestamp":5,"filterName":"f","key":"shared/k"`
				switch def.params[len(def.params)-1].name {
				case "value":
					body += `,"value":"v"`
				case "difference":
					body += `,"difference":1`
				}
			}
			for _, s := range extraSpellings(cmd) {
				cmds := NewCommands([]string{s})
				nc, ncc := *tp.cfg, *cp.cfg
				nc.Commands, ncc.Commands = cmds, cmds
				tp.p.SetConfig(&nc)
				cp.p.SetConfig(&ncc)
				tc := tp.dial(t)
				tc.login(0)
				for _, g := range groupings(cmd) {
					line := append(slices.Clone(g), "--zzz")
					found := builtin
					for k := 1; k <= len(g); k++ {
						w := strings.Join(g[:k], " ")
						found = found || w == s || w == strings.ReplaceAll(s, "-", " ")
					}
					err := cmds.CheckUserCommand(line)
					var re RequestError
					if found && errText(err) != usage || !found && !errors.As(err, &re) {
						t.Errorf("%q, a job %q: %v", s, line, err)
					}
					tc.send("\talice@example.com\t" + strings.Join(line, "\t") + "\n")
					if found {
						tc.expect("\n-USAGE\n")
					} else {
						tc.expect("\n-\n")
					}
					for _, u := range []string{"alice@example.com", "a*"} {
						r, err := runCommand(t, cc, Request{User: u, Args: line})
						ok := err == nil && len(r) == 1 && r[0].Status == "-USAGE" && r[0].Log == string(usageLog(usage))
						if found && !ok || !found && !errors.As(err, &re) {
							t.Errorf("%q, ctl doveadm for %s %q: %+v %v", s, u, line, r, err)
						}
					}
				}
				if err := tc.c.Close(); err != nil {
					t.Fatal(err)
				}
				for _, n := range httpNames(cmd) {
					rd, err := newRequestReader([]byte(`[["`+n+`",{`+body+`},"t"]]`), cmds, "192.0.2.1")
					if err != nil {
						t.Fatal(err)
					}
					hc, _, err := rd.next()
					known := builtin || slices.Contains(separated(cmd), s)
					if err != nil || hc.known != known || known && (hc.invalid || hc.crash == crashNone) {
						t.Errorf("%q, HTTP %s: %+v %v", s, n, hc, err)
					}
				}
			}
		})
	}
	if got := append(append(a.got(), b.got()...), append(ca.got(), cb.got()...)...); len(got) != 0 {
		t.Errorf("the backends got %q", got)
	}
}

// The command a user's line names is the one the doveadm server finds in the line it
// gets. The TCP proxy sends the client's fields, where the server finds dict set with
// the extra name "dict set f" split in three fields. ctl doveadm and the jobs send the
// extra name as one field, which names no command there, so the backend answers it.
func TestLineTableReadsTheLineTheBackendGets(t *testing.T) {
	cmds := NewCommands([]string{"dict set f"})
	if err := cmds.CheckUserCommand([]string{"dict", "set", "f", "-t", "5", "shared/k", "v"}); err != nil {
		t.Errorf("a job: %v", err)
	}
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	nc := *tp.cfg
	nc.Commands = cmds
	tp.p.SetConfig(&nc)
	tc := tp.dial(t)
	tc.login(0)
	tc.send("\talice@example.com\tdict\tset\tf\t-t\t5\tshared/k\tv\n")
	tc.expect("\n-USAGE\n")
	sent := "\talice@example.com\tdict set f\t-t\t5\tshared/k\tv"
	tc.send(sent + "\n")
	tc.expect("INBOX\t\n+\n")
	if got := append(a.got(), b.got()...); !slices.Equal(got, []string{sent}) {
		t.Errorf("the backends got %q", got)
	}

	ca, cb := commandBackends()
	cp := newTestProxy(t, testUsers, ca, cb)
	ncc := *cp.cfg
	ncc.Commands = cmds
	cp.p.SetConfig(&ncc)
	r, err := runCommand(t, cp.p.Client(), Request{User: "alice@example.com", Args: []string{"dict", "set", "f", "-t", "5", "shared/k", "v"}})
	if err != nil || len(r) != 1 || r[0].Status != "+" {
		t.Errorf("ctl doveadm: %+v %v", r, err)
	}
	if got := append(ca.got(), cb.got()...); len(got) != 1 || strings.Split(got[0], "\t")[2] != "dict set f" {
		t.Errorf("the backends got %q", got)
	}
}

// An extra name with dashes, dict-set, takes the lines of dict set on every line path.
// The TCP proxy sends the client's fields, and ctl doveadm for a user and for a mask and
// a job's run send dict set in one field. Each path reads the line by dict set's table
// and refuses a timestamp that stops the server. A line with the field dict-set still
// goes on as it is. The TCP proxy counts dict set, as the HTTP API does.
func TestDashedExtraNameRoutesTheSpacedLine(t *testing.T) {
	cmds := NewCommands([]string{"dict-set"})
	set := []string{"dict", "set", "f", "shared/k", "v"}
	crash := []string{"dict", "set", "-t", "5", "f", "shared/k", "v"}
	const refused = "Invalid parameter: Invalid number: 5"

	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	nc := *tp.cfg
	nc.Commands = cmds
	tp.p.SetConfig(&nc)
	tc := tp.dial(t)
	tc.login(0)
	sent := []string{"\talice@example.com\tdict\tset\tf\tshared/k\tv", "\talice@example.com\tdict set\tf\tshared/k\tv",
		"\talice@example.com\tdict-set\tf\tshared/k\tv"}
	for _, l := range sent {
		tc.send(l + "\n")
		tc.expect("INBOX\t\n+\n")
	}
	tc.send("\talice@example.com\t" + strings.Join(crash, "\t") + "\n")
	tc.expect("\n-USAGE\n")
	if got := append(a.got(), b.got()...); !slices.Equal(got, sent) {
		t.Errorf("the backends got %q", got)
	}
	m := tp.p.Metrics.Commands
	if ok, usage, dashed := testutil.ToFloat64(m.WithLabelValues("dict set", "ok")), testutil.ToFloat64(m.WithLabelValues("dict set", "usage")),
		testutil.ToFloat64(m.WithLabelValues("dict-set", "ok")); ok != 2 || usage != 1 || dashed != 1 {
		t.Errorf("TCP metrics: dict set %v ok and %v usage, dict-set %v ok", ok, usage, dashed)
	}
	if got := cmds.HTTPLabel("dictSet"); got != "dict set" {
		t.Errorf("HTTP label %q", got)
	}

	ca, cb := commandBackends()
	cp := newTestProxy(t, testUsers, ca, cb)
	ncc := *cp.cfg
	ncc.Commands = cmds
	ncc.Users, _ = userdbWith(t, "alice@example.com")
	cp.p.SetConfig(&ncc)
	cc := cp.p.Client()
	for _, u := range []string{"alice@example.com", "a*"} {
		r, err := runCommand(t, cc, Request{User: u, Args: set})
		if err != nil || len(r) != 1 || r[0].User != "alice@example.com" || r[0].Status != "+" {
			t.Errorf("ctl doveadm for %s: %+v %v", u, r, err)
		}
		r, err = runCommand(t, cc, Request{User: u, Args: crash})
		if err != nil || len(r) != 1 || r[0].Status != "-USAGE" || r[0].Log != string(usageLog(refused)) {
			t.Errorf("ctl doveadm for %s, a crash: %+v %v", u, r, err)
		}
	}
	if err := cmds.CheckUserCommand(set); err != nil {
		t.Errorf("a job: %v", err)
	}
	if err := cmds.CheckUserCommand(crash); !isCrash(err) || err.Error() != refused {
		t.Errorf("a job, a crash: %v", err)
	}
	if r, err := cc.RunWith(t.Context(), cmds, ncc.Backends()[0], "alice@example.com", set); err != nil || r.Status != "+" {
		t.Errorf("a job's run: %+v %v", r, err)
	}
	want := "\talice@example.com\tdict set\tf\tshared/k\tv"
	if got := append(ca.got(), cb.got()...); !slices.Equal(got, []string{want, want, want}) {
		t.Errorf("the backends got %q", got)
	}
}
