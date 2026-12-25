package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/jobstate"
)

type fakeJobs struct{ started []string }

var jobT0 = time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)

func (f *fakeJobs) info() admin.JobInfo {
	return admin.JobInfo{Name: "purge", Schedule: "0 3 * * *", Timezone: "EST5EDT", Command: []string{"purge"}, Users: "*", PerBackend: 4,
		Next: jobT0.Add(24 * time.Hour),
		Current: &jobstate.Run{ID: 7, Job: "purge", Trigger: jobstate.Scheduled, Slot: jobT0, Start: jobT0, Status: jobstate.Running,
			Users: 40, Done: 12, Failures: 1, Failed: []jobstate.Failure{{User: "fenced@example.com", Error: "doveadm -TEMPFAIL"}},
			Cursor: "m@example.com", Takes: 2, Moving: []string{"x@example.com"}},
		Last: &jobstate.Run{ID: 6, Job: "purge", Trigger: jobstate.Manual, Start: jobT0.Add(-time.Hour), End: jobT0.Add(-50 * time.Minute),
			Status: jobstate.OK, Users: 40, Done: 40},
		Skipped: 3}
}

func (f *fakeJobs) List(context.Context) ([]admin.JobInfo, error) {
	return []admin.JobInfo{f.info()}, nil
}

func (f *fakeJobs) Status(_ context.Context, name string) (admin.JobInfo, error) {
	if name != "purge" {
		return admin.JobInfo{}, admin.NotFound("job %s is not configured", name)
	}
	return f.info(), nil
}

func (f *fakeJobs) Start(_ context.Context, name string) (*jobstate.Run, error) {
	f.started = append(f.started, name)
	if name == "busy" {
		return nil, admin.Conflict("job busy has run 3 going")
	}
	return &jobstate.Run{ID: 8, Job: name, Status: jobstate.Running}, nil
}

func (f *fakeJobs) History(_ context.Context, name string) ([]jobstate.Run, error) {
	h := []jobstate.Run{{ID: 6, Job: "purge", Trigger: jobstate.Manual, Start: jobT0, End: jobT0.Add(time.Minute), Status: jobstate.OK, Users: 40, Done: 40},
		{ID: 5, Job: "expunge", Trigger: jobstate.Scheduled, Start: jobT0.Add(-time.Hour), End: jobT0.Add(-time.Hour), Status: jobstate.Failed, Users: 3, Done: 2, Failures: 1}}
	if name == "purge" {
		h = h[:1]
	}
	return h, nil
}

// fakeDoveadm answers as the proxy's doveadm client does.
func fakeDoveadm(got *[]admin.DoveadmRequest) func(context.Context, admin.DoveadmRequest, func(), func(admin.DoveadmResult)) error {
	return func(_ context.Context, req admin.DoveadmRequest, accepted func(), emit func(admin.DoveadmResult)) error {
		*got = append(*got, req)
		if req.User != "" || req.All || req.Backend != "" || req.Command[0] == "who" || req.Command[0] == "kick" {
			accepted()
		}
		switch {
		case req.Command[0] == "who" && len(req.Command) > 1:
			emit(admin.DoveadmResult{Backend: "mail1", Status: "+", Values: []string{"alice@example.com", "imap", "7", "192.0.2.9", "192.0.2.1", "a",
				"bob@example.com", "pop3", "8", "192.0.2.9", "", ""}})
		case req.Command[0] == "who":
			emit(admin.DoveadmResult{Backend: "mail1", Status: "+", Values: []string{"alice@example.com", "1", "imap", "(7)", "(192.0.2.9)"}})
			emit(admin.DoveadmResult{Backend: "mail2", Status: "+", Values: []string{"bob@example.com", "2", "imap", "(8 9)", "(192.0.2.9)"}})
		case req.Command[0] == "kick":
			emit(admin.DoveadmResult{Backend: "mail1", Status: "+", Values: []string{"2"}})
			emit(admin.DoveadmResult{Backend: "mail2", Status: "+", Values: []string{"1"}})
		case req.All:
			emit(admin.DoveadmResult{User: "alice@example.com", Backend: "mail1", Status: "+"})
			emit(admin.DoveadmResult{User: "fenced@example.com", Backend: "mail1", Status: "-TEMPFAIL", Log: "\x04doveadm(fenced@example.com): Error: fenced\n"})
		case req.User != "":
			emit(admin.DoveadmResult{User: req.User, Backend: "mail2", Status: "+", Values: []string{"INBOX", "Trash"}})
		case req.Backend == "":
			return admin.BadRequest("a command that names no user needs --backend")
		default:
			emit(admin.DoveadmResult{Backend: req.Backend, Status: "+", Values: []string{"anvil", "42"}})
		}
		return nil
	}
}

func newJobsCtl(t *testing.T) (func(args ...string) (int, string, string), *fakeJobs, *[]admin.DoveadmRequest) {
	t.Helper()
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("ctl-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fj := &fakeJobs{}
	var reqs []admin.DoveadmRequest
	a := &admin.Server{TokenFile: func() string { return tok }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Jobs: fj, Doveadm: fakeDoveadm(&reqs)}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	return func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := runCtl(append([]string{"-server", srv.URL, "-token-file", tok}, args...), strings.NewReader(""), &out, &errb)
		return code, out.String(), errb.String()
	}, fj, &reqs
}

func TestCtlJobCommands(t *testing.T) {
	run, fj, _ := newJobsCtl(t)
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"job", "list"}, []string{"NAME SCHEDULE NEXT RUNNING LAST", "purge 0 3 * * *", "run 7 running since", "12 done, 1 failed", "run 6 ok"}},
		{[]string{"job", "status", "purge"}, []string{"schedule 0 3 * * * (EST5EDT)", "skipped starts 3", "cursor m@example.com", "resumed 1 times",
			"being moved 1 users", "failed user fenced@example.com: doveadm -TEMPFAIL", "last run: id 6"}},
		{[]string{"job", "history"}, []string{"RUN JOB TRIGGER", "6 purge manual", "5 expunge schedule", "failed 3 2 1"}},
		{[]string{"job", "run", "purge"}, []string{"started run 8 of job purge"}},
	} {
		code, out, errOut := run(c.args...)
		if code != 0 {
			t.Errorf("%v: exit %d: %s", c.args, code, errOut)
			continue
		}
		flat := strings.Join(strings.Fields(out), " ")
		for _, w := range c.want {
			if !strings.Contains(flat, w) {
				t.Errorf("%v: output lacks %q:\n%s", c.args, w, out)
			}
		}
	}
	if code, out, _ := run("job", "history", "purge"); code != 0 || strings.Contains(out, "expunge") {
		t.Errorf("history of one job: %d\n%s", code, out)
	}
	if code, _, errOut := run("job", "run", "busy"); code != 1 || !strings.Contains(errOut, "409") {
		t.Errorf("a busy job: %d %s", code, errOut)
	}
	if code, _, errOut := run("job", "status", "nosuch"); code != 1 || !strings.Contains(errOut, "404") {
		t.Errorf("an unknown job: %d %s", code, errOut)
	}
	if code, _, _ := run("job", "frob"); code != 2 {
		t.Errorf("job frob: %d", code)
	}
	if strings.Join(fj.started, ",") != "purge,busy" {
		t.Errorf("starts %v", fj.started)
	}
}

func TestCtlDoveadm(t *testing.T) {
	run, _, reqs := newJobsCtl(t)
	code, out, _ := run("doveadm", "who")
	if code != 0 || out != "mail1\talice@example.com\t1\timap\t(7)\t(192.0.2.9)\nmail2\tbob@example.com\t2\timap\t(8 9)\t(192.0.2.9)\n" {
		t.Errorf("who: %d %q", code, out)
	}
	if code, out, _ = run("doveadm", "--backend", "mail1", "who", "-1"); code != 0 ||
		out != "mail1\talice@example.com\timap\t7\t192.0.2.9\t192.0.2.1\ta\nmail1\tbob@example.com\tpop3\t8\t192.0.2.9\t\t\n" {
		t.Errorf("who -1: %d %q", code, out)
	}
	if code, out, _ = run("doveadm", "kick", "x@example.com"); code != 0 || out != "mail1\t2\nmail2\t1\ntotal\t3\n" {
		t.Errorf("kick: %d %q", code, out)
	}
	if code, out, _ = run("doveadm", "-u", "bob@example.com", "mailbox", "list", "-s"); code != 0 || out != "INBOX\tTrash\n" {
		t.Errorf("one user: %d %q", code, out)
	}
	code, out, errOut := run("doveadm", "-A", "purge")
	if code != 1 || out != "alice@example.com\n" || !strings.Contains(errOut, "doveadm(fenced@example.com): Error: fenced\nfenced@example.com: doveadm -TEMPFAIL\n") {
		t.Errorf("all users: %d %q %q", code, out, errOut)
	}
	if code, out, _ := run("doveadm", "--backend", "mail1", "process", "status", "anvil"); code != 0 || out != "anvil\t42\n" {
		t.Errorf("server-wide: %d %q", code, out)
	}
	if code, _, errOut := run("doveadm", "reload"); code != 1 || !strings.Contains(errOut, "needs --backend (400") {
		t.Errorf("server-wide without a backend: %d %q", code, errOut)
	}
	if code, out, _ := run("-json", "doveadm", "--backend", "mail1", "process", "status", "anvil"); code != 0 ||
		out != `{"backend":"mail1","values":["anvil","42"],"status":"+"}`+"\n" {
		t.Errorf("json: %d %q", code, out)
	}
	if code, _, _ := run("doveadm"); code != 2 {
		t.Errorf("doveadm without a command: %d", code)
	}
	if code, _, errOut := run("-backend", "mail1", "doveadm", "who"); code != 1 || !strings.Contains(errOut, "user import only") {
		t.Errorf("a global -backend: %d %q", code, errOut)
	}
	want := []admin.DoveadmRequest{{Command: []string{"who"}}, {Backend: "mail1", Command: []string{"who", "-1"}}, {Command: []string{"kick", "x@example.com"}},
		{User: "bob@example.com", Command: []string{"mailbox", "list", "-s"}}, {All: true, Command: []string{"purge"}},
		{Backend: "mail1", Command: []string{"process", "status", "anvil"}}, {Command: []string{"reload"}},
		{Backend: "mail1", Command: []string{"process", "status", "anvil"}}}
	if len(*reqs) != len(want) {
		t.Fatalf("requests %+v", *reqs)
	}
	for i, w := range want {
		g := (*reqs)[i]
		if g.Backend != w.Backend || g.User != w.User || g.All != w.All || strings.Join(g.Command, " ") != strings.Join(w.Command, " ") {
			t.Errorf("request %d: %+v, want %+v", i, g, w)
		}
	}
}

// dovproxyctl doveadm reads its answer for as long as the command runs, past the admin
// API's timeout. The proxy sends the answer's header once it accepts the request, so a
// command whose first result comes late still prints; only the start has a deadline.
func TestCtlDoveadmStreamsPastTheTimeout(t *testing.T) {
	for _, v := range []struct {
		p *time.Duration
		d time.Duration
	}{{&ctlTimeout, 300 * time.Millisecond}, {&doveadmFirstLine, 300 * time.Millisecond}} {
		old := *v.p
		*v.p = v.d
		t.Cleanup(func() { *v.p = old })
	}
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("ctl-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &admin.Server{TokenFile: func() string { return tok }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Doveadm: func(_ context.Context, req admin.DoveadmRequest, accepted func(), emit func(admin.DoveadmResult)) error {
			if req.User == "slow@example.com" {
				time.Sleep(time.Second)
			}
			accepted()
			if req.User == "late@example.com" {
				time.Sleep(time.Second)
				emit(admin.DoveadmResult{User: req.User, Backend: "mail1", Status: "+", Values: []string{"INBOX"}})
				return nil
			}
			emit(admin.DoveadmResult{User: "alice@example.com", Backend: "mail1", Status: "+"})
			time.Sleep(time.Second)
			emit(admin.DoveadmResult{User: "bob@example.com", Backend: "mail2", Status: "+"})
			return nil
		}}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := runCtl(append([]string{"-server", srv.URL, "-token-file", tok}, args...), strings.NewReader(""), &out, &errb)
		return code, out.String(), errb.String()
	}
	if code, out, errOut := run("doveadm", "-A", "purge"); code != 0 || out != "alice@example.com\nbob@example.com\n" {
		t.Errorf("a fan-out longer than the timeout: %d %q %q", code, out, errOut)
	}
	if code, out, errOut := run("doveadm", "-u", "late@example.com", "mailbox", "list"); code != 0 || out != "INBOX\n" {
		t.Errorf("a first result after the timeout: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := run("doveadm", "-u", "slow@example.com", "purge"); code != 1 || !strings.Contains(errOut, "timeout awaiting response headers") {
		t.Errorf("a start after the timeout: %d %q", code, errOut)
	}
}

func TestCtlDoveadmWriteError(t *testing.T) {
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("ctl-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &admin.Server{TokenFile: func() string { return tok }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Doveadm: func(_ context.Context, _ admin.DoveadmRequest, accepted func(), emit func(admin.DoveadmResult)) error {
			accepted()
			emit(admin.DoveadmResult{User: "alice@example.com", Backend: "mail1", Log: "doveadm(alice@example.com): Info: purged\n", Status: "+"})
			emit(admin.DoveadmResult{User: "bob@example.com", Backend: "mail2", Status: "+"})
			return nil
		}}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	args := []string{"-server", srv.URL, "-token-file", tok, "doveadm", "-A", "purge"}
	var errb bytes.Buffer
	if code := runCtl(args, nil, failWriter{}, &errb); code != 1 || errb.String() != "doveadm(alice@example.com): Info: purged\ndovproxyctl: disk full\n" {
		t.Errorf("a failed write to stdout: %d %q", code, errb.String())
	}
	if code := runCtl(args, nil, io.Discard, failWriter{}); code != 1 {
		t.Errorf("a failed write to stderr: %d", code)
	}
}

// A failure after the admin API sent its header reaches dovproxyctl as an error line,
// which it prints and exits 1 for. A user the fan-out skipped has only its log line,
// which dovproxyctl prints without counting a failure.
func TestCtlDoveadmErrorAfterTheHeader(t *testing.T) {
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("ctl-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &admin.Server{TokenFile: func() string { return tok }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Doveadm: func(_ context.Context, req admin.DoveadmRequest, accepted func(), emit func(admin.DoveadmResult)) error {
			accepted()
			emit(admin.DoveadmResult{User: "gone@example.com", Log: "\x02doveadm(gone@example.com): cmd purge: User no longer exists, skipping\n"})
			emit(admin.DoveadmResult{User: "alice@example.com", Backend: "mail1", Status: "+"})
			if req.User == "*" {
				return errors.New("listing the users: auth-userdb is down")
			}
			return nil
		}}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := runCtl(append([]string{"-server", srv.URL, "-token-file", tok}, args...), strings.NewReader(""), &out, &errb)
		return code, out.String(), errb.String()
	}
	code, out, errOut := run("doveadm", "-u", "*", "purge")
	if code != 1 || out != "alice@example.com\n" || !strings.Contains(errOut, "listing the users: auth-userdb is down\n") {
		t.Errorf("an error after the header: %d %q %q", code, out, errOut)
	}
	code, out, errOut = run("doveadm", "-A", "purge")
	if code != 0 || out != "alice@example.com\n" || errOut != "doveadm(gone@example.com): cmd purge: User no longer exists, skipping\n" {
		t.Errorf("a skipped user: %d %q %q", code, out, errOut)
	}
}
