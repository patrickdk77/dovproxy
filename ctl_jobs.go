package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"dovproxy/internal/admin"
	"dovproxy/internal/doveadm"
	"dovproxy/internal/jobstate"
)

// runJob is "job list", "job run <name>", "job status <name>" and "job history [<name>]".
func (c *ctl) runJob(pos []string) error {
	esc := url.PathEscape
	switch {
	case len(pos) == 2 && pos[1] == "list":
		var l []admin.JobInfo
		return c.call(http.MethodGet, "/api/v1/jobs", nil, &l, func(p *printer) { c.printJobs(p, l) })
	case len(pos) == 3 && pos[1] == "run":
		var r jobstate.Run
		return c.call(http.MethodPost, "/api/v1/jobs/"+esc(pos[2])+"/run", nil, &r, func(p *printer) {
			p.printf("started run %d of job %s\n", r.ID, r.Job)
		})
	case len(pos) == 3 && pos[1] == "status":
		var j admin.JobInfo
		return c.call(http.MethodGet, "/api/v1/jobs/"+esc(pos[2]), nil, &j, func(p *printer) { c.printJob(p, j) })
	case (len(pos) == 2 || len(pos) == 3) && pos[1] == "history":
		path := "/api/v1/history"
		if len(pos) == 3 {
			path += "?job=" + url.QueryEscape(pos[2])
		}
		var h []jobstate.Run
		return c.call(http.MethodGet, path, nil, &h, func(p *printer) { c.printHistory(p, h) })
	}
	return errUsage
}

func runSummary(r *jobstate.Run) string {
	if r == nil {
		return "-"
	}
	s := fmt.Sprintf("run %d %s", r.ID, r.Status)
	if r.Status == jobstate.Running {
		return s + fmt.Sprintf(" since %s, %d done, %d failed", when(r.Start), r.Done, r.Failures)
	}
	return s + fmt.Sprintf(" %s, %d done, %d failed", when(r.End), r.Done, r.Failures)
}

func (c *ctl) printJobs(p *printer, l []admin.JobInfo) {
	tw := p.table()
	tw.println("NAME\tSCHEDULE\tNEXT\tRUNNING\tLAST")
	for _, j := range l {
		tw.printf("%s\t%s\t%s\t%s\t%s\n", j.Name, j.Schedule, when(j.Next), runSummary(j.Current), runSummary(j.Last))
	}
	p.flush(tw)
}

func (c *ctl) printRun(tw *table, r *jobstate.Run) {
	tw.printf("  id\t%d\n  trigger\t%s\n  status\t%s\n  start\t%s\n", r.ID, r.Trigger, r.Status, when(r.Start))
	if !r.Slot.IsZero() {
		tw.printf("  scheduled for\t%s\n", when(r.Slot))
	}
	if !r.End.IsZero() {
		tw.printf("  end\t%s\n", when(r.End))
	}
	tw.printf("  users\t%d\n  done\t%d\n  failed\t%d\n", r.Users, r.Done, r.Failures)
	if r.Status == jobstate.Running {
		tw.printf("  cursor\t%s\n", r.Cursor)
		if r.Retry {
			tw.printf("  pass\tretrying %d users that were being moved\n", len(r.Moving))
		} else if len(r.Moving) > 0 {
			tw.printf("  being moved\t%d users, retried at the end\n", len(r.Moving))
		}
		if r.Takes > 1 {
			tw.printf("  resumed\t%d times\n", r.Takes-1)
		}
	}
}

func (c *ctl) printJob(p *printer, j admin.JobInfo) {
	tw := p.table()
	tw.printf("job\t%s\nschedule\t%s (%s)\nnext\t%s\ncommand\t%s\nusers\t%s\nper backend\t%d\nskipped starts\t%d\n",
		j.Name, j.Schedule, j.Timezone, when(j.Next), strings.Join(j.Command, " "), j.Users, j.PerBackend, j.Skipped)
	for _, r := range []struct {
		title string
		run   *jobstate.Run
	}{{"running", j.Current}, {"last run", j.Last}} {
		if r.run == nil {
			tw.printf("%s\tnone\n", r.title)
			continue
		}
		tw.printf("%s:\n", r.title)
		c.printRun(tw, r.run)
		for _, f := range r.run.Failed {
			tw.printf("  failed user\t%s: %s\n", f.User, f.Error)
		}
		if n := r.run.Failures - len(r.run.Failed); n > 0 {
			tw.printf("  failed user\t%d more\n", n)
		}
	}
	p.flush(tw)
}

func (c *ctl) printHistory(p *printer, h []jobstate.Run) {
	tw := p.table()
	tw.println("RUN\tJOB\tTRIGGER\tSTART\tEND\tSTATUS\tUSERS\tDONE\tFAILED")
	for _, r := range h {
		tw.printf("%d\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\n", r.ID, r.Job, r.Trigger, when(r.Start), when(r.End), r.Status, r.Users, r.Done, r.Failures)
	}
	p.flush(tw)
}

const doveadmUsage = `usage: dovproxyctl [flags] doveadm [--backend <id>] [-u <user or mask> | -A] <command> [<args>]

who and kick go to every backend, or to --backend. A command with -u runs on the
user's backend; a mask with '*' or '?', or -A, runs it for every matching user. A
command without -u or -A names no user and needs --backend.

`

// runDoveadm is "doveadm ...": args are everything after the word doveadm.
func (c *ctl) runDoveadm(args []string) error {
	fs := flag.NewFlagSet("dovproxyctl doveadm", flag.ContinueOnError)
	fs.SetOutput(c.err)
	var req admin.DoveadmRequest
	fs.StringVar(&req.Backend, "backend", "", "the backend for a command that names no user, or the one backend for who and kick")
	fs.StringVar(&req.User, "u", "", "a user, or a mask with '*' or '?'")
	fs.BoolVar(&req.All, "A", false, "every user")
	fs.Usage = func() {
		_, _ = fmt.Fprint(c.err, doveadmUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return errDoveadmUsage
	}
	req.Command = fs.Args()
	if len(req.Command) == 0 {
		fs.Usage()
		return errDoveadmUsage
	}
	failed := 0
	kickSum, kicks := uint64(0), 0
	many := req.All || strings.ContainsAny(req.User, "*?") || ((req.Command[0] == "who" || req.Command[0] == "kick") && req.Backend == "")
	out, logs := &printer{w: c.out}, &printer{w: c.err}
	show := func(line []byte) error {
		if c.json {
			if _, err := c.out.Write(line); err != nil {
				return err
			}
			if _, err := c.out.Write([]byte("\n")); err != nil {
				return err
			}
		}
		var r admin.DoveadmResult
		if err := json.Unmarshal(line, &r); err != nil {
			return fmt.Errorf("the proxy sent %q: %w", line, err)
		}
		target := r.User
		if target == "" {
			target = r.Backend
		}
		for _, l := range strings.Split(strings.TrimSuffix(r.Log, "\n"), "\n") {
			if l != "" {
				if l[0] < ' ' {
					l = l[1:]
				}
				logs.println(l)
			}
		}
		if r.Error == "" && r.Status == "" {
			// A user the fan-out skipped: only its log line.
			return nil
		}
		if r.Error != "" || r.Status != "+" {
			failed++
			why := r.Error
			if why == "" {
				why = "doveadm " + r.Status
			}
			if target != "" {
				why = target + ": " + why
			}
			logs.println(why)
			return nil
		}
		if c.json {
			return nil
		}
		if req.Command[0] == "who" {
			if rows, ok := whoRows(r.Values); ok {
				for _, row := range rows {
					out.printf("%s\t%s\n", r.Backend, strings.Join(row, "\t"))
				}
				return nil
			}
		}
		switch {
		case req.Command[0] == "kick" && len(r.Values) == 1:
			n, _ := strconv.ParseUint(r.Values[0], 10, 64)
			kickSum += n
			kicks++
			out.printf("%s\t%d\n", r.Backend, n)
		case many && len(r.Values) == 0:
			out.println(target)
		case many:
			out.printf("%s\t%s\n", target, strings.Join(r.Values, "\t"))
		case len(r.Values) > 0:
			out.println(strings.Join(r.Values, "\t"))
		}
		return nil
	}
	err := c.stream(http.MethodPost, "/api/v1/doveadm", req, func(line []byte) error {
		if err := show(line); err != nil {
			return err
		}
		if logs.err != nil {
			return logs.err
		}
		return out.err
	})
	if err != nil {
		return err
	}
	if !c.json && kicks > 1 {
		out.printf("total\t%d\n", kickSum)
	}
	if out.err != nil {
		return out.err
	}
	if failed > 0 {
		return fmt.Errorf("%d failed", failed)
	}
	return nil
}

var errDoveadmUsage = errors.New("doveadm usage")

// whoRows splits who's values into rows. A "doveadm who" row has five columns with the
// connection count second; a "who -1" row has the service second, and its width is the
// one doveadm.WhoOneRows finds.
func whoRows(v []string) ([][]string, bool) {
	if len(v)%5 == 0 && len(v) > 0 {
		if _, err := strconv.ParseUint(v[1], 10, 64); err == nil {
			return slices.Collect(slices.Chunk(v, 5)), true
		}
	}
	return doveadm.WhoOneRows(v)
}

// stream sends one API request and calls fn for each line of a 2xx answer as it
// arrives.
func (c *ctl) stream(method, path string, body any, fn func([]byte) error) error {
	tok, err := c.token()
	if err != nil {
		return err
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(context.Background(), method, strings.TrimRight(c.server, "/")+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	res, err := c.streamer.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode/100 != 2 {
		data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		var e admin.Error
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s (%s)", e.Error, res.Status)
		}
		return fmt.Errorf("%s %s: %s", method, path, res.Status)
	}
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 64*1024), 64<<20)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		if err := fn(sc.Bytes()); err != nil {
			return err
		}
	}
	return sc.Err()
}
