package config

import (
	"strings"
	"testing"
	"time"
)

const jobsCluster = clusterBase + `cluster:
  id: proxy1
  raft:
    peers:
      - id: proxy1
        address: 192.0.2.21:7000
`

func TestJobsBlock(t *testing.T) {
	c, err := Parse([]byte(jobsCluster + `jobs:
  timezone: EST5EDT
  purge:
    schedule: "0 3 * * *"
    command: [purge]
    users: "*"
  expunge-trash:
    schedule: "30 2 * * *"
    command: [expunge, mailbox, Trash, savedbefore, 30d]
    users: "*@example.com"
    per_backend: 2
`))
	if err != nil {
		t.Fatal(err)
	}
	j := c.Jobs
	if j.Location == nil || j.Location.String() != "EST5EDT" || len(j.Entries) != 2 {
		t.Fatalf("jobs: %+v", j)
	}
	if p := j.Entries["purge"]; p.PerBackend != DefaultPerBackend || p.Users != "*" || len(p.Command) != 1 {
		t.Errorf("purge: %+v", p)
	}
	if e := j.Entries["expunge-trash"]; e.PerBackend != 2 || strings.Join(e.Command, " ") != "expunge mailbox Trash savedbefore 30d" {
		t.Errorf("expunge-trash: %+v", e)
	}
	if got := strings.Join(j.Names(), ","); got != "expunge-trash,purge" {
		t.Errorf("names %s", got)
	}
	if !c.DoveadmSettings() || c.Doveadm.Proxy {
		t.Error("a job reads the doveadm settings without turning the doveadm proxy on")
	}
	none, err := Parse([]byte(jobsCluster))
	if err != nil {
		t.Fatal(err)
	}
	if !none.DoveadmSettings() || none.Jobs.Location != time.UTC {
		t.Errorf("a cluster block without jobs: settings %v, zone %v", none.DoveadmSettings(), none.Jobs.Location)
	}
	if plain := Defaults(); plain.DoveadmSettings() {
		t.Error("no cluster block, jobs or doveadm proxy reads the doveadm settings")
	}
}

// A schedule is five cron fields in jobs.timezone.
func TestJobScheduleTimeZone(t *testing.T) {
	c, err := Parse([]byte(jobsCluster + "jobs:\n  timezone: EST5EDT\n  purge:\n    schedule: \"0 3 * * *\"\n    command: [purge]\n    users: \"*\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseSchedule(c.Jobs.Entries["purge"].Schedule)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ from, want string }{
		{"2026-01-15T00:00:00Z", "2026-01-15T08:00:00Z"},
		{"2026-07-15T00:00:00Z", "2026-07-15T07:00:00Z"},
		{"2026-07-15T07:00:00Z", "2026-07-16T07:00:00Z"},
	} {
		from, _ := time.Parse(time.RFC3339, tc.from)
		if got := s.Next(from.In(c.Jobs.Location)).UTC().Format(time.RFC3339); got != tc.want {
			t.Errorf("next after %s: %s, want %s", tc.from, got, tc.want)
		}
	}
}

func TestJobsErrors(t *testing.T) {
	job := func(body string) string {
		return "jobs:\n  purge:\n" + body
	}
	ok := "    schedule: \"0 3 * * *\"\n    command: [purge]\n    users: \"*\"\n"
	for _, tc := range []struct{ yaml, want string }{
		{clusterBase + job(ok), "jobs needs a cluster block"},
		{jobsCluster + job("    schedule: \"0 3 * * * *\"\n    command: [purge]\n    users: \"*\"\n"), "jobs.purge.schedule: expected exactly 5 fields"},
		{jobsCluster + job("    schedule: \"TZ=UTC 0 3 * * *\"\n    command: [purge]\n    users: \"*\"\n"), "the time zone comes from jobs.timezone"},
		{jobsCluster + job("    schedule: \"@daily\"\n    command: [purge]\n    users: \"*\"\n"), "jobs.purge.schedule:"},
		{jobsCluster + job("    schedule: \"0 0 30 2 *\"\n    command: [purge]\n    users: \"*\"\n"), "never comes"},
		{jobsCluster + job("    schedule: \"0 3 * * *\"\n    users: \"*\"\n"), "jobs.purge.command is empty"},
		{jobsCluster + job("    schedule: \"0 3 * * *\"\n    command: [purge, \"\"]\n    users: \"*\"\n"), "jobs.purge.command[1] is empty"},
		{jobsCluster + job("    schedule: \"0 3 * * *\"\n    command: [purge]\n"), "jobs.purge.users is empty"},
		{jobsCluster + job(ok+"    per_backend: -1\n"), "jobs.purge.per_backend must be at least 1"},
		{jobsCluster + job(ok+"    per_backend: 0\n"), "jobs.purge.per_backend must be at least 1"},
		{jobsCluster + "jobs:\n  timezone: UTC\n  timezone: EST5EDT\n", "jobs.timezone is listed twice"},
		{jobsCluster + job(ok+"    perbackend: 2\n"), "field perbackend not found"},
		{jobsCluster + "jobs:\n  timezone: Nowhere/Else\n", "jobs.timezone:"},
		{jobsCluster + "jobs:\n  \"bad name\":\n" + ok, "jobs.bad name: a job name has only"},
	} {
		_, err := Parse([]byte(tc.yaml))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %v, want %q", tc.yaml[len(tc.yaml)-80:], err, tc.want)
		}
	}
}
