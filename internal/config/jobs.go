package config

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/robfig/cron/v3"
	"go.yaml.in/yaml/v3"
)

// Jobs is the jobs block: jobs.timezone, and every other key names a job.
type Jobs struct {
	Timezone string
	Entries  map[string]Job
	// Location is Timezone loaded; UTC when Timezone is empty.
	Location *time.Location
}

// Job is one scheduled doveadm command over the users that match Users.
type Job struct {
	Schedule      string   `yaml:"schedule"`
	Command       []string `yaml:"command"`
	Users         string   `yaml:"users"`
	PerBackendSet *int     `yaml:"per_backend"`
	// PerBackend is per_backend, or DefaultPerBackend when the job leaves it out.
	PerBackend int `yaml:"-"`
}

// DefaultPerBackend is per_backend when a job leaves it out.
const DefaultPerBackend = 4

var jobName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

var cronParser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)

// ParseSchedule parses a five-field cron schedule. The time zone comes from
// jobs.timezone, so a TZ= prefix is refused.
func ParseSchedule(spec string) (cron.Schedule, error) {
	s := strings.TrimSpace(spec)
	if strings.HasPrefix(s, "TZ=") || strings.HasPrefix(s, "CRON_TZ=") {
		return nil, errors.New("the time zone comes from jobs.timezone, not from the schedule")
	}
	return cronParser.Parse(s)
}

// Names lists the jobs in name order.
func (j *Jobs) Names() []string { return slices.Sorted(maps.Keys(j.Entries)) }

func (j *Jobs) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: jobs must be a map", n.Line)
	}
	j.Entries = map[string]Job{}
	tz := 0
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Value == "timezone" {
			if tz > 0 {
				return fmt.Errorf("line %d: jobs.timezone is listed twice, first on line %d", k.Line, tz)
			}
			tz = k.Line
			if err := v.Decode(&j.Timezone); err != nil {
				return err
			}
			continue
		}
		if _, dup := j.Entries[k.Value]; dup {
			return fmt.Errorf("line %d: job %q is listed twice", k.Line, k.Value)
		}
		b, err := yaml.Marshal(v)
		if err != nil {
			return err
		}
		var job Job
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&job); err != nil {
			return fmt.Errorf("line %d: job %q: %w", k.Line, k.Value, err)
		}
		j.Entries[k.Value] = job
	}
	return nil
}

func (c *Config) validateJobs(add func(string, ...any)) {
	j := &c.Jobs
	j.Location = time.UTC
	if j.Timezone != "" {
		loc, err := time.LoadLocation(j.Timezone)
		if err != nil {
			add("jobs.timezone: %v", err)
		} else {
			j.Location = loc
		}
	}
	if len(j.Entries) > 0 && !c.ClusterSet {
		add("jobs needs a cluster block, because the Raft leader runs them")
	}
	for _, name := range j.Names() {
		job := j.Entries[name]
		key := "jobs." + name
		if !jobName.MatchString(name) {
			add("%s: a job name has only letters, digits, '.', '_' and '-', and starts with a letter or digit", key)
		}
		if job.Schedule == "" {
			add("%s.schedule is empty", key)
		} else if s, err := ParseSchedule(job.Schedule); err != nil {
			add("%s.schedule: %v", key, err)
		} else if s.Next(time.Now().In(j.Location)).IsZero() {
			add("%s.schedule %q never comes", key, job.Schedule)
		}
		if len(job.Command) == 0 {
			add("%s.command is empty", key)
		}
		for i, w := range job.Command {
			if w == "" {
				add("%s.command[%d] is empty", key, i)
			}
		}
		if job.Users == "" {
			add("%s.users is empty", key)
		}
		job.PerBackend = DefaultPerBackend
		if job.PerBackendSet != nil {
			job.PerBackend = *job.PerBackendSet
			if job.PerBackend < 1 {
				add("%s.per_backend must be at least 1", key)
			}
		}
		j.Entries[name] = job
	}
}

// DoveadmSettings is whether a load reads the doveadm settings: the doveadm proxy needs
// its listeners and secrets, and jobs and the cluster's moves need the secrets of the
// backends' doveadm servers.
func (c *Config) DoveadmSettings() bool {
	return c.Doveadm.Proxy || len(c.Jobs.Entries) > 0 || c.ClusterSet
}
