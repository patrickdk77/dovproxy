package jobs

import (
	"cmp"
	"context"
	"slices"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/jobstate"
)

var _ admin.Jobs = (*Scheduler)(nil)

func (s *Scheduler) info(cfg *Config, st *jobstate.State, name string, now time.Time) admin.JobInfo {
	j := cfg.Jobs[name]
	out := admin.JobInfo{Name: name, Schedule: j.Spec, Timezone: cfg.Location.String(), Command: j.Command, Users: j.Users,
		PerBackend: j.PerBackend}
	if j.Schedule != nil {
		out.Next = j.Schedule.Next(now.In(cfg.Location))
	}
	if js := st.Jobs[name]; js != nil {
		out.Current, out.Skipped = js.Current, js.Skipped
		if n := len(js.History); n > 0 {
			last := js.History[n-1]
			out.Last = &last
		}
	}
	return out
}

func (s *Scheduler) List(context.Context) ([]admin.JobInfo, error) {
	cfg := s.cfg.Load()
	if cfg == nil {
		return nil, nil
	}
	st := s.Store.Jobs()
	now := s.now()
	var out []admin.JobInfo
	for _, n := range sortedNames(cfg.Jobs) {
		i := s.info(cfg, st, n, now)
		if i.Current != nil {
			i.Current.Started = nil
			i.Current.Failed = nil
		}
		if i.Last != nil {
			i.Last.Failed = nil
		}
		out = append(out, i)
	}
	return out, nil
}

func (s *Scheduler) Status(_ context.Context, name string) (admin.JobInfo, error) {
	cfg := s.cfg.Load()
	if cfg == nil {
		return admin.JobInfo{}, admin.NotFound("job %s is not configured", name)
	}
	if _, ok := cfg.Jobs[name]; !ok {
		return admin.JobInfo{}, admin.NotFound("job %s is not configured", name)
	}
	return s.info(cfg, s.Store.Jobs(), name, s.now()), nil
}

func (s *Scheduler) Start(ctx context.Context, name string) (*jobstate.Run, error) {
	cfg := s.cfg.Load()
	if cfg == nil {
		return nil, admin.NotFound("job %s is not configured", name)
	}
	if _, ok := cfg.Jobs[name]; !ok {
		return nil, admin.NotFound("job %s is not configured", name)
	}
	res, err := s.Store.StartJob(ctx, name)
	switch {
	case err != nil:
		return nil, err
	case res.Busy:
		return nil, admin.Conflict("%s", res.Err)
	case res.Err != "":
		return nil, admin.BadRequest("%s", res.Err)
	}
	return res.Run, nil
}

func (s *Scheduler) History(_ context.Context, name string) ([]jobstate.Run, error) {
	cfg := s.cfg.Load()
	st := s.Store.Jobs()
	if name != "" {
		if _, ok := st.Jobs[name]; !ok && (cfg == nil || cfg.Jobs[name].Name == "") {
			return nil, admin.NotFound("job %s is not configured and has no runs", name)
		}
	}
	var out []jobstate.Run
	for n, j := range st.Jobs {
		if name == "" || n == name {
			out = append(out, j.History...)
		}
	}
	slices.SortFunc(out, func(a, b jobstate.Run) int {
		if c := b.Start.Compare(a.Start); c != 0 {
			return c
		}
		return cmp.Compare(b.ID, a.ID)
	})
	return out, nil
}
