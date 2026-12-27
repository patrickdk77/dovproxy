package server

import (
	"context"
	"errors"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/config"
	"dovproxy/internal/doveadm"
	"dovproxy/internal/jobs"
	"dovproxy/internal/metrics"
)

// startJobs starts the job scheduler next to the cluster node. It runs jobs only while
// this proxy leads.
func (s *Server) startJobs() {
	s.jobs = &jobs.Scheduler{Store: s.cluster, Log: s.Log.With("component", "jobs"), Metrics: metrics.NewJobs(s.metrics.Reg)}
	ctx, cancel := context.WithCancel(s.ctx)
	done := make(chan struct{})
	s.stopJobs = func() {
		cancel()
		<-done
	}
	go func() {
		defer close(done)
		s.jobs.Run(ctx)
	}()
}

// jobsConfig is the scheduler's config for a load.
func (s *Server) jobsConfig(cfg *config.Config, list map[string]jobs.Job, dcfg *doveadm.Config) *jobs.Config {
	jc := &jobs.Config{Jobs: list, Location: cfg.Jobs.Location, Router: s.sessionRouter(), Known: s.knownUsers,
		Doveadm: s.doveadm.Client(), InFlight: &s.doveadmInFlight}
	if jc.Location == nil {
		jc.Location = time.UTC
	}
	if s.cluster != nil {
		jc.Pools = s.cluster.PoolTargets
		jc.StorageFails = s.cluster.StorageFailsFor
	}
	if dcfg != nil && dcfg.Users != nil {
		jc.Lister = dcfg.Users
	}
	if dcfg != nil && dcfg.Userdb != nil {
		jc.Userdb = dcfg.Userdb
	}
	return jc
}

// adminDoveadm runs a dovproxyctl doveadm command.
func (s *Server) adminDoveadm(ctx context.Context, req admin.DoveadmRequest, accepted func(), emit func(admin.DoveadmResult)) error {
	err := s.doveadm.Client().Command(ctx, doveadm.Request{Backend: req.Backend, User: req.User, All: req.All, Args: req.Command, Accepted: accepted},
		func(r doveadm.Result) {
			emit(admin.DoveadmResult{User: r.User, Backend: r.Backend, Values: r.Values, Status: r.Status, Log: r.Log, Error: r.Error})
		})
	var re doveadm.RequestError
	switch {
	case errors.As(err, &re):
		return admin.BadRequest("%s", re)
	case errors.Is(err, doveadm.ErrNoConfig):
		return admin.Unavailable("the backends' doveadm settings are not loaded; they are read with doveadm.proxy on or with a job")
	}
	return err
}
