package cluster

import (
	"context"
	"net/http"
	"time"

	"dovproxy/internal/jobstate"
)

// IsLeader is whether this proxy is the Raft leader.
func (n *Node) IsLeader() bool { return n.isLeader() }

// Barrier returns once the local table has applied every entry the log had when it was
// called. Only the leader can call it. It commits a term entry rather than Raft's own
// barrier, which the table never sees, so the applied index a lease waits for keeps up.
func (n *Node) Barrier(ctx context.Context) error {
	_, _, err := n.apply(ctx, command{Op: opTerm})
	return err
}

// ApplyJob commits a job op and returns the table's answer. Only the leader commits.
func (n *Node) ApplyJob(ctx context.Context, op jobstate.Op) (jobstate.Result, error) {
	if !n.isLeader() {
		return jobstate.Result{}, errNotLeader
	}
	res, _, err := n.apply(ctx, command{Op: opJob, Job: &op})
	if err != nil {
		return jobstate.Result{}, err
	}
	return res.Job, nil
}

// Jobs is a copy of the jobs' run state in the local table.
func (f *FSM) Jobs() *jobstate.State {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.jobs.Clone()
}

// Jobs is a copy of the jobs' run state in the local table.
func (n *Node) Jobs() *jobstate.State { return n.fsm.Jobs() }

type jobStartReq struct {
	Job string `json:"job"`
}

type jobStartResp struct {
	Result jobstate.Result `json:"result"`
	Index  uint64          `json:"index"`
}

// StartJob starts a run of job now on the leader, from here or through the leader's
// RPC listener, and returns once the local table has the run. A refused start comes
// back in the result.
func (n *Node) StartJob(ctx context.Context, job string) (jobstate.Result, error) {
	var resp jobStartResp
	err := n.onLeader(ctx, "/v1/job/start", jobStartReq{Job: job}, &resp, false, 0, func() error {
		var err error
		resp, err = n.leaderStartJob(ctx, job)
		return err
	})
	if err != nil {
		return jobstate.Result{}, unavailable(err)
	}
	if err := n.waitIndex(ctx, resp.Index); err != nil {
		return jobstate.Result{}, err
	}
	return resp.Result, nil
}

func (n *Node) leaderStartJob(ctx context.Context, job string) (jobStartResp, error) {
	if job == "" {
		return jobStartResp{}, badRequest("no job")
	}
	op := jobstate.Op{Kind: jobstate.OpStart, Job: job, Trigger: jobstate.Manual, At: time.Now()}
	res, idx, err := n.apply(ctx, command{Op: opJob, Job: &op})
	if err != nil {
		return jobStartResp{}, err
	}
	return jobStartResp{Result: res.Job, Index: idx}, nil
}

func (n *Node) jobRPC(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/job/start", func(w http.ResponseWriter, r *http.Request) {
		var req jobStartReq
		n.serve(w, r, &req, func() (any, error) {
			if !n.isLeader() {
				return nil, errNotLeader
			}
			return n.leaderStartJob(context.WithoutCancel(r.Context()), req.Job)
		})
	})
}
