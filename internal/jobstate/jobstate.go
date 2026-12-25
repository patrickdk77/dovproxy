// Package jobstate is the run state of the scheduled jobs that the cluster keeps in its
// Raft log: each run's start, status, counts and failures, and a cursor into the sorted
// user list, so a new leader resumes a run where the old one stopped and runs no user
// twice. Apply is deterministic: everything time-dependent comes in the Op.
package jobstate

import (
	"fmt"
	"maps"
	"slices"
	"time"
)

// Run statuses.
const (
	Running  = "running"
	OK       = "ok"
	Failed   = "failed"
	Canceled = "canceled"
)

// Triggers.
const (
	Scheduled = "schedule"
	Manual    = "manual"
)

// Op kinds.
const (
	OpStart  = "start"
	OpSkip   = "skip"
	OpTake   = "take"
	OpChunk  = "chunk"
	OpBegin  = "begin"
	OpFinish = "finish"
	OpRetry  = "retry"
	OpEnd    = "end"
)

const (
	// HistoryLen is how many ended runs each job keeps.
	HistoryLen = 20
	// MaxFailed is how many failed users a run records by name; Failures counts all.
	MaxFailed = 1000
	// Interrupted is the failure of a user whose start was recorded when the run's
	// runner stopped; its command may or may not have run. The user is not run again in
	// that run.
	Interrupted = "interrupted: the run stopped after the user's start was recorded"
)

// Failure is one user a run failed for.
type Failure struct {
	User  string `json:"user"`
	Error string `json:"error"`
}

// Run is one run of a job.
type Run struct {
	ID       uint64    `json:"id"`
	Job      string    `json:"job"`
	Trigger  string    `json:"trigger"`
	Slot     time.Time `json:"slot,omitzero"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end,omitzero"`
	Status   string    `json:"status"`
	Users    int       `json:"users"`
	Done     int       `json:"done"`
	Failures int       `json:"failures"`
	Failed   []Failure `json:"failed,omitempty"`
	// Takes counts the runners that took the run; more than one means it resumed after
	// its runner stopped, such as at a leader change.
	Takes int `json:"takes"`
	// From and Cursor bound the chunk in progress: the users after From up to and
	// including Cursor in the sorted list. Every user up to From is finished.
	From   string `json:"from"`
	Cursor string `json:"cursor"`
	// Started holds the users of the chunk that were started, true once finished.
	Started map[string]bool `json:"started,omitempty"`
	// Moving holds users skipped because they were being moved; the retry pass at the
	// end of the run takes them as its one chunk.
	Moving []string `json:"moving,omitempty"`
	Retry  bool     `json:"retry,omitempty"`
}

// Job is one job's state.
type Job struct {
	// LastSlot is the latest scheduled start time a run was started or skipped for.
	LastSlot time.Time `json:"last_slot,omitzero"`
	// Skipped counts the scheduled starts skipped because a run was still going.
	Skipped int  `json:"skipped,omitempty"`
	Current *Run `json:"current,omitempty"`
	// History holds the ended runs, oldest first.
	History []Run `json:"history,omitempty"`
}

// State is every job's state.
type State struct {
	LastID uint64          `json:"last_id"`
	Jobs   map[string]*Job `json:"jobs,omitempty"`
}

// UserResult is one user's outcome in a finish Op.
type UserResult struct {
	User   string `json:"user"`
	OK     bool   `json:"ok,omitempty"`
	Moving bool   `json:"moving,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Op is one change to the state.
type Op struct {
	Kind    string       `json:"kind"`
	Job     string       `json:"job"`
	Run     uint64       `json:"run,omitempty"`
	Trigger string       `json:"trigger,omitempty"`
	Slot    time.Time    `json:"slot,omitzero"`
	At      time.Time    `json:"at,omitzero"`
	Users   int          `json:"users,omitempty"`
	From    string       `json:"from,omitempty"`
	Cursor  string       `json:"cursor,omitempty"`
	User    string       `json:"user,omitempty"`
	Results []UserResult `json:"results,omitempty"`
	Status  string       `json:"status,omitempty"`
}

// Result is Apply's answer. Err refuses the Op and changes nothing; Busy marks a start
// refused because the job has a run going. Already marks a begin for a user the run
// started before. Run is a copy of the run after the Op.
type Result struct {
	Run     *Run   `json:"run,omitempty"`
	Already bool   `json:"already,omitempty"`
	Busy    bool   `json:"busy,omitempty"`
	Err     string `json:"err,omitempty"`
}

func refuse(f string, a ...any) Result { return Result{Err: fmt.Sprintf(f, a...)} }

// Clone returns a deep copy.
func (s *State) Clone() *State {
	out := &State{LastID: s.LastID, Jobs: make(map[string]*Job, len(s.Jobs))}
	for n, j := range s.Jobs {
		c := &Job{LastSlot: j.LastSlot, Skipped: j.Skipped, History: make([]Run, len(j.History))}
		for i := range j.History {
			c.History[i] = j.History[i].clone()
		}
		if j.Current != nil {
			r := j.Current.clone()
			c.Current = &r
		}
		out.Jobs[n] = c
	}
	return out
}

func (r *Run) clone() Run {
	c := *r
	c.Failed = slices.Clone(r.Failed)
	c.Moving = slices.Clone(r.Moving)
	c.Started = maps.Clone(r.Started)
	return c
}

func (r *Run) copyOut() *Run {
	c := r.clone()
	return &c
}

func (s *State) job(name string) *Job {
	if s.Jobs == nil {
		s.Jobs = map[string]*Job{}
	}
	j := s.Jobs[name]
	if j == nil {
		j = &Job{}
		s.Jobs[name] = j
	}
	return j
}

func (j *Job) archive(r Run) {
	j.History = append(j.History, r)
	if n := len(j.History) - HistoryLen; n > 0 {
		j.History = slices.Delete(j.History, 0, n)
	}
}

// current is the job's running run with the Op's ID.
func (s *State) current(op Op) (*Job, *Run, Result, bool) {
	j := s.Jobs[op.Job]
	if j == nil || j.Current == nil || j.Current.ID != op.Run || j.Current.Status != Running {
		return nil, nil, refuse("run %d of job %s is not running", op.Run, op.Job), false
	}
	return j, j.Current, Result{}, true
}

// inChunk is whether user belongs to the run's chunk in progress.
func (r *Run) inChunk(user string) bool {
	if r.Retry {
		return slices.Contains(r.Moving, user)
	}
	return user > r.From && user <= r.Cursor
}

func (r *Run) fail(user, why string) {
	r.Failures++
	if len(r.Failed) < MaxFailed {
		r.Failed = append(r.Failed, Failure{User: user, Error: why})
	}
}

// Apply applies op.
func (s *State) Apply(op Op) Result {
	if op.Job == "" {
		return refuse("no job named")
	}
	switch op.Kind {
	case OpStart:
		j := s.job(op.Job)
		if j.Current != nil {
			return Result{Busy: true, Err: fmt.Sprintf("job %s has run %d going", op.Job, j.Current.ID)}
		}
		if op.Trigger == Scheduled && !op.Slot.After(j.LastSlot) {
			return refuse("job %s already had its start at %s", op.Job, op.Slot.UTC().Format(time.RFC3339))
		}
		if op.Trigger != Scheduled && op.Trigger != Manual {
			return refuse("unknown trigger %q", op.Trigger)
		}
		s.LastID++
		r := &Run{ID: s.LastID, Job: op.Job, Trigger: op.Trigger, Start: op.At, Status: Running}
		if op.Trigger == Scheduled {
			r.Slot = op.Slot
			j.LastSlot = op.Slot
		}
		j.Current = r
		return Result{Run: r.copyOut()}
	case OpSkip:
		j := s.job(op.Job)
		if !op.Slot.After(j.LastSlot) {
			return refuse("job %s already had its start at %s", op.Job, op.Slot.UTC().Format(time.RFC3339))
		}
		j.LastSlot = op.Slot
		j.Skipped++
		return Result{}
	case OpTake:
		_, r, res, ok := s.current(op)
		if !ok {
			return res
		}
		r.Takes++
		for _, u := range slices.Sorted(maps.Keys(r.Started)) {
			if !r.Started[u] {
				r.Started[u] = true
				r.fail(u, Interrupted)
			}
		}
		return Result{Run: r.copyOut()}
	case OpChunk:
		_, r, res, ok := s.current(op)
		if !ok {
			return res
		}
		if r.Retry {
			return refuse("run %d of job %s is in its retry pass", op.Run, op.Job)
		}
		if op.From != r.Cursor || op.Cursor <= op.From {
			return refuse("chunk (%q, %q] does not follow the cursor %q", op.From, op.Cursor, r.Cursor)
		}
		for u, done := range r.Started {
			if !done {
				return refuse("user %s of the last chunk is still running", u)
			}
		}
		r.From, r.Cursor, r.Started = op.From, op.Cursor, nil
		if op.Users > 0 {
			r.Users = op.Users
		}
		return Result{Run: r.copyOut()}
	case OpBegin:
		_, r, res, ok := s.current(op)
		if !ok {
			return res
		}
		if _, ok := r.Started[op.User]; ok {
			return Result{Already: true}
		}
		if !r.inChunk(op.User) {
			return refuse("user %s is outside the chunk in progress", op.User)
		}
		if r.Started == nil {
			r.Started = map[string]bool{}
		}
		r.Started[op.User] = false
		return Result{}
	case OpFinish:
		_, r, res, ok := s.current(op)
		if !ok {
			return res
		}
		for _, ur := range op.Results {
			if done, ok := r.Started[ur.User]; (ok && done) || !r.inChunk(ur.User) {
				continue
			}
			if r.Started == nil {
				r.Started = map[string]bool{}
			}
			r.Started[ur.User] = true
			switch {
			case ur.Moving && !r.Retry:
				r.Moving = append(r.Moving, ur.User)
			case ur.Moving:
				r.fail(ur.User, "still being moved at the end of the run")
			case ur.OK:
				r.Done++
			default:
				r.fail(ur.User, ur.Error)
			}
		}
		return Result{}
	case OpRetry:
		_, r, res, ok := s.current(op)
		if !ok {
			return res
		}
		if !r.Retry {
			for u, done := range r.Started {
				if !done {
					return refuse("user %s of the last chunk is still running", u)
				}
			}
			r.Retry, r.Started = true, nil
			slices.Sort(r.Moving)
		}
		return Result{Run: r.copyOut()}
	case OpEnd:
		j, r, res, ok := s.current(op)
		if !ok {
			return res
		}
		switch {
		case op.Status == Canceled:
			r.Status = Canceled
		case r.Failures > 0:
			r.Status = Failed
		default:
			r.Status = OK
		}
		r.End = op.At
		r.Started = nil
		j.archive(*r)
		j.Current = nil
		return Result{Run: r.copyOut()}
	}
	return refuse("unknown job op %q", op.Kind)
}
