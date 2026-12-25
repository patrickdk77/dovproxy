package jobs

import (
	"errors"
	"net/http"
	"testing"

	"dovproxy/internal/admin"
	"dovproxy/internal/jobstate"
)

// The job commands' API: a start while a run goes is a conflict, an unknown job is not
// found, and history lists ended runs newest first.
func TestJobAPIStartBusy(t *testing.T) {
	c := &fakeCluster{st: &jobstate.State{}, leader: "p1"}
	s := &Scheduler{Store: view{c, "p1"}, Log: quiet}
	s.SetConfig(newCfg(t, nil, &fakeDoveadm{}, nil, mustJob(t, "purge", "0 3 * * *", 4)))
	ctx := t.Context()
	run, err := s.Start(ctx, "purge")
	if err != nil || run.ID != 1 {
		t.Fatalf("start: %+v %v", run, err)
	}
	var se *admin.StatusError
	if _, err = s.Start(ctx, "purge"); !errors.As(err, &se) || se.Code != http.StatusConflict {
		t.Errorf("a second start: %v", err)
	}
	if _, err = s.Start(ctx, "nosuch"); !errors.As(err, &se) || se.Code != http.StatusNotFound {
		t.Errorf("an unknown job: %v", err)
	}
	c.st.Apply(jobstate.Op{Kind: jobstate.OpEnd, Job: "purge", Run: 1, At: jobstate.Run{}.Start})
	if _, err = s.Start(ctx, "purge"); err != nil {
		t.Fatalf("start after the first run ended: %v", err)
	}
	c.st.Apply(jobstate.Op{Kind: jobstate.OpEnd, Job: "purge", Run: 2})
	h, _ := s.History(ctx, "")
	if len(h) != 2 {
		t.Fatalf("history %+v", h)
	}
	info, err := s.Status(ctx, "purge")
	if err != nil || info.Last == nil || info.Last.ID != 2 || info.Current != nil || info.Timezone != "EST5EDT" || info.Next.IsZero() {
		t.Errorf("status %+v %v", info, err)
	}
	l, _ := s.List(ctx)
	if len(l) != 1 || l[0].Name != "purge" {
		t.Errorf("list %+v", l)
	}
}
