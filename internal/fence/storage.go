package fence

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"dovproxy/internal/cluster"
)

// Storage check results beyond the report states: errors that leave the storage
// passing.
const (
	resultNoSpace   = "no_space"
	resultOverQuota = "over_quota"
	resultError     = "error"
)

// classify maps a probe's error to the state it reports and the result it counts. Only
// an I/O error fails the storage, as a stall does. A full volume, a quota and any
// other error are logged and counted but pass, since Dovecot keeps serving a full
// volume with its indexes in memory and its users can still read and delete mail.
func classify(err error) (state, result string) {
	switch {
	case err == nil:
		return cluster.StorageReportOK, cluster.StorageReportOK
	case errors.Is(err, syscall.EIO), errors.Is(err, syscall.ESTALE):
		return cluster.StorageReportFailed, cluster.StorageReportFailed
	case errors.Is(err, syscall.ENOSPC):
		return cluster.StorageReportOK, resultNoSpace
	case errors.Is(err, syscall.EDQUOT):
		return cluster.StorageReportOK, resultOverQuota
	}
	return cluster.StorageReportOK, resultError
}

// storageCheck writes, fsyncs and reads back <path>/.dovproxy-fence/<id>, one probe at
// a time. A probe stuck on a hung mount stays stuck: the check reports the storage
// stalled since that probe started and starts no other.
type storageCheck struct {
	id       string
	dir      string
	interval time.Duration
	timeout  time.Duration
	now      func() time.Time
	// observe counts a result and records how long the probe took; a result of ""
	// records the time only.
	observe func(result string, d time.Duration)
	do      func(seq uint64) ([]string, time.Time, error)
	// changed, when set, runs when the reported state changes.
	changed func()

	mu      sync.Mutex
	running bool
	started time.Time
	stalled bool
	state   string
	since   time.Time
	err     string
	sees    []string
	listed  time.Time
	seq     uint64
}

func newStorageCheck(id, path string, interval, timeout time.Duration, observe func(string, time.Duration)) *storageCheck {
	s := &storageCheck{id: id, dir: filepath.Join(path, ".dovproxy-fence"), interval: interval, timeout: timeout,
		now: time.Now, observe: observe, state: cluster.StorageReportUnknown}
	s.do = s.once
	return s
}

func (s *storageCheck) run(ctx context.Context, log func(string, ...any)) {
	t := time.NewTicker(min(s.interval, s.timeout) / 2)
	defer t.Stop()
	next := s.now()
	for {
		now := s.now()
		s.mu.Lock()
		switch {
		case s.running && !s.stalled && now.Sub(s.started) >= s.timeout:
			s.stalled = true
			s.mu.Unlock()
			s.observe(cluster.StorageReportStalled, 0)
			s.notify()
			log("storage check stalled", "path", s.dir, "since", s.started)
		case !s.running && !now.Before(next):
			s.running, s.started, s.stalled = true, now, false
			s.seq++
			seq := s.seq
			s.mu.Unlock()
			next = now.Add(s.interval)
			go s.probe(seq, log)
		default:
			s.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *storageCheck) probe(seq uint64, log func(string, ...any)) {
	start := s.now()
	sees, listed, err := s.do(seq)
	d := s.now().Sub(start)
	state, result := classify(err)
	s.mu.Lock()
	wasStalled := s.stalled
	s.running, s.stalled = false, false
	if err != nil {
		s.err = err.Error()
	} else {
		s.err = ""
		s.sees, s.listed = sees, listed
	}
	changed := wasStalled || state != s.state
	switch {
	case wasStalled:
		s.state, s.since = state, start.Add(d)
	case state != s.state:
		s.state, s.since = state, start
	}
	s.mu.Unlock()
	if wasStalled {
		s.observe("", d)
	} else {
		s.observe(result, d)
	}
	if changed {
		s.notify()
	}
	if wasStalled || err != nil {
		log("storage check finished", "path", s.dir, "state", state, "result", result, "took", d.Round(time.Millisecond).String(), "err", err)
	}
}

func (s *storageCheck) notify() {
	if s.changed != nil {
		s.changed()
	}
}

// once runs one probe and returns the other backends' check files it lists and when
// it started the listing.
func (s *storageCheck) once(seq uint64) ([]string, time.Time, error) {
	if err := os.MkdirAll(s.dir, 0o750); err != nil {
		return nil, time.Time{}, err
	}
	path := filepath.Join(s.dir, s.id)
	want := fmt.Appendf(nil, "%s %d %d\n", s.id, seq, s.now().UnixNano())
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, time.Time{}, err
	}
	_, werr := f.Write(want)
	serr := f.Sync()
	cerr := f.Close()
	for _, e := range []error{werr, serr, cerr} {
		if e != nil {
			return nil, time.Time{}, e
		}
	}
	got, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, time.Time{}, err
	}
	if !bytes.Equal(got, want) {
		return nil, time.Time{}, fmt.Errorf("%s reads back %q, not what was written", path, got)
	}
	own, err := os.Stat(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	listed := s.now()
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, time.Time{}, err
	}
	var sees []string
	for _, e := range ents {
		if n := e.Name(); n != s.id && e.Type().IsRegular() && s.freshCheckFile(filepath.Join(s.dir, n), own.ModTime()) {
			sees = append(sees, n)
		}
	}
	slices.Sort(sees)
	return sees, listed, nil
}

// report is the check's state now; a probe past the timeout makes it stalled since the
// probe started.
func (s *storageCheck) report() cluster.StorageReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var age time.Duration
	if !s.listed.IsZero() {
		age = now.Sub(s.listed)
	}
	if s.running && now.Sub(s.started) >= s.timeout {
		return cluster.StorageReport{State: cluster.StorageReportStalled, Since: s.started, Sees: slices.Clone(s.sees), SeesAge: age}
	}
	return cluster.StorageReport{State: s.state, Since: s.since, Error: s.err, Sees: slices.Clone(s.sees), SeesAge: age}
}
