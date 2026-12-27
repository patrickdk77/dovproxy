package fence

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/cluster"
	"dovproxy/internal/config"

	"golang.org/x/sys/unix"
)

var mirrorCopy = cluster.WatchResponse{Index: 5, Reset: true, Mirror: []string{"m2", "m1"},
	Users: []cluster.AgentUser{
		{User: "alice@example.com", Backend: "b1", Epoch: 3, State: cluster.StateActive},
		{User: "mia@example.com", Backend: "m1", Epoch: 7, State: cluster.StateActive},
		{User: "max@example.com", Backend: "m2", Epoch: 2, State: cluster.StateMoving},
	},
	Copies: []cluster.AgentCopy{{User: "carol@example.net", To: "b2", Epoch: 4, Step: cluster.StepCopy},
		{User: "olga@example.com", To: "q1", Epoch: 6, Step: cluster.StepSync}},
}

func (e *env) watchAsked() []uint64 {
	e.rpc.mu.Lock()
	defer e.rpc.mu.Unlock()
	return slices.Clone(e.rpc.asked)
}

func TestDoveadmCheckForOtherPools(t *testing.T) {
	e := newEnv(t, time.Second)
	e.rpc.watch <- mirrorCopy
	e.run(t)
	e.leased(t)
	for _, tc := range []struct {
		user, protocol string
		epoch          uint64
		ok             bool
	}{
		{"alice@example.com", "imap", 3, true},
		{"mia@example.com", "doveadm", 7, true},
		{"Max@example.com", "doveadm", 2, true},
		{"carol@example.net", "doveadm", 4, true},
		{"olga@example.com", "doveadm", 6, true},
		{"olga@example.com", "imap", 0, false},
		{"mia@example.com", "imap", 0, false},
		{"mia@example.com", "lmtp", 0, false},
		{"mia@example.com", "", 0, false},
		{"carol@example.net", "pop3", 0, false},
		{"bob@example.com", "doveadm", 0, false},
	} {
		if got, ok, _ := e.a.CheckProtocol(tc.user, tc.protocol); ok != tc.ok || got != tc.epoch {
			t.Errorf("%s over %q: %d %v, want %d %v", tc.user, tc.protocol, got, ok, tc.epoch, tc.ok)
		}
	}
	log := e.log.String()
	for _, want := range []string{"user=mia@example.com backend=b1 epoch=7 why=mirror", "user=carol@example.net backend=b1 epoch=4 why=copy move_to=b2 move_step=copy"} {
		if !strings.Contains(log, want) {
			t.Errorf("no %q in the log:\n%s", want, log)
		}
	}
	if strings.Contains(log, `msg="fence grant started" user=mia`) || strings.Contains(log, `msg="fence grant started" user=carol`) {
		t.Errorf("a doveadm yes for another pool's user logged a grant:\n%s", log)
	}
	e.rpc.watch <- cluster.WatchResponse{Index: 6, Mirror: []string{"m1", "m2"}, Users: []cluster.AgentUser{
		{User: "mia@example.com", Backend: "x9", Epoch: 8, State: cluster.StateActive},
		{User: "bob@example.com", Backend: "m1", Epoch: 1, State: cluster.StateActive},
	}}
	waitFor(t, 5*time.Second, "the delta", func() bool { _, ok, _ := e.a.CheckProtocol("bob@example.com", "doveadm"); return ok })
	for _, u := range []string{"mia@example.com", "carol@example.net"} {
		if _, ok, _ := e.a.CheckProtocol(u, "doveadm"); ok {
			t.Errorf("%s still passes doveadm after the delta", u)
		}
	}
	if asked := e.watchAsked(); slices.Contains(asked[1:], 0) {
		t.Fatalf("watch asked for the full list though the mirror pool did not change: %v", asked)
	}
	e.rpc.watch <- cluster.WatchResponse{Index: 7, Mirror: []string{"m3"}}
	waitFor(t, 5*time.Second, "a full list asked for after the mirror pool changed", func() bool {
		asked := e.watchAsked()
		return len(asked) > 2 && asked[len(asked)-1] == 0
	})
	if _, ok, _ := e.a.CheckProtocol("bob@example.com", "doveadm"); ok {
		t.Error("a user of the old mirror pool passes doveadm")
	}
	e.rpc.watch <- cluster.WatchResponse{Index: 8, Reset: true, Mirror: []string{"m3"}, Users: []cluster.AgentUser{
		{User: "zed@example.com", Backend: "m3", Epoch: 9, State: cluster.StateActive}}}
	waitFor(t, 5*time.Second, "the full list", func() bool { _, ok, _ := e.a.CheckProtocol("zed@example.com", "doveadm"); return ok })
	if asked := e.watchAsked(); asked[len(asked)-1] != 8 {
		t.Fatalf("watch after the full list asked from %d", asked[len(asked)-1])
	}
	e.rpc.setFail(true)
	waitFor(t, 5*time.Second, "the lapse", func() bool { _, ok, _ := e.a.CheckProtocol("zed@example.com", "doveadm"); return !ok })
	if _, _, why := e.a.CheckProtocol("zed@example.com", "doveadm"); !strings.Contains(why, "no valid lease") {
		t.Fatalf("doveadm refused without a lease for %q", why)
	}
}

func TestFenceHandlerTakesTheProtocol(t *testing.T) {
	e := newEnv(t, time.Second)
	e.rpc.watch <- mirrorCopy
	e.run(t)
	e.leased(t)
	srv := httptest.NewServer(e.a.Handler())
	defer srv.Close()
	for _, tc := range []struct {
		query string
		code  int
		reply string
	}{{"?protocol=doveadm", 200, "7"}, {"", 403, "no: not assigned to this backend\n"}, {"?protocol=imap", 403, "no: not assigned to this backend\n"}} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/fence"+tc.query, strings.NewReader("mia@example.com"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "text/plain")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != tc.code || string(b) != tc.reply {
			t.Errorf("%q: %d %q", tc.query, res.StatusCode, b)
		}
	}
}

func TestStorageCheckIgnoresOldFiles(t *testing.T) {
	dir := t.TempDir()
	s := newStorageCheck("b1", dir, 5*time.Second, 5*time.Second, func(string, time.Duration) {})
	fd := filepath.Join(dir, ".dovproxy-fence")
	if err := os.MkdirAll(fd, 0o750); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for id, age := range map[string]time.Duration{"b2": 0, "b3": 14 * time.Second, "b4": 16 * time.Second, "b5": time.Hour} {
		p := filepath.Join(fd, id)
		if err := os.WriteFile(p, []byte(id+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	s.now = func() time.Time { return now }
	sees, _, err := s.once(1)
	if err != nil || !slices.Equal(sees, []string{"b2", "b3"}) {
		t.Fatalf("sees %v %v, want the files written within three intervals", sees, err)
	}
}

func TestStorageCheckAgesFilesByTheServersClock(t *testing.T) {
	for _, skew := range []time.Duration{time.Hour, -time.Hour} {
		dir := t.TempDir()
		s := newStorageCheck("b1", dir, 5*time.Second, 5*time.Second, func(string, time.Duration) {})
		fd := filepath.Join(dir, ".dovproxy-fence")
		if err := os.MkdirAll(fd, 0o750); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		for id, age := range map[string]time.Duration{"b2": 0, "b3": 14 * time.Second, "b4": 16 * time.Second, "b5": 30 * time.Minute} {
			p := filepath.Join(fd, id)
			if err := os.WriteFile(p, []byte(id+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
				t.Fatal(err)
			}
		}
		s.now = func() time.Time { return now.Add(skew) }
		sees, _, err := s.once(1)
		if err != nil || !slices.Equal(sees, []string{"b2", "b3"}) {
			t.Fatalf("with the agent's clock %v off the file server's: sees %v %v, want the files written within three intervals of b1's own", skew, sees, err)
		}
	}
}

func TestStorageReportCarriesTheListingAge(t *testing.T) {
	s := newStorageCheck("b1", t.TempDir(), 5*time.Second, 5*time.Second, func(string, time.Duration) {})
	clock := time.Now()
	s.now = func() time.Time { return clock }
	s.probe(1, func(string, ...any) {})
	clock = clock.Add(3 * time.Second)
	if r := s.report(); r.State != cluster.StorageReportOK || r.SeesAge != 3*time.Second {
		t.Fatalf("report 3s after the listing: %+v", r)
	}
}

// retryRPC calls the report builder twice per renewal, as a client does that tries a
// second peer, and runs between in between.
type retryRPC struct {
	fakeRPC
	between func()
	got     []cluster.AgentReport
}

func (r *retryRPC) Renew(_ context.Context, rep func() cluster.AgentReport) (uint64, time.Duration, bool, error) {
	r.got = append(r.got, rep())
	r.between()
	r.got = append(r.got, rep())
	return 0, 0, false, nil
}

func TestRenewalBuildsTheReportWhenSent(t *testing.T) {
	clock := time.Now()
	rpc := &retryRPC{between: func() { clock = clock.Add(2 * time.Second) }}
	a := New(Options{Fence: config.Fence{ID: "b1", Storage: config.FenceStorage{Path: t.TempDir(), Interval: 5 * time.Second, Timeout: 5 * time.Second}},
		TTL: 10 * time.Second, RPC: rpc, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	a.store.now = func() time.Time { return clock }
	a.store.probe(1, func(string, ...any) {})
	clock = clock.Add(time.Second)
	if _, _, err := a.renew(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(rpc.got) != 2 || rpc.got[0].Storage.SeesAge != time.Second || rpc.got[1].Storage.SeesAge != 3*time.Second {
		t.Fatalf("reports %+v, want the listing age as of each attempt", rpc.got)
	}
}

func TestStorageCheckDatesFilesWithoutOpeningThem(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens any file, so the test proves nothing")
	}
	dir := t.TempDir()
	s := newStorageCheck("b1", dir, 5*time.Second, 5*time.Second, func(string, time.Duration) {})
	fd := filepath.Join(dir, ".dovproxy-fence")
	if err := os.MkdirAll(fd, 0o750); err != nil {
		t.Fatal(err)
	}
	for id, mode := range map[string]os.FileMode{"b2": 0o644, "b3": 0} {
		if err := os.WriteFile(filepath.Join(fd, id), []byte(id+"\n"), mode); err != nil {
			t.Fatal(err)
		}
	}
	sees, _, err := s.once(1)
	if err != nil || !slices.Equal(sees, []string{"b2", "b3"}) {
		t.Fatalf("sees %v %v, want b2 and b3: dating b3's check file needs no read permission", sees, err)
	}
}

func TestFreshCheckFileTakesOnlyRegularFiles(t *testing.T) {
	dir := t.TempDir()
	s := newStorageCheck("b1", dir, 5*time.Second, 5*time.Second, func(string, time.Duration) {})
	reg := filepath.Join(dir, "b2")
	if err := os.WriteFile(reg, []byte("b2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(reg, filepath.Join(dir, "b3")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "b4"), 0o750); err != nil {
		t.Fatal(err)
	}
	own := time.Now()
	for id, want := range map[string]bool{"b2": true, "b3": false, "b4": false} {
		if got := s.freshCheckFile(filepath.Join(dir, id), own); got != want {
			t.Errorf("%s: fresh %v, want %v", id, got, want)
		}
	}
}

func TestFreshCheckFileAsksTheFileServer(t *testing.T) {
	var flags, mask int
	t.Cleanup(func() { statx = unix.Statx })
	statx = func(dirfd int, path string, f int, m int, st *unix.Statx_t) error {
		flags, mask = f, m
		return unix.Statx(dirfd, path, f, m, st)
	}
	dir := t.TempDir()
	s := newStorageCheck("b1", dir, 5*time.Second, 5*time.Second, func(string, time.Duration) {})
	p := filepath.Join(dir, "b2")
	if err := os.WriteFile(p, []byte("b2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !s.freshCheckFile(p, time.Now()) {
		t.Fatal("a check file just written is not fresh")
	}
	if flags&(unix.AT_STATX_FORCE_SYNC|unix.AT_STATX_DONT_SYNC) != unix.AT_STATX_FORCE_SYNC || flags&unix.AT_SYMLINK_NOFOLLOW == 0 {
		t.Errorf("statx flags %#x, want AT_STATX_FORCE_SYNC and AT_SYMLINK_NOFOLLOW", flags)
	}
	if mask&(unix.STATX_TYPE|unix.STATX_MTIME) != unix.STATX_TYPE|unix.STATX_MTIME {
		t.Errorf("statx mask %#x, want STATX_TYPE and STATX_MTIME", mask)
	}
}
