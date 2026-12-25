package replicate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func sl(active string, kv ...string) *SieveList {
	l := &SieveList{Scripts: map[string]string{}, Active: active}
	if len(kv)%2 != 0 {
		panic("sl takes script names and hashes in pairs")
	}
	for i := 0; i+1 < len(kv); i += 2 {
		l.Scripts[kv[i]] = kv[i+1]
	}
	return l
}

func TestPlanSieve(t *testing.T) {
	saved := sl("one", "one", "h1", "two", "h2")
	cases := []struct {
		name       string
		saved      *SieveList
		a, b       *SieveList
		opsA, opsB []sieveOp
	}{
		{"nothing changed", saved, sl("one", "one", "h1", "two", "h2"), sl("one", "one", "h1", "two", "h2"), nil, nil},
		{"no saved list", nil, sl(""), sl("x", "x", "h"), nil, nil},
		{"deleted on a", saved, sl("one", "one", "h1"), sl("one", "one", "h1", "two", "h2"),
			nil, []sieveOp{{Op: "delete", Name: "two"}}},
		{"deleted on b", saved, sl("one", "one", "h1", "two", "h2"), sl("one", "one", "h1"),
			[]sieveOp{{Op: "delete", Name: "two"}}, nil},
		{"active deleted on a", saved, sl("", "two", "h2"), sl("one", "one", "h1", "two", "h2"),
			nil, []sieveOp{{Op: "delete", Name: "one", IgnoreActive: true}}},
		{"deleted on both", saved, sl("one", "one", "h1"), sl("one", "one", "h1"), nil, nil},
		{"edited on b, deleted on a: keep the edit", saved, sl("one", "one", "h1"), sl("one", "one", "h1", "two", "h9"), nil, nil},
		{"renamed on a", saved, sl("one", "one", "h1", "deux", "h2"), sl("one", "one", "h1", "two", "h2"),
			nil, []sieveOp{{Op: "rename", Name: "two", NewName: "deux"}}},
		{"active renamed on b stays active", saved, sl("one", "one", "h1", "two", "h2"), sl("uno", "uno", "h1", "two", "h2"),
			[]sieveOp{{Op: "rename", Name: "one", NewName: "uno"}}, nil},
		{"deactivated on a", saved, sl("", "one", "h1", "two", "h2"), sl("one", "one", "h1", "two", "h2"),
			nil, []sieveOp{{Op: "deactivate"}}},
		{"other script activated on b", saved, sl("one", "one", "h1", "two", "h2"), sl("two", "one", "h1", "two", "h2"),
			[]sieveOp{{Op: "activate", Name: "two"}}, nil},
		{"active changed on both: dsync decides", saved, sl("", "one", "h1", "two", "h2"), sl("two", "one", "h1", "two", "h2"), nil, nil},
		{"new script activated on a: dsync copies it", saved, sl("new", "one", "h1", "two", "h2", "new", "h3"), sl("one", "one", "h1", "two", "h2"), nil, nil},
		{"new script on b: no op", saved, sl("one", "one", "h1", "two", "h2"), sl("one", "one", "h1", "two", "h2", "x", "h4"), nil, nil},
		{"rename onto a name b already has: no op", saved, sl("one", "one", "h1", "x", "h2"), sl("one", "one", "h1", "two", "h2", "x", "h7"),
			nil, nil},
	}
	for _, c := range cases {
		opsA, opsB, _, _ := planSieve(c.saved, c.a, c.b, everyKind("a"), everyKind("b"))
		if !reflect.DeepEqual(opsA, c.opsA) || !reflect.DeepEqual(opsB, c.opsB) {
			t.Errorf("%s: got a=%v b=%v, want a=%v b=%v", c.name, opsA, opsB, c.opsA, c.opsB)
		}
	}
}

// everyKind are the marks of doveadm Sieve commands of every kind on side.
func everyKind(side string) []sieveMark {
	return []sieveMark{{Side: side, Kind: markDelete}, {Side: side, Kind: markRename}, {Side: side, Kind: markActivate}}
}

func q(u string, running bool) qItem {
	return qItem{User: u, Queued: time.Unix(100, 0), Running: running}
}

func owners(as []assign) map[string]string {
	m := map[string]string{}
	for _, a := range as {
		o := a.Owner
		if a.Priority {
			o += "!"
		}
		m[a.User] = o
	}
	return m
}

func TestDecide(t *testing.T) {
	t0 := time.Unix(100, 0)
	local := map[string]*entry{"both": newEntry("both", t0), "mine": newEntry("mine", t0), "run": {user: "run", queued: t0, running: true}}
	copyOfPeer := map[string]*peerEntry{"theirs": {queued: t0}, "lostThere": {queued: t0}}
	peerQueue := []qItem{q("both", false), q("theirs", false), q("run", false), q("prun", true)}
	peerCopy := []qItem{q("mine", false), q("lostHere", false)}
	got := owners(decide("b", "a", local, copyOfPeer, peerQueue, peerCopy, false, false))
	want := map[string]string{"both": "a", "mine": "b", "run": "b", "theirs": "a", "prun": "a", "lostThere": "b!", "lostHere": "a!"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("no restart: %v, want %v", got, want)
	}
	// Only "run" runs on one side while the other side has its own entry.
	for _, x := range decide("b", "a", local, copyOfPeer, peerQueue, peerCopy, false, false) {
		if want := x.User == "run"; x.Rerun != want {
			t.Errorf("%s: rerun %v, want %v", x.User, x.Rerun, want)
		}
	}
	// a restarted: b, which stayed up, takes every user in its copy of a's queue.
	got = owners(decide("b", "a", local, copyOfPeer, peerQueue, peerCopy, true, false))
	want = map[string]string{"both": "a", "mine": "b", "run": "b", "theirs": "b!", "prun": "a", "lostThere": "b!", "lostHere": "a!"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("peer restarted: %v, want %v", got, want)
	}
	// b restarted: a takes every user in its copy of b's queue.
	got = owners(decide("b", "a", local, copyOfPeer, peerQueue, peerCopy, false, true))
	want = map[string]string{"both": "a", "mine": "a!", "run": "b", "theirs": "a", "prun": "a", "lostThere": "b!", "lostHere": "a!"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("this side restarted: %v, want %v", got, want)
	}
}

func TestEntryDebounce(t *testing.T) {
	t0 := time.Unix(1000, 0)
	e := newEntry("u", t0)
	if d := e.due(); !d.Equal(t0.Add(quietFor)) {
		t.Fatalf("due %v", d)
	}
	// Events keep coming: due no later than maxWait after the first.
	for i := 1; i < 100; i++ {
		e.event(t0.Add(time.Duration(i) * quietFor / 2))
	}
	if d := e.due(); !d.Equal(t0.Add(maxWait)) {
		t.Fatalf("due %v, want %v", d, t0.Add(maxWait))
	}
	e.running = true
	e.event(t0.Add(time.Hour))
	if !e.rerun || !e.rFirst.Equal(t0.Add(time.Hour)) {
		t.Fatal("an event during the sync did not queue a rerun")
	}
	e2 := newEntry("p", t0)
	e2.priority = true
	if !e2.due().IsZero() {
		t.Fatal("a taken-over entry waits for the debounce")
	}
}

func writeLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		if _, err = io.WriteString(f, l); err != nil {
			t.Fatal(err)
		}
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}

func ev(u string) string { return fmt.Sprintf(`{"event":"x","fields":{"user":%q}}`+"\n", u) }

func TestReadLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "e")
	writeLines(t, p, ev("a"), "not json\n", `{"event":"x","fields":{}}`+"\n", ev("b"), `{"event":"x","fields":{"user":"half`)
	f, _ := os.Open(filepath.Clean(p))
	defer func() { _ = f.Close() }()
	c, err := readLines(f, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(users(c), []string{"a", "b"}) || c.skipped != 2 {
		t.Fatalf("users %v skipped %d", users(c), c.skipped)
	}
	fi, _ := f.Stat()
	if c.end >= fi.Size() || c.end != int64(len(ev("a"))+len("not json\n")+len(`{"event":"x","fields":{}}`+"\n")+len(ev("b"))) {
		t.Fatalf("end %d of %d: the half line was taken", c.end, fi.Size())
	}
	// The writer finishes the line.
	writeLines(t, p, `"}}`+"\n")
	c, _ = readLines(f, c.end, "")
	if !slices.Equal(users(c), []string{"half"}) {
		t.Fatalf("finished line: %v", users(c))
	}
	// A line longer than the buffer is skipped whole.
	writeLines(t, p, strings.Repeat("x", readChunk+10)+"\n", ev("after"))
	off := c.end
	c, _ = readLines(f, off, "")
	if c.skipped != 1 || len(c.events) != 0 {
		t.Fatalf("long line: %+v", c)
	}
	c, _ = readLines(f, c.end, "")
	if !slices.Equal(users(c), []string{"after"}) {
		t.Fatalf("after the long line: %v", users(c))
	}
}

func users(c chunk) []string {
	u := make([]string, 0, len(c.events))
	for _, e := range c.events {
		u = append(u, e.user)
	}
	return u
}

func TestOpenEventsMatchesByInode(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "replicate.jsonl")
	writeLines(t, base, ev("a"), ev("b"))
	fi, _ := os.Stat(base)
	d, i := fileID(fi)
	saved := []fileRec{{Name: base, Dev: d, Ino: i, Offset: int64(len(ev("a")))}}
	// The rename happened, its commit did not.
	mustRename(t, base, base+".4")
	writeLines(t, base, ev("c"))
	writeLines(t, base+".2", ev("old"))
	files, seq, notes, err := openEvents(base, saved)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(files)
	if seq != 5 || len(files) != 3 {
		t.Fatalf("seq %d files %d notes %v", seq, len(files), notes)
	}
	if files[0].rec.Name != base+".2" || files[0].rec.Offset != 0 || !files[0].rotated {
		t.Errorf("unrecorded rotated file: %+v", files[0].rec)
	}
	if files[1].rec.Name != base+".4" || files[1].rec.Offset != int64(len(ev("a"))) || !files[1].rotated {
		t.Errorf("renamed file: %+v", files[1].rec)
	}
	if files[2].rec.Name != base || files[2].rec.Offset != 0 || files[2].f != nil {
		t.Errorf("new file: %+v", files[2].rec)
	}
	// The newest rotated file may lack its reopen only when base is missing.
	if !files[1].reopened {
		t.Error("reopen asked for with base present")
	}
	mustRemove(t, base)
	closeAll(files)
	files, _, _, _ = openEvents(base, saved)
	defer closeAll(files)
	if files[len(files)-2].reopened {
		t.Error("no reopen asked for with base missing")
	}
}

func TestOpenEventsTruncatedAndGone(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "replicate.jsonl")
	writeLines(t, base, ev("a"))
	fi, _ := os.Stat(base)
	d, i := fileID(fi)
	files, _, notes, err := openEvents(base, []fileRec{{Name: base, Dev: d, Ino: i, Offset: 1 << 20}, {Name: base + ".7", Dev: 1, Ino: 2, Offset: 5}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(files)
	if len(files) != 1 || files[0].rec.Offset != 0 || files[0].f == nil || len(notes) != 2 {
		t.Fatalf("files %+v notes %v", files[0].rec, notes)
	}
}

func TestHeldOpen(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "replicate.jsonl.3")
	mustWriteFile(t, p, []byte("x\n"))
	other := filepath.Join(dir, "other")
	mustWriteFile(t, other, []byte("x\n"))
	fi, _ := os.Stat(p)
	d, i := fileID(fi)
	// A process table with this process, which holds the file, and one that
	// holds another file.
	proc := filepath.Join(dir, "proc")
	link := func(pid, fd, target string) {
		mustMkdirAll(t, filepath.Join(proc, pid, "fd"))
		if err := os.Symlink(target, filepath.Join(proc, pid, "fd", fd)); err != nil {
			t.Fatal(err)
		}
	}
	link(fmt.Sprint(os.Getpid()), "5", p)
	link("100", "3", other)
	link("100", "4", "socket:[1234]")
	mustMkdirAll(t, filepath.Join(proc, "self"))
	if held, err := heldOpen(proc, p, d, i); err != nil || held {
		t.Fatalf("own descriptor or another file counted: %v %v", held, err)
	}
	link("200", "7", p)
	if held, err := heldOpen(proc, p, d, i); err != nil || !held {
		t.Fatalf("holder not seen: %v %v", held, err)
	}
	mustRemoveAll(t, filepath.Join(proc, "200"))
	// A file with the same name and another inode is not the rotated file.
	mustMkdirAll(t, filepath.Join(dir, "elsewhere"))
	same := filepath.Join(dir, "elsewhere", "replicate.jsonl.3")
	mustWriteFile(t, same, []byte("y\n"))
	link("300", "9", same)
	if held, err := heldOpen(proc, p, d, i); err != nil || held {
		t.Fatalf("same name, other inode counted: %v %v", held, err)
	}
	if os.Getuid() != 0 {
		mustMkdirAll(t, filepath.Join(proc, "400"))
		if err := os.Mkdir(filepath.Join(proc, "400", "fd"), 0o000); err != nil {
			t.Fatal(err)
		}
		if held, err := heldOpen(proc, p, d, i); !held || err == nil || !strings.Contains(err.Error(), "pid 400") {
			t.Fatalf("an unreadable process counts as not holding the file: %v %v", held, err)
		}
		if err := os.Chmod(filepath.Join(proc, "400", "fd"), 0o700); err != nil { // #nosec G302 -- gives the directory its bits back for the cleanup
			t.Fatal(err)
		}
	}
	if held, err := heldOpen(filepath.Join(dir, "noproc"), p, d, i); !held || err == nil {
		t.Fatal("a missing process table counts as not held")
	}
}

// TestHeldOpenRealProc runs where every process's descriptors can be read, as
// root with CAP_SYS_PTRACE, which the replicator needs.
func TestHeldOpenRealProc(t *testing.T) {
	p := filepath.Join(t.TempDir(), "replicate.jsonl.3")
	mustWriteFile(t, p, []byte("x\n"))
	fi, _ := os.Stat(p)
	d, i := fileID(fi)
	if _, err := heldOpen("/proc", p, d, i); err != nil {
		t.Skip("cannot read every process's descriptors here:", err)
	}
	h, _ := os.OpenFile(filepath.Clean(p), os.O_WRONLY|os.O_APPEND, 0)
	cmd := exec.CommandContext(t.Context(), "sleep", "30")
	cmd.ExtraFiles = []*os.File{h}
	if err := cmd.Start(); err != nil {
		t.Skip("no sleep:", err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	held, err := heldOpen("/proc", p, d, i)
	if kerr := cmd.Process.Kill(); kerr != nil {
		t.Fatal(kerr)
	}
	if werr := cmd.Wait(); !errors.As(werr, new(*exec.ExitError)) {
		t.Fatalf("waiting for the killed child: %v", werr)
	}
	if err != nil || !held {
		t.Fatalf("child holding the file not seen: %v %v", held, err)
	}
	if held, err := heldOpen("/proc", p, d, i); err != nil || held {
		t.Fatalf("after the child exited: %v %v", held, err)
	}
}

func TestStoreRoundTripAndSieveNewerWins(t *testing.T) {
	dir := t.TempDir()
	s, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1000, 0).UTC()
	b := &batch{local: map[string]*storedEntry{"u": {Queued: t0, Priority: true}}, peer: map[string]*storedEntry{"p": {Queued: t0}},
		synced: map[string]*time.Time{"u": &t0}, files: []fileRec{{Name: "f", Dev: 1, Ino: 2, Offset: 3}}, filesSet: true, lastSweep: &t0, firstSweepDone: true}
	if err = s.commit(b); err != nil {
		t.Fatal(err)
	}
	if err = s.commit(&batch{local: map[string]*storedEntry{"u": nil}}); err != nil {
		t.Fatal(err)
	}
	newer := sl("x", "x", "h")
	newer.Gen, newer.Time = 2, t0
	older := sl("", "y", "h")
	older.Gen, older.Time = 1, t0.Add(time.Second)
	if _, err = s.putSieve(map[string]*SieveList{"u": newer}, false); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.putSieve(map[string]*SieveList{"u": older}, true); n != 0 {
		t.Fatal("an older list replaced a newer one")
	}
	mustCloseStore(t, s)
	d, err := ReadDump(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Local) != 0 || !d.Peer["p"].Queued.Equal(t0) || !d.Synced["u"].Equal(t0) || d.Files[0].Offset != 3 ||
		!d.LastSweep.Equal(t0) || !d.FirstSweepDone || !d.SieveReady || d.Sieve["u"].Active != "x" {
		t.Fatalf("dump %+v", d)
	}
}

func TestDoveadmClient(t *testing.T) {
	var gotAuth, gotBody string
	reply := `[["doveadmResponse",{"userList":["a","b"]},"c"]]`
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, reply)
	}))
	defer srv.Close()
	d := &Doveadm{URL: srv.URL, APIKey: "k", HTTP: srv.Client()}
	users, err := d.Users(context.Background())
	if err != nil || !slices.Equal(users, []string{"a", "b"}) || gotAuth != "X-Dovecot-API aw==" {
		t.Fatalf("users %v err %v auth %q", users, err, gotAuth)
	}
	reply = `[["error",{"type":"exitCode","exitCode":67},"c"]]`
	err = d.Sync(context.Background(), "u", "tcps:192.0.2.2:24245")
	var want []any
	if jerr := json.Unmarshal([]byte(gotBody), &want); jerr != nil {
		t.Fatalf("sync body %s: %v", gotBody, jerr)
	}
	if exitCode(err) != 67 || !strings.Contains(gotBody, `"fullSync":true`) || !strings.Contains(gotBody, `"destination":["tcps:192.0.2.2:24245"]`) {
		t.Fatalf("sync: %v body %s", err, gotBody)
	}
	reply = `[["error",{"type":"exitCode","exitCode":75},"c"]]`
	if err := d.Sync(context.Background(), "u", "x:1"); exitCode(err) != exitTempFail {
		t.Fatalf("75: %v", err)
	}
	reply = `[["error",{"type":"exitCode","exitCode":2},"c"]]`
	if err := d.Sync(context.Background(), "u", "x:1"); exitCode(err) != exitChanged {
		t.Fatalf("2: %v", err)
	}
	status, reply = 401, "no"
	var ue *UnreachableError
	if err := d.Sync(context.Background(), "u", "x:1"); !errors.As(err, &ue) || ue.Status != http.StatusUnauthorized {
		t.Fatalf("401: %v", err)
	}
	d2 := &Doveadm{URL: srv.URL, Password: "pw", HTTP: srv.Client()}
	status, reply = 200, `[["doveadmResponse",[],"c"]]`
	if err := d2.StatsReopen(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Basic ZG92ZWFkbTpwdw==" {
		t.Fatalf("password auth %q", gotAuth)
	}
}
