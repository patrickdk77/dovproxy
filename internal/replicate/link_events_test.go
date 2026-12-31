package replicate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/config"
)

// stubPeer serves the link as the other side would, with handler, and points
// r's peer client at it. peer is the side whose certificate the stub presents.
func stubPeer(t *testing.T, r *Replicator, peer *side, handler http.HandlerFunc) {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(peer.cfg.TLS.CertFile, peer.cfg.TLS.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	r.peer = newPeerClient(srv.Listener.Addr().String(), r.tf.clientConfig("127.0.0.1"))
}

func logCount(s *side, sub string) int { return strings.Count(s.log.String(), sub) }

// A failed commit with a ttl of 0 tries again a second later
// instead of at once, forever, with the lock held.
func TestCommitFailureWithTTLZeroRetriesLater(t *testing.T) {
	defer debug.SetMaxStack(debug.SetMaxStack(32 << 20))
	_, b, _ := newPair(t, pairOpts{ttl: 0, peerAck: true})
	r := b.build()
	t.Cleanup(func() {
		r.mu.Lock()
		r.dead = true
		r.mu.Unlock()
	})
	if err := r.st.db.Close(); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.eventLocked("u", time.Now(), nil)
	r.mu.Unlock()
	if n := b.counter("dovproxy_replicate_commit_errors_total", nil); n != 1 {
		t.Fatalf("%v failed commits at once", n)
	}
	waitUntil(t, 2*time.Second, "the retry a second later", func() bool {
		return b.counter("dovproxy_replicate_commit_errors_total", nil) >= 2
	})
}

// A batch result acks only the entry it was sent for.
func TestBatchResultForAnotherEntryIsSkipped(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	t0 := time.Now().Add(-time.Second)
	var e2 *entry
	stubPeer(t, r, a, func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		e2 = newEntry("u", time.Now())
		r.local["u"] = e2
		r.mu.Unlock()
		_, _ = io.WriteString(w, `{"results":[{}],"doveadm_ok":true}`)
	})
	r.mu.Lock()
	r.linkUp, r.linkID = true, "P/1"
	r.local["u"] = newEntry("u", t0)
	r.outbox = []intent{{kind: "queue", user: "u"}}
	r.mu.Unlock()
	r.sendBatch(context.Background())
	r.mu.Lock()
	defer r.mu.Unlock()
	if e2.acked {
		t.Fatal("the result for the old entry acked the new one")
	}
	if len(r.outbox) != 1 || r.outbox[0].kind != "queue" || r.outbox[0].user != "u" {
		t.Fatalf("no queue message for the new entry: %+v", r.outbox)
	}
}

// A batch whose reply comes back after a new hello is not applied.
func TestBatchResultsAfterNewHelloIgnored(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	stubPeer(t, r, a, func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.linkID = "P/2"
		r.local["u"].acked = true
		r.mu.Unlock()
		_, _ = io.WriteString(w, `{"results":[{"mine":true}],"doveadm_ok":true}`)
	})
	r.mu.Lock()
	r.linkUp, r.linkID = true, "P/1"
	r.local["u"] = newEntry("u", time.Now().Add(-time.Second))
	r.outbox = []intent{{kind: "queue", user: "u"}}
	r.mu.Unlock()
	r.sendBatch(context.Background())
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.local["u"]; e == nil || !e.acked {
		t.Fatalf("the old batch's answer dropped the entry the new hello gave this side: %+v", e)
	}
}

func postJSON(h http.HandlerFunc, path string, v any) int {
	body, _ := json.Marshal(v)
	w := httptest.NewRecorder()
	h(w, httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, bytes.NewReader(body)))
	return w.Code
}

// The receiver takes only a hello numbered above the last one it
// took from that process.
func TestStaleHelloRefused(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	hello := func(inc string, seq uint64) int {
		return postJSON(r.handleHello, "/v1/hello", helloReq{From: "a", To: "b", Inc: inc, Seq: seq})
	}
	if c := hello("P", 2); c != http.StatusOK {
		t.Fatalf("hello 2: HTTP %d", c)
	}
	if c := hello("P", 1); c != http.StatusConflict {
		t.Fatalf("stale hello 1 after 2: HTTP %d", c)
	}
	if c := hello("P", 2); c != http.StatusConflict {
		t.Fatalf("hello 2 again: HTTP %d", c)
	}
	if r.linkID != "P/2" {
		t.Fatalf("link %q", r.linkID)
	}
	if c := hello("Q", 1); c != http.StatusOK || r.linkID != "Q/1" {
		t.Fatalf("a new process's first hello: HTTP %d link %q", c, r.linkID)
	}
}

// Batches, probes and the Sieve calls need
// the current link.
func TestCallsNeedCurrentLink(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	_ = a
	w.putScript("b", "u", "s", "keep;", true)
	if c := postJSON(r.handleHello, "/v1/hello", helloReq{From: "a", To: "b", Inc: "P", Seq: 1}); c != http.StatusOK {
		t.Fatalf("hello: HTTP %d", c)
	}
	for _, c := range []struct {
		name string
		h    http.HandlerFunc
		path string
		v    func(link string) any
	}{
		{"batch", r.handleBatch, "/v1/batch", func(l string) any { return batchReq{From: "a", Link: l} }},
		{"probe", r.handleProbe, "/v1/probe", func(l string) any { return probeReq{From: "a", Link: l} }},
		{"sieve list", r.handleSieveList, "/v1/sieve/list", func(l string) any { return sieveReq{Link: l, User: "u"} }},
		{"sieve apply", r.handleSieveApply, "/v1/sieve/apply", func(l string) any { return sieveReq{Link: l, User: "u"} }},
		{"sieve all", r.handleSieveAll, "/v1/sieve/all", func(l string) any { return sieveReq{Link: l} }},
	} {
		for _, bad := range []string{"", "P/0", "Q/1"} {
			if code := postJSON(c.h, c.path, c.v(bad)); code != http.StatusConflict {
				t.Errorf("%s with link %q: HTTP %d", c.name, bad, code)
			}
		}
		if code := postJSON(c.h, c.path, c.v("P/1")); code != http.StatusOK {
			t.Errorf("%s with the current link: HTTP %d", c.name, code)
		}
	}
}

// A clear in the outbox for a user a hello gives this side keeps the
// other side's copy.
func TestClearDuringHelloKeepsCopy(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.outbox = []intent{{kind: "clear", user: "u", synced: time.Now()}, {kind: "clear", user: "v"}}
	r.applyFinalLocked([]assign{{User: "u", Owner: "b", Queued: time.Now()}, {User: "v", Owner: "a", Queued: time.Now()}}, time.Time{})
	if !r.outbox[0].rerun {
		t.Fatal("the clear for the user given to this side drops the other side's copy")
	}
	if r.outbox[1].rerun {
		t.Fatal("the clear for the user given to the other side keeps a copy")
	}
}

// copyAtomic replaces path with a copy of from and moves its mtime on.
func copyAtomic(t *testing.T, from, path string) {
	t.Helper()
	tmp := path + ".new"
	copyFile(t, from, tmp)
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(tmp, later, later); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// New certificate, key and CA files take effect with no restart, on
// the server and the client side of the link.
func TestLinkReloadsTLSFiles(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	dir := filepath.Dir(a.cfg.TLS.CAFile)
	fresh := t.TempDir()
	testCA(t, fresh, "a", "b")
	for _, n := range []string{"ca.crt", "a.crt", "a.key", "b.crt", "b.key"} {
		copyAtomic(t, filepath.Join(fresh, n), filepath.Join(dir, n))
	}
	nf, err := newLinkFiles(config.ReplicateTLS{CAFile: filepath.Join(fresh, "ca.crt"), CertFile: filepath.Join(fresh, "a.crt"), KeyFile: filepath.Join(fresh, "a.key")}, a.r.log)
	if err != nil {
		t.Fatal(err)
	}
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: nf.clientConfig("127.0.0.1")}}
	resp, err := postProbe(t, cl, b.cfg.Listen)
	if err != nil {
		t.Fatalf("a certificate from the new CA, checked against the new CA: %v", err)
	}
	_ = resp.Body.Close()
	// a's client side: new connections must check b's new certificate with the
	// new CA and present a's new one.
	a.r.peer.http.CloseIdleConnections()
	b.r.peer.http.CloseIdleConnections()
	time.Sleep(3 * probeEvery)
	waitLinked(t, a, b)
	if !a.logHas("link TLS files loaded") || !b.logHas("link TLS files loaded") {
		t.Fatal("no reload logged")
	}
}

// A changed doveadm secret file is read again after an HTTP 401.
func TestDoveadmSecretReloadedAfter401(t *testing.T) {
	var want atomic.Value
	want.Store("X-Dovecot-API " + "b2xk")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != want.Load().(string) {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `[["doveadmResponse",{"userList":["a"]},"c"]]`)
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "key")
	mustWriteFile(t, file, []byte("old\n"))
	d := &Doveadm{URL: srv.URL, APIKey: "old", SecretFile: file, HTTP: srv.Client()}
	if _, err := d.Users(context.Background()); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, file, []byte("new\n"))
	want.Store("X-Dovecot-API " + "bmV3")
	if _, err := d.Users(context.Background()); err != nil {
		t.Fatalf("after the key changed: %v", err)
	}
	mustWriteFile(t, file, []byte("newer\n"))
	want.Store("X-Dovecot-API " + "bmV3ZXI=")
	if err := d.Ping(context.Background()); err != nil {
		t.Fatalf("ping after the key changed: %v", err)
	}
}

// A link that does not come up says so at warn, on both sides.
func TestHelloFailureLogged(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.cfg.Peer.ID = "c"
	a.start()
	b.start()
	waitUntil(t, 5*time.Second, "the refused hello logged", func() bool {
		return a.logHas(`level=WARN msg="hello failed; retrying"`) && b.logHas(`level=WARN msg="hello refused"`)
	})
	time.Sleep(5 * probeEvery)
	if n := logCount(a, `level=WARN msg="hello failed; retrying" side=a err="peer: /v1/hello: HTTP 400`); n != 1 {
		t.Fatalf("the same hello error logged %d times at warn", n)
	}
}

// The link half of the probe gives up after probeTimeout.
func TestProbePeerTimesOut(t *testing.T) {
	defer func(d time.Duration) { probeTimeout = d }(probeTimeout)
	probeTimeout = 300 * time.Millisecond
	a, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	stubPeer(t, r, a, func(w http.ResponseWriter, req *http.Request) {
		select {
		case <-req.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	r.mu.Lock()
	r.linkUp, r.linkID = true, "P/1"
	r.mu.Unlock()
	t0 := time.Now()
	r.probePeer(context.Background())
	if took := time.Since(t0); took > 2*time.Second {
		t.Fatalf("the probe took %s", took)
	}
	if r.linkUp {
		t.Fatal("the link stayed up")
	}
}

func writeEvents(t *testing.T, path string, users ...string) {
	t.Helper()
	for _, u := range users {
		writeLines(t, path, ev(u))
	}
}

// A rotation that keeps failing logs once and uses no
// sequence number.
func TestRotationRetryWarnsOnce(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root renames in a read-only directory")
	}
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true, rotate: 100})
	writeEvents(t, b.cfg.Events.File, "u1", "u2", "u3")
	r := b.build()
	warned := map[string]bool{}
	r.pollEvents(warned)
	seq := r.seq
	dir := filepath.Dir(b.cfg.Events.File)
	if err := os.Chmod(dir, 0o500); err != nil { // #nosec G302 -- the test needs this mode so the rotation fails
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }() // #nosec G302 -- gives the directory its bits back for the cleanup
	for range 5 {
		r.maybeRotate(context.Background(), warned)
	}
	if n := logCount(b, "rotating the event file failed"); n != 1 {
		t.Fatalf("%d log lines for one failing rotation", n)
	}
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- gives the directory its bits back for the cleanup
		t.Fatal(err)
	}
	r.maybeRotate(context.Background(), warned)
	if _, err := os.Stat(fmt.Sprintf("%s.%d", b.cfg.Events.File, seq)); err != nil {
		t.Fatalf("the rotation after the failures did not use number %d: %v", seq, err)
	}
}

// A stats reopen that keeps failing logs once per file.
func TestReopenRetryWarnsOnce(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	b.dv.reopenFail = true
	r := b.build()
	name := b.cfg.Events.File + ".1"
	writeEvents(t, name, "u")
	f, _ := os.Open(filepath.Clean(name))
	r.files = append([]*evFile{{rec: fileRec{Name: name}, f: f, rotated: true}}, r.files...)
	warned := map[string]bool{}
	for range 4 {
		r.retireRotated(context.Background(), warned)
	}
	if n := logCount(b, "doveadm stats reopen failed"); n != 1 {
		t.Fatalf("%d log lines for one failing reopen", n)
	}
}

// A file replaced outside the replicator gets a stats reopen, and the
// replicator never deletes it under the name it was given there.
func TestReplacedFileReopenedNotDeleted(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	var reopened atomic.Int32
	a.dv.reopen = func() { reopened.Add(1) }
	a.start()
	b.start()
	waitLinked(t, a, b)
	a.change(w, "u1", "m1")
	waitUntil(t, 5*time.Second, "m1 on b", func() bool { return w.has("b", "u1", "m1") })
	foreign := filepath.Join(filepath.Dir(a.cfg.Events.File), "kept-by-someone")
	if err := os.Rename(a.cfg.Events.File, foreign); err != nil {
		t.Fatal(err)
	}
	a.change(w, "u2", "m2")
	waitUntil(t, 5*time.Second, "m2 on b", func() bool { return w.has("b", "u2", "m2") })
	waitUntil(t, 5*time.Second, "the old file's record retired", func() bool {
		return a.logHas("not deleting a file the replicator did not name")
	})
	if reopened.Load() == 0 {
		t.Fatal("no stats reopen for the replaced file")
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Fatalf("the replicator deleted a file it did not name: %v", err)
	}
}

// A record whose device number changed, as after a reboot, still
// resumes at its offset.
func TestOpenEventsNewDeviceNumber(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "replicate.jsonl")
	writeLines(t, base, ev("a"), ev("b"))
	fi, _ := os.Stat(base)
	d, i := fileID(fi)
	files, _, notes, err := openEvents(base, []fileRec{{Name: base, Dev: d + 1, Ino: i, Offset: int64(len(ev("a")))}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(files)
	if files[0].rec.Offset != int64(len(ev("a"))) || files[0].rec.Dev != d {
		t.Fatalf("record %+v notes %v", files[0].rec, notes)
	}
}

// The check of a rotated file that stays held runs less and less
// often.
func TestHeldCheckBacksOff(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	name := b.cfg.Events.File + ".1"
	writeEvents(t, name, "u")
	f, _ := os.Open(filepath.Clean(name))
	r.files = append([]*evFile{{rec: fileRec{Name: name}, f: f, rotated: true, reopened: true}}, r.files...)
	var checks int
	r.held = func(string, uint64, uint64) (bool, error) { checks++; return true, nil }
	warned := map[string]bool{}
	end := time.Now().Add(20 * retireEvery)
	for time.Now().Before(end) {
		r.retireRotated(context.Background(), warned)
		time.Sleep(retireEvery / 10)
	}
	if checks > 6 {
		t.Fatalf("%d checks in %s of a file that stayed held", checks, 20*retireEvery)
	}
}

// A rotated file is free only when the
// Dovecot master from master.pid is in the process table read.
func TestRetireNeedsDovecotMaster(t *testing.T) {
	dir := t.TempDir()
	proc, base := filepath.Join(dir, "proc"), filepath.Join(dir, "run")
	mustMkdirAll(t, base)
	if err := masterRunning(proc, base); err == nil {
		t.Fatal("no master.pid passed")
	}
	mustWriteFile(t, filepath.Join(base, "master.pid"), []byte("4242\n"))
	if err := masterRunning(proc, base); err == nil {
		t.Fatal("a master not in the process table passed")
	}
	mustMkdirAll(t, filepath.Join(proc, "4242"))
	mustWriteFile(t, filepath.Join(proc, "4242", "comm"), []byte("sleep\n"))
	if err := masterRunning(proc, base); err == nil {
		t.Fatal("another program under the master's PID passed")
	}
	mustWriteFile(t, filepath.Join(proc, "4242", "comm"), []byte("dovecot\n"))
	if err := masterRunning(proc, base); err != nil {
		t.Fatalf("the master: %v", err)
	}
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	r.baseDir = base
	name := filepath.Join(dir, "replicate.jsonl.1")
	mustWriteFile(t, name, []byte("x\n"))
	fi, _ := os.Stat(name)
	dv, ino := fileID(fi)
	if held, err := r.heldByDovecot(proc, name, dv, ino); held || err != nil {
		t.Fatalf("with the master and no holder: %v %v", held, err)
	}
	mustWriteFile(t, filepath.Join(proc, "4242", "comm"), []byte("sleep\n"))
	if held, err := r.heldByDovecot(proc, name, dv, ino); !held || err == nil {
		t.Fatalf("without the master: held %v err %v", held, err)
	}
}

func TestEmptyBaseDirKeepsRotatedFile(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	r.baseDir = ""
	r.cfg.Dovecot.Doveconf, r.cfg.Dovecot.Config = "/bin/true", "/dev/null"
	held, err := r.heldByDovecot(t.TempDir(), "replicate.jsonl.1", 1, 1)
	if !held || err == nil || err.Error() != "doveconf -h base_dir printed nothing" {
		t.Fatalf("held %v, err %v", held, err)
	}
	if r.baseDir != "" {
		t.Fatalf("base_dir %q kept", r.baseDir)
	}
}

// A read error on a rotated file keeps the file.
func TestReadErrorKeepsRotatedFile(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	name := b.cfg.Events.File + ".1"
	writeEvents(t, name, "u")
	f, _ := os.Open(filepath.Clean(name))
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	r.files = append([]*evFile{{rec: fileRec{Name: name}, f: f, rotated: true, reopened: true}}, r.files...)
	r.held = func(string, uint64, uint64) (bool, error) { return false, nil }
	r.retireRotated(context.Background(), map[string]bool{})
	if _, err := os.Stat(name); err != nil {
		t.Fatalf("the rotated file went after a failed read: %v", err)
	}
	if len(r.files) != 2 {
		t.Fatal("the rotated file's record went after a failed read")
	}
}

// An event file emptied in place is read again from the start.
func TestTruncatedEventFileReadFromStart(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	for i := range 5 {
		a.change(w, fmt.Sprintf("u%d", i), "m")
	}
	waitUntil(t, 5*time.Second, "u4 on b", func() bool { return w.has("b", "u4", "m") })
	if err := os.Truncate(a.cfg.Events.File, 0); err != nil {
		t.Fatal(err)
	}
	a.change(w, "after", "m")
	waitUntil(t, 5*time.Second, "the change after the truncation on b", func() bool { return w.has("b", "after", "m") })
}

// A missing event directory is logged at start.
func TestMissingEventDirLogged(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	mustRemoveAll(t, filepath.Dir(b.cfg.Events.File))
	b.build()
	if !b.logHas("the event file's directory does not exist") {
		t.Fatalf("nothing logged:\n%s", b.log.String())
	}
}

// When the file at the configured path is not the one being read
// at the rotation, both files are read.
func TestRotationSwapKeepsBothFiles(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true, rotate: 100})
	writeEvents(t, b.cfg.Events.File, "u1", "u2", "u3")
	r := b.build()
	warned := map[string]bool{}
	r.pollEvents(warned)
	if err := os.Rename(b.cfg.Events.File, filepath.Join(filepath.Dir(b.cfg.Events.File), "elsewhere")); err != nil {
		t.Fatal(err)
	}
	writeEvents(t, b.cfg.Events.File, "swapped")
	r.maybeRotate(context.Background(), warned)
	r.pollEvents(warned)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.local["swapped"] == nil {
		t.Fatalf("the file moved by the rotation was never read; files %v", fileNames(r.files))
	}
}

func fileNames(files []*evFile) []string {
	n := make([]string, 0, len(files))
	for _, f := range files {
		n = append(n, f.rec.Name)
	}
	return n
}

// Exit code 2 is a sync that worked and wants one more
// run, at once and with no backoff.
func TestExitChangedRunsAgainAtOnce(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	w.changed["u"] = 1
	a.start()
	b.start()
	waitLinked(t, a, b)
	a.change(w, "u", "m1")
	waitUntil(t, 5*time.Second, "two syncs", func() bool { return len(w.syncsOf("")) == 2 })
	idle(t, a, b)
	s := w.syncsOf("")
	if gap := s[1].start.Sub(s[0].end); gap > quietFor/2 {
		t.Fatalf("the sync after exit 2 waited %s", gap)
	}
	if a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "changed"}) != 1 ||
		a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "failed"}) != 0 {
		t.Fatal("exit 2 not counted as changed")
	}
	if _, _, sb := b.state(); sb["u"].IsZero() {
		t.Fatal("no sync time on b")
	}
}

// The probe sends the doveadm VERSION line, which Dovecot logs no
// error for, over TLS for tcps:.
func TestDoveadmProbeSendsVersion(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	if err := probeDoveadm(context.Background(), "tcp:"+b.dv.tcpAddr, nil); err != nil {
		t.Fatal(err)
	}
	b.dv.mu.Lock()
	probes, early := b.dv.probes, b.dv.early
	b.dv.mu.Unlock()
	if probes != 1 || early != 0 {
		t.Fatalf("probes %d, closed before the VERSION line %d", probes, early)
	}
	cert, err := tls.LoadX509KeyPair(b.cfg.TLS.CertFile, b.cfg.TLS.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doveadm"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- err.Error()
			return
		}
		defer func() { _ = c.Close() }()
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			got <- err.Error()
			return
		}
		_, _ = io.WriteString(c, "VERSION\tdoveadm-client\t1\t4\n-\n")
		got <- c.(*tls.Conn).ConnectionState().NegotiatedProtocol + " " + line
	}()
	if err := probeDoveadm(context.Background(), "tcps:"+ln.Addr().String(), probeTLS(t, false, "", "")); err != nil {
		t.Fatalf("tcps: %v", err)
	}
	if g := <-got; g != "doveadm VERSION\tdoveadm-server\t1\t4\n" {
		t.Fatalf("the TLS listener got %q", g)
	}
}

// An empty list is saved with its time, so an older list cannot
// replace it.
func TestEmptySieveListKept(t *testing.T) {
	s, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	t0 := time.Unix(1000, 0).UTC()
	l := func(gen uint64, kv ...string) *SieveList {
		x := sl("", kv...)
		x.Gen, x.Time = gen, t0
		return x
	}
	if _, err := s.putSieve(map[string]*SieveList{"u": l(1, "x", "h")}, false); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.putSieve(map[string]*SieveList{"u": l(3)}, false); n != 1 {
		t.Fatal("the empty list was not saved")
	}
	if n, _ := s.putSieve(map[string]*SieveList{"u": l(2, "x", "h")}, false); n != 0 {
		t.Fatal("an older list replaced the empty one")
	}
	if got, _ := s.sieve("u"); got == nil || !got.empty() || got.Gen != 3 {
		t.Fatalf("saved %+v", got)
	}
}

// Every doveadm call but the sync has a time limit.
func TestDoveadmCallsTimeOut(t *testing.T) {
	restoreAfterPair(t, &callTimeout)
	callTimeout = 200 * time.Millisecond
	a, _, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	w.hang[key("a", "u")] = true
	w.delay = 600 * time.Millisecond
	d := &Doveadm{URL: a.dv.srv.URL + "/doveadm/v1", APIKey: "lab-key", HTTP: &http.Client{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := readSieve(ctx, d, "u"); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a hung call returned no error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a hung doveadm call never returned")
	}
	if err := d.Sync(context.Background(), "v", "tcp:"+a.dv.tcpAddr); err != nil {
		t.Fatalf("a sync longer than the call limit: %v", err)
	}
}

// A Sieve change on the other side after its list
// was read is seen before dsync runs.
func TestSieveChangeOnPeerDuringSync(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	w.putScript("a", "u", "one", "keep;", true)
	w.putScript("a", "u", "two", "discard;", false)
	a.sieveEvent("u")
	waitUntil(t, 5*time.Second, "lists saved on both", func() bool {
		la, _ := a.r.st.sieve("u")
		lb, _ := b.r.st.sieve("u")
		return la != nil && lb != nil && len(la.Scripts) == 2 && len(lb.Scripts) == 2
	})
	idle(t, a, b)
	var armed atomic.Bool
	armed.Store(true)
	w.setOnSieve(func(cmd, side, user string, p map[string]any) {
		// After the other side's list is read, before dsync.
		if cmd == "sieveGet" && side == "b" && user == "u" && p["scriptname"] == "two" && armed.CompareAndSwap(true, false) {
			w.mu.Lock()
			delete(w.scripts[key("b", "u")], "two")
			w.mu.Unlock()
		}
	})
	a.change(w, "u", "m")
	waitUntil(t, 5*time.Second, "m on b", func() bool { return w.has("b", "u", "m") })
	idle(t, a, b)
	for _, s := range []string{"a", "b"} {
		if n, _ := w.scriptNames(s, "u"); !slices.Equal(n, []string{"one"}) {
			t.Fatalf("%s: %v; the delete made during the sync came back", s, n)
		}
	}
}

// A newer list saved on the other side, and never
// sent, is the one the sync plans from.
func TestNewerSavedListOnPeer(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	w.putScript("a", "u", "x", "keep;", false)
	a.sieveEvent("u")
	waitUntil(t, 5*time.Second, "x saved on both", func() bool {
		lb, _ := b.r.st.sieve("u")
		return lb != nil && len(lb.Scripts) == 1
	})
	idle(t, a, b)
	// a's sync deleted x on b and saved the empty list, and a stopped before the
	// list went out; the user then made x again on a.
	w.mu.Lock()
	delete(w.scripts[key("b", "u")], "x")
	w.mu.Unlock()
	gen := uint64(0)
	if l, _ := a.r.st.sieve("u"); l != nil {
		gen = l.Gen
	}
	if _, err := a.r.st.putSieve(map[string]*SieveList{"u": {Gen: gen + 1, Time: time.Now()}}, false); err != nil {
		t.Fatal(err)
	}
	b.sieveEvent("u")
	waitUntil(t, 5*time.Second, "x on b", func() bool { n, _ := w.scriptNames("b", "u"); return slices.Equal(n, []string{"x"}) })
	idle(t, a, b)
	if n, _ := w.scriptNames("a", "u"); !slices.Equal(n, []string{"x"}) {
		t.Fatalf("a: %v; b planned from its older list", n)
	}
}

// A sync whose doveadm process dies is a failure
// when the API still answers; exit 75 is an outage only when the other side's
// listener does not answer.
func TestSyncFailureOrOutage(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	w.dropSync["d"] = true
	a.start()
	b.start()
	waitLinked(t, a, b)
	a.change(w, "d", "m")
	waitUntil(t, 5*time.Second, "the dropped sync counted", func() bool {
		return a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "failed"}) >= 1
	})
	if n := a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "unreachable"}); n != 0 {
		t.Fatalf("a dead doveadm process counted as unreachable %v times", n)
	}
	w.mu.Lock()
	delete(w.dropSync, "d")
	w.exitAfter["t"] = 75
	w.mu.Unlock()
	failed := a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "failed"})
	a.change(w, "t", "m")
	waitUntil(t, 5*time.Second, "75 with the listener up", func() bool {
		return a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "failed"}) > failed
	})
	block := make(chan struct{})
	w.mu.Lock()
	w.block["o"] = block
	w.exitAfter["o"] = 75
	w.mu.Unlock()
	a.change(w, "o", "m")
	waitUntil(t, 5*time.Second, "o's sync in dsync", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.running["o"] == 1
	})
	b.dv.setListener(false)
	close(block)
	waitUntil(t, 5*time.Second, "75 with the listener down", func() bool {
		return a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "unreachable"}) == 1
	})
	b.dv.setListener(true)
}

// A sieveGet reply of the wrong shape is cut in the
// error.
func TestSieveGetReplyCut(t *testing.T) {
	long := strings.Repeat("s", 50000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "sieveList") {
			_, _ = io.WriteString(w, `[["doveadmResponse",[{"script":"x","active":""}],"c"]]`)
			return
		}
		_, _ = fmt.Fprintf(w, `[["doveadmResponse",[{"script body":%q}],"c"]]`, long)
	}))
	defer srv.Close()
	_, err := readSieve(context.Background(), &Doveadm{URL: srv.URL, APIKey: "k", HTTP: srv.Client()}, "u")
	if err == nil || len(err.Error()) > 400 {
		t.Fatalf("error of %d bytes", len(fmt.Sprint(err)))
	}
}

// With the link down the sweep's own state starts the ttl.
func TestSweepCommitsWithLinkDown(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: 200 * time.Millisecond, peerAck: true})
	a.dv.users = []string{"u"}
	b.dv.users = []string{"u"}
	a.start()
	b.start()
	waitLinked(t, a, b)
	time.Sleep(500 * time.Millisecond)
	b.stop()
	waitUntil(t, 5*time.Second, "link down", func() bool { return a.counter("dovproxy_replicate_link_up", nil) == 0 })
	// u was synced within max_age after the first sweep, so this sweep queues
	// nothing and only its own state starts the ttl.
	n := logCount(a, "queued=0")
	if err := a.r.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if logCount(a, "queued=0") != n+1 {
		t.Fatal("the sweep queued a user")
	}
	a.r.mu.Lock()
	swept := a.r.lastSweep
	a.r.mu.Unlock()
	time.Sleep(time.Second)
	d, err := ReadDump(copyDB(t, a))
	if err != nil || !d.LastSweep.Equal(swept) {
		t.Fatalf("the sweep is not on disk: %v %v, want %v", err, d.LastSweep, swept)
	}
}

// The sweep metrics come back after a restart.
func TestSweepMetricsAfterRestart(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.dv.users = []string{"u", "v"}
	b.dv.users = []string{"u", "v"}
	a.start()
	b.start()
	waitLinked(t, a, b)
	waitUntil(t, 5*time.Second, "first sweep", func() bool { return a.counter("dovproxy_replicate_last_sweep_timestamp_seconds", nil) > 0 })
	last, stale := a.counter("dovproxy_replicate_last_sweep_timestamp_seconds", nil), a.counter("dovproxy_replicate_users_not_synced", nil)
	a.stop()
	a.start()
	if l, s := a.counter("dovproxy_replicate_last_sweep_timestamp_seconds", nil), a.counter("dovproxy_replicate_users_not_synced", nil); l != last || s != stale || s != 2 {
		t.Fatalf("after the restart: last sweep %v not synced %v, want %v %v", l, s, last, stale)
	}
}

// Shutdown closes the event files opened after the start.
func TestShutdownClosesLaterFiles(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true, rotate: 300})
	a.held = func(string, uint64, uint64) (bool, error) { return true, nil }
	a.start()
	b.start()
	waitLinked(t, a, b)
	for i := range 6 {
		a.change(w, fmt.Sprintf("u%d", i), "m")
	}
	waitUntil(t, 5*time.Second, "a rotation", func() bool { return a.counter("dovproxy_replicate_rotations_total", nil) >= 1 })
	a.change(w, "after", "m")
	waitUntil(t, 5*time.Second, "the new file open", func() bool {
		a.r.mu.Lock()
		defer a.r.mu.Unlock()
		return a.r.files[len(a.r.files)-1].f != nil
	})
	a.stop()
	for _, ef := range a.r.files {
		if ef.f == nil {
			continue
		}
		if _, err := ef.f.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Errorf("%s still open after the shutdown", ef.rec.Name)
		}
	}
}

// The list is saved only when both sides agree after the sync.
func TestSieveListSavedOnlyWhenSidesAgree(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	w.putScript("a", "u", "one", "keep;", true)
	a.sieveEvent("u")
	waitUntil(t, 5*time.Second, "one saved on b", func() bool { l, _ := b.r.st.sieve("u"); return l != nil && len(l.Scripts) == 1 })
	idle(t, a, b)
	// A script uploaded after dsync's Sieve step: the sync leaves it on a only.
	w.mu.Lock()
	w.nocopy["new"] = true
	w.mu.Unlock()
	w.putScript("a", "u", "new", "stop;", false)
	n := len(w.syncsOf(""))
	a.sieveEvent("u")
	waitUntil(t, 5*time.Second, "the sync and one more", func() bool { return len(w.syncsOf("")) == n+2 })
	idle(t, a, b)
	for _, s := range []*side{a, b} {
		if l, _ := s.r.st.sieve("u"); l == nil || l.Scripts["new"] != "" {
			t.Fatalf("%s saved a list the other side lacks: %+v", s.name, l)
		}
	}
	w.mu.Lock()
	w.nocopy["new"] = false
	w.mu.Unlock()
	a.event("u")
	waitUntil(t, 5*time.Second, "new on b and saved", func() bool { l, _ := b.r.st.sieve("u"); return l != nil && l.Scripts["new"] != "" })
	if n, _ := w.scriptNames("a", "u"); !slices.Equal(n, []string{"new", "one"}) {
		t.Fatalf("a: %v", n)
	}
}

// A side that lost its scripts with no Sieve event gets
// them back; a side whose event file recorded a Sieve change has its delete
// replayed.
func TestSieveDeleteNeedsRecordedChange(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	w.putScript("b", "u", "x", "keep;", true)
	w.putScript("b", "u", "y", "stop;", false)
	b.sieveEvent("u")
	waitUntil(t, 5*time.Second, "x and y saved on a", func() bool { l, _ := a.r.st.sieve("u"); return l != nil && len(l.Scripts) == 2 })
	idle(t, a, b)
	// a comes back with an empty mail store and no Sieve event. dsync copies the
	// scripts back and leaves a with no active script; the replicator activates
	// the saved one there.
	w.lose("a", "u")
	a.change(w, "u", "m")
	waitUntil(t, 5*time.Second, "m on b", func() bool { return w.has("b", "u", "m") })
	idle(t, a, b)
	for _, s := range []string{"a", "b"} {
		if n, act := w.scriptNames(s, "u"); !slices.Equal(n, []string{"x", "y"}) || act != "x" {
			t.Fatalf("%s: %v active %q; want x and y with x active", s, n, act)
		}
	}
	// A delete recorded on a is replayed.
	w.mu.Lock()
	delete(w.scripts[key("a", "u")], "y")
	w.mu.Unlock()
	a.sieveEvent("u")
	waitUntil(t, 5*time.Second, "y gone on b", func() bool { n, _ := w.scriptNames("b", "u"); return slices.Equal(n, []string{"x"}) })
}

// The reader marks Sieve changes, and the mark travels in a queue
// message to the side that holds the user.
func TestSieveMarkTravels(t *testing.T) {
	for line, want := range map[string]evLine{
		`{"event":"managesieve_command_finished","fields":{"user":"u"}}`:                                          {user: "u", sieve: &sieveMark{Kind: markNone}},
		`{"event":"mail_user_session_finished","fields":{"user":"u","reason_code":["doveadm:cmd_sieve_delete"]}}`: {user: "u", sieve: &sieveMark{Kind: markDelete}},
		`{"event":"mail_user_session_finished","fields":{"user":"u","reason_code":"doveadm:cmd_sieve_put"}}`:      {user: "u", sieve: &sieveMark{Kind: markPut}},
		`{"event":"mail_user_session_finished","fields":{"user":"u","reason_code":["doveadm:cmd_save"]}}`:         {user: "u"},
		`{"event":"imap_command_finished","fields":{"user":"u"}}`:                                                 {user: "u"},
	} {
		if got := parseEvent([]byte(line), ""); got.user != want.user || (got.sieve == nil) != (want.sieve == nil) || (got.sieve != nil && *got.sieve != *want.sieve) {
			t.Errorf("%s: %+v %+v, want %+v", line, got, got.sieve, want)
		}
	}
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	block := make(chan struct{})
	defer close(block)
	w.mu.Lock()
	w.block["u"] = block
	w.mu.Unlock()
	b.change(w, "u", "m")
	waitUntil(t, 5*time.Second, "b's sync running", func() bool { return b.counter("dovproxy_replicate_syncs_running", nil) == 1 })
	a.sieveEvent("u")
	waitUntil(t, 5*time.Second, "a's mark on b's entry", func() bool {
		b.r.mu.Lock()
		defer b.r.mu.Unlock()
		e := b.r.local["u"]
		return e != nil && len(marksBy(e.sieveBy, "a")) == 3
	})
}

// Exit 67 clears the saved Sieve list on both sides.
func TestUnknownUserClearsSieveList(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	w.putScript("a", "gone", "x", "keep;", false)
	a.sieveEvent("gone")
	waitUntil(t, 5*time.Second, "x saved on both", func() bool { l, _ := b.r.st.sieve("gone"); return l != nil && len(l.Scripts) == 1 })
	idle(t, a, b)
	w.mu.Lock()
	w.unknown[key("b", "gone")] = true
	w.mu.Unlock()
	a.change(w, "gone", "m")
	waitUntil(t, 5*time.Second, "the saved lists cleared", func() bool {
		la, _ := a.r.st.sieve("gone")
		lb, _ := b.r.st.sieve("gone")
		return la.empty() && lb.empty()
	})
}

// A list that cannot be read after the sync keeps the saved one and
// syncs once more.
func TestListReadFailureAfterSyncRetries(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	w.putScript("a", "u", "one", "keep;", false)
	a.sieveEvent("u")
	waitUntil(t, 5*time.Second, "one saved on b", func() bool { l, _ := b.r.st.sieve("u"); return l != nil && len(l.Scripts) == 1 })
	idle(t, a, b)
	var calls atomic.Int32
	w.setOnSieve(func(cmd, side, user string, _ map[string]any) {
		// The third list read on b is the one after the sync.
		if cmd == "sieveList" && side == "b" && user == "u" && calls.Add(1) == 2 {
			w.mu.Lock()
			w.failList[key("b", "u")] = 1
			w.mu.Unlock()
		}
	})
	w.putScript("a", "u", "two", "stop;", false)
	n := len(w.syncsOf(""))
	a.sieveEvent("u")
	waitUntil(t, 5*time.Second, "one more sync", func() bool { return len(w.syncsOf("")) == n+2 })
	waitUntil(t, 5*time.Second, "two saved on b", func() bool { l, _ := b.r.st.sieve("u"); return l != nil && len(l.Scripts) == 2 })
	if !a.logHas("the peer's sieve list after the sync failed") {
		t.Fatal("the failed read was not the one after the sync")
	}
}

// An event that came during a sync that ended in 67 queues the user
// again.
func TestUnknownUserKeepsRerun(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	block := make(chan struct{})
	w.mu.Lock()
	w.block["g"] = block
	w.exitAfter["g"] = 67
	w.mu.Unlock()
	a.change(w, "g", "m1")
	waitUntil(t, 5*time.Second, "g's sync running", func() bool { return a.counter("dovproxy_replicate_syncs_running", nil) == 1 })
	a.change(w, "g", "m2")
	time.Sleep(100 * time.Millisecond)
	w.mu.Lock()
	delete(w.block, "g")
	w.mu.Unlock()
	close(block)
	waitUntil(t, 5*time.Second, "m2 on b after the rerun", func() bool { return w.has("b", "g", "m2") })
}

// An entry kept for a rerun is queued from the rerun's first event,
// on both sides.
func TestRerunResetsQueued(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	first, second := make(chan struct{}), make(chan struct{})
	defer close(second)
	w.mu.Lock()
	w.block["u"] = first
	w.mu.Unlock()
	a.change(w, "u", "m1")
	waitUntil(t, 5*time.Second, "u's sync running", func() bool { return a.counter("dovproxy_replicate_syncs_running", nil) == 1 })
	a.r.mu.Lock()
	q0 := a.r.local["u"].queued
	a.r.mu.Unlock()
	time.Sleep(300 * time.Millisecond)
	a.change(w, "u", "m2")
	waitUntil(t, 5*time.Second, "the rerun noted", func() bool {
		a.r.mu.Lock()
		defer a.r.mu.Unlock()
		return a.r.local["u"].rerun
	})
	w.mu.Lock()
	w.block["u"] = second
	w.mu.Unlock()
	close(first)
	waitUntil(t, 5*time.Second, "queued moved on, on both sides", func() bool {
		a.r.mu.Lock()
		e := a.r.local["u"]
		q := time.Time{}
		if e != nil {
			q = e.queued
		}
		a.r.mu.Unlock()
		b.r.mu.Lock()
		p := b.r.copyOfPeer["u"]
		peerQueued := p != nil && p.queued.Equal(q)
		b.r.mu.Unlock()
		return q.Sub(q0) >= 250*time.Millisecond && peerQueued
	})
}

// A list not saved because the saved one is newer is logged and
// not sent. With the lists ordered by their counter, that takes a newer list
// stored while the sync runs.
func TestSkippedSieveSaveLogged(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	w.putScript("a", "u", "one", "keep;", false)
	a.sieveEvent("u")
	waitUntil(t, 5*time.Second, "one saved on b", func() bool { l, _ := b.r.st.sieve("u"); return l != nil && len(l.Scripts) == 1 })
	idle(t, a, b)
	// A newer list lands on a after the sync read the saved one.
	ahead := sl("", "one", hashOf("keep;"))
	ahead.Gen = 100
	var armed atomic.Bool
	armed.Store(true)
	w.setOnSieve(func(cmd, side, user string, _ map[string]any) {
		if cmd == "sieveList" && side == "b" && armed.CompareAndSwap(true, false) {
			if _, err := a.r.st.putSieve(map[string]*SieveList{"u": ahead}, false); err != nil {
				t.Error(err)
			}
		}
	})
	w.putScript("a", "u", "two", "stop;", false)
	a.sieveEvent("u")
	waitUntil(t, 5*time.Second, "the skipped save logged", func() bool { return a.logHas("sieve list not saved: the saved one is newer") })
	idle(t, a, b)
	if l, _ := b.r.st.sieve("u"); l == nil || len(l.Scripts) != 1 {
		t.Fatalf("b got a list a did not save: %+v", l)
	}
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
