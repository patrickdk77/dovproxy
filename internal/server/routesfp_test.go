package server

import (
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// With no routing file, as on every cluster proxy, a change to the working directory is
// no routing file change: a full reload that is due runs on the first poll, and no poll
// logs a routing file failure.
func TestNoRoutingFileWatchesNothing(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	log := &logBuf{}
	s := clusterServerLog(t, authPath, "/run/dovecot-auth/auth-userdb", "", slog.New(slog.NewTextHandler(log, nil)))
	mustWriteFile(t, filepath.Join(dir, "new-file"), []byte("x"), 0o600)
	doc, err := os.ReadFile(s.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, s.ConfigPath, append(doc, "# changed\n"...), 0o600)
	s.checkWatched()
	if n := log.count("reloading"); n != 1 {
		t.Fatalf("%d full reloads on the first poll after dovproxy.yaml changed, want 1", n)
	}
	s.checkWatched()
	if n := log.count("routing file reload failed"); n != 0 {
		t.Fatalf("%d routing file failures without a routing file", n)
	}
}
