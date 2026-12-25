package server

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/jobstate"
	"dovproxy/internal/porttest"
	"dovproxy/internal/userdb"
	"dovproxy/internal/userdb/userdbtest"
)

// fakeDoveadmServer is a doveadm server on 127.0.0.1:port that takes only the password
// pass and answers every command with success.
type fakeDoveadmServer struct {
	mu    sync.Mutex
	lines []string
}

func startDoveadmServer(t *testing.T, port int, pass string) *fakeDoveadmServer {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f := &fakeDoveadmServer{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				if l, _ := r.ReadString('\n'); l != "VERSION\tdoveadm-server\t1\t4\n" {
					return
				}
				if _, err := io.WriteString(c, "VERSION\tdoveadm-client\t1\t4\n-\n"); err != nil {
					return
				}
				l, _ := r.ReadString('\n')
				if l != "PLAIN\t"+base64.StdEncoding.EncodeToString([]byte("\x00doveadm\x00"+pass))+"\n" {
					_, _ = io.WriteString(c, "-\n")
					return
				}
				if _, err := io.WriteString(c, "+\n"); err != nil {
					return
				}
				header := false
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					l = strings.TrimSuffix(l, "\n")
					if strings.HasSuffix(l, "OPTION\tlog-passthrough") {
						continue
					}
					f.mu.Lock()
					f.lines = append(f.lines, l)
					f.mu.Unlock()
					out := "\n+\n"
					if strings.HasPrefix(l, "\t\tkick\t") {
						out += "1\t"
					}
					if !header {
						out, header = "\xff\xff\xff\xff\xff\x00\x02\x03\xfe"+out, true
					}
					if _, err = io.WriteString(c, out); err != nil {
						return
					}
				}
			}()
		}
	}()
	return f
}

// A job configured in dovproxy.yaml runs on the leader through the admin API: its users
// are the auth-userdb iterate and the assignment table, each looked up first, an
// unassigned user gets first contact, and each user's command reaches the backend's
// doveadm server. A user of the table the userdb does not know is skipped.
func TestJobRunsThroughTheServer(t *testing.T) {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	dport := porttest.Free(t)
	t.Setenv(fakeEnv+"_DOVEADM", strconv.Itoa(dport))
	t.Setenv(fakeEnv+"_DOVEADMPASS", "pass")
	dv := startDoveadmServer(t, dport, "pass")
	udb := userdbtest.NewServer(t, map[string]userdb.Reply{"alice@example.com": {User: "alice@example.com"}, "Bob@example.com": {User: "Bob@example.com"}})
	tok := filepath.Join(t.TempDir(), "token")
	mustWriteFile(t, tok, []byte("tok\n"), 0o600)
	edit, tlsLines := clusterTLS(t)
	s := clusterServer(t, authPath, udb.Path, tlsLines+"admin:\n  token_file: "+tok+"\n"+
		"jobs:\n  timezone: EST5EDT\n  purge:\n    schedule: \"0 3 * * *\"\n    command: [purge]\n    users: \"*\"\n    per_backend: 2\n", edit)
	s.setReach("b1", true)
	waitLease(t, s)
	takeFirstContacts(t, s)
	if jc := s.jobs.Config(); jc == nil || jc.Pools == nil {
		t.Fatal("the jobs run without the cluster's pools")
	}
	if _, err := s.cluster.Assign(t.Context(), "carol@example.net", "b1"); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.adminAPI())
	defer srv.Close()
	call := func(method, path string) (int, []byte) {
		req, _ := http.NewRequestWithContext(t.Context(), method, srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	if code, body := call("POST", "/api/v1/jobs/purge/run"); code != http.StatusAccepted {
		t.Fatalf("run: %d %s", code, body)
	}
	var info admin.JobInfo
	deadline := time.Now().Add(20 * time.Second)
	for {
		_, body := call("GET", "/api/v1/jobs/purge")
		info = admin.JobInfo{}
		if err := json.Unmarshal(body, &info); err != nil {
			t.Fatalf("job status: %s: %v", body, err)
		}
		if info.Current == nil && info.Last != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the run did not end: %s", body)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if info.Last.Status != jobstate.OK || info.Last.Done != 3 || info.Last.Users != 3 || info.Timezone != "EST5EDT" || info.PerBackend != 2 {
		t.Fatalf("job: %+v last %+v", info, info.Last)
	}
	dv.mu.Lock()
	lines := slices.Clone(dv.lines)
	dv.mu.Unlock()
	slices.Sort(lines)
	if want := []string{"\tBob@example.com\tpurge", "\talice@example.com\tpurge"}; !slices.Equal(lines, want) {
		t.Fatalf("doveadm lines %q", lines)
	}
	if u, ok, _ := s.cluster.User(t.Context(), "alice@example.com"); !ok || u.Backend != "b1" {
		t.Errorf("alice got no first contact: %+v %v", u, ok)
	}
	if code, _ := call("GET", "/api/v1/jobs/nosuch"); code != http.StatusNotFound {
		t.Errorf("an unknown job: %d", code)
	}
}
