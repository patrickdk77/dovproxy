package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/config"
	"dovproxy/internal/frontend"
	"dovproxy/internal/userdb"
	"dovproxy/internal/userdb/userdbtest"
)

// aliceUserdb is a fake auth-userdb and master socket that knows alice@example.com,
// whom the tests log in.
func aliceUserdb(t *testing.T) string {
	return aliceMaster(userdbtest.NewServer(t, map[string]userdb.Reply{"alice@example.com": {User: "alice@example.com"}})).Path
}

// aliceMaster makes s answer every login's REQUEST as alice's, the one user startFakes
// accepts.
func aliceMaster(s *userdbtest.Server) *userdbtest.Server {
	s.Logins(func(string, string, string) (string, bool) { return "alice@example.com", true })
	return s
}

func TestLoginUserdbClient(t *testing.T) {
	var cfg config.Config
	cfg.Dovecot.Auth.UserdbSocket, cfg.Dovecot.Auth.Timeout = "/run/example/auth-userdb", 7*time.Second
	if c := loginUserdb(&cfg); c == nil || c.Path != "/run/example/auth-userdb" || c.Timeout != 0 {
		t.Fatalf("client %+v, want the default timeout, Dovecot's", c)
	}
	cfg.Dovecot.Auth.UserdbSocket = ""
	if c := loginUserdb(&cfg); c != nil {
		t.Fatalf("a client without a socket: %+v", c)
	}
}

// fieldsLogin loads a server whose userdb gives alice the fields, and returns the reply
// to her IMAP login.
func fieldsLogin(t *testing.T, fields ...string) string {
	authPath, port := startFakes(t)
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PORT", strconv.Itoa(port))
	alice := userdb.Reply{User: "alice@example.com"}
	for _, f := range fields {
		k, v, _ := strings.Cut(f, "=")
		alice.Fields = append(alice.Fields, userdb.Field{Key: k, Value: v})
	}
	udb := aliceMaster(userdbtest.NewServer(t, map[string]userdb.Reply{"alice@example.com": alice}))
	dir := t.TempDir()
	conf, routes, master, yaml := filepath.Join(dir, "dovecot.conf"), filepath.Join(dir, "routes.yaml"), filepath.Join(dir, "master"), filepath.Join(dir, "dovproxy.yaml")
	mustWriteFile(t, conf, []byte("# lab\n"), 0o600)
	mustWriteFile(t, routes, []byte("alice@example.com: b1\n"), 0o600)
	mustWriteFile(t, master, []byte("secret\n"), 0o600)
	mustWriteFile(t, yaml, []byte(fmt.Sprintf("dovecot:\n  config: %s\n  doveconf: %s\n  auth:\n    client_socket: %s\n    userdb_socket: %[4]s\n    master_socket: %[4]s\nbackend:\n  static:\n    - id: b1\n      address: 127.0.0.1\n  master:\n    user: dovproxy\n    password_file: %s\nrouting:\n  file: %s\nadmin:\n  listen: 127.0.0.1:0\n",
		conf, os.Args[0], authPath, udb.Path, master, routes)), 0o600)
	s := &Server{ConfigPath: yaml, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	t.Cleanup(s.cancel)
	s.bound, s.sessions, s.reach = map[lnKey]*boundListener{}, map[*frontend.Session]struct{}{}, map[string]reachState{}
	cfg, err := config.Load(yaml)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.apply(cfg, fileFP(yaml), true, nil, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.mu.Lock()
		for _, bl := range s.bound {
			_ = bl.ln.Close()
		}
		s.mu.Unlock()
	})
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		if c, aerr := ln.Accept(); aerr == nil {
			frontend.Serve(s.ctx, s.deps.Load(), s.fcfg.Load(), frontend.Listener{Proto: "imap", Name: "imap"}, c)
		}
	}()
	cl, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cl.Close() }()
	noError(t, cl.SetDeadline(time.Now().Add(10*time.Second)))
	r := bufio.NewReader(cl)
	mustReadLine(t, r)
	mustWriteString(t, cl, "a LOGIN alice@example.com x\r\n")
	l, _ := r.ReadString('\n')
	return strings.TrimRight(l, "\r\n")
}

// The server gives logins its userdb and its backends: a userdb nologin refuses, and a
// host that is a configured backend's address pins the user to it.
func TestServerGivesLoginsTheUserdbAndBackends(t *testing.T) {
	if r := fieldsLogin(t, "nologin=y", "reason=Moved"); r != "a NO [CONTACTADMIN] Moved" {
		t.Fatalf("userdb nologin: %q", r)
	}
	if r := fieldsLogin(t, "host=127.0.0.1"); r != "a OK [CAPABILITY IMAP4rev1 SASL-IR ID] done" {
		t.Fatalf("host of backend b1: %q", r)
	}
}

func TestLoginMasterClient(t *testing.T) {
	var cfg config.Config
	cfg.Dovecot.Auth.MasterSocket, cfg.Dovecot.Auth.Timeout = "/run/example/auth-master", 7*time.Second
	if c := loginMaster(&cfg); c == nil || c.Path != "/run/example/auth-master" || c.Timeout != 0 {
		t.Fatalf("client %+v, want the default timeout, Dovecot's", c)
	}
	cfg.Dovecot.Auth.MasterSocket = ""
	if c := loginMaster(&cfg); c != nil {
		t.Fatalf("a client without a socket: %+v", c)
	}
	if d := config.Defaults(); d.Dovecot.Auth.MasterSocket != "/run/dovecot-auth/auth-master" {
		t.Fatalf("default master_socket %q", d.Dovecot.Auth.MasterSocket)
	}
}

// A load with a master or userdb socket reads auth_proxy_self for each protocol and
// resolves its names; a name that does not resolve adds nothing. Without either socket
// the load does not run it.
func TestLoadReadsAuthProxySelf(t *testing.T) {
	t.Setenv(fakeEnv, "1")
	t.Setenv(fakeEnv+"_PROXYSELF", "192.0.2.9 no-such-host.invalid 2001:db8::9")
	dir := t.TempDir()
	conf, runs := filepath.Join(dir, "dovecot.conf"), filepath.Join(dir, "runs")
	mustWriteFile(t, conf, []byte("# lab\n"), 0o600)
	t.Setenv(fakeEnv+"_LOG", runs)
	cfg := config.Defaults()
	cfg.Dovecot.Config, cfg.Dovecot.Doveconf = conf, os.Args[0]
	var logs logBuf
	snap, fcfg, _, err := LoadDovecot(context.Background(), &cfg, slog.New(slog.NewTextHandler(&logs, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range snap.Protocols {
		if got := fmt.Sprint(fcfg.ProxySelf[p]); got != "[192.0.2.9 2001:db8::9]" {
			t.Errorf("%s: auth_proxy_self %s", p, got)
		}
	}
	if len(snap.Protocols) == 0 || logs.count("auth_proxy_self: a name did not resolve") != len(snap.Protocols) {
		t.Errorf("protocols %v; log %s", snap.Protocols, logs.buf.String())
	}
	data, _ := os.ReadFile(filepath.Clean(runs))
	if n := strings.Count(string(data), " auth_proxy_self\n"); n != len(snap.Protocols) {
		t.Errorf("%d auth_proxy_self runs for %d protocols", n, len(snap.Protocols))
	}

	noError(t, os.Remove(runs))
	cfg.Dovecot.Auth.MasterSocket = ""
	_, fcfg, _, err = LoadDovecot(context.Background(), &cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(filepath.Clean(runs))
	if n := strings.Count(string(data), " auth_proxy_self\n"); n != len(snap.Protocols) || len(fcfg.ProxySelf) != len(snap.Protocols) {
		t.Errorf("with a userdb socket alone: %d auth_proxy_self runs, %v", n, fcfg.ProxySelf)
	}

	noError(t, os.Remove(runs))
	cfg.Dovecot.Auth.UserdbSocket = ""
	_, fcfg, _, err = LoadDovecot(context.Background(), &cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(filepath.Clean(runs))
	if fcfg.ProxySelf != nil || strings.Contains(string(data), "auth_proxy_self") {
		t.Errorf("without a master or userdb socket: auth_proxy_self %v, runs %q", fcfg.ProxySelf, data)
	}
}
