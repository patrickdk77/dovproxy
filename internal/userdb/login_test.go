package userdb_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"dovproxy/internal/userdb"
)

const cookie = "320f05513c7a46317f6d2576a9e1b1ef"

func login(t *testing.T, path, spid string) (*userdb.Reply, error) {
	t.Helper()
	return client(path).Login(context.Background(), userdb.LoginRequest{ClientPID: 3000000001, AuthID: 7, Cookie: cookie, ServerPID: spid})
}

// REQUEST names the login by its connection's client PID, its ID there and the
// cookie, with no session_pid, and the reply is a USER reply of the login's user.
func TestLoginSendsRequest(t *testing.T) {
	f := serve(t, reply(t, hs+"USER\t1\tbob@example.com\tdovproxy_backend=b1\tmaster_user=m\tauth_mech=PLAIN\tlocal_name=imap.example.com\n"))
	rep, err := login(t, f.path, "54")
	if err != nil {
		t.Fatal(err)
	}
	if v := <-f.lines; v != "VERSION\t1\t4" {
		t.Errorf("first line %q", v)
	}
	if v := <-f.lines; v != "REQUEST\t1\t3000000001\t7\t"+cookie {
		t.Errorf("request %q", v)
	}
	if rep.User != "bob@example.com" || len(rep.Fields) != 4 {
		t.Fatalf("reply %+v", rep)
	}
	if v, _ := rep.Get("local_name"); v != "imap.example.com" {
		t.Errorf("local_name %q", v)
	}
}

func TestLoginReplies(t *testing.T) {
	f := serve(t, reply(t, hs+"NOTFOUND\t1\n"))
	if _, err := login(t, f.path, "54"); !errors.Is(err, userdb.ErrNotFound) {
		t.Errorf("NOTFOUND gave %v", err)
	}
	f = serve(t, reply(t, hs+"FAIL\t1\treason=Account locked\n"))
	_, err := login(t, f.path, "54")
	if fe := (*userdb.FailError)(nil); !errors.As(err, &fe) || fe.Reason != "Account locked" || !errors.Is(err, userdb.ErrTemp) || !errors.Is(err, userdb.ErrFail) {
		t.Errorf("FAIL with a reason gave %v", err)
	}
	f = serve(t, reply(t, hs+"FAIL\t1\n"))
	_, err = login(t, f.path, "54")
	if fe := (*userdb.FailError)(nil); errors.As(err, &fe) || !errors.Is(err, userdb.ErrTemp) || !errors.Is(err, userdb.ErrFail) {
		t.Errorf("FAIL gave %v", err)
	}
	f = serve(t, reply(t, hs))
	_, err = login(t, f.path, "54")
	if !errors.Is(err, userdb.ErrTemp) || errors.Is(err, userdb.ErrFail) || errors.Is(err, userdb.ErrNotFound) {
		t.Errorf("a connection closed before the reply gave %v", err)
	}
}

// A master connection to another auth process than the login's fails the request,
// as auth_request_check_spid does.
func TestLoginOtherServerPID(t *testing.T) {
	f := serve(t, reply(t, hs+"USER\t1\tbob@example.com\n"))
	_, err := login(t, f.path, "55")
	if !errors.Is(err, userdb.ErrTemp) || !strings.Contains(err.Error(), "auth server restarted (pid 55 -> 54)") {
		t.Fatalf("another SPID gave %v", err)
	}
}
