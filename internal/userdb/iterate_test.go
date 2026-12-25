package userdb_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/userdb"
	"dovproxy/internal/userdb/userdbtest"
)

func iterate(t *testing.T, c *userdb.Client, mask string) ([]string, error) {
	t.Helper()
	var users []string
	err := c.Iterate(context.Background(), mask, func(u string) error {
		users = append(users, u)
		return nil
	})
	return users, err
}

func labUsers(t *testing.T) *userdbtest.Server {
	alice := userdb.Reply{User: "alice@example.com"}
	bob := userdb.Reply{User: "bob@example.com"}
	carol := userdb.Reply{User: "carol@example.net"}
	return userdbtest.NewServer(t, map[string]userdb.Reply{
		"alice@example.com": alice, "Bob@Example.com": bob, "bob@example.com": bob, "carol@example.net": carol,
	})
}

// A LIST without a user mask matches no user, because wildcard_match_icase
// matches an empty mask only to an empty name.
func TestIterateEveryUser(t *testing.T) {
	s := labUsers(t)
	users, err := iterate(t, client(s.Path), "")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"alice@example.com", "bob@example.com", "carol@example.net"}; !slices.Equal(users, want) {
		t.Errorf("users %q, want %q", users, want)
	}
	if got := s.Requests(); !slices.Equal(got, []string{"LIST\t1\tuser=*"}) {
		t.Errorf("requests %q", got)
	}
}

func TestIterateMask(t *testing.T) {
	s := labUsers(t)
	c := client(s.Path)
	for mask, want := range map[string][]string{
		"B*":                {"bob@example.com"},
		"?LICE@example.com": {"alice@example.com"},
		"*@example.net":     {"carol@example.net"},
		"dave*":             nil,
	} {
		users, err := iterate(t, c, mask)
		if err != nil || !slices.Equal(users, want) {
			t.Errorf("mask %q: %q, %v", mask, users, err)
		}
	}
}

func TestIterateEscapedMask(t *testing.T) {
	f := serve(t, reply(t, hs+"DONE\t1\t\n"))
	if _, err := iterate(t, client(f.path), "a\tb*"); err != nil {
		t.Fatal(err)
	}
	<-f.lines
	if req := <-f.lines; req != "LIST\t1\tuser=a\x01tb*" {
		t.Errorf("request %q", req)
	}
}

func TestIterateThousands(t *testing.T) {
	var sb strings.Builder
	want := make([]string, 0, 5000)
	sb.WriteString(hs)
	for i := range 5000 {
		u := fmt.Sprintf("user%d@example.com", i)
		if i%1000 == 999 {
			u = fmt.Sprintf("user\t%d@example.com", i)
		}
		want = append(want, u)
		fmt.Fprintf(&sb, "LIST\t1\t%s\n", strings.ReplaceAll(u, "\t", "\x01t"))
	}
	sb.WriteString("DONE\t1\t\n")
	f := serve(t, reply(t, sb.String()))
	users, err := iterate(t, client(f.path), "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(users, want) {
		t.Errorf("got %d users, want %d in order", len(users), len(want))
	}
}

func TestIterateDoneFail(t *testing.T) {
	f := serve(t, reply(t, hs+"LIST\t1\talice@example.com\nDONE\t1\tfail\n"))
	users, err := iterate(t, client(f.path), "")
	if !errors.Is(err, userdb.ErrTemp) || !slices.Equal(users, []string{"alice@example.com"}) {
		t.Errorf("got %q, %v", users, err)
	}
}

func TestIterateWithoutDone(t *testing.T) {
	f := serve(t, reply(t, hs+"LIST\t1\talice@example.com\nLIST\t1\tbob@example.com\n"))
	users, err := iterate(t, client(f.path), "")
	if !errors.Is(err, userdb.ErrTemp) || len(users) != 2 {
		t.Errorf("got %q, %v", users, err)
	}
}

func TestIterateStopsOnError(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(hs)
	for i := range 10 {
		fmt.Fprintf(&sb, "LIST\t1\tuser%d@example.com\n", i)
	}
	sb.WriteString("DONE\t1\t\n")
	f := serve(t, reply(t, sb.String()))
	stop := errors.New("stop")
	n := 0
	err := client(f.path).Iterate(context.Background(), "", func(string) error {
		if n++; n == 3 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || n != 3 {
		t.Errorf("got %v after %d users", err, n)
	}
}

func TestIterateProtocolErrors(t *testing.T) {
	for _, tc := range []struct{ name, send string }{
		{"another ID", hs + "LIST\t9\talice@example.com\nDONE\t9\t\n"},
		{"unknown reply", hs + "USER\t1\talice@example.com\nDONE\t1\t\n"},
		{"LIST without a name", hs + "LIST\t1\n"},
		{"auth client socket", "VERSION\t1\t3\nSPID\t54\nCUID\t7\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := serve(t, reply(t, tc.send))
			users, err := iterate(t, client(f.path), "")
			if !errors.Is(err, userdb.ErrTemp) {
				t.Errorf("got %q, %v", users, err)
			}
		})
	}
}

func TestIterateSkipsEmptyName(t *testing.T) {
	f := serve(t, reply(t, hs+"LIST\t1\t\nLIST\t1\tbob@example.com\nDONE\t1\t\n"))
	users, err := iterate(t, client(f.path), "")
	if err != nil || !slices.Equal(users, []string{"bob@example.com"}) {
		t.Errorf("got %q, %v", users, err)
	}
}

func TestIterateTimeoutPerRead(t *testing.T) {
	slow := func(gap time.Duration) func(net.Conn) {
		return func(c net.Conn) {
			write(t, c, hs)
			for i := range 8 {
				time.Sleep(gap)
				write(t, c, fmt.Sprintf("LIST\t1\tuser%d@example.com\n", i))
			}
			write(t, c, "DONE\t1\t\n")
		}
	}
	c := &userdb.Client{Path: serve(t, slow(100*time.Millisecond)).path, Timeout: 400 * time.Millisecond}
	if users, err := iterate(t, c, ""); err != nil || len(users) != 8 {
		t.Errorf("100ms between lines: %d users, %v", len(users), err)
	}
	c.Path = serve(t, slow(800*time.Millisecond)).path
	if _, err := iterate(t, c, ""); !errors.Is(err, userdb.ErrTemp) {
		t.Errorf("800ms between lines: %v", err)
	}
}

func TestIterateContext(t *testing.T) {
	f := serve(t, hang(t))
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := (&userdb.Client{Path: f.path, Timeout: time.Minute}).Iterate(ctx, "", func(string) error { return nil })
	if !errors.Is(err, userdb.ErrTemp) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestIterateNULMask(t *testing.T) {
	s := labUsers(t)
	users, err := iterate(t, client(s.Path), "a\x00*")
	if err != nil || users != nil || len(s.Requests()) != 0 {
		t.Errorf("got %q, %v, requests %q", users, err, s.Requests())
	}
}

func TestIterateServerFail(t *testing.T) {
	s := labUsers(t)
	s.Fail(true)
	if _, err := iterate(t, client(s.Path), ""); !errors.Is(err, userdb.ErrTemp) {
		t.Errorf("got %v", err)
	}
}
