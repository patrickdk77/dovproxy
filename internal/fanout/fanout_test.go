package fanout

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
	"dovproxy/internal/userdb/userdbtest"
)

func TestMatch(t *testing.T) {
	for _, c := range []struct {
		s, mask string
		want    bool
	}{
		{"alice@example.com", "*", true},
		{"alice@example.com", "*.com", true},
		{"alice@example.com", "*.net", false},
		{"ALICE@Example.COM", "alice@example.com", true},
		{"alice@example.com", "a?ice@*", true},
		{"alice@example.com", "a?ce@*", false},
		{"alice@example.com", "*@*", true},
		{"alice@example.com", "**a*e**", true},
		{"alice@example.com", "alice", false},
		{"", "*", true},
		{"", "**", true},
		{"", "?", false},
		{"", "", true},
		{"a", "", false},
		{"abcabd", "*abd", true},
		{"abcab", "*abd", false},
	} {
		if got := Match(c.s, c.mask); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.s, c.mask, got, c.want)
		}
	}
}

func TestUsersUnion(t *testing.T) {
	m := map[string]userdb.Reply{}
	for _, u := range []string{"Carol@example.net", "bob@example.com", "alice@example.com", "carol@example.net"} {
		m[u] = userdb.Reply{User: u}
	}
	srv := userdbtest.NewServer(t, m)
	db := &userdb.Client{Path: srv.Path, Timeout: 5 * time.Second}
	known := []string{"carol@example.net", "dave@example.com", "erin@example.net"}
	got, err := Users(context.Background(), db, known, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"alice@example.com", "bob@example.com", "Carol@example.net", "dave@example.com", "erin@example.net"}
	if !slices.Equal(got, want) {
		t.Errorf("all users %q, want %q", got, want)
	}
	got, err = Users(context.Background(), db, known, "*.net")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"Carol@example.net", "erin@example.net"}; !slices.Equal(got, want) {
		t.Errorf("*.net %q, want %q", got, want)
	}
	if got := srv.Requests(); !slices.Equal(got, []string{"LIST\t1\tuser=*", "LIST\t1\tuser=*.net"}) {
		t.Errorf("auth-userdb got %q", got)
	}
	srv.Fail(true)
	if _, err := Users(context.Background(), db, known, ""); err == nil {
		t.Error("a failed listing gave users")
	}
}

type mapRouter map[string]route.Backend

func (m mapRouter) Route(u string) (route.Backend, error) {
	if b, ok := m[u]; ok {
		return b, nil
	}
	return route.Backend{}, route.ErrNoRoute
}

func TestRunPerBackendLimit(t *testing.T) {
	a, b := route.Backend{ID: "a"}, route.Backend{ID: "b"}
	r := mapRouter{}
	users := make([]string, 0, 21)
	for i := range 20 {
		u := string(rune('a'+i)) + "@example.com"
		users = append(users, u)
		r[u] = a
		if i%2 == 1 {
			r[u] = b
		}
	}
	users = append(users, "nobody@example.com")
	var mu sync.Mutex
	running, peak := map[string]int{}, map[string]int{}
	var got []Result[string]
	Run(context.Background(), Options[string]{Router: r, PerBackend: 3, Do: func(_ context.Context, u string, be route.Backend) (string, error) {
		mu.Lock()
		running[be.ID]++
		peak[be.ID] = max(peak[be.ID], running[be.ID])
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		running[be.ID]--
		mu.Unlock()
		return u + "@" + be.ID, nil
	}}, users, func(res Result[string]) { got = append(got, res) })
	if peak["a"] != 3 || peak["b"] != 3 {
		t.Errorf("peak running per backend %v, want 3 on each", peak)
	}
	if len(got) != len(users) {
		t.Fatalf("%d results for %d users", len(got), len(users))
	}
	seen := map[string]int{}
	for _, res := range got {
		seen[res.User]++
		if res.User == "nobody@example.com" {
			var te *TempError
			if !errors.As(res.Err, &te) || res.Backend != "" {
				t.Errorf("unroutable user: %+v", res)
			}
			continue
		}
		if res.Err != nil || res.Value != res.User+"@"+r[res.User].ID {
			t.Errorf("result %+v", res)
		}
	}
	for _, u := range users {
		if seen[u] != 1 {
			t.Errorf("%s reached %d times", u, seen[u])
		}
	}
}

func TestRunGoesOnAfterFailures(t *testing.T) {
	r := mapRouter{"a@example.com": {ID: "x"}, "b@example.com": {ID: "x"}, "c@example.com": {ID: "y"}}
	var calls atomic.Int32
	var errs, oks int
	Run(context.Background(), Options[int]{Router: r, PerBackend: 1, Do: func(_ context.Context, u string, _ route.Backend) (int, error) {
		calls.Add(1)
		if u == "a@example.com" {
			return 0, errors.New("backend gone")
		}
		return 1, nil
	}}, []string{"z@example.com", "a@example.com", "b@example.com", "c@example.com"}, func(res Result[int]) {
		if res.Err != nil {
			errs++
		} else {
			oks++
		}
	})
	if calls.Load() != 3 || errs != 2 || oks != 2 {
		t.Errorf("calls %d, errors %d, ok %d", calls.Load(), errs, oks)
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	r := mapRouter{}
	users := make([]string, 0, 10)
	for i := range 10 {
		u := string(rune('a'+i)) + "@example.com"
		users = append(users, u)
		r[u] = route.Backend{ID: "x"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	var ran atomic.Int32
	var canceled int
	Run(ctx, Options[int]{Router: r, PerBackend: 1, Do: func(context.Context, string, route.Backend) (int, error) {
		if ran.Add(1) == 2 {
			cancel()
		}
		return 0, nil
	}}, users, func(res Result[int]) {
		if errors.Is(res.Err, context.Canceled) {
			canceled++
		}
	})
	if ran.Load() != 2 || canceled != 8 {
		t.Errorf("ran %d, canceled %d", ran.Load(), canceled)
	}
}

// A run whose context has ended routes no user: a cluster router would give each
// unassigned one a first contact.
func TestRunRoutesNothingAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var routed atomic.Int32
	var canceled int
	Run(ctx, Options[int]{Router: routerFunc(func(string) (route.Backend, error) {
		routed.Add(1)
		return route.Backend{ID: "x"}, nil
	}), Do: func(context.Context, string, route.Backend) (int, error) { return 0, nil }},
		[]string{"a@example.com", "b@example.com", "c@example.com"}, func(res Result[int]) {
			if errors.Is(res.Err, context.Canceled) {
				canceled++
			}
		})
	if routed.Load() != 0 || canceled != 3 {
		t.Errorf("routed %d users, %d canceled", routed.Load(), canceled)
	}
}

type routerFunc func(string) (route.Backend, error)

func (f routerFunc) Route(u string) (route.Backend, error) { return f(u) }

// countingRouter moves a user to mail2 after its first route, as a move or a reload of
// the routing file during the run does. It gives moved@example.com's second route only
// once slowStarted is closed, so that user reaches its command while slow@example.com's
// command runs on mail2.
type countingRouter struct {
	mu          sync.Mutex
	n           map[string]int
	slowStarted chan struct{}
}

func (r *countingRouter) Route(u string) (route.Backend, error) {
	r.mu.Lock()
	r.n[u]++
	n := r.n[u]
	r.mu.Unlock()
	if u == "moved@example.com" && n > 1 {
		<-r.slowStarted
		return route.Backend{ID: "mail2"}, nil
	}
	if u == "gone@example.com" && n > 1 {
		return route.Backend{}, route.ErrNoRoute
	}
	if u == "slow@example.com" {
		return route.Backend{ID: "mail2"}, nil
	}
	return route.Backend{ID: "mail1"}, nil
}

// A user is routed again right before its command, so a change during the run sends it
// to its new backend, where it waits for that backend's limit, or gives it a temp
// failure when it has no route any more.
func TestRunRoutesAgainBeforeTheCommand(t *testing.T) {
	r := &countingRouter{n: map[string]int{}, slowStarted: make(chan struct{})}
	var mu sync.Mutex
	ran := map[string]string{}
	running, peak := map[string]int{}, map[string]int{}
	var tempErr []string
	Run(t.Context(), Options[int]{Router: r, PerBackend: 1, Do: func(_ context.Context, u string, b route.Backend) (int, error) {
		mu.Lock()
		ran[u] = b.ID
		running[b.ID]++
		peak[b.ID] = max(peak[b.ID], running[b.ID])
		mu.Unlock()
		if u == "slow@example.com" {
			close(r.slowStarted)
			time.Sleep(300 * time.Millisecond)
		}
		mu.Lock()
		running[b.ID]--
		mu.Unlock()
		return 0, nil
	}}, []string{"slow@example.com", "a@example.com", "moved@example.com", "gone@example.com"}, func(res Result[int]) {
		var te *TempError
		if errors.As(res.Err, &te) {
			tempErr = append(tempErr, res.User)
		}
	})
	if ran["moved@example.com"] != "mail2" || ran["a@example.com"] != "mail1" {
		t.Errorf("ran %v", ran)
	}
	if _, ok := ran["gone@example.com"]; ok || len(tempErr) != 1 || tempErr[0] != "gone@example.com" {
		t.Errorf("gone: ran %v, temp failures %v", ran, tempErr)
	}
	if peak["mail2"] != 1 {
		t.Errorf("mail2 ran %d users at once with a limit of 1", peak["mail2"])
	}
}
