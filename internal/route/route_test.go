package route

import (
	"errors"
	"testing"
)

func TestParseAndRoute(t *testing.T) {
	users, err := Parse([]byte("Alice@Example.COM: mail1\nbob@example.com: mail2\nghost@example.com: mail9\n"))
	if err != nil {
		t.Fatal(err)
	}
	var s Static
	unknown := s.Set(users, []Backend{{ID: "mail1", Address: "192.0.2.11"}, {ID: "mail2", Address: "192.0.2.12"}})
	if len(unknown) != 1 || unknown[0] != "mail9" {
		t.Errorf("unknown = %v", unknown)
	}
	cases := []struct {
		user string
		want string
		err  error
	}{
		{"alice@example.com", "mail1", nil},
		{"ALICE@example.com", "mail1", nil},
		{"bob@example.com", "mail2", nil},
		{"carol@example.net", "", ErrNoRoute},
		{"ghost@example.com", "", ErrUnknownBackend},
	}
	for _, c := range cases {
		b, err := s.Route(c.user)
		if c.err != nil {
			if !errors.Is(err, c.err) {
				t.Errorf("%s: err %v, want %v", c.user, err, c.err)
			}
			if b.ID != "" {
				t.Errorf("%s: got backend %q with an error", c.user, b.ID)
			}
			continue
		}
		if err != nil || b.ID != c.want {
			t.Errorf("%s: got %q %v, want %q", c.user, b.ID, err, c.want)
		}
	}
}

func TestEmptyRouter(t *testing.T) {
	var s Static
	if _, err := s.Route("alice@example.com"); !errors.Is(err, ErrNoRoute) {
		t.Fatalf("err %v", err)
	}
	users, err := Parse([]byte(""))
	if err != nil || len(users) != 0 {
		t.Fatalf("empty file: %v %v", users, err)
	}
	users, err = Parse([]byte("# nobody yet\n"))
	if err != nil || len(users) != 0 {
		t.Fatalf("comment-only file: %v %v", users, err)
	}
}

func TestParseRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"list":             "- alice@example.com\n",
		"duplicate":        "alice@example.com: mail1\nALICE@example.com: mail2\n",
		"nested":           "alice@example.com:\n  backend: mail1\n",
		"empty backend id": "alice@example.com: ''\n",
		"bad yaml":         "alice@example.com: [\n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Route runs against Set under -race; each answer has to come from a single
// table, never a user from one and a backend address from the other.
func TestSetSwapsAtomically(t *testing.T) {
	var s Static
	tables := [2]struct {
		users    map[string]string
		backends []Backend
	}{
		{map[string]string{"alice@example.com": "mail1"}, []Backend{{ID: "mail1", Address: "192.0.2.11"}, {ID: "mail2", Address: "192.0.2.21"}}},
		{map[string]string{"alice@example.com": "mail2"}, []Backend{{ID: "mail1", Address: "192.0.2.12"}, {ID: "mail2", Address: "192.0.2.22"}}},
	}
	s.Set(tables[0].users, tables[0].backends)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2000; i++ {
			s.Set(tables[i%2].users, tables[i%2].backends)
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
		}
		b, err := s.Route("alice@example.com")
		if err != nil {
			t.Fatal(err)
		}
		if b != (Backend{"mail1", "192.0.2.11"}) && b != (Backend{"mail2", "192.0.2.22"}) {
			t.Fatalf("Route returned %+v, mixing two tables", b)
		}
	}
}

func TestDefaultRoute(t *testing.T) {
	users, err := Parse([]byte("alice@example.com: mail1\n\"*\": mail2\n"))
	if err != nil {
		t.Fatal(err)
	}
	backends := []Backend{{ID: "mail1", Address: "192.0.2.11"}, {ID: "mail2", Address: "192.0.2.12"}}
	if err := CheckDefault(users, backends); err != nil {
		t.Fatal(err)
	}
	var s Static
	s.Set(users, backends)
	for user, want := range map[string]string{"alice@example.com": "mail1", "Carol@Example.NET": "mail2", "nobody": "mail2"} {
		if b, err := s.Route(user); err != nil || b.ID != want {
			t.Errorf("%s: %v %v, want %s", user, b, err, want)
		}
	}
	if err := CheckDefault(users, backends[:1]); err == nil {
		t.Error("a default naming a backend not in backend.static passed")
	}
	if err := CheckDefault(map[string]string{"alice@example.com": "mail9"}, backends); err != nil {
		t.Errorf("a listed user's unknown backend is a warning, not a load error: %v", err)
	}
	s.Set(map[string]string{"alice@example.com": "mail1"}, backends)
	if _, err := s.Route("carol@example.net"); !errors.Is(err, ErrNoRoute) {
		t.Errorf("without a default an unlisted user has no route: %v", err)
	}
	if _, err := Parse([]byte("*: mail2\n")); err == nil {
		t.Error("an unquoted * is a YAML alias and must not load")
	}
}

func TestRouteEpoch(t *testing.T) {
	var s Static
	s.Set(map[string]string{"alice@example.com": "b1"}, []Backend{{ID: "b1", Address: "192.0.2.1"}})
	b, e1, err := s.RouteEpoch("Alice@example.com")
	if err != nil || b.ID != "b1" {
		t.Fatal(b, err)
	}
	s.Set(map[string]string{"alice@example.com": "b1"}, []Backend{{ID: "b1", Address: "192.0.2.1"}})
	if _, e2, _ := s.RouteEpoch("alice@example.com"); e2 == e1 {
		t.Fatal("a new table kept the generation")
	}
	if _, e, err := s.RouteEpoch("nobody@example.com"); err == nil || e == 0 {
		t.Fatalf("unrouted user: epoch %d err %v", e, err)
	}
}
