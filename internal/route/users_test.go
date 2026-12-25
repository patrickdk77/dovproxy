package route

import (
	"slices"
	"testing"
)

func TestUsersSkipsTheDefault(t *testing.T) {
	var s Static
	if s.Users() != nil {
		t.Error("users before the first Set")
	}
	s.Set(map[string]string{"bob@example.com": "b", DefaultKey: "a", "alice@example.com": "a"}, []Backend{{ID: "a"}, {ID: "b"}})
	if got := s.Users(); !slices.Equal(got, []string{"alice@example.com", "bob@example.com"}) {
		t.Errorf("users %q", got)
	}
}
