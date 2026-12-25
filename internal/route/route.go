package route

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"

	"go.yaml.in/yaml/v3"
)

var (
	ErrNoRoute        = errors.New("user has no route")
	ErrUnknownBackend = errors.New("route names an unknown backend")
)

type Backend struct {
	ID      string
	Address string
}

type Router interface {
	Route(user string) (Backend, error)
}

// EpochRouter also gives the generation of the table that routed the user. The
// routing table's generation is every user's epoch.
type EpochRouter interface {
	RouteEpoch(user string) (Backend, uint64, error)
}

// NowRouter routes from what this proxy has now: it never waits and never asks the
// leader.
type NowRouter interface {
	RouteNow(user string) (Backend, error)
}

// Now routes user with r's RouteNow, or with its Route when r has none.
func Now(r Router, user string) (Backend, error) {
	if nr, ok := r.(NowRouter); ok {
		return nr.RouteNow(user)
	}
	return r.Route(user)
}

type Static struct {
	table atomic.Pointer[table]
	gen   atomic.Uint64
}

type table struct {
	users    map[string]string
	backends map[string]Backend
	gen      uint64
}

// DefaultKey names the backend for users the routing file does not list.
const DefaultKey = "*"

func NormalizeUser(u string) string { return strings.ToLower(u) }

func (s *Static) Route(user string) (Backend, error) {
	b, _, err := s.RouteEpoch(user)
	return b, err
}

// RouteEpoch routes from one table and returns that table's generation with the route.
func (s *Static) RouteEpoch(user string) (Backend, uint64, error) {
	t := s.table.Load()
	if t == nil {
		return Backend{}, 0, ErrNoRoute
	}
	b, err := t.route(user)
	return b, t.gen, err
}

func (t *table) route(user string) (Backend, error) {
	id, ok := t.users[NormalizeUser(user)]
	if !ok {
		id, ok = t.users[DefaultKey]
	}
	if !ok {
		return Backend{}, ErrNoRoute
	}
	b, ok := t.backends[id]
	if !ok {
		return Backend{}, fmt.Errorf("%w %q", ErrUnknownBackend, id)
	}
	return b, nil
}

// Targets that name no backend stay in the table and fail at login. Every Set starts a
// new generation.
func (s *Static) Set(users map[string]string, backends []Backend) []string {
	t := &table{users: users, backends: map[string]Backend{}, gen: s.gen.Add(1)}
	for _, b := range backends {
		t.backends[b.ID] = b
	}
	var unknown []string
	seen := map[string]bool{}
	for _, id := range users {
		if _, ok := t.backends[id]; !ok && !seen[id] {
			seen[id] = true
			unknown = append(unknown, id)
		}
	}
	s.table.Store(t)
	return unknown
}

// Gen is the generation of the table in use, 0 before the first Set.
func (s *Static) Gen() uint64 {
	if t := s.table.Load(); t != nil {
		return t.gen
	}
	return 0
}

func CheckDefault(users map[string]string, backends []Backend) error {
	id, ok := users[DefaultKey]
	if !ok {
		return nil
	}
	for _, b := range backends {
		if b.ID == id {
			return nil
		}
	}
	return fmt.Errorf("the default route %q names backend %q, which is not in backend.static", DefaultKey, id)
}

func (s *Static) Len() int {
	if t := s.table.Load(); t != nil {
		return len(t.users)
	}
	return 0
}

func LoadFile(path string) (map[string]string, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the operator's path, opened as written, as Dovecot does; filepath.Clean would open another file after a symlink
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

func Parse(data []byte) (map[string]string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	out := map[string]string{}
	if doc.Kind == 0 {
		return out, nil
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, errors.New("routing file is not one YAML document")
	}
	m := doc.Content[0]
	if m.Kind == yaml.ScalarNode && m.Tag == "!!null" {
		return out, nil
	}
	if m.Kind != yaml.MappingNode {
		return nil, errors.New("routing file is not a map of user to backend id")
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if k.Kind != yaml.ScalarNode || v.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("line %d: user and backend id must be plain values", k.Line)
		}
		user := NormalizeUser(strings.TrimSpace(k.Value))
		id := strings.TrimSpace(v.Value)
		if user == "" || id == "" {
			return nil, fmt.Errorf("line %d: empty user or backend id", k.Line)
		}
		if prev, ok := out[user]; ok {
			return nil, fmt.Errorf("line %d: user %s is listed twice (first as %s)", k.Line, user, prev)
		}
		out[user] = id
	}
	return out, nil
}
