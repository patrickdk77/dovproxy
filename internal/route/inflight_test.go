package route

import (
	"errors"
	"testing"
)

// nowRouter's Route gives route and its RouteNow gives now, and RouteNow notes the
// count f has for the user when it runs.
type nowRouter struct {
	route, now Backend
	err        error
	f          *InFlight
	counted    []int
}

func (r *nowRouter) Route(string) (Backend, error) { return r.route, nil }

func (r *nowRouter) RouteNow(user string) (Backend, error) {
	r.counted = append(r.counted, r.f.Count(user))
	return r.now, r.err
}

// HoldAt keeps its hold only when the route it checks under the hold gives the backend
// the caller routed to; a route that changed or failed since lets the hold go.
func TestHoldAt(t *testing.T) {
	b1, b2 := Backend{ID: "b1", Address: "192.0.2.11"}, Backend{ID: "b2", Address: "192.0.2.12"}
	for _, c := range []struct {
		name string
		now  Backend
		err  error
		ok   bool
	}{
		{"unchanged", b1, nil, true},
		{"moved", b2, nil, false},
		{"in a move", Backend{}, ErrMoving, false},
	} {
		f := &InFlight{}
		r := &nowRouter{route: b1, now: c.now, err: c.err, f: f}
		done, ok := f.HoldAt(r, "Alice@example.com", b1)
		if ok != c.ok || len(r.counted) != 1 || r.counted[0] != 1 {
			t.Errorf("%s: ok %v, counted %v at the check", c.name, ok, r.counted)
		}
		want := 0
		if c.ok {
			want = 1
		}
		if n := f.Count("alice@example.com"); n != want {
			t.Errorf("%s: count %d after HoldAt, want %d", c.name, n, want)
		}
		done()
		done()
		if n := f.Count("alice@example.com"); n != 0 {
			t.Errorf("%s: count %d after done", c.name, n)
		}
	}
	var static Static
	static.Set(map[string]string{"alice@example.com": "b1"}, []Backend{b1, b2})
	f := &InFlight{}
	if done, ok := f.HoldAt(&static, "alice@example.com", b1); !ok || f.Count("alice@example.com") != 1 {
		t.Errorf("a router without RouteNow: ok %v, count %d", ok, f.Count("alice@example.com"))
	} else {
		done()
	}
	if _, ok := f.HoldAt(&static, "alice@example.com", b2); ok || f.Count("alice@example.com") != 0 {
		t.Errorf("a router without RouteNow, other backend: ok %v, count %d", ok, f.Count("alice@example.com"))
	}
	var none *InFlight
	r := &nowRouter{route: b1, now: b2, err: errors.New("never asked"), f: none}
	if done, ok := none.HoldAt(r, "alice@example.com", b1); !ok || len(r.counted) != 0 {
		t.Errorf("a nil InFlight: ok %v, checked %d times", ok, len(r.counted))
	} else {
		done()
	}
}
