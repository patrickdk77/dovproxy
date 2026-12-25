package route

import "sync"

// InFlight counts the work in progress for each routing key, the lowercased user. The
// zero value is ready, and a nil *InFlight counts nothing.
type InFlight struct {
	mu sync.Mutex
	n  map[string]int
}

// Hold counts one more for user until the func it returns runs; that func takes the
// count back once, however often it is called.
func (f *InFlight) Hold(user string) func() {
	if f == nil {
		return func() {}
	}
	key := NormalizeUser(user)
	f.mu.Lock()
	if f.n == nil {
		f.n = map[string]int{}
	}
	f.n[key]++
	f.mu.Unlock()
	return sync.OnceFunc(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.n[key]--; f.n[key] <= 0 {
			delete(f.n, key)
		}
	})
}

// HoldAt holds key and then routes it with Now(r, key). ok is true only when that gives
// b with no error; otherwise the hold goes at once and done does nothing. A nil
// *InFlight holds nothing, checks nothing and gives ok true.
func (f *InFlight) HoldAt(r Router, key string, b Backend) (done func(), ok bool) {
	if f == nil {
		return func() {}, true
	}
	done = f.Hold(key)
	if now, err := Now(r, key); err != nil || now != b {
		done()
		return func() {}, false
	}
	return done, true
}

// Count is the work in progress for user.
func (f *InFlight) Count(user string) int {
	if f == nil {
		return 0
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n[NormalizeUser(user)]
}
