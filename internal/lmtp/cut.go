package lmtp

import (
	"context"
	"net"
	"sync"

	"dovproxy/internal/backend"
)

// Cuts holds the backend connections of the LMTP sessions, dialing or open, by backend,
// so that Cut can end them all when their backend is confirmed dead. A nil *Cuts holds
// none.
type Cuts struct {
	mu sync.Mutex
	m  map[string]map[*cutEntry]struct{}
}

type cutEntry struct{ cancel context.CancelFunc }

// track registers a connection to backend id. The context ends when Cut cuts the
// backend; done removes the connection.
func (c *Cuts) track(id string) (cut context.Context, done func()) {
	if c == nil {
		return context.Background(), func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &cutEntry{cancel: cancel}
	c.mu.Lock()
	if c.m == nil {
		c.m = map[string]map[*cutEntry]struct{}{}
	}
	if c.m[id] == nil {
		c.m[id] = map[*cutEntry]struct{}{}
	}
	c.m[id][e] = struct{}{}
	c.mu.Unlock()
	return ctx, func() {
		c.mu.Lock()
		if set := c.m[id]; set != nil {
			delete(set, e)
			if len(set) == 0 {
				delete(c.m, id)
			}
		}
		c.mu.Unlock()
		cancel()
	}
}

// Cut ends every connection to backend id: a dial fails, and an open connection is
// shut down both ways, so its session fails as on a connection the backend lost. It
// returns how many it ended.
func (c *Cuts) Cut(id string) int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	set := c.m[id]
	delete(c.m, id)
	c.mu.Unlock()
	for e := range set {
		e.cancel()
	}
	return len(set)
}

// shutdown ends both directions of c's socket without closing it, so a read waiting on
// c sees the end of the stream and a write fails; its owner still closes it.
func shutdown(c net.Conn) {
	c = backend.Raw(c)
	if hc, ok := c.(interface {
		CloseRead() error
		CloseWrite() error
	}); ok {
		_ = hc.CloseRead()
		_ = hc.CloseWrite()
		return
	}
	_ = c.Close()
}
