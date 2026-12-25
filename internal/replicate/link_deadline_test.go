package replicate

import (
	"net"
	"sync"
	"testing"
	"time"
)

// recordListener notes every write deadline set on the connections it accepts.
type recordListener struct {
	net.Listener
	mu  sync.Mutex
	set []time.Time
}

func (l *recordListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &recordConn{Conn: c, l: l}, nil
}

func (l *recordListener) deadlines() []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]time.Time(nil), l.set...)
}

type recordConn struct {
	net.Conn
	l *recordListener
}

func (c *recordConn) note(t time.Time) {
	c.l.mu.Lock()
	c.l.set = append(c.l.set, t)
	c.l.mu.Unlock()
}

func (c *recordConn) SetWriteDeadline(t time.Time) error {
	c.note(t)
	return c.Conn.SetWriteDeadline(t)
}

func (c *recordConn) SetDeadline(t time.Time) error {
	c.note(t)
	return c.Conn.SetDeadline(t)
}

// Every write on a link connection has a deadline: one that net/http clears becomes
// the listener's write bound, and a reply gets the server's write timeout.
func TestLinkConnectionsHaveAWriteDeadline(t *testing.T) {
	a, b, _ := newPair(t, pairOpts{})
	rl := &recordListener{Listener: a.ln}
	a.ln = rl
	start := time.Now()
	a.start()
	b.start()
	waitLinked(t, a, b)
	set := rl.deadlines()
	if len(set) == 0 {
		t.Fatal("no write deadline was set on a link connection")
	}
	reply := false
	for _, d := range set {
		if d.IsZero() {
			t.Fatalf("a link connection's write deadline was cleared: %v", set)
		}
		if w := d.Sub(start); w >= linkWriteTimeout-time.Second && w <= linkWriteTimeout+10*time.Second {
			reply = true
		}
	}
	if !reply {
		t.Fatalf("write deadlines %v from the start, want one the server's write timeout %s ahead", set, linkWriteTimeout)
	}
}
