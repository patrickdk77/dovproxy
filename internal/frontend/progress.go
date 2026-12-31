package frontend

import (
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"dovproxy/internal/backend"
)

// progressConn bounds a write by progress, not by its whole length: each write to the
// socket gets a deadline of now plus d, and a write that moved some bytes before the
// deadline goes on with a fresh one. Only a peer that takes nothing for d fails it.
// It sits below TLS, so tls.Conn never sees a timeout unless the peer stalled.
// A deadline set with SetWriteDeadline or SetDeadline takes over until it is cleared.
type progressConn struct {
	net.Conn
	mu   sync.Mutex
	d    time.Duration
	hard time.Time
}

func (c *progressConn) setProgress(d time.Duration) {
	c.mu.Lock()
	c.d = d
	c.mu.Unlock()
}

func (c *progressConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.hard = t
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func (c *progressConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.hard = t
	c.mu.Unlock()
	return c.Conn.SetDeadline(t)
}

func (c *progressConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	d, hard := c.d, c.hard
	c.mu.Unlock()
	if d <= 0 || !hard.IsZero() {
		return c.Conn.Write(b)
	}
	total := 0
	for {
		if err := c.Conn.SetWriteDeadline(time.Now().Add(d)); err != nil {
			return total, err
		}
		n, err := c.Conn.Write(b[total:])
		total += n
		if err == nil {
			return total, nil
		}
		if n > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		return total, err
	}
}

// backendProgress is d, the progress bound of the writes to backend connection c, or
// none when c bounds its writes below its TLS itself.
func backendProgress(c net.Conn, d time.Duration) time.Duration {
	if backend.Paced(c) {
		return 0
	}
	return d
}
