package cluster

import (
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// closeAlertWait is the write deadline crypto/tls gives its close alert.
const closeAlertWait = 5 * time.Second

// writeBoundListener sits below TLS on the RPC listener. On its connections a zero
// write deadline means now plus bound(). net/http clears the write deadline after
// the TLS handshake and after each request, and crypto/tls answers a client's
// KeyUpdate from inside a read, so without the bound a client that never reads
// could hold that write, its connection and the server's Close for as long as it
// stays connected. Once closing is set, the first write deadline set on a
// connection goes no further than closeAlertWait from when it is set, and no later
// one goes past that first one, so neither net/http nor a handler still at work can
// move a close alert's deadline out.
type writeBoundListener struct {
	net.Listener
	bound   func() time.Duration
	closing atomic.Bool
}

func (l *writeBoundListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &writeBoundConn{Conn: c, l: l}, nil
}

type writeBoundConn struct {
	net.Conn
	l     *writeBoundListener
	first atomic.Pointer[time.Time]
}

func (c *writeBoundConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *writeBoundConn) SetWriteDeadline(t time.Time) error {
	now := time.Now()
	if t.IsZero() {
		t = now.Add(c.l.bound())
	}
	if !c.l.closing.Load() {
		if err := c.Conn.SetWriteDeadline(t); err != nil || !c.l.closing.Load() {
			return err
		}
	}
	if last := now.Add(closeAlertWait); t.After(last) {
		t = last
	}
	d := t
	if !c.first.CompareAndSwap(nil, &d) {
		if first := *c.first.Load(); t.After(first) {
			t = first
		}
	}
	return c.Conn.SetWriteDeadline(t)
}

// WriteBoundListener puts ln behind the RPC listener's write bound, for another server
// that runs TLS over it: a zero write deadline on its connections means now plus
// bound(). closing sets the closing mark, after which a write deadline goes no further
// than closeAlertWait from when it is set, nor past the first one set after the mark.
func WriteBoundListener(ln net.Listener, bound func() time.Duration) (wrapped net.Listener, closing func()) {
	l := &writeBoundListener{Listener: ln, bound: bound}
	return l, func() { l.closing.Store(true) }
}

// rearm gives the RPC connection under w the wrapper's bound from now. A handler
// that holds its request through a run of applies calls it before each one, so
// crypto/tls's answer to a key update read during the run, and the reply after it,
// still go out. Once the proxy is closing it sets nothing, so the run can't hold
// Node.Close.
func (n *Node) rearm(w http.ResponseWriter) func() {
	rc := http.NewResponseController(w)
	return func() {
		if !n.rpcWrap.closing.Load() {
			_ = rc.SetWriteDeadline(time.Now().Add(n.rpcWrap.bound()))
		}
	}
}
