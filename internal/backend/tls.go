package backend

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"dovproxy/internal/kex"
)

// TLS is backend.tls on the side that connects: the CA certificates a backend's
// certificate must chain to, and the backend IDs that stay plaintext. A nil *TLS
// connects to every backend in plaintext.
type TLS struct {
	base      *tls.Config
	plaintext map[string]bool
	timeout   time.Duration
}

// TLSHolder holds backend.tls of the running config: a reload stores the new one, and
// each dial reads it. A nil *TLSHolder holds nil.
type TLSHolder struct{ p atomic.Pointer[TLS] }

// HoldTLS returns a holder of t.
func HoldTLS(t *TLS) *TLSHolder {
	h := &TLSHolder{}
	h.Store(t)
	return h
}

// Load is the TLS h holds.
func (h *TLSHolder) Load() *TLS {
	if h == nil {
		return nil
	}
	return h.p.Load()
}

// Store makes t the TLS h holds.
func (h *TLSHolder) Store(t *TLS) { h.p.Store(t) }

// NewTLS returns the TLS for roots, the backends in plaintext, and timeout, the bound
// of a handshake whose context has no deadline. Its connections share one session
// cache. Nil roots give nil.
func NewTLS(roots *x509.CertPool, plaintext []string, timeout time.Duration) *TLS {
	if roots == nil {
		return nil
	}
	t := &TLS{
		base: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, CurvePreferences: kex.Groups(),
			ClientSessionCache: tls.NewLRUClientSessionCache(0)},
		plaintext: map[string]bool{},
		timeout:   timeout,
	}
	for _, id := range plaintext {
		t.plaintext[id] = true
	}
	return t
}

// Config is the client config for backend id, with id as the server name, or nil
// when id connects in plaintext: with a nil t, an empty id or an id in plaintext.
func (t *TLS) Config(id string) *tls.Config {
	if t == nil || id == "" || t.plaintext[id] {
		return nil
	}
	c := t.base.Clone()
	c.ServerName = id
	return c
}

// Dial connects to addr with nd and, when t covers backend id, starts TLS there.
// nd's Timeout and Deadline bound the handshake as well as the connect.
func (t *TLS) Dial(ctx context.Context, nd *net.Dialer, id, addr string) (net.Conn, error) {
	return t.dial(ctx, nd, id, addr, nil)
}

func (t *TLS) dial(ctx context.Context, nd *net.Dialer, id, addr string, wrap func(net.Conn) net.Conn) (net.Conn, error) {
	cfg := t.Config(id)
	if cfg == nil {
		return nd.DialContext(ctx, "tcp", addr)
	}
	if nd.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, nd.Timeout)
		defer cancel()
	}
	if !nd.Deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, nd.Deadline)
		defer cancel()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.timeout)
		defer cancel()
	}
	raw, err := nd.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c := raw
	if wrap != nil {
		c = wrap(raw)
	}
	tc := tls.Client(c, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, &HandshakeError{ID: id, Err: err}
	}
	return &tlsConn{Conn: tc, raw: raw}, nil
}

// tlsConn is a TLS connection to a backend whose Close closes the socket under TLS
// and sends no close_notify, so a close never waits on a backend that stopped reading.
type tlsConn struct {
	net.Conn
	raw net.Conn
}

func (c *tlsConn) NetConn() net.Conn { return c.Conn }

func (c *tlsConn) Close() error { return c.raw.Close() }

// HandshakeError is a TLS handshake with a backend that failed.
type HandshakeError struct {
	ID  string
	Err error
}

func (e *HandshakeError) Error() string { return "TLS handshake: " + e.Err.Error() }

func (e *HandshakeError) Unwrap() error { return e.Err }

// Raw is the connection under c's TLS and the wrappers that give it with NetConn,
// the socket the dial made.
func Raw(c net.Conn) net.Conn {
	for {
		u, ok := c.(interface{ NetConn() net.Conn })
		if !ok {
			return c
		}
		c = u.NetConn()
	}
}

// Paced reports whether c's writes are bounded by progress below its TLS, as Dial
// does for a TLS backend.
func Paced(c net.Conn) bool {
	for {
		if _, ok := c.(*pacedConn); ok {
			return true
		}
		u, ok := c.(interface{ NetConn() net.Conn })
		if !ok {
			return false
		}
		c = u.NetConn()
	}
}

// pacedConn bounds a write by progress, as the frontend's progressConn does for a
// plaintext backend: each write to the socket gets a deadline of now plus d, and one
// that moved some bytes before the deadline goes on with a fresh one. A deadline set
// with SetWriteDeadline or SetDeadline takes over until it is cleared. It sits below
// TLS, because tls.Conn fails every write after one that timed out.
type pacedConn struct {
	net.Conn
	d    time.Duration
	mu   sync.Mutex
	hard time.Time
}

func (c *pacedConn) NetConn() net.Conn { return c.Conn }

func (c *pacedConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hard = t
	return c.Conn.SetWriteDeadline(t)
}

func (c *pacedConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hard = t
	return c.Conn.SetDeadline(t)
}

func (c *pacedConn) Write(b []byte) (int, error) {
	total := 0
	for {
		c.mu.Lock()
		paced := c.d > 0 && c.hard.IsZero()
		var err error
		if paced {
			err = c.Conn.SetWriteDeadline(time.Now().Add(c.d))
		}
		c.mu.Unlock()
		if err != nil {
			return total, err
		}
		n, err := c.Conn.Write(b[total:])
		total += n
		if err == nil || !paced || n == 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			return total, err
		}
	}
}
