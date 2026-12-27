package frontend

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"dovproxy/internal/doveconf"
	"dovproxy/internal/ossl"
)

// configError is a login the proxy refuses because of its own or the destination's
// configuration, LOGIN_PROXY_FAILURE_TYPE_INTERNAL_CONFIG or _REMOTE_CONFIG.
type configError struct{ msg string }

func (e *configError) Error() string { return e.msg }

// DirectHosts is the login proxy's record of each direct host (login_proxy_state):
// when a connect to it last worked and last failed, and how many connects to it are
// under way.
type DirectHosts struct {
	mu   sync.Mutex
	recs map[netip.AddrPort]*directRec
	now  func() time.Time
}

type directRec struct {
	lastSuccess, lastFailure time.Time
	waiting                  int
}

// directConnect is one connect to a direct host.
type directConnect struct {
	h       *DirectHosts
	rec     *directRec
	created time.Time
	done    bool
}

func NewDirectHosts() *DirectHosts {
	return &DirectHosts{recs: map[netip.AddrPort]*directRec{}, now: time.Now}
}

// begin is login_proxy_connect's check before a connect: a host that has been down
// for more than after, while another connect to it is under way, fails at once.
// after 0 never fails.
func (h *DirectHosts) begin(ap netip.AddrPort, after time.Duration) (*directConnect, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	rec := h.recs[ap]
	if rec == nil {
		rec = &directRec{}
		h.recs[ap] = rec
	}
	rec.waiting++
	if rec.lastSuccess.IsZero() {
		rec.lastSuccess = time.Unix(now.Unix()-1, 0)
	}
	var down int64
	if rec.lastFailure.After(rec.lastSuccess) {
		down = rec.lastFailure.Sub(rec.lastSuccess).Milliseconds() / 1000
	}
	if secs := int64(after / time.Second); secs != 0 && down > secs && rec.waiting > 1 {
		rec.waiting--
		return nil, textError(fmt.Sprintf("Host has been down for %d secs (last success was %d)", down, rec.lastSuccess.Unix()))
	}
	return &directConnect{h: h, rec: rec, created: now}, nil
}

// connected is proxy_wait_connect's record of a connect that worked.
func (c *directConnect) connected() {
	c.h.mu.Lock()
	defer c.h.mu.Unlock()
	if !c.done {
		c.done = true
		c.rec.lastSuccess = c.h.now()
		c.rec.waiting--
	}
}

// failed is proxy_fail_connect: a failure counts unless a connect worked since this
// one started.
func (c *directConnect) failed() {
	c.h.mu.Lock()
	defer c.h.mu.Unlock()
	if !c.done {
		c.done = true
		if !c.created.Before(c.rec.lastSuccess) {
			c.rec.lastFailure = c.h.now()
		}
		c.rec.waiting--
	}
}

// DirectTLS holds the ssl_client settings a login process's proxy uses for ssl and
// starttls, read with doveconf for each protocol at first use and kept until the
// next load.
type DirectTLS struct {
	Runner doveconf.Runner
	mu     sync.Mutex
	sets   map[string]*ossl.ClientSettings
}

func NewDirectTLS(r doveconf.Runner) *DirectTLS {
	return &DirectTLS{Runner: r, sets: map[string]*ossl.ClientSettings{}}
}

// proxyTLSKeys are the settings io_stream_autocreate_ssl_client takes, without
// ssl_client_ca_dir, which login_proxy_starttls drops.
var proxyTLSKeys = []string{setSSLClientRequireValidCert, setSSLClientCAFile, setSSLClientCertFile,
	setSSLClientKeyFile, "ssl_client_key_password", "ssl_cipher_list", "ssl_min_protocol", "ssl_cipher_suites",
	"ssl_curve_list", "ssl_options", "ssl_peer_certificate_fingerprint_hash", "ssl_crypto_device"}

// settings are the ssl_client settings of the login process for proto. A setting in
// an ssl_client { } block wins, an empty one included, then one set outside it, then
// the block's default, then the default. doveconf -N prints every setting that was
// set, with the block's ssl_client_ prefix cut off, and -d the defaults. A file
// setting's content is read here.
func (d *DirectTLS) settings(ctx context.Context, proto string) (ossl.ClientSettings, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if s := d.sets[proto]; s != nil {
		return *s, nil
	}
	run := func(args ...string) (*doveconf.Block, error) {
		out, err := d.Runner.Run(ctx, args...)
		if err != nil {
			return nil, err
		}
		return doveconf.Parse(out)
	}
	filter := "protocol=" + proto
	set, err := run("-N", "-P", "-f", filter)
	if err != nil {
		return ossl.ClientSettings{}, err
	}
	defs, err := run(append([]string{"-d", "-P", "-f", filter, "ssl_client/"}, proxyTLSKeys...)...)
	if err != nil {
		return ossl.ClientSettings{}, err
	}
	vals := map[string]string{}
	for _, key := range proxyTLSKeys {
	levels:
		for _, b := range []*doveconf.Block{set, defs} {
			if c := b.Child("ssl_client", ""); c != nil {
				for _, k := range []string{key, strings.TrimPrefix(key, "ssl_client_")} {
					if v, ok := c.Get(k); ok {
						vals[key] = v
						break levels
					}
				}
			}
			if v, ok := b.Get(key); ok {
				vals[key] = v
				break
			}
		}
	}
	s := ossl.ClientSettings{Verify: vals["ssl_client_require_valid_cert"] == "yes", KeyPassword: vals["ssl_client_key_password"],
		MinProtocol: vals["ssl_min_protocol"], CipherList: vals["ssl_cipher_list"], CipherSuites: vals["ssl_cipher_suites"],
		CurveList: vals["ssl_curve_list"], CertHashAlgo: vals["ssl_peer_certificate_fingerprint_hash"],
		CryptoDevice: vals["ssl_crypto_device"], Tickets: true}
	for _, f := range []struct {
		key string
		to  *string
	}{{setSSLClientCAFile, &s.CA}, {setSSLClientCertFile, &s.Cert}, {setSSLClientKeyFile, &s.Key}} {
		path := vals[f.key]
		if path == "" {
			continue
		}
		data, err := os.ReadFile(path) // #nosec G304 -- the operator's path, opened as written, as Dovecot does; filepath.Clean would open another file after a symlink
		if err != nil {
			return ossl.ClientSettings{}, fmt.Errorf("%s: %w", f.key, err)
		}
		*f.to = string(data)
	}
	// ssl_options as ssl_settings_check reads it; doveconf refuses an unknown flag.
	for _, opt := range strings.FieldsFunc(vals["ssl_options"], func(c rune) bool { return c == ' ' || c == ',' }) {
		switch strings.ToLower(opt) {
		case "compression":
			s.Compression = true
		case "no_ticket":
			s.Tickets = false
		}
	}
	d.sets[proto] = &s
	return s, nil
}

// tlsConn is a TLS connection to a direct host through ossl's client, which works on
// memory buffers: bytes from the host come from r, which reads the socket, and bytes
// for it go to the socket. Read and Write may run at the same time.
type tlsConn struct {
	net.Conn
	r  io.Reader
	cl *ossl.Client
	// mu guards cl. fed counts the reads of r that fed cl, and cond tells a goroutine
	// waiting for one that it happened.
	mu     sync.Mutex
	cond   *sync.Cond
	fed    uint64
	closed bool
	// rmu is held by the one goroutine that reads r. pending is what cl produced and no
	// goroutine has written yet, in order; queued and written count the chunks put in
	// and taken out. wmu is held by the goroutine that writes them to the socket, which
	// never waits for it while it holds mu, so Close never waits behind a blocked write.
	rmu     sync.Mutex
	wmu     sync.Mutex
	pending [][]byte
	queued  uint64
	written uint64
	buf     []byte
}

func newTLSConn(c net.Conn, r io.Reader, cl *ossl.Client) *tlsConn {
	t := &tlsConn{Conn: c, r: r, cl: cl, buf: make([]byte, 16*1024)}
	t.cond = sync.NewCond(&t.mu)
	return t
}

// flushUnlock queues what cl wrote, releases t.mu, which the caller holds, and sends
// the queue up to that output.
func (t *tlsConn) flushUnlock() error {
	if out := t.cl.Output(); len(out) > 0 {
		t.pending = append(t.pending, out)
		t.queued++
	}
	mine, sent := t.queued, t.written >= t.queued
	t.mu.Unlock()
	if sent {
		return nil
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	for {
		t.mu.Lock()
		if t.written >= mine {
			t.mu.Unlock()
			return nil
		}
		out := t.pending[0]
		t.pending = t.pending[1:]
		t.written++
		t.mu.Unlock()
		if _, err := t.Conn.Write(out); err != nil {
			return err
		}
	}
}

// more waits for bytes from the host: it reads r, or waits for the read another
// goroutine has under way.
func (t *tlsConn) more() error {
	t.mu.Lock()
	gen := t.fed
	t.mu.Unlock()
	if !t.rmu.TryLock() {
		t.mu.Lock()
		for t.fed == gen && !t.closed {
			t.cond.Wait()
		}
		t.mu.Unlock()
		return nil
	}
	defer t.rmu.Unlock()
	n, err := t.r.Read(t.buf)
	t.mu.Lock()
	if n > 0 && !t.closed {
		if ferr := t.cl.Feed(t.buf[:n]); ferr != nil {
			n, err = 0, ferr
		}
	}
	t.fed++
	t.cond.Broadcast()
	t.mu.Unlock()
	if n > 0 {
		return nil
	}
	return err
}

// handshake runs the TLS handshake. tls reports an error of the handshake itself, not
// of the socket.
func (t *tlsConn) handshake() (tls bool, err error) {
	for {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return false, net.ErrClosed
		}
		done, err := t.cl.Handshake()
		ferr := t.flushUnlock()
		switch {
		case err != nil:
			return true, err
		case ferr != nil:
			return false, ferr
		case done:
			return false, nil
		}
		if err := t.more(); err != nil {
			return false, err
		}
	}
}

func (t *tlsConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return 0, net.ErrClosed
		}
		n, err := t.cl.Read(b)
		ferr := t.flushUnlock()
		if n > 0 || err != nil {
			return n, err
		}
		if ferr != nil {
			return 0, ferr
		}
		if err := t.more(); err != nil {
			return 0, err
		}
	}
}

func (t *tlsConn) Write(b []byte) (int, error) {
	total := 0
	for total < len(b) {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return total, net.ErrClosed
		}
		n, err := t.cl.Write(b[total:])
		ferr := t.flushUnlock()
		total += n
		if err != nil {
			return total, err
		}
		if ferr != nil {
			return total, ferr
		}
		if n == 0 {
			if err := t.more(); err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

// Close sends close_notify when no write is under way, as Dovecot's shutdown on
// destroy does, and closes the socket.
func (t *tlsConn) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	t.cl.Shutdown()
	out := t.cl.Output()
	t.cl.Free()
	t.cond.Broadcast()
	idle := len(t.pending) == 0
	t.mu.Unlock()
	if len(out) > 0 && idle && t.wmu.TryLock() {
		_ = t.SetWriteDeadline(time.Now().Add(noticeWait))
		_, _ = t.Conn.Write(out)
		t.wmu.Unlock()
	}
	return t.Conn.Close()
}

// directTLS makes the client login_proxy_starttls makes for t's host and runs its
// handshake on c, reading from r. A certificate the client refuses is a configuration
// failure, as login_proxy_failed_because_invalid_cert makes it.
func (s *Session) directTLS(ctx context.Context, c net.Conn, r io.Reader, t *target) (net.Conn, error) {
	if s.cfg.DirectTLS == nil {
		return nil, &tempError{"Failed to create SSL client: no ssl_client settings"}
	}
	set, err := s.cfg.DirectTLS.settings(ctx, s.ln.Proto)
	var cl *ossl.Client
	if err == nil {
		set.Host = t.f.Host
		cl, err = ossl.NewProxyClient(set, appProtocols[s.ln.Proto], t.f.AnyCert)
	}
	if err != nil {
		return nil, &tempError{"Failed to create SSL client: " + err.Error()}
	}
	tc := newTLSConn(c, r, cl)
	if hs, err := tc.handshake(); err != nil {
		refused := hs && cl.CertRefused()
		_ = tc.Close()
		if refused {
			return nil, &configError{"Failed to start SSL handshake: " + err.Error()}
		}
		return nil, &tempError{"Failed to start SSL handshake: " + err.Error()}
	}
	return tc, nil
}
