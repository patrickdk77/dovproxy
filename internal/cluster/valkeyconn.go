package cluster

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"dovproxy/internal/config"

	"github.com/valkey-io/valkey-go"
	"golang.org/x/time/rate"
)

// valkeySentinelRefresh is how often the client asks the sentinels for the primary
// again, in case it missed their announcement of a new one.
const valkeySentinelRefresh = 5 * time.Second

const valkeySentinelStale = 10 * time.Second

const (
	valkeySentinelDialsWarn = 100
	valkeySentinelDialsMax  = 3000
)

var errStoreClosed = errors.New("valkey: the store is closed")

// Valkey is one process's client for the valkey block, which the Raft store and the
// bans share, so the process keeps one set of connections to the sentinels and the
// primary. It connects on first use, and closes once its opener and every user let it
// go.
type Valkey struct {
	opt     valkey.ClientOption
	timeout time.Duration
	log     *slog.Logger

	mu        sync.Mutex
	c         valkey.Client
	closed    bool
	build     *valkeyBuild
	good      time.Time
	failed    bool
	resetting sync.Mutex
	dials     *atomic.Int64
	gone      chan struct{}

	// umu guards the users: refs counts the opener and each user, stops holds each
	// user's stop channel, and holds the locks a reset of the client takes first.
	umu    sync.Mutex
	refs   int
	stops  []<-chan struct{}
	holds  []sync.Locker
	opener sync.Once
}

// OpenValkey makes the client of the valkey block; it connects on first use. Close lets
// the opener's reference go.
func OpenValkey(v config.Valkey, log *slog.Logger) (*Valkey, error) {
	k := &Valkey{timeout: v.Timeout.Command, log: log, good: time.Now(), dials: new(atomic.Int64), refs: 1, gone: make(chan struct{})}
	opt := valkey.ClientOption{InitAddress: v.Addresses, Username: v.User, SelectDB: v.Database,
		Dialer: net.Dialer{Timeout: v.Timeout.Connect}, DisableCache: true}
	if v.PasswordFile != "" {
		if _, err := config.ReadSecret(v.PasswordFile); err != nil {
			return nil, fmt.Errorf("valkey.password_file: %w", err)
		}
		opt.AuthCredentialsFn = func(valkey.AuthCredentialsContext) (valkey.AuthCredentials, error) {
			p, err := config.ReadSecret(v.PasswordFile)
			return valkey.AuthCredentials{Username: v.User, Password: p}, err
		}
	}
	if v.TLS.CAFile != "" {
		t, err := valkeyTLS(v.TLS)
		if err != nil {
			return nil, err
		}
		opt.TLSConfig = t
		opt.DialCtxFn = func(ctx context.Context, dst string, d *net.Dialer, _ *tls.Config) (net.Conn, error) {
			t, err := valkeyTLS(v.TLS)
			if err != nil {
				return nil, err
			}
			return (&tls.Dialer{NetDialer: d, Config: t}).DialContext(ctx, "tcp", dst)
		}
	}
	dialed := k.dials
	if sn := v.Sentinel; sn.MasterSet != "" {
		if sn.PasswordFile != "" {
			if _, err := config.ReadSecret(sn.PasswordFile); err != nil {
				return nil, fmt.Errorf("valkey.sentinel.password_file: %w", err)
			}
		}
		// The marker tells the sentinels' connections from the primary's: valkey-go passes
		// DialCtxFn the dialer of the side it dials (dial in valkey.go, newSentinelOpt in
		// sentinel.go) and AuthCredentialsFn that conn's RemoteAddr (pipe.go).
		marker := &net.Resolver{}
		var sentinels sync.Map
		var tried atomic.Int64
		dials := rate.NewLimiter(rate.Every(200*time.Millisecond), 10)
		opt.InitAddress = sn.Addresses
		opt.Sentinel = valkey.SentinelOption{MasterSet: sn.MasterSet, TopologyRefreshInterval: valkeySentinelRefresh,
			Dialer: net.Dialer{Timeout: v.Timeout.Connect, Resolver: marker}}
		dial := opt.DialCtxFn
		if dial == nil {
			dial = func(ctx context.Context, dst string, d *net.Dialer, _ *tls.Config) (net.Conn, error) {
				return d.DialContext(ctx, "tcp", dst)
			}
		}
		opt.DialCtxFn = func(ctx context.Context, dst string, d *net.Dialer, t *tls.Config) (net.Conn, error) {
			if d.Resolver == marker {
				if k.stopped() {
					return nil, errStoreClosed
				}
				// A minute without a try means a refresh passed, which ends valkey-go's retry loops.
				if now := time.Now().UnixNano(); now-tried.Swap(now) > int64(time.Minute) {
					dialed.Store(0)
				}
				if err := dials.Wait(ctx); err != nil {
					return nil, err
				}
			}
			c, err := dial(ctx, dst, d, t)
			if err == nil {
				sentinels.Store(c.RemoteAddr().String(), d.Resolver == marker)
				if d.Resolver == marker && dialed.Add(1) == valkeySentinelDialsWarn {
					log.Warn("dovproxy keeps connecting to the valkey sentinels; they may not know the set or may refuse the password, or it can't use the primary they name",
						"master_set", sn.MasterSet, "connects", valkeySentinelDialsWarn, "replaces_client_at", valkeySentinelDialsMax)
				}
			}
			return c, err
		}
		if v.User != "" || v.PasswordFile != "" || sn.User != "" || sn.PasswordFile != "" {
			opt.AuthCredentialsFn = func(c valkey.AuthCredentialsContext) (valkey.AuthCredentials, error) {
				user, file := v.User, v.PasswordFile
				if on, _ := sentinels.Load(c.Address.String()); on == true {
					user, file = sn.User, sn.PasswordFile
				}
				if file == "" {
					return valkey.AuthCredentials{Username: user}, nil
				}
				p, err := config.ReadSecret(file)
				return valkey.AuthCredentials{Username: user, Password: p}, err
			}
		}
	}
	k.opt = opt
	if opt.Sentinel.MasterSet != "" {
		go k.watch()
	}
	return k, nil
}

func valkeyTLS(t config.RaftValkeyTLS) (*tls.Config, error) {
	ca, err := os.ReadFile(t.CAFile)
	if err != nil {
		return nil, fmt.Errorf("valkey.tls.ca_file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("valkey.tls.ca_file: no certificate in %s", t.CAFile)
	}
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if t.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("valkey.tls: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

// use adds a user, which lets the client go with release. Once every user's stop has
// closed, the client refuses to connect to the sentinels. A reset of the client takes
// hold first, when it is not nil.
func (k *Valkey) use(stop <-chan struct{}, hold sync.Locker) {
	k.umu.Lock()
	defer k.umu.Unlock()
	k.refs++
	k.stops = append(k.stops, stop)
	if hold != nil {
		k.holds = append(k.holds, hold)
	}
}

// stopped reports whether a user came and every user's stop has closed.
func (k *Valkey) stopped() bool {
	k.umu.Lock()
	defer k.umu.Unlock()
	for _, s := range k.stops {
		select {
		case <-s:
		default:
			return false
		}
	}
	return len(k.stops) > 0
}

// release lets the opener or a user go; the last one closes the client.
func (k *Valkey) release() {
	k.umu.Lock()
	k.refs--
	last := k.refs == 0
	k.umu.Unlock()
	if !last {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.closed = true
	close(k.gone)
	if k.c != nil {
		k.c.Close()
		k.c = nil
	}
}

// Close lets the opener's reference go.
func (k *Valkey) Close() { k.opener.Do(k.release) }

// valkeyBuild is a connect in progress, with its result once done closes.
type valkeyBuild struct {
	done chan struct{}
	c    valkey.Client
	err  error
}

// client connects on first use, and again on each use after a failed connect or a
// reset. A call that finds a connect in progress waits for its result until ctx ends.
func (k *Valkey) client(ctx context.Context) (valkey.Client, error) {
	k.mu.Lock()
	if k.closed {
		k.mu.Unlock()
		return nil, errStoreClosed
	}
	if c := k.c; c != nil {
		k.mu.Unlock()
		return c, nil
	}
	if b := k.build; b != nil {
		k.mu.Unlock()
		select {
		case <-b.done:
			return b.c, b.err
		case <-ctx.Done():
			return nil, fmt.Errorf("valkey: %w", context.Cause(ctx))
		}
	}
	b := &valkeyBuild{done: make(chan struct{})}
	k.build = b
	k.mu.Unlock()
	c, err := valkey.NewClient(k.opt)
	k.mu.Lock()
	k.build = nil
	switch {
	case err != nil:
		b.err = fmt.Errorf("valkey: %w", err)
	case k.closed:
		c.Close()
		b.err = errStoreClosed
	default:
		k.c, k.good, k.failed, b.c = c, time.Now(), false, c
		k.dials.Store(0)
	}
	k.mu.Unlock()
	close(b.done)
	return b.c, b.err
}

func (k *Valkey) answered(err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.failed = err != nil && !errors.Is(err, errFenced) && !ownerRefused(err); !k.failed {
		k.good = time.Now()
	}
}

// resetClient drops a client that keeps failing. While the primary refuses it, each
// failed refresh in valkey-go leaves one more retry loop running (sentinel.go, listWatch
// and refreshRetry), and only closing the client ends them.
func (k *Valkey) resetClient() {
	if k.opt.Sentinel.MasterSet == "" || !k.resetting.TryLock() {
		return
	}
	defer k.resetting.Unlock()
	stale := func() bool {
		// The refresh can fail while the store's own calls still pass.
		return k.failed && time.Since(k.good) >= valkeySentinelStale || k.dials.Load() >= valkeySentinelDialsMax
	}
	k.mu.Lock()
	run := stale()
	k.mu.Unlock()
	if !run {
		return
	}
	k.umu.Lock()
	holds := append([]sync.Locker(nil), k.holds...)
	k.umu.Unlock()
	for _, h := range holds {
		h.Lock()
	}
	k.mu.Lock()
	var old valkey.Client
	last, n := time.Since(k.good).Round(time.Second), k.dials.Load()
	if stale() {
		old, k.c, k.good, k.failed = k.c, nil, time.Now(), false
	}
	k.mu.Unlock()
	for i := len(holds) - 1; i >= 0; i-- {
		holds[i].Unlock()
	}
	if old != nil {
		k.log.Warn("connecting to valkey anew through the sentinels", "last_good_answer", last, "sentinel_connects", n)
		old.Close()
	}
}

// watch runs resetClient every second until the last user lets the client go, so a
// stale client is replaced whichever users it has.
func (k *Valkey) watch() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-k.gone:
			return
		case <-t.C:
			k.resetClient()
		}
	}
}
