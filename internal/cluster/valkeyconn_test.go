package cluster

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"dovproxy/internal/config"

	"github.com/valkey-io/valkey-go"
)

// sharedValkey is a client of v that a Raft store with stop and the bans' store use,
// with the opener's reference let go.
func sharedValkey(t *testing.T, v testValkey, stop <-chan struct{}) (*Valkey, *valkeyStore, *BansValkey) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	k, err := OpenValkey(v.Valkey, log)
	if err != nil {
		t.Fatal(err)
	}
	s := newValkeyStore("p1", v.RaftValkey, k, log, stop)
	b := OpenBansValkey(k, v.Prefix+"bans:")
	k.Close()
	t.Cleanup(func() {
		b.Close()
		_ = s.Close()
	})
	return k, s, b
}

// A store call that connects the client still has the whole command timeout for its
// command, however long the connect took.
func TestValkeyStoreConnectKeepsCommandTime(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	k, s, _ := sharedValkey(t, valkeyConfig(addr, valkeyPrefix(t)), stopAfter(t, time.Minute))
	k.timeout = 300 * time.Millisecond
	dial := k.opt.DialCtxFn
	k.opt.DialCtxFn = func(ctx context.Context, dst string, d *net.Dialer, c *tls.Config) (net.Conn, error) {
		time.Sleep(500 * time.Millisecond)
		if dial != nil {
			return dial(ctx, dst, d, c)
		}
		return d.DialContext(ctx, "tcp", dst)
	}
	if _, err := s.do(func(b valkey.Builder) valkey.Completed { return b.Ping().Build() }); err != nil {
		t.Fatalf("a command after a connect longer than the command timeout: %v", err)
	}
}

// The Raft store and the bans use one client, which stays open until both are done,
// whichever is done first.
func TestValkeySharedClient(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	for _, storeFirst := range []bool{false, true} {
		v := valkeyConfig(addr, valkeyPrefix(t))
		k, s, b := sharedValkey(t, v, nil)
		if _, err := s.open(); err != nil {
			t.Fatal(err)
		}
		if err := s.StoreLog(entry(1, 1, "a")); err != nil {
			t.Fatal(err)
		}
		if _, err := b.UserFailure(t.Context(), "alice@example.com", time.Now(), time.Minute, 10); err != nil {
			t.Fatal(err)
		}
		c1, err1 := s.client(t.Context())
		c2, err2 := b.client(t.Context())
		if err1 != nil || err2 != nil || c1 != c2 {
			t.Fatalf("the store and the bans have different clients: %v %v", err1, err2)
		}
		if storeFirst {
			_ = s.Close()
			if _, err := s.client(t.Context()); !errors.Is(err, errStoreClosed) {
				t.Fatalf("the closed store's client: %v", err)
			}
			if _, err := b.UserFailure(t.Context(), "alice@example.com", time.Now(), time.Minute, 10); err != nil {
				t.Fatalf("the bans after the store closed: %v", err)
			}
			b.Close()
		} else {
			b.Close()
			if _, err := b.client(t.Context()); !errors.Is(err, errStoreClosed) {
				t.Fatalf("the closed bans' client: %v", err)
			}
			if err := s.StoreLog(entry(2, 1, "b")); err != nil {
				t.Fatalf("the store after the bans closed: %v", err)
			}
			_ = s.Close()
		}
		if _, err := k.client(t.Context()); !errors.Is(err, errStoreClosed) {
			t.Fatalf("the client after both closed: %v", err)
		}
	}
}

// With Sentinel the bans' calls go through the client the Raft store's calls built:
// they connect to the sentinels no more, and the primary gets at most the 4 connections
// one client pipelines over.
func TestValkeySentinelSharedClient(t *testing.T) {
	sn := newValkeySentinels(t)
	v := sn.config(t, sn.dataPass, sn.pass)
	k, s, b := sharedValkey(t, v, stopAfter(t, time.Minute))
	var sentinels, primaries atomic.Int64
	dial := k.opt.DialCtxFn
	k.opt.DialCtxFn = func(ctx context.Context, dst string, d *net.Dialer, c *tls.Config) (net.Conn, error) {
		if d.Resolver == k.opt.Sentinel.Dialer.Resolver {
			sentinels.Add(1)
		} else {
			primaries.Add(1)
		}
		return dial(ctx, dst, d, c)
	}
	if _, err := s.open(); err != nil {
		t.Fatal(err)
	}
	if err := s.StoreLog(entry(1, 1, "a")); err != nil {
		t.Fatal(err)
	}
	ns, np := sentinels.Load(), primaries.Load()
	if ns == 0 || np == 0 {
		t.Fatalf("the store connected to %d sentinels and %d primaries", ns, np)
	}
	ctx := t.Context()
	for range 20 {
		if _, err := b.UserFailure(ctx, "alice@example.com", time.Now(), time.Minute, 10); err != nil {
			t.Fatal(err)
		}
	}
	tab := b.Table()
	if _, err := tab.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.StoreLog(entry(2, 1, "b")); err != nil {
		t.Fatal(err)
	}
	if got := sentinels.Load(); got != ns {
		t.Errorf("%d sentinel connects after the bans' calls, %d before", got, ns)
	}
	if got := primaries.Load(); got > 4 {
		t.Errorf("%d primary connects after the bans' calls, %d before", got, np)
	}
	c1, err1 := s.client(t.Context())
	c2, err2 := b.client(t.Context())
	if err1 != nil || err2 != nil || c1 != c2 {
		t.Fatalf("the store and the bans have different clients: %v %v", err1, err2)
	}
	t.Logf("%d sentinel connects, %d primary connects before the bans' calls and %d after", ns, np, primaries.Load())
}

// A dial to a sentinel fails without its wait only once every user of the client has
// stopped.
func TestValkeySharedSentinelStop(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, aerr := l.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	v := valkeyConfig("", "p:")
	v.Addresses = nil
	v.Sentinel = config.RaftValkeySentinel{MasterSet: "mail", Addresses: []string{l.Addr().String()}}
	stop := make(chan struct{})
	k, _, b := sharedValkey(t, v, stop)
	close(stop)
	c, err := k.opt.DialCtxFn(t.Context(), l.Addr().String(), &k.opt.Sentinel.Dialer, nil)
	if err != nil {
		t.Fatalf("a dial to a sentinel while the bans run: %v", err)
	}
	_ = c.Close()
	b.Close()
	if _, err := k.opt.DialCtxFn(t.Context(), l.Addr().String(), &k.opt.Sentinel.Dialer, nil); !errors.Is(err, errStoreClosed) {
		t.Fatalf("a dial to a sentinel once both stopped: %v, want %v", err, errStoreClosed)
	}
}
