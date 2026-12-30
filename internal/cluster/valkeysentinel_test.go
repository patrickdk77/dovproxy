package cluster

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"dovproxy/internal/config"

	"github.com/hashicorp/raft"
	"github.com/valkey-io/valkey-go"
)

// The Sentinel tests run against a real Sentinel at valkeySentinelEnv, quorum 1, which
// watches a primary with one replica as the set valkeySentinelSetEnv names. The sentinel
// takes the password in valkeySentinelAuthEnv, and the primary and the replica a
// different one, in valkeySentinelDataAuthEnv.
const (
	valkeySentinelEnv         = "DOVPROXY_TEST_VALKEY_SENTINEL"
	valkeySentinelSetEnv      = "DOVPROXY_TEST_VALKEY_SENTINEL_SET"
	valkeySentinelAuthEnv     = "DOVPROXY_TEST_VALKEY_SENTINEL_PASSWORD"
	valkeySentinelDataAuthEnv = "DOVPROXY_TEST_VALKEY_SENTINEL_DATA_PASSWORD"
)

// valkeySentinels is the test's own way to the sentinel and the two Valkeys.
type valkeySentinels struct {
	set, pass, dataPass string
	c                   valkey.Client
}

func newValkeySentinels(t *testing.T) *valkeySentinels {
	t.Helper()
	addr := valkeyAddr(t, valkeySentinelEnv)
	s := &valkeySentinels{set: valkeyAddr(t, valkeySentinelSetEnv), pass: valkeyAddr(t, valkeySentinelAuthEnv), dataPass: valkeyAddr(t, valkeySentinelDataAuthEnv)}
	if s.pass == s.dataPass {
		t.Fatalf("%s and %s are the same password", valkeySentinelAuthEnv, valkeySentinelDataAuthEnv)
	}
	s.c = passwordValkey(t, addr, s.pass)
	return s
}

func passwordValkey(t *testing.T, addr, password string) valkey.Client {
	t.Helper()
	c, err := valkey.NewClient(valkey.ClientOption{InitAddress: []string{addr}, Password: password, DisableCache: true, ForceSingleClient: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

// config is a store config that reaches the primary through the sentinel, with the two
// passwords in files of their own.
func (s *valkeySentinels) config(t *testing.T, dataPass, pass string) testValkey {
	t.Helper()
	v := valkeyConfig("", valkeyPrefix(t))
	v.Addresses = nil
	v.PasswordFile = secretFile(t, "data", dataPass)
	v.Sentinel = config.RaftValkeySentinel{MasterSet: s.set, Addresses: []string{os.Getenv(valkeySentinelEnv)}, PasswordFile: secretFile(t, "sentinel", pass)}
	return v
}

func secretFile(t *testing.T, name, secret string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(f, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// do sends the sentinel SENTINEL with args.
func (s *valkeySentinels) do(args ...string) valkey.ValkeyResult {
	return s.c.Do(context.Background(), s.c.B().Arbitrary("SENTINEL").Args(args...).Build())
}

func (s *valkeySentinels) primary(t *testing.T) string {
	t.Helper()
	a, err := s.do("GET-MASTER-ADDR-BY-NAME", s.set).AsStrSlice()
	if err != nil || len(a) != 2 {
		t.Fatalf("the sentinel's primary: %v %v", a, err)
	}
	return net.JoinHostPort(a[0], a[1])
}

// replica returns the primary's one replica, once it has its link to the primary.
func (s *valkeySentinels) replica(t *testing.T) string {
	t.Helper()
	var addr string
	eventually(t, time.Minute, "the replica", func() error {
		r, err := s.do("REPLICAS", s.set).ToArray()
		if err != nil || len(r) != 1 {
			return errors.Join(errors.New("the sentinel lists no single replica"), err)
		}
		m, err := r[0].AsStrMap()
		if err != nil || m["master-link-status"] != "ok" {
			return errors.Join(errors.New("the replica has no link to the primary"), err)
		}
		addr = net.JoinHostPort(m["ip"], m["port"])
		return nil
	})
	return addr
}

// changePassword runs set with a new password, which it returns, and with the old one
// after the test.
func changePassword(t *testing.T, old string, set func(password string) error) string {
	t.Helper()
	t.Cleanup(func() {
		if err := set(old); err != nil {
			t.Errorf("put the password back: %v", err)
		}
	})
	if err := set(old + "-changed"); err != nil {
		t.Fatal(err)
	}
	return old + "-changed"
}

// killClients closes every client connection of the server but c's own.
func killClients(t *testing.T, c valkey.Client) {
	t.Helper()
	for _, typ := range []string{"normal", "pubsub"} {
		if err := c.Do(context.Background(), c.B().Arbitrary("CLIENT", "KILL", "TYPE", typ, "SKIPME", "yes").Build()).Error(); err != nil {
			t.Fatal(err)
		}
	}
}

func writeSecret(t *testing.T, file, secret string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
}

// checkEntries checks that the Valkey at addr holds n log entries of s.
func checkEntries(t *testing.T, s *valkeyStore, addr, password string, n int64) {
	t.Helper()
	raw := passwordValkey(t, addr, password)
	if got, err := raw.Do(context.Background(), raw.B().Zcard().Key(s.base+"entries:0").Build()).AsInt64(); err != nil || got != n {
		t.Fatalf("the primary the sentinel names holds %d entries, want %d (%v)", got, n, err)
	}
}

// eventually calls try until it succeeds, for up to limit.
func eventually(t *testing.T, limit time.Duration, what string, try func() error) {
	t.Helper()
	end := time.Now().Add(limit)
	for {
		err := try()
		if err == nil {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%s failed for %s: %v", what, limit, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// failover makes the sentinel promote the replica, and returns the new primary once the
// sentinel names it.
func (s *valkeySentinels) failover(t *testing.T) string {
	t.Helper()
	old := s.primary(t)
	eventually(t, time.Minute, "SENTINEL FAILOVER", func() error { return s.do("FAILOVER", s.set).Error() })
	var cur string
	eventually(t, time.Minute, "the failover", func() error {
		if cur = s.primary(t); cur == old {
			return errors.New("the sentinel still names " + old)
		}
		return nil
	})
	return cur
}

// monitor adds the set to the sentinel again, with addr as its primary.
func (s *valkeySentinels) monitor(addr string) error {
	h, p, err := net.SplitHostPort(addr)
	return errors.Join(err, s.do("MONITOR", s.set, h, p, "1").Error(), s.do("SET", s.set, "auth-pass", s.dataPass).Error())
}

// remove takes the set off the sentinel. A test that ends before it calls monitor gets
// the set back with the primary cur holds by then.
func (s *valkeySentinels) remove(t *testing.T, cur *string) {
	t.Helper()
	if err := s.do("REMOVE", s.set).Error(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s.do("GET-MASTER-ADDR-BY-NAME", s.set).Error() == nil {
			return
		}
		if err := s.monitor(*cur); err != nil {
			t.Errorf("put the set back: %v", err)
		}
	})
}

// newLoggedValkeyStore makes a store that writes its log to the returned buffer.
func newLoggedValkeyStore(t *testing.T, v testValkey, stop <-chan struct{}) (*valkeyStore, *syncBuf) {
	t.Helper()
	b := &syncBuf{}
	s, err := openTestValkeyStore("p1", v, slog.New(slog.NewTextHandler(b, nil)), stop)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, b
}

// The store finds the primary through the sentinel, each with its own password.
func TestValkeySentinelStore(t *testing.T) {
	sn := newValkeySentinels(t)
	v := sn.config(t, sn.dataPass, sn.pass)
	s := newStoppingValkeyStore(t, v, "p1", stopAfter(t, time.Minute))
	if _, err := s.open(); err != nil {
		t.Fatal(err)
	}
	if err := s.StoreLogs([]*raft.Log{entry(1, 1, "a"), entry(2, 1, "b")}); err != nil {
		t.Fatal(err)
	}
	checkLogs(t, s, 1, 2)
	checkEntries(t, s, sn.primary(t), sn.dataPass, 2)
}

// After a failover the open store writes to the new primary, which holds the write a
// replica acknowledged before.
func TestValkeySentinelFailover(t *testing.T) {
	sn := newValkeySentinels(t)
	v := sn.config(t, sn.dataPass, sn.pass)
	v.Wait = config.RaftValkeyWait{Replicas: 1, Timeout: 2 * time.Second}
	s := newStoppingValkeyStore(t, v, "p1", stopAfter(t, time.Minute))
	eventually(t, time.Minute, "the open", func() error { _, err := s.open(); return err })
	eventually(t, time.Minute, "the write before the failover", func() error { return s.StoreLog(entry(1, 1, "a")) })
	cur := sn.failover(t)
	eventually(t, time.Minute, "the write after the failover", func() error { return s.StoreLog(entry(2, 1, "b")) })
	checkLogs(t, s, 1, 2)
	var got raft.Log
	if err := s.GetLog(1, &got); err != nil || string(got.Data) != "a" {
		t.Fatalf("the entry from before the failover: %+v %v", got, err)
	}
	checkEntries(t, s, cur, sn.dataPass, 2)
}

// The open store moves to a new primary the sentinel never announced, as after an
// operator removes the set and adds it again with the other node.
func TestValkeySentinelUnannouncedPrimary(t *testing.T) {
	sn := newValkeySentinels(t)
	s := newStoppingValkeyStore(t, sn.config(t, sn.dataPass, sn.pass), "p1", stopAfter(t, time.Minute))
	eventually(t, time.Minute, "the open", func() error { _, err := s.open(); return err })
	if err := s.StoreLog(entry(1, 1, "a")); err != nil {
		t.Fatal(err)
	}
	old := sn.primary(t)
	next := sn.replica(t)
	replicaOf := func(addr, host, port string) {
		t.Helper()
		c := passwordValkey(t, addr, sn.dataPass)
		if err := c.Do(context.Background(), c.B().Arbitrary("REPLICAOF").Args(host, port).Build()).Error(); err != nil {
			t.Fatal(err)
		}
	}
	host, port, err := net.SplitHostPort(next)
	if err != nil {
		t.Fatal(err)
	}
	cur := old
	sn.remove(t, &cur)
	replicaOf(next, "NO", "ONE")
	cur = next
	replicaOf(old, host, port)
	if err := sn.monitor(cur); err != nil {
		t.Fatal(err)
	}
	eventually(t, 3*valkeySentinelRefresh, "the write to the new primary", func() error { return s.StoreLog(entry(2, 1, "b")) })
	checkLogs(t, s, 1, 2)
}

// The sentinel and the primary each refuse the other's password and a wrong one, and
// the store connects once the files hold the right ones.
func TestValkeySentinelPasswords(t *testing.T) {
	sn := newValkeySentinels(t)
	for name, c := range map[string]struct{ dataPass, pass string }{
		"wrong sentinel password":                 {sn.dataPass, "wrong"},
		"wrong data password":                     {"wrong", sn.pass},
		"the data password for the sentinel":      {sn.dataPass, sn.dataPass},
		"the sentinel password for the data node": {sn.pass, sn.pass},
	} {
		t.Run(name, func(t *testing.T) {
			v := sn.config(t, c.dataPass, c.pass)
			s := newTestValkeyStore(t, v, "p1")
			if _, err := s.open(); err == nil || !strings.Contains(err.Error(), "WRONGPASS") {
				t.Fatalf("open: %v, want WRONGPASS", err)
			}
			for f, secret := range map[string]string{v.PasswordFile: sn.dataPass, v.Sentinel.PasswordFile: sn.pass} {
				writeSecret(t, f, secret)
			}
			if _, err := s.open(); err != nil {
				t.Fatalf("open with the right passwords: %v", err)
			}
		})
	}
}

// The open store logs in again with the data nodes' new password once its connections
// are gone.
func TestValkeySentinelDataPasswordChange(t *testing.T) {
	sn := newValkeySentinels(t)
	v := sn.config(t, sn.dataPass, sn.pass)
	s := newStoppingValkeyStore(t, v, "p1", stopAfter(t, time.Minute))
	eventually(t, time.Minute, "the open", func() error { _, err := s.open(); return err })
	if err := s.StoreLog(entry(1, 1, "a")); err != nil {
		t.Fatal(err)
	}
	replica, primary := sn.replica(t), sn.primary(t)
	nodes := []valkey.Client{passwordValkey(t, primary, sn.dataPass), passwordValkey(t, replica, sn.dataPass)}
	changed := changePassword(t, sn.dataPass, func(password string) error {
		var err error
		for _, c := range nodes {
			for _, k := range []string{"masterauth", "requirepass"} {
				err = errors.Join(err, c.Do(context.Background(), c.B().ConfigSet().ParameterValue().ParameterValue(k, password).Build()).Error())
			}
		}
		return errors.Join(err, sn.do("SET", sn.set, "auth-pass", password).Error())
	})
	writeSecret(t, v.PasswordFile, changed)
	killClients(t, nodes[0])
	eventually(t, 3*valkeySentinelRefresh, "the write with the new password", func() error { return s.StoreLog(entry(2, 1, "b")) })
	checkLogs(t, s, 1, 2)
	checkEntries(t, s, primary, changed, 2)
}

// The open store logs in to the sentinel again with its new password once its
// connections are gone, and finds the primary of a later failover.
func TestValkeySentinelPasswordChange(t *testing.T) {
	sn := newValkeySentinels(t)
	v := sn.config(t, sn.dataPass, sn.pass)
	v.Wait = config.RaftValkeyWait{Replicas: 1, Timeout: 2 * time.Second}
	s := newStoppingValkeyStore(t, v, "p1", stopAfter(t, time.Minute))
	eventually(t, time.Minute, "the open", func() error { _, err := s.open(); return err })
	if err := s.StoreLog(entry(1, 1, "a")); err != nil {
		t.Fatal(err)
	}
	changed := changePassword(t, sn.pass, func(password string) error {
		return sn.c.Do(context.Background(), sn.c.B().Arbitrary("ACL", "SETUSER", "default", "resetpass", ">"+password).Build()).Error()
	})
	writeSecret(t, v.Sentinel.PasswordFile, changed)
	killClients(t, sn.c)
	cur := sn.failover(t)
	eventually(t, time.Minute, "the write after the failover", func() error { return s.StoreLog(entry(2, 1, "b")) })
	checkLogs(t, s, 1, 2)
	checkEntries(t, s, cur, sn.dataPass, 2)
}

// Password files that change before the servers do leave the store's connections alone.
// The 100 reads open them all, as valkey-go opens each when a command first picks it.
func TestValkeySentinelPasswordFilesFirst(t *testing.T) {
	sn := newValkeySentinels(t)
	v := sn.config(t, sn.dataPass, sn.pass)
	v.Wait = config.RaftValkeyWait{Replicas: 1, Timeout: 2 * time.Second}
	s := newStoppingValkeyStore(t, v, "p1", stopAfter(t, time.Minute))
	eventually(t, time.Minute, "the open", func() error { _, err := s.open(); return err })
	if err := s.StoreLog(entry(1, 1, "a")); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if _, err := s.state(); err != nil {
			t.Fatal(err)
		}
	}
	writeSecret(t, v.PasswordFile, sn.dataPass+"-changed")
	writeSecret(t, v.Sentinel.PasswordFile, sn.pass+"-changed")
	if _, err := newTestValkeyStore(t, v, "p2").open(); err == nil || !strings.Contains(err.Error(), "WRONGPASS") {
		t.Fatalf("open of another store: %v, want WRONGPASS", err)
	}
	last := uint64(1)
	for end := time.Now().Add(2 * valkeySentinelRefresh); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		last++
		if err := s.StoreLog(entry(last, 1, "b")); err != nil {
			t.Fatalf("write %d: %v", last, err)
		}
		if st, err := s.state(); err != nil || st.last != last {
			t.Fatalf("read after write %d: %+v %v", last, st, err)
		}
	}
}

// With Sentinel the client gets the sentinels' addresses and the connect timeout, and
// each connection the user and the password file of the side it was dialed for.
func TestValkeySentinelOptions(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	login := func(s *valkeyStore, d *net.Dialer) string {
		t.Helper()
		c, err := s.opt.DialCtxFn(t.Context(), l.Addr().String(), d, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		a, err := s.opt.AuthCredentialsFn(valkey.AuthCredentialsContext{Address: c.RemoteAddr()})
		if err != nil {
			t.Fatal(err)
		}
		return a.Username + ":" + a.Password
	}
	v := valkeyConfig("", "p:")
	v.Addresses, v.User, v.PasswordFile = nil, "dovproxy", secretFile(t, "data", "d1")
	v.Sentinel = config.RaftValkeySentinel{MasterSet: "mail", Addresses: []string{"192.0.2.41:26379", "192.0.2.42:26379"}, User: "watcher", PasswordFile: secretFile(t, "sentinel", "s1")}
	s := newTestValkeyStore(t, v, "p1")
	if o := s.opt; strings.Join(o.InitAddress, " ") != "192.0.2.41:26379 192.0.2.42:26379" || o.Sentinel.MasterSet != "mail" || o.Sentinel.Dialer.Timeout != 2*time.Second {
		t.Fatalf("addresses %v, set %q, sentinel timeout %s", o.InitAddress, o.Sentinel.MasterSet, o.Sentinel.Dialer.Timeout)
	}
	for _, want := range [][2]string{{"d1", "s1"}, {"d2", "s2"}} {
		writeSecret(t, v.PasswordFile, want[0])
		writeSecret(t, v.Sentinel.PasswordFile, want[1])
		if sent, data := login(s, &s.opt.Sentinel.Dialer), login(s, &s.opt.Dialer); sent != "watcher:"+want[1] || data != "dovproxy:"+want[0] {
			t.Fatalf("login %q, to the sentinel %q, want %v", data, sent, want)
		}
	}
	for want, w := range map[[2]string]config.Valkey{
		{":", "dovproxy:"}: {User: "dovproxy", Sentinel: config.RaftValkeySentinel{MasterSet: "mail"}},
		{":", ":d2"}:       {PasswordFile: v.PasswordFile, Sentinel: config.RaftValkeySentinel{MasterSet: "mail"}},
		{"watcher:", ":"}:  {Sentinel: config.RaftValkeySentinel{MasterSet: "mail", User: "watcher"}},
		{":s2", ":"}:       {Sentinel: config.RaftValkeySentinel{MasterSet: "mail", PasswordFile: v.Sentinel.PasswordFile}},
	} {
		s := newTestValkeyStore(t, testValkey{Valkey: w}, "p1")
		if got := [2]string{login(s, &s.opt.Sentinel.Dialer), login(s, &s.opt.Dialer)}; got != want {
			t.Errorf("logins to the sentinel and the primary %q, want %q", got, want)
		}
	}
	for want, w := range map[string]config.Valkey{
		"valkey.password_file":          {PasswordFile: "/nonexistent/p", Sentinel: v.Sentinel},
		"valkey.sentinel.password_file": {PasswordFile: v.PasswordFile, Sentinel: config.RaftValkeySentinel{MasterSet: "mail", PasswordFile: "/nonexistent/p"}},
	} {
		if _, err := OpenValkey(w, nil); err == nil || !strings.HasPrefix(err.Error(), want+":") {
			t.Errorf("a missing file: %v, want %q", err, want)
		}
	}
}

// With tls set the connections to the sentinels are TLS too.
func TestValkeySentinelTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	v := valkeyConfig("", "p:")
	v.Addresses = nil
	v.TLS.CAFile = secretFile(t, "ca.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	v.Sentinel = config.RaftValkeySentinel{MasterSet: "mail", Addresses: []string{srv.Listener.Addr().String()}}
	s := newTestValkeyStore(t, v, "p1")
	c, err := s.opt.DialCtxFn(t.Context(), v.Sentinel.Addresses[0], &s.opt.Sentinel.Dialer, s.opt.Sentinel.TLSConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if tc, ok := c.(*tls.Conn); !ok || !tc.ConnectionState().HandshakeComplete {
		t.Fatalf("the connection to the sentinel is a plain %T", c)
	}
}

func TestValkeySentinelRetryGrowth(t *testing.T) {
	const most = 130
	for name, call := range map[string]struct {
		every time.Duration
		try   func(*valkeyStore) error
	}{
		"idle":        {reconcileEvery, func(s *valkeyStore) error { _, _, err := s.check(); return err }},
		"before raft": {discoverEvery, func(s *valkeyStore) error { _, err := s.open(); return err }},
		"a write":     {time.Hour, nil},
	} {
		t.Run(name, func(t *testing.T) {
			sn := newValkeySentinels(t)
			v := sn.config(t, sn.dataPass, sn.pass)
			s := newStoppingValkeyStore(t, v, "p1", stopAfter(t, 2*time.Minute))
			eventually(t, time.Minute, "the open", func() error { _, err := s.open(); return err })
			if err := s.StoreLog(entry(1, 1, "a")); err != nil {
				t.Fatal(err)
			}
			primary := passwordValkey(t, sn.primary(t), sn.dataPass)
			before, peak := runtime.NumGoroutine(), 0
			writeSecret(t, v.PasswordFile, "wrong")
			killClients(t, primary)
			saved := make(chan error, 1)
			if call.try == nil {
				go func() { saved <- s.Set([]byte("LastVoteCand"), []byte("p1")) }()
			} else {
				saved <- nil
			}
			next := time.Now().Add(call.every)
			for end := time.Now().Add(40 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
				peak = max(peak, runtime.NumGoroutine()-before)
				if time.Now().After(next) {
					next = next.Add(call.every)
					if call.try(s) == nil {
						t.Fatal("a call passed with the wrong password")
					}
				}
			}
			t.Logf("at most %d goroutines more, %d after 40s", peak, runtime.NumGoroutine()-before)
			if peak > most {
				t.Errorf("%d goroutines more while the primary refused the login, want at most %d", peak, most)
			}
			writeSecret(t, v.PasswordFile, sn.dataPass)
			eventually(t, 3*valkeySentinelRefresh, "the write with the right password", func() error { return s.StoreLog(entry(2, 1, "b")) })
			if err := <-saved; err != nil {
				t.Errorf("the call that waited for the right password: %v", err)
			}
			checkLogs(t, s, 1, 2)
			checkEntries(t, s, sn.primary(t), sn.dataPass, 2)
		})
	}
}

func TestValkeySentinelRefusedAfterFailover(t *testing.T) {
	const most = 180
	sn := newValkeySentinels(t)
	v := sn.config(t, sn.dataPass, sn.pass)
	v.User = "dovproxy"
	old := passwordValkey(t, sn.primary(t), sn.dataPass)
	next := passwordValkey(t, sn.replica(t), sn.dataPass)
	acl := func(c valkey.Client, args ...string) error {
		return c.Do(context.Background(), c.B().Arbitrary("ACL").Args(args...).Build()).Error()
	}
	addUser := func(c valkey.Client) error {
		return acl(c, "SETUSER", v.User, "on", ">"+sn.dataPass, "~*", "&*", "+@all")
	}
	t.Cleanup(func() {
		if err := errors.Join(acl(old, "DELUSER", v.User), acl(next, "DELUSER", v.User)); err != nil {
			t.Errorf("delete the user: %v", err)
		}
	})
	if err := addUser(old); err != nil {
		t.Fatal(err)
	}
	s := newStoppingValkeyStore(t, v, "p1", stopAfter(t, 2*time.Minute))
	eventually(t, time.Minute, "the open", func() error { _, err := s.open(); return err })
	if err := s.StoreLog(entry(1, 1, "a")); err != nil {
		t.Fatal(err)
	}
	sn.failover(t)
	before, peak := runtime.NumGoroutine(), 0
	var err error
	check := time.NewTicker(reconcileEvery)
	defer check.Stop()
	for end := time.Now().Add(45 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		peak = max(peak, runtime.NumGoroutine()-before)
		select {
		case <-check.C:
			_, _, err = s.check()
		default:
		}
	}
	t.Logf("at most %d goroutines more, %d after 45s", peak, runtime.NumGoroutine()-before)
	if peak > most {
		t.Errorf("%d goroutines more while the new primary refused the login, want at most %d", peak, most)
	}
	if err == nil || !strings.Contains(err.Error(), "WRONGPASS") {
		t.Errorf("the last check: %v, want WRONGPASS", err)
	}
	if err := addUser(next); err != nil {
		t.Fatal(err)
	}
	eventually(t, 3*valkeySentinelRefresh, "the write to the new primary", func() error { return s.StoreLog(entry(2, 1, "b")) })
}

func TestValkeySentinelResetInFlight(t *testing.T) {
	const resets = 15
	sn := newValkeySentinels(t)
	s := newStoppingValkeyStore(t, sn.config(t, sn.dataPass, sn.pass), "p1", stopAfter(t, time.Minute))
	eventually(t, time.Minute, "the open", func() error { _, err := s.open(); return err })
	last := uint64(1)
	if err := s.StoreLog(entry(last, 1, "a")); err != nil {
		t.Fatal(err)
	}
	expire := func() valkey.Client {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.good, s.failed = time.Now().Add(-valkeySentinelStale), true
		return s.c
	}
	s.wmu.Lock()
	held := expire()
	reset := make(chan struct{})
	go func() {
		s.resetClient()
		close(reset)
	}()
	time.Sleep(500 * time.Millisecond)
	s.mu.Lock()
	kept := s.c == held
	s.mu.Unlock()
	if !kept {
		t.Error("the reset didn't wait for the write in flight")
	}
	s.wmu.Unlock()
	<-reset
	done := make(chan struct{})
	var wg sync.WaitGroup
	loop := func(call func() error) {
		wg.Go(func() {
			for {
				select {
				case <-done:
					return
				case <-time.After(time.Millisecond):
				}
				if err := call(); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	loop(func() error {
		err := s.StoreLog(entry(last+1, 1, "b"))
		if err == nil {
			last++
		}
		return err
	})
	for range 8 {
		loop(func() error { return s.GetLog(1, &raft.Log{}) })
	}
	n := 0
	for end := time.Now().Add(30 * time.Second); n < resets && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		old := expire()
		s.resetClient()
		s.mu.Lock()
		if old != nil && s.c != old {
			n++
		}
		s.mu.Unlock()
	}
	close(done)
	wg.Wait()
	if n < resets {
		t.Fatalf("%d resets in 30s, want %d", n, resets)
	}
	eventually(t, 3*valkeySentinelRefresh, "the write after the resets", func() error { return s.StoreLog(entry(last+1, 1, "c")) })
	checkLogs(t, s, 1, last+1)
	checkEntries(t, s, sn.primary(t), sn.dataPass, int64(last)+1)
	t.Logf("%d resets, %d entries", n, last+1)
}

func TestValkeySentinelKeepsNewClient(t *testing.T) {
	sn := newValkeySentinels(t)
	s := newTestValkeyStore(t, sn.config(t, sn.dataPass, sn.pass), "p1")
	s.mu.Lock()
	s.good, s.failed = time.Now().Add(-valkeySentinelStale), true
	s.mu.Unlock()
	c, err := s.client(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s.resetClient()
	if s.c != c {
		t.Fatal("the reset dropped a client that had just connected")
	}
}

// holdDials makes every connect of k wait until release closes; dialing closes at the
// first.
func holdDials(k *Valkey) (dialing, release chan struct{}) {
	dial, dialing, release := k.opt.DialCtxFn, make(chan struct{}), make(chan struct{})
	var once sync.Once
	k.opt.DialCtxFn = func(ctx context.Context, dst string, d *net.Dialer, c *tls.Config) (net.Conn, error) {
		once.Do(func() { close(dialing) })
		<-release
		return dial(ctx, dst, d, c)
	}
	return dialing, release
}

// During a connect, a second call waits for it until its context ends, and Close
// doesn't wait for it.
func TestValkeySentinelCloseDuringConnect(t *testing.T) {
	sn := newValkeySentinels(t)
	before := runtime.NumGoroutine()
	s := newTestValkeyStore(t, sn.config(t, sn.dataPass, sn.pass), "p1")
	dialing, release := holdDials(s.Valkey)
	built, waited := make(chan error, 1), make(chan error, 1)
	go func() { _, err := s.client(context.Background()); built <- err }()
	<-dialing
	go func() { _, err := s.client(context.Background()); waited <- err }()
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err := s.client(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a call with a deadline during the connect: %v, want %v", err, context.DeadlineExceeded)
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("Close waits for the connect")
	}
	close(release)
	if err := <-built; !errors.Is(err, errStoreClosed) {
		t.Errorf("the connect: %v, want %v", err, errStoreClosed)
	}
	if err := <-waited; !errors.Is(err, errStoreClosed) {
		t.Errorf("the call that waited for the connect: %v, want %v", err, errStoreClosed)
	}
	eventually(t, 5*time.Second, "the end of the client", func() error {
		if n := runtime.NumGoroutine(); n > before {
			return fmt.Errorf("%d goroutines, %d before the store", n, before)
		}
		return nil
	})
}

// A store call that finds the bans' call connecting the shared client waits for that
// connect and runs on its client.
func TestValkeySentinelWaitsForConnect(t *testing.T) {
	sn := newValkeySentinels(t)
	s := newTestValkeyStore(t, sn.config(t, sn.dataPass, sn.pass), "p1")
	b := OpenBansValkey(s.Valkey, valkeyPrefix(t)+"bans:")
	t.Cleanup(b.Close)
	dialing, release := holdDials(s.Valkey)
	counted, checked := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := b.UserFailure(t.Context(), "alice@example.com", time.Now(), time.Minute, 10)
		counted <- err
	}()
	<-dialing
	go func() {
		_, err := s.state()
		checked <- err
	}()
	select {
	case err := <-checked:
		t.Fatalf("a store call returned during the bans' connect: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	for what, ch := range map[string]chan error{"the bans' call": counted, "the store call": checked} {
		if err := <-ch; err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	c1, err1 := s.client(t.Context())
	c2, err2 := b.client(t.Context())
	if err1 != nil || err2 != nil || c1 != c2 {
		t.Fatalf("the store and the bans have different clients: %v %v", err1, err2)
	}
}

// With only the bans on it, the client is replaced at valkeySentinelDialsMax sentinel
// connects while every call passes, and once the last good answer is
// valkeySentinelStale old, without a call.
func TestValkeySentinelBansReset(t *testing.T) {
	sn := newValkeySentinels(t)
	b := newBansValkey(t, sn.config(t, sn.dataPass, sn.pass), valkeyPrefix(t)+"bans:")
	k := b.k
	client := func() valkey.Client {
		k.mu.Lock()
		defer k.mu.Unlock()
		return k.c
	}
	count := func() {
		t.Helper()
		if _, err := b.UserFailure(t.Context(), "alice@example.com", time.Now(), time.Minute, 10); err != nil {
			t.Fatal(err)
		}
	}
	count()
	first := client()
	k.dials.Store(valkeySentinelDialsMax)
	eventually(t, 5*time.Second, "the reset at the connect limit", func() error {
		if client() == first {
			return errors.New("the client stays")
		}
		return nil
	})
	count()
	second := client()
	k.mu.Lock()
	k.good, k.failed = time.Now().Add(-valkeySentinelStale), true
	k.mu.Unlock()
	eventually(t, 5*time.Second, "the reset after no good answer", func() error {
		if client() == second {
			return errors.New("the client stays")
		}
		return nil
	})
	count()
}

func TestValkeySentinelDialLimit(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	v := valkeyConfig("", "p:")
	v.Addresses = nil
	v.Sentinel = config.RaftValkeySentinel{MasterSet: "mail", Addresses: []string{l.Addr().String()}}
	s := newTestValkeyStore(t, v, "p1")
	dials := func(d *net.Dialer, n int) time.Duration {
		t.Helper()
		start := time.Now()
		for range n {
			c, err := s.opt.DialCtxFn(t.Context(), l.Addr().String(), d, nil)
			if err != nil {
				t.Fatal(err)
			}
			_ = c.Close()
		}
		return time.Since(start)
	}
	if took := dials(&s.opt.Sentinel.Dialer, 20); took < 1900*time.Millisecond {
		t.Errorf("20 dials to a sentinel took %s, want 10 at once and the others 200ms apart", took)
	}
	if took := dials(&s.opt.Dialer, 50); took > 5*time.Second {
		t.Errorf("50 dials to the primary took %s, want no wait", took)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var dialed *net.OpError
	if _, err := s.opt.DialCtxFn(ctx, l.Addr().String(), &s.opt.Sentinel.Dialer, nil); err == nil || errors.As(err, &dialed) {
		t.Errorf("a dial to a sentinel went on after its wait failed: %v", err)
	}
}

// Once stop is closed, a dial to a sentinel fails without its wait, and a dial to the
// primary still goes through: raft panics when it can't save its term.
func TestValkeySentinelDialAfterStop(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	v := valkeyConfig("", "p:")
	v.Addresses = nil
	v.Sentinel = config.RaftValkeySentinel{MasterSet: "mail", Addresses: []string{l.Addr().String()}}
	stop := make(chan struct{})
	s := newStoppingValkeyStore(t, v, "p1", stop)
	close(stop)
	start := time.Now()
	for range 20 {
		if _, err = s.opt.DialCtxFn(t.Context(), l.Addr().String(), &s.opt.Sentinel.Dialer, nil); !errors.Is(err, errStoreClosed) {
			t.Fatalf("a dial to a sentinel after the stop: %v, want %v", err, errStoreClosed)
		}
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("20 dials to a sentinel after the stop took %s, want no wait", took)
	}
	c, err := s.opt.DialCtxFn(t.Context(), l.Addr().String(), &s.opt.Dialer, nil)
	if err != nil {
		t.Fatalf("a dial to the primary after the stop: %v", err)
	}
	defer func() { _ = c.Close() }()
	got, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = got.Close() }()
	if got.RemoteAddr().String() != c.LocalAddr().String() {
		t.Errorf("the listener has a connection from %s, want %s", got.RemoteAddr(), c.LocalAddr())
	}
}

const sentinelDialsWarning = "keeps connecting to the valkey sentinels"

// The count of an incident that is over doesn't add to the next one: it starts again
// after a minute without a try. A try that fails to connect counts as a try.
func TestValkeySentinelDialsDecay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var addrs [2]string
		for i := range addrs {
			l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })
			addrs[i] = l.Addr().String()
			if i == 1 {
				_ = l.Close()
			}
		}
		up, down := addrs[0], addrs[1]
		v := valkeyConfig("", "p:")
		v.Addresses = nil
		v.Sentinel = config.RaftValkeySentinel{MasterSet: "mail", Addresses: []string{up}}
		s, log := newLoggedValkeyStore(t, v, nil)
		// dial tries addr after a pause, and checks the count and the warnings so far.
		dial := func(what string, pause time.Duration, addr string, count int64, warnings int) {
			t.Helper()
			time.Sleep(pause)
			c, err := s.opt.DialCtxFn(t.Context(), addr, &s.opt.Sentinel.Dialer, nil)
			if err == nil {
				_ = c.Close()
			}
			if (err == nil) != (addr == up) {
				t.Fatalf("%s: %v", what, err)
			}
			if n, w := s.dials.Load(), strings.Count(log.String(), sentinelDialsWarning); n != count || w != warnings {
				t.Errorf("%s: count %d and %d warnings, want %d and %d", what, n, w, count, warnings)
			}
		}
		const short, long = 40 * time.Second, time.Minute + time.Second
		dial("the first dial", 0, up, 1, 0)
		s.dials.Store(valkeySentinelDialsWarn - 2)
		dial("a dial 40s later", short, up, valkeySentinelDialsWarn-1, 0)
		dial("a refused dial", short, down, valkeySentinelDialsWarn-1, 0)
		dial("a dial 40s after a refused one", short, up, valkeySentinelDialsWarn, 1)
		s.dials.Store(valkeySentinelDialsWarn - 1)
		dial("a dial after a minute without one", long, up, 1, 1)
		s.dials.Store(valkeySentinelDialsWarn - 1)
		dial("the next incident", 0, up, valkeySentinelDialsWarn, 2)
	})
}

// The sentinel forgets the set while the primary stays healthy. The test moves the
// count forward once the warning is there, so that the reset comes after 200 connects
// instead of 3000.
func TestValkeySentinelUnknownSet(t *testing.T) {
	const most, resetAt = 280, 200
	sn := newValkeySentinels(t)
	s, log := newLoggedValkeyStore(t, sn.config(t, sn.dataPass, sn.pass), stopAfter(t, 4*time.Minute))
	eventually(t, time.Minute, "the open", func() error { _, err := s.open(); return err })
	if err := s.StoreLog(entry(1, 1, "a")); err != nil {
		t.Fatal(err)
	}
	client := func() valkey.Client {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.c
	}
	first := client()
	before, peak := runtime.NumGoroutine(), 0
	cur := sn.primary(t)
	sn.remove(t, &cur)
	check := time.NewTicker(reconcileEvery)
	defer check.Stop()
	// wait runs check every reconcileEvery until done, and returns the last answer.
	wait := func(limit time.Duration, done func() bool) (last error) {
		for end := time.Now().Add(limit); !done() && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			peak = max(peak, runtime.NumGoroutine()-before)
			select {
			case <-check.C:
				_, _, last = s.check()
			default:
			}
		}
		return last
	}
	if err := wait(40*time.Second, func() bool { return strings.Contains(log.String(), sentinelDialsWarning) }); err != nil {
		t.Errorf("a check before the reset: %v", err)
	}
	if n := strings.Count(log.String(), sentinelDialsWarning); n != 1 || client() != first {
		t.Fatalf("%d warnings, want 1 and the first client still there: %v\n%s", n, client() == first, log)
	}
	s.dials.Add(valkeySentinelDialsMax - resetAt)
	_ = wait(45*time.Second, func() bool { return client() != first })
	t.Logf("at most %d goroutines more", peak)
	if client() == first {
		t.Error("no reset while the sentinel doesn't know the set")
	}
	if peak > most {
		t.Errorf("%d goroutines more, want at most %d", peak, most)
	}
	peak = 0
	if err := wait(2*reconcileEvery, func() bool { return false }); err == nil || !strings.Contains(err.Error(), "No such master") {
		t.Errorf("a check after the reset: %v, want the sentinel's error", err)
	}
	if n := runtime.NumGoroutine() - before; n > 20 {
		t.Errorf("%d goroutines more 20s after the reset", n)
	}
	if err := sn.monitor(cur); err != nil {
		t.Fatal(err)
	}
	eventually(t, 3*valkeySentinelRefresh, "the write once the sentinel knows the set", func() error { return s.StoreLog(entry(2, 1, "b")) })
	checkLogs(t, s, 1, 2)
	checkEntries(t, s, cur, sn.dataPass, 2)
}

// A client on a healthy set connects to the sentinel once and stays, also when the
// connects before it, counted here as after a long outage, had reached the limit.
func TestValkeySentinelHealthyDials(t *testing.T) {
	const most = 10
	sn := newValkeySentinels(t)
	sn.replica(t)
	s, log := newLoggedValkeyStore(t, sn.config(t, sn.dataPass, sn.pass), stopAfter(t, 3*time.Minute))
	// Without this dial, the first one of open would set the count to 0 itself.
	c, err := s.opt.DialCtxFn(t.Context(), s.opt.InitAddress[0], &s.opt.Sentinel.Dialer, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	s.dials.Store(valkeySentinelDialsMax)
	if _, err := s.open(); err != nil {
		t.Fatal(err)
	}
	first := s.c
	for end := time.Now().Add(2 * time.Minute); time.Now().Before(end); time.Sleep(reconcileEvery) {
		if _, _, err := s.check(); err != nil {
			t.Fatal(err)
		}
	}
	n := s.dials.Load()
	t.Logf("%d connects to the sentinel in 2m after the first", n)
	if n > most || s.c != first || log.String() != "" {
		t.Errorf("%d connects, want at most %d, the first client still there: %v, log %q", n, most, s.c == first, log)
	}
}

// Close as Node.Close does it, with stop closed first, during a build. The primary
// refuses the login, and four more sentinels accept connections but never answer, so a
// whole build takes 8s.
func TestValkeySentinelCloseInOutage(t *testing.T) {
	sn := newValkeySentinels(t)
	v := sn.config(t, sn.dataPass, sn.pass)
	most := v.Timeout.Connect + time.Second
	var silent atomic.Int64
	for range 4 {
		l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
				silent.Add(1)
			}
		}()
		v.Sentinel.Addresses = append(v.Sentinel.Addresses, l.Addr().String())
	}
	primary := passwordValkey(t, sn.primary(t), sn.dataPass)
	before := runtime.NumGoroutine()
	stop := make(chan struct{})
	s := newStoppingValkeyStore(t, v, "p1", stop)
	if _, err := s.open(); err != nil {
		t.Fatal(err)
	}
	building := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.build != nil
	}
	until := func(what string, done func() bool) {
		t.Helper()
		eventually(t, 30*time.Second, what, func() error {
			if !done() {
				return errors.New("not yet")
			}
			return nil
		})
	}
	writeSecret(t, v.PasswordFile, "wrong")
	killClients(t, primary)
	until("a failed refresh", func() bool { return silent.Load() > 0 })
	s.mu.Lock()
	s.good, s.failed = time.Now().Add(-valkeySentinelStale), true
	s.mu.Unlock()
	checked := make(chan struct{})
	go func() {
		_, _, _ = s.check()
		close(checked)
	}()
	until("the build", building)
	n := silent.Load()
	until("the build's dial to a silent sentinel", func() bool { return silent.Load() > n })
	if !building() {
		t.Fatal("the build ended before the stop")
	}
	start := time.Now()
	close(stop)
	<-checked
	_ = s.Close()
	took := time.Since(start)
	t.Logf("closed after %s", took.Round(time.Millisecond))
	if took > most {
		t.Errorf("Close took %s, want at most %s", took, most)
	}
	eventually(t, 5*time.Second, "the end of the client", func() error {
		if n := runtime.NumGoroutine(); n > before {
			return fmt.Errorf("%d goroutines, %d before the store", n, before)
		}
		return nil
	})
}
