package replicate

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// issueLeaf signs a leaf for name with the test CA in dir, for the addresses and
// host names given.
func issueLeaf(t *testing.T, dir, name string, ips []net.IP, dns []string) {
	t.Helper()
	read := func(f string) *pem.Block {
		data, err := os.ReadFile(filepath.Clean(filepath.Join(dir, f)))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := pem.Decode(data)
		return b
	}
	ca, err := x509.ParseCertificate(read("ca.crt").Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := x509.ParseECPrivateKey(read("ca.key").Bytes)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses: ips, DNSNames: dns}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, name+".crt"), "CERTIFICATE", der)
	kd, _ := x509.MarshalECPrivateKey(k)
	writePEM(t, filepath.Join(dir, name+".key"), "EC PRIVATE KEY", kd)
}

func poolOf(t *testing.T, caFile string) *x509.CertPool {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(caFile))
	if err != nil {
		t.Fatal(err)
	}
	p := x509.NewCertPool()
	p.AppendCertsFromPEM(data)
	return p
}

// The client checks the server's certificate against the host of
// replicate.peer.address, an IP address included.
func TestLinkChecksPeerAddress(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	dir := filepath.Dir(b.cfg.TLS.CAFile)
	issueLeaf(t, dir, "elsewhere", nil, []string{"elsewhere.example"})
	r := b.build()
	for name, ok := range map[string]bool{"a": true, "elsewhere": false} {
		cert, err := tls.LoadX509KeyPair(filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key"))
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{}") }))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		srv.StartTLS()
		cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: r.tf.clientConfig("127.0.0.1")}}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := cl.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		srv.Close()
		if (err == nil) != ok {
			t.Errorf("server certificate %s: err %v, want accepted %v", name, err, ok)
		}
	}
}

// A hello from a peer process that a newer one replaced is refused, even
// when it is numbered above the last hello taken from it.
func TestHelloFromReplacedProcessRefused(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	hello := func(inc string, seq uint64) int {
		return postJSON(r.handleHello, "/v1/hello", helloReq{From: "a", To: "b", Inc: inc, Seq: seq})
	}
	if c := hello("P", 5); c != http.StatusOK {
		t.Fatalf("P/5: HTTP %d", c)
	}
	if c := hello("Q", 1); c != http.StatusOK {
		t.Fatalf("Q/1 after P: HTTP %d", c)
	}
	if c := hello("P", 6); c != http.StatusConflict {
		t.Fatalf("P/6 after Q took over: HTTP %d", c)
	}
	if c := hello("Q", 2); c != http.StatusOK {
		t.Fatalf("Q/2: HTTP %d", c)
	}
}

func marksOf(s *side, user string) []sieveMark {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	if e := s.r.local[user]; e != nil {
		return slices.Clone(e.sieveBy)
	}
	return nil
}

func hasMark(marks []sieveMark, side, kind, name string) bool {
	return slices.ContainsFunc(marks, func(m sieveMark) bool { return m.Side == side && m.Kind == kind && m.Name == name })
}

// saveScripts puts scripts on side and waits until both sides saved the list.
func saveScripts(t *testing.T, s *side, w *world, user string, active string, kv ...string) {
	t.Helper()
	for i := 0; i < len(kv); i += 2 {
		w.putScript(s.name, user, kv[i], kv[i+1], kv[i] == active)
		s.sieveCmd(user, "PUTSCRIPT", kv[i])
	}
	waitUntil(t, 5*time.Second, "the scripts saved on both sides", func() bool {
		for _, x := range []*side{s, s.other} {
			l, _ := x.r.st.sieve(user)
			if l == nil || len(l.Scripts) != len(kv)/2 || l.Active != active {
				return false
			}
		}
		return true
	})
}

// A sync plans with the marks on the entry right before it
// plans, and a mark recorded after that survives the sync's end.
func TestMarkAfterSnapshotSurvivesFinish(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "z", "stop;")
	idle(t, a, b)
	first, second := make(chan struct{}), make(chan struct{})
	defer close(second)
	w.mu.Lock()
	w.block["u"] = first
	delete(w.scripts[key("a", "u")], "x")
	w.mu.Unlock()
	a.sieveCmd("u", "DELETESCRIPT", "x")
	waitUntil(t, 5*time.Second, "x deleted on b by the replay", func() bool { n, _ := w.scriptNames("b", "u"); return !slices.Contains(n, "x") })
	a.sieveCmd("u", "DELETESCRIPT", "z")
	waitUntil(t, 5*time.Second, "z's mark on the entry", func() bool { return hasMark(marksOf(a, "u"), "a", markDelete, "z") })
	done := func() float64 { return a.counter("dovproxy_replicate_syncs_total", nil) }
	n := done()
	w.mu.Lock()
	w.block["u"] = second
	w.mu.Unlock()
	close(first)
	waitUntil(t, 10*time.Second, "the sync done and the rerun running", func() bool {
		return done() > n && a.counter("dovproxy_replicate_syncs_running", nil) == 1
	})
	m := marksOf(a, "u")
	if hasMark(m, "a", markDelete, "x") || !hasMark(m, "a", markDelete, "z") {
		t.Fatalf("marks after the first sync: %+v; want z's and not x's", m)
	}
}

// A Sieve event the reader takes after the sync started, before its plan,
// counts in that plan.
func TestSieveEventAfterDispatchCounts(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	var armed atomic.Bool
	armed.Store(true)
	w.setOnSieve(func(cmd, side, user string, _ map[string]any) {
		if cmd != "sieveList" || side != "b" || user != "u" || !armed.CompareAndSwap(true, false) {
			return
		}
		w.mu.Lock()
		delete(w.scripts[key("a", "u")], "y")
		w.mu.Unlock()
		a.sieveCmd("u", "DELETESCRIPT", "y")
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && !hasMark(marksOf(a, "u"), "a", markDelete, "y"); {
			time.Sleep(10 * time.Millisecond)
		}
	})
	a.change(w, "u", "m")
	waitUntil(t, 5*time.Second, "m on b", func() bool { return w.has("b", "u", "m") })
	idle(t, a, b)
	for _, s := range []string{"a", "b"} {
		if n, _ := w.scriptNames(s, "u"); !slices.Equal(n, []string{"x"}) {
			t.Fatalf("%s: %v; the delete taken after the sync started came back", s, n)
		}
	}
}

// A hello at the end of a sync brings the entry's marks back from the
// other side's copy; the sync's end removes them all the same.
func TestHelloDuringSyncLeavesNoStaleMark(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	first, second := make(chan struct{}), make(chan struct{})
	defer close(second)
	w.mu.Lock()
	w.block["u"] = first
	delete(w.scripts[key("a", "u")], "x")
	w.mu.Unlock()
	a.sieveCmd("u", "DELETESCRIPT", "x")
	waitUntil(t, 5*time.Second, "b's copy holds the mark and a's dsync runs", func() bool {
		b.r.mu.Lock()
		p := b.r.copyOfPeer["u"]
		b.r.mu.Unlock()
		w.mu.Lock()
		running := w.running["u"]
		w.mu.Unlock()
		return p != nil && hasMark(p.sieveBy, "a", markDelete, "x") && running == 1
	})
	a.change(w, "u", "m2")
	waitUntil(t, 5*time.Second, "the rerun noted", func() bool {
		a.r.mu.Lock()
		defer a.r.mu.Unlock()
		return a.r.local["u"].rerun
	})
	// The link comes back with a new hello while b answers the read after dsync.
	var armed atomic.Bool
	armed.Store(true)
	w.setOnSieve(func(cmd, side, user string, _ map[string]any) {
		if cmd != "sieveList" || side != "b" || user != "u" || !armed.CompareAndSwap(true, false) {
			return
		}
		a.r.mu.Lock()
		old := a.r.linkID
		a.r.linkDownLocked("test", errors.New("cut"))
		a.r.mu.Unlock()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			a.r.mu.Lock()
			up := a.r.linkUp && a.r.linkID != old
			a.r.mu.Unlock()
			if up {
				return
			}
		}
	})
	done := func() float64 { return a.counter("dovproxy_replicate_syncs_total", nil) }
	n := done()
	w.mu.Lock()
	w.block["u"] = second
	w.mu.Unlock()
	close(first)
	waitUntil(t, 10*time.Second, "the sync done and the rerun running", func() bool {
		return done() > n && a.counter("dovproxy_replicate_syncs_running", nil) == 1
	})
	if armed.Load() {
		t.Fatal("no hello during the read after dsync")
	}
	if m := marksOf(a, "u"); hasMark(m, "a", markDelete, "x") {
		t.Fatalf("x's mark is on the entry after the sync that used it: %+v", m)
	}
}

// A mark the hello brings for an entry whose sync runs is new to it and stays
// for the rerun.
func TestHelloMarkOnRunningEntryKept(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	r := b.build()
	m := sieveMark{Side: "a", Kind: markDelete, Name: "y", DB: "A", Seq: 1}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.local["u"] = &entry{user: "u", queued: time.Now(), running: true}
	r.applyFinalLocked([]assign{{User: "u", Owner: "b", Queued: time.Now(), Rerun: true, SieveBy: []sieveMark{m}}}, time.Time{})
	e := r.local["u"]
	if !e.rerun || !hasMark(e.sieveBy, "a", markDelete, "y") {
		t.Fatalf("rerun %v marks %+v; the other side's new mark was dropped", e.rerun, e.sieveBy)
	}
}

// A mark recorded before a restart, and on disk, still counts
// after it. The other side was down the whole time.
func TestSieveMarkSurvivesRestart(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	b.stop()
	b.dv.setListener(false)
	w.mu.Lock()
	delete(w.scripts[key("a", "u")], "y")
	w.mu.Unlock()
	a.sieveCmd("u", "DELETESCRIPT", "y")
	waitUntil(t, 5*time.Second, "the mark on disk", func() bool {
		d, err := ReadDump(copyDB(t, a))
		return err == nil && hasMark(d.Local["u"].SieveBy, "a", markDelete, "y")
	})
	a.stop()
	a.start()
	b.dv.setListener(true)
	b.start()
	waitUntil(t, 10*time.Second, "settled", func() bool {
		la, pa, _ := a.state()
		lb, pb, _ := b.state()
		return a.linked() && b.linked() && len(la)+len(pa)+len(lb)+len(pb) == 0
	})
	for _, s := range []string{"a", "b"} {
		if n, _ := w.scriptNames(s, "u"); !slices.Equal(n, []string{"x"}) {
			t.Fatalf("%s: %v; the delete made before a's restart came back", s, n)
		}
	}
}

// A failed Sieve step goes through the sync's rules: a
// dropped call is a failure while the API answers, here and on the other side,
// and exit 75 is an outage only when the other side's listener does not answer.
func TestSieveStepFailureOrOutage(t *testing.T) {
	restoreAfterPair(t, &callTimeout)
	callTimeout = 300 * time.Millisecond
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "h", "", "x", "keep;")
	idle(t, a, b)
	failed := func() float64 {
		return a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "failed"})
	}
	outages := func() float64 {
		return a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "unreachable"})
	}
	step := func(name string, set, unset func(), user string, wantOutage bool) {
		t.Helper()
		f0, o0 := failed(), outages()
		set()
		a.change(w, user, "m-"+name)
		waitUntil(t, 5*time.Second, name, func() bool { return failed() > f0 || outages() > o0 })
		unset()
		if got := outages() > o0; got != wantOutage {
			t.Fatalf("%s: counted as an outage %v, want %v (failed %v->%v unreachable %v->%v)", name, got, wantOutage, f0, failed(), o0, outages())
		}
		waitUntil(t, 10*time.Second, name+" synced afterwards", func() bool { return w.has("b", user, "m-"+name) })
	}
	set := func(f func()) func() {
		return func() {
			w.mu.Lock()
			defer w.mu.Unlock()
			f()
		}
	}
	step("the other side's list read hangs", set(func() { w.hang[key("b", "p")] = true }), set(func() { delete(w.hang, key("b", "p")) }), "p", false)
	step("this side's list read hangs", set(func() { w.hang[key("a", "h")] = true }), set(func() { delete(w.hang, key("a", "h")) }), "h", false)
	step("75 from the other side's list, listener up", set(func() { w.failList[key("b", "t")] = 1 }), func() {}, "t", false)
	// The listener goes down while the read that fails runs, so the worker is not
	// paused before the sync starts.
	var armed atomic.Bool
	w.setOnSieve(func(cmd, side, user string, _ map[string]any) {
		if cmd == "sieveList" && side == "b" && user == "o" && armed.CompareAndSwap(true, false) {
			b.dv.setListener(false)
		}
	})
	step("75 from the other side's list, listener down", func() {
		set(func() { w.failList[key("b", "o")] = 1 })()
		armed.Store(true)
	}, func() { b.dv.setListener(true) }, "o", true)
}

// The probe checks the listener's certificate through OpenSSL as dsync does, with the
// settings doveconf gives for protocol doveadm, and the destination's host as
// openssl_cert_match_name matches it.
func TestProbeChecksListenerCert(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	dir := filepath.Dir(b.cfg.TLS.CAFile)
	issueLeaf(t, dir, "elsewhere", nil, []string{"elsewhere.example"})
	issueLeaf(t, dir, "127.0.0.1", nil, nil)
	issueLeaf(t, dir, "ipdns", nil, []string{"127.0.0.1"})
	other := t.TempDir()
	testCA(t, other, "rogue")
	listen := func(crt, key string) string {
		cert, err := tls.LoadX509KeyPair(crt, key)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer func() { _ = c.Close() }()
					if _, err := bufio.NewReader(c).ReadString('\n'); err == nil {
						_, _ = io.WriteString(c, "VERSION\tdoveadm-client\t1\t4\n")
					}
				}()
			}
		}()
		return "tcps:" + ln.Addr().String()
	}
	leaf := func(name string) string {
		return listen(filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key"))
	}
	good, wrongName, cnOnly, ipDNS := leaf("b"), leaf("elsewhere"), leaf("127.0.0.1"), leaf("ipdns")
	rogue := listen(filepath.Join(other, "rogue.crt"), filepath.Join(other, "rogue.key"))
	caFile := probeTLS(t, true, b.cfg.TLS.CAFile, "")
	for name, dest := range map[string]string{"the CA's certificate for the address": good, "the address only in the CN": cnOnly, "the address in a DNS name": ipDNS} {
		if err := probeDoveadm(context.Background(), dest, caFile); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]struct {
		dest, want string
	}{
		"another CA":   {rogue, "unable to get local issuer certificate"},
		"another host": {wrongName, "doesn't match expected host name 127.0.0.1"},
	} {
		if err := probeDoveadm(context.Background(), c.dest, caFile); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", name, err, c.want)
		}
	}
	// OpenSSL finds a CA in ssl_client_ca_dir only under its subject hash.
	unhashed := t.TempDir()
	copyFile(t, b.cfg.TLS.CAFile, filepath.Join(unhashed, "ca.pem"))
	if err := probeDoveadm(context.Background(), good, probeTLS(t, true, "", unhashed)); err == nil || !strings.Contains(err.Error(), "unable to get local issuer certificate") {
		t.Errorf("a CA in ssl_client_ca_dir with no hash link: %v", err)
	}
	r := b.build()
	// The fake doveconf answers only with -f protocol=doveadm, as the settings
	// dsync uses are those of protocol doveadm.
	writeConf := func(require string) {
		fakeDoveconf(t, r, map[string]string{"ssl_client_require_valid_cert": require, "ssl_client_ca_file": b.cfg.TLS.CAFile})
	}
	writeConf("yes")
	r.dest = rogue
	if err := r.probeListener(context.Background()); err == nil {
		t.Fatal("the probe took a certificate dsync refuses")
	}
	r.dest = cnOnly
	if err := r.probeListener(context.Background()); err != nil {
		t.Fatalf("the probe refused the certificate dsync takes: %v", err)
	}
	writeConf("no")
	r.dest = rogue
	if err := r.probeListener(context.Background()); err != nil {
		t.Fatalf("with ssl_client_require_valid_cert = no: %v", err)
	}
}

// After dsync a side that recorded no activation change gets
// the saved active script back, when the other side still has it active.
func TestRestoreOp(t *testing.T) {
	saved := sl("x", "x", "h1", "y", "h2")
	act := []sieveMark{{Side: "a", Kind: markActivate}}
	cases := []struct {
		name      string
		on, other *SieveList
		marks     []sieveMark
		want      []sieveOp
	}{
		{"lost activation", sl("", "x", "h1", "y", "h2"), sl("x", "x", "h1", "y", "h2"), nil, []sieveOp{{Op: "activate", Name: "x"}}},
		{"another script active, no mark", sl("y", "x", "h1", "y", "h2"), sl("x", "x", "h1", "y", "h2"), nil, []sieveOp{{Op: "activate", Name: "x"}}},
		{"activation change recorded", sl("", "x", "h1", "y", "h2"), sl("x", "x", "h1", "y", "h2"), act, nil},
		{"a put recorded", sl("", "x", "h1", "y", "h2"), sl("x", "x", "h1", "y", "h2"), []sieveMark{{Side: "a", Kind: markPut, Name: "z"}}, []sieveOp{{Op: "activate", Name: "x"}}},
		{"a doveadm put recorded, as put -a", sl("y", "x", "h1", "y", "h2"), sl("x", "x", "h1", "y", "h2"), []sieveMark{{Side: "a", Kind: markPut}}, nil},
		{"other side has it inactive", sl("", "x", "h1", "y", "h2"), sl("", "x", "h1", "y", "h2"), nil, nil},
		{"side lacks the script", sl("", "y", "h2"), sl("x", "x", "h1", "y", "h2"), nil, nil},
		{"side has it active", sl("x", "x", "h1"), sl("x", "x", "h1", "y", "h2"), nil, nil},
	}
	for _, c := range cases {
		if got := restoreOp(saved, c.on, c.other, c.marks); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// A restored side whose only change is one PUTSCRIPT deletes
// nothing on the other side, and gets the activation back.
func TestPutOnRestoredSideDeletesNothing(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, b, w, "u", "x", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	w.lose("a", "u")
	w.putScript("a", "u", "z", "discard;", false)
	a.sieveCmd("u", "PUTSCRIPT", "z")
	want := []string{"x", "y", "z"}
	waitUntil(t, 5*time.Second, "z on b", func() bool { n, _ := w.scriptNames("b", "u"); return slices.Contains(n, "z") })
	idle(t, a, b)
	for _, s := range []string{"a", "b"} {
		if n, act := w.scriptNames(s, "u"); !slices.Equal(n, want) || act != "x" {
			t.Fatalf("%s: %v active %q; want %v active x", s, n, act, want)
		}
	}
}

// A change the sync sees on the other side between two reads of its list
// counts as what it was, not as every kind of change. Here the other side is a
// restored side that uploads one script during b's sync.
func TestPeerPutDuringSyncOnRestoredSide(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, b, w, "u", "x", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	w.lose("a", "u")
	var reads atomic.Int32
	w.setOnSieve(func(cmd, side, user string, _ map[string]any) {
		// a's list read once by b's sync; the upload lands before the read again.
		if cmd == "sieveList" && side == "a" && user == "u" && reads.Add(1) == 1 {
			w.putScript("a", "u", "z", "discard;", false)
		}
	})
	b.change(w, "u", "m")
	waitUntil(t, 5*time.Second, "m on a", func() bool { return w.has("a", "u", "m") })
	idle(t, a, b)
	if !b.logHas("sieve scripts changed on the peer during the sync; planning again") {
		t.Fatal("b's sync did not see the upload between its reads")
	}
	for _, s := range []string{"a", "b"} {
		if n, _ := w.scriptNames(s, "u"); !slices.Equal(n, []string{"x", "y", "z"}) {
			t.Fatalf("%s: %v; the upload on a deleted scripts on b", s, n)
		}
	}
}

// What each kind of mark allows.
func TestPlanSieveMarks(t *testing.T) {
	saved := sl("one", "one", "h1", "two", "h2")
	full := sl("one", "one", "h1", "two", "h2")
	mk := func(kind, name, newName string) []sieveMark {
		return []sieveMark{{Side: "a", Kind: kind, Name: name, NewName: newName}}
	}
	// seq numbers marks in the order given, as the reader records them.
	seq := func(groups ...[]sieveMark) []sieveMark {
		out := make([]sieveMark, 0, len(groups))
		for i, g := range groups {
			m := g[0]
			m.Seq = uint64(i + 1)
			out = append(out, m)
		}
		return out
	}
	cases := []struct {
		name  string
		a     *SieveList
		marks []sieveMark
		opsB  []sieveOp
	}{
		{"no mark", sl("one", "one", "h1"), nil, nil},
		{"delete of that script", sl("one", "one", "h1"), mk(markDelete, "two", ""), []sieveOp{{Op: "delete", Name: "two"}}},
		{"delete of another script", sl("one", "one", "h1"), mk(markDelete, "three", ""), nil},
		{"doveadm delete", sl("one", "one", "h1"), mk(markDelete, "", ""), []sieveOp{{Op: "delete", Name: "two"}}},
		{"put never deletes", sl("one", "one", "h1"), mk(markPut, "two", ""), nil},
		{"doveadm put never deletes", sl("one", "one", "h1"), mk(markPut, "", ""), nil},
		{"rename recorded", sl("one", "one", "h1", "deux", "h2"), mk(markRename, "two", "deux"), []sieveOp{{Op: "rename", Name: "two", NewName: "deux"}}},
		{"rename recorded, content edited after", sl("one", "one", "h1", "deux", "h9"), mk(markRename, "two", "deux"), []sieveOp{{Op: "rename", Name: "two", NewName: "deux"}}},
		{"doveadm rename", sl("one", "one", "h1", "deux", "h2"), mk(markRename, "", ""), []sieveOp{{Op: "rename", Name: "two", NewName: "deux"}}},
		{"rename of another script", sl("one", "one", "h1", "deux", "h2"), mk(markRename, "one", "uno"), nil},
		{"delete and upload with no rename mark", sl("one", "one", "h1", "deux", "h2"), append(mk(markDelete, "two", ""), mk(markPut, "deux", "")...), []sieveOp{{Op: "delete", Name: "two"}}},
		{"deactivation recorded", sl("", "one", "h1", "two", "h2"), mk(markActivate, "", ""), []sieveOp{{Op: "deactivate"}}},
		{"deactivation with no activation mark", sl("", "one", "h1", "two", "h2"), mk(markPut, "two", ""), nil},
		{"doveadm put, which -a activates with", sl("two", "one", "h1", "two", "h2"), mk(markPut, "", ""), []sieveOp{{Op: "activate", Name: "two"}}},
		{"ManageSieve command not named", sl("", "one", "h1"), mk(markNone, "", ""), nil},
		{"a mark with no kind covers nothing", sl("", "one", "h1"), []sieveMark{{Side: "a"}}, nil},
		{"two renames in a row", sl("one", "one", "h1", "trois", "h2"), seq(mk(markRename, "two", "deux"), mk(markRename, "deux", "trois")), []sieveOp{{Op: "rename", Name: "two", NewName: "trois"}}},
		{"a rename, then a delete of the new name", sl("one", "one", "h1"), seq(mk(markRename, "two", "deux"), mk(markDelete, "deux", "")), []sieveOp{{Op: "delete", Name: "two"}}},
		{"renames back and forth", sl("one", "one", "h1"), seq(mk(markRename, "two", "deux"), mk(markRename, "deux", "two")), nil},
		{"renames back and away", sl("one", "one", "h1", "zwei", "h2"), seq(mk(markRename, "two", "deux"), mk(markRename, "deux", "two"), mk(markRename, "two", "zwei")), []sieveOp{{Op: "rename", Name: "two", NewName: "zwei"}}},
	}
	for _, c := range cases {
		_, opsB, _, _ := planSieve(saved, c.a, full, c.marks, nil)
		if !reflect.DeepEqual(opsB, c.opsB) {
			t.Errorf("%s: %v, want %v", c.name, opsB, c.opsB)
		}
	}
	if m := observedMarks("b", "B", sl("one", "one", "h1", "two", "h2"), sl("", "one", "h1", "deux", "h2", "new", "h3")); len(m) != 2 ||
		m[0].Kind != markRename || m[0].Name != "two" || m[0].NewName != "deux" || m[1].Kind != markActivate {
		t.Fatalf("observed marks %+v", m)
	}
}

// The reader takes the kind and the script names from the fields
// the exporter passes.
func TestParseSieveEventFields(t *testing.T) {
	for line, want := range map[string]sieveMark{
		`{"event":"managesieve_command_finished","fields":{"user":"u","cmd_name":"PUTSCRIPT","script_name":"s"}}`:                              {Kind: markPut, Name: "s"},
		`{"event":"managesieve_command_finished","fields":{"user":"u","cmd_name":"DELETESCRIPT","script_name":"s"}}`:                           {Kind: markDelete, Name: "s"},
		`{"event":"managesieve_command_finished","fields":{"user":"u","cmd_name":"RENAMESCRIPT","old_script_name":"s","new_script_name":"t"}}`: {Kind: markRename, Name: "s", NewName: "t"},
		`{"event":"managesieve_command_finished","fields":{"user":"u","cmd_name":"SETACTIVE","script_name":"s"}}`:                              {Kind: markActivate, Name: "s"},
		`{"event":"managesieve_command_finished","fields":{"user":"u","cmd_name":"SETACTIVE"}}`:                                                {Kind: markActivate},
		`{"event":"mail_user_session_finished","fields":{"user":"u","reason_code":["doveadm:cmd_sieve_rename"]}}`:                              {Kind: markRename},
		`{"event":"mail_user_session_finished","fields":{"user":"u","reason_code":["doveadm:cmd_sieve_deactivate"]}}`:                          {Kind: markActivate},
	} {
		got := parseEvent([]byte(line), "")
		if got.user != "u" || got.sieve == nil || *got.sieve != want {
			t.Errorf("%s: %+v, want %+v", line, got.sieve, want)
		}
	}
}

// Three syncs in a row that end as changed run again at once; after
// that the user backs off, with one warning per streak.
func TestExitChangedBounded(t *testing.T) {
	oldQuiet := quietFor
	quietFor = time.Second
	t.Cleanup(func() { quietFor = oldQuiet })
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	w.changed["u"] = 6
	a.start()
	b.start()
	waitLinked(t, a, b)
	a.change(w, "u", "m1")
	waitUntil(t, 20*time.Second, "seven syncs", func() bool { return len(w.syncsOf("")) == 7 })
	idle(t, a, b)
	s := w.syncsOf("")
	for i := 1; i < len(s); i++ {
		gap := s[i].start.Sub(s[i-1].end)
		if i <= maxChangedRuns && gap >= quietFor {
			t.Errorf("sync %d after exit 2 waited %s", i+1, gap)
		}
		if i > maxChangedRuns && gap < 300*time.Millisecond {
			t.Errorf("sync %d after %d exit 2s in a row waited only %s", i+1, i, gap)
		}
	}
	if n := logCount(a, "syncs keep ending as changed; backing off"); n != 1 {
		t.Fatalf("%d warnings for one streak", n)
	}
}

// A script the other side's list named and its get did not find
// counts as changed, not as a failure.
func TestScriptGoneCountsAsChanged(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;", "y", "stop;")
	idle(t, a, b)
	var armed atomic.Bool
	armed.Store(true)
	w.setOnSieve(func(cmd, side, user string, _ map[string]any) {
		// Between b's list and its get of y, the user renames y on b.
		if cmd == "sieveList" && side == "b" && user == "u" && armed.CompareAndSwap(true, false) {
			w.mu.Lock()
			w.scripts[key("b", "u")]["y2"] = w.scripts[key("b", "u")]["y"]
			delete(w.scripts[key("b", "u")], "y")
			w.mu.Unlock()
			b.sieveCmd("u", "RENAMESCRIPT", "y", "y2")
		}
	})
	a.change(w, "u", "m")
	waitUntil(t, 5*time.Second, "m on b", func() bool { return w.has("b", "u", "m") })
	idle(t, a, b)
	if n := a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "changed"}); n < 1 {
		t.Fatal("the script that went during the read did not count as changed")
	}
	if n := a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "failed"}); n != 0 {
		t.Fatalf("%v syncs failed", n)
	}
	for _, s := range []string{"a", "b"} {
		if n, _ := w.scriptNames(s, "u"); !slices.Equal(n, []string{"x", "y2"}) {
			t.Fatalf("%s: %v", s, n)
		}
	}
}

// A file that took a deleted file's inode number has
// another birth time, and is read from the start.
func TestOpenEventsReusedInode(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "replicate.jsonl")
	writeEvents(t, base, "u1", "u2")
	if pathBirth(base) == 0 {
		t.Skip("the file system reports no birth time")
	}
	fi, _ := os.Stat(base)
	dev, ino := fileID(fi)
	rec := fileRec{Name: base, Dev: dev, Ino: ino, Birth: pathBirth(base) - 1, Offset: fi.Size() / 2}
	files, _, notes, err := openEvents(base, []fileRec{rec})
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(files)
	if cur := files[len(files)-1]; cur.rec.Offset != 0 || len(notes) == 0 {
		t.Fatalf("offset %d, notes %v; a new file with an old inode number resumed at the saved offset", cur.rec.Offset, notes)
	}
	rec.Birth = pathBirth(base)
	files2, _, _, err := openEvents(base, []fileRec{rec})
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(files2)
	if cur := files2[len(files2)-1]; cur.rec.Offset != rec.Offset {
		t.Fatalf("the same file resumed at %d, want %d", cur.rec.Offset, rec.Offset)
	}
}

// A stop waits for a hung sync only so long, then
// cancels it. Dovecot keeps running the canceled
// dsync, and after the restart b takes the user at a's first hello; b's sync waits
// for the first one on the user's dsync lock, so the two never overlap.
func TestShutdownCancelsHungSync(t *testing.T) {
	restoreAfterPair(t, &shutdownGrace)
	shutdownGrace = 300 * time.Millisecond
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	block := make(chan struct{})
	var unblock sync.Once
	release := func() { unblock.Do(func() { close(block) }) }
	defer release()
	w.mu.Lock()
	w.block["u"] = block
	w.lockUnit = 20 * time.Millisecond
	w.mu.Unlock()
	a.start()
	b.start()
	waitLinked(t, a, b)
	a.change(w, "u", "m")
	waitUntil(t, 5*time.Second, "u's sync running", func() bool { return a.counter("dovproxy_replicate_syncs_running", nil) == 1 })
	stopped := make(chan struct{})
	go func() { a.stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		release()
		<-stopped
		t.Fatal("the stop waited for the hung sync")
	}
	if !a.logHas("sync canceled at shutdown") {
		t.Fatal("the cancel was not logged")
	}
	d, err := ReadDump(copyDB(t, a))
	if err != nil || d.Local["u"].Queued.IsZero() {
		t.Fatalf("u not in the stopped side's queue: %v %+v", err, d)
	}
	w.mu.Lock()
	delete(w.block, "u")
	w.mu.Unlock()
	restart := time.Now()
	a.start()
	// The canceled sync still holds the lock in the fake: the sync after the
	// restart waits for it and gives up with exit 75, which counts as failed.
	overlaps := func() []string {
		w.mu.Lock()
		defer w.mu.Unlock()
		return slices.Clone(w.overlaps)
	}
	waitUntil(t, 10*time.Second, "a sync of u after the restart waiting out the lock, or running", func() bool {
		return len(overlaps()) > 0 || a.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "failed"})+
			b.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "failed"}) > 0
	})
	if o := overlaps(); len(o) != 0 {
		t.Fatalf("syncs of %v ran at once", o)
	}
	release()
	waitUntil(t, 10*time.Second, "u synced after the restart", func() bool {
		for _, c := range w.syncsOf("") {
			if c.user == "u" && c.start.After(restart) {
				return true
			}
		}
		return false
	})
	if o := overlaps(); len(o) != 0 {
		t.Fatalf("syncs of %v ran at once", o)
	}
	for _, s := range []*side{a, b} {
		if n := s.counter("dovproxy_replicate_syncs_total", map[string]string{"result": "unreachable"}); n != 0 {
			t.Fatalf("%s: %v syncs counted as an outage", s.name, n)
		}
	}
}

// A rotation does not take a name another tool gave a file, and a retired
// file is not deleted when its name belongs to another file by then.
func TestRotationLeavesOtherFilesAlone(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true, rotate: 300})
	var holding atomic.Bool
	holding.Store(true)
	a.held = func(string, uint64, uint64) (bool, error) { return holding.Load(), nil }
	a.start()
	b.start()
	waitLinked(t, a, b)
	// Another tool put a file under the first rotated name after the start.
	outside := a.cfg.Events.File + ".1"
	mustWriteFile(t, outside, []byte("outside\n"))
	for i := range 6 {
		a.change(w, fmt.Sprintf("u%d", i), "m")
	}
	waitUntil(t, 5*time.Second, "a rotation", func() bool { return a.counter("dovproxy_replicate_rotations_total", nil) >= 1 })
	if data, _ := os.ReadFile(filepath.Clean(outside)); string(data) != "outside\n" {
		t.Fatalf("the rotation took the outside file's name: %q", data)
	}
	if _, err := os.Stat(a.cfg.Events.File + ".2"); err != nil {
		t.Fatalf("no rotated file at the next free number: %v", err)
	}
	// The rotated file is replaced under its name before it retires.
	name := a.cfg.Events.File + ".2"
	a.r.mu.Lock()
	found := slices.ContainsFunc(a.r.files, func(ef *evFile) bool { return ef.rotated && ef.rec.Name == name })
	a.r.mu.Unlock()
	if !found {
		t.Fatal("no record for the rotated file")
	}
	mustRename(t, outside, name)
	holding.Store(false)
	waitUntil(t, 5*time.Second, "the rotated file retired", func() bool { return a.logHas("its name now belongs to another file") })
	if data, _ := os.ReadFile(filepath.Clean(name)); string(data) != "outside\n" {
		t.Fatalf("the retire deleted the file that took its name: %q", data)
	}
}

// Saved lists are ordered by their counter, whatever
// the hosts' clocks say.
func TestSieveListsOrderedByCounter(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: 100 * time.Millisecond, peerAck: true})
	a.start()
	b.start()
	waitLinked(t, a, b)
	saveScripts(t, a, w, "u", "", "x", "keep;")
	idle(t, a, b)
	// b's clock ran an hour ahead when it saved its list, and a saved a newer one
	// after that and stopped before sending it: a deleted x on b and saved the
	// empty list. The user then made x again on a.
	lb, _ := b.r.st.sieve("u")
	lb.Time = time.Now().Add(time.Hour)
	if _, err := b.r.st.putSieve(map[string]*SieveList{"u": lb}, false); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	delete(w.scripts[key("b", "u")], "x")
	w.mu.Unlock()
	if _, err := a.r.st.putSieve(map[string]*SieveList{"u": {Gen: lb.Gen + 1, Time: time.Now()}}, false); err != nil {
		t.Fatal(err)
	}
	// a's replay of the delete on b wrote a doveadm event there.
	b.doveadmSieve("u", "delete")
	waitUntil(t, 5*time.Second, "x on b", func() bool { n, _ := w.scriptNames("b", "u"); return slices.Equal(n, []string{"x"}) })
	idle(t, a, b)
	if n, _ := w.scriptNames("a", "u"); !slices.Equal(n, []string{"x"}) {
		t.Fatalf("a: %v; the sync planned from b's older list with the later clock", n)
	}
	if l, _ := b.r.st.sieve("u"); l == nil || l.Gen <= lb.Gen+1 || l.Scripts["x"] == "" {
		t.Fatalf("b's saved list %+v", l)
	}
}

// A field that comes as a list does not cost the line.
func TestParseEventFieldAsList(t *testing.T) {
	e := parseEvent([]byte(`{"event":"managesieve_command_finished","fields":{"user":"u","cmd_name":["DELETESCRIPT"],"script_name":["s"]}}`), "")
	if e.user != "u" || e.sieve == nil || e.sieve.Kind != markDelete || e.sieve.Name != "s" {
		t.Fatalf("%+v %+v", e, e.sieve)
	}
}
