package replicate

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"dovproxy/internal/config"
	"dovproxy/internal/ossl"
	"dovproxy/internal/porttest"

	dto "github.com/prometheus/client_model/go"
)

func TestMain(m *testing.M) {
	VerifyListenerCert = func(set ListenerTLS) (TLSClient, error) {
		c, err := ossl.NewClient(ossl.ClientSettings(set))
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	quietFor = 150 * time.Millisecond
	maxWait = time.Second
	probeEvery = 200 * time.Millisecond
	pollEvery = 30 * time.Millisecond
	retireEvery = 100 * time.Millisecond
	os.Exit(m.Run())
}

// world is the mail of both sides, as far as the fakes model it: each user's
// messages and Sieve scripts per side. A sync merges both ways, as dsync does,
// so a script deleted on one side comes back.
type world struct {
	mu       sync.Mutex
	msgs     map[string]map[string]bool // side/user -> message ids
	scripts  map[string]map[string]string
	active   map[string]string
	running  map[string]int
	overlaps []string
	syncs    []syncCall
	exitFor  map[string]int
	delay    time.Duration
	block    map[string]chan struct{}
	unknown  map[string]bool // side/user unknown there
	// changed makes the next n syncs of a user merge and then exit 2.
	changed map[string]int
	// nocopy names scripts a sync leaves where they are.
	nocopy map[string]bool
	// failList makes the next n sieveList calls for side/user fail.
	failList map[string]int
	// hang makes every sieveList call for side/user hang until the client goes.
	hang map[string]bool
	// dropSync makes the sync of a user drop the HTTP connection, as a doveadm
	// process that dies does.
	dropSync map[string]bool
	// onSieve runs after each sieveList and sieveGet call, with the world
	// unlocked.
	onSieve func(cmd, side, user string, p map[string]any)
	// exitAfter makes the next sync of a user end with this exit code after its
	// delay and block, without merging.
	exitAfter map[string]int
	// lost marks a side/user whose Sieve storage went with no event. A sync copies
	// the scripts to it but not the activation, as the lab showed real dsync does,
	// until something activates a script there.
	lost map[string]bool
	// locks holds each user's dsync lock. A sync with lockTimeout waits for it up
	// to lockTimeout times lockUnit, a second when lockUnit is 0, and then exits 75
	// as dsync does; a sync without lockTimeout takes no lock.
	locks    map[string]chan struct{}
	lockUnit time.Duration
	// sieveEvents makes the doveadm Sieve commands write their doveadm event to
	// the side's event file, as Dovecot does, with start_time when the command
	// started and end_time endLag after it ended. holdEvents keeps the lines in
	// heldLines by side instead, and noEventTime leaves out both times.
	sieveEvents, holdEvents, noEventTime bool
	endLag                               time.Duration
	heldLines                            map[string][]string
	// cmdStatus answers a command with this HTTP status, before it runs; cmdHang
	// makes a command hang until the client goes, after it ran; cmdDelay makes a
	// command start that long after it came, whether the client waits or not.
	cmdStatus map[string]int
	cmdHang   map[string]bool
	cmdDelay  map[string]time.Duration
	// hangGet makes every GET of a side's doveadm API hang until the client goes.
	hangGet map[string]bool
	// ownField, when set, is the field the doveadm events of the replicators'
	// Sieve commands carry with the value yes, as a userdb column on a listener of
	// their own gives them in Dovecot. The user command's lookup of one user
	// gives event_<ownField> with the value yes, except for a side/user in
	// noOwnField, whose Sieve events lack the field as well. lookupUnknown makes
	// that lookup exit 67 for a side/user whose Sieve commands still run.
	ownField      string
	noOwnField    map[string]bool
	lookupUnknown map[string]bool
}

type syncCall struct {
	side, user string
	start, end time.Time
}

func newWorld() *world {
	return &world{msgs: map[string]map[string]bool{}, scripts: map[string]map[string]string{}, active: map[string]string{},
		running: map[string]int{}, exitFor: map[string]int{}, block: map[string]chan struct{}{}, unknown: map[string]bool{},
		changed: map[string]int{}, nocopy: map[string]bool{}, failList: map[string]int{}, hang: map[string]bool{}, dropSync: map[string]bool{},
		exitAfter: map[string]int{}, lost: map[string]bool{}, locks: map[string]chan struct{}{}, heldLines: map[string][]string{},
		cmdStatus: map[string]int{}, cmdHang: map[string]bool{}, cmdDelay: map[string]time.Duration{}, hangGet: map[string]bool{},
		noOwnField: map[string]bool{}, lookupUnknown: map[string]bool{}}
}

// lockUser takes user's dsync lock, waiting up to wait.
func (w *world) lockUser(user string, wait time.Duration) bool {
	w.mu.Lock()
	l := w.locks[user]
	if l == nil {
		l = make(chan struct{}, 1)
		w.locks[user] = l
	}
	w.mu.Unlock()
	select {
	case l <- struct{}{}:
		return true
	case <-time.After(wait):
		return false
	}
}

func (w *world) unlockUser(user string) {
	w.mu.Lock()
	l := w.locks[user]
	w.mu.Unlock()
	<-l
}

func key(side, user string) string { return side + "/" + user }

// dovecotTime is t as the event exporter writes it with time_format = rfc3339.
func dovecotTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000Z") }

func mustWriteFile(t testing.TB, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustMkdirAll(t testing.TB, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func mustRemove(t testing.TB, name string) {
	t.Helper()
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
}

func mustRemoveAll(t testing.TB, path string) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
}

func mustRename(t testing.TB, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

func mustCloseStore(t testing.TB, s *store) {
	t.Helper()
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
}

func postProbe(t testing.TB, cl *http.Client, addr string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+addr+"/v1/probe", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	return cl.Do(req)
}

func copyFile(t testing.TB, from, to string) {
	t.Helper()
	in, err := os.Open(filepath.Clean(from))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(filepath.Clean(to), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatal(err)
	}
	if err = out.Close(); err != nil {
		t.Fatal(err)
	}
}

// setOnSieve sets the hook that runs after each sieveList and sieveGet call.
func (w *world) setOnSieve(f func(cmd, side, user string, p map[string]any)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.onSieve = f
}

func (w *world) addMsg(side, user, id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	k := key(side, user)
	if w.msgs[k] == nil {
		w.msgs[k] = map[string]bool{}
	}
	w.msgs[k][id] = true
}

func (w *world) has(side, user, id string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.msgs[key(side, user)][id]
}

func (w *world) putScript(side, user, name, content string, activate bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	k := key(side, user)
	if w.scripts[k] == nil {
		w.scripts[k] = map[string]string{}
	}
	w.scripts[k][name] = content
	if activate {
		w.active[k] = name
		delete(w.lost, k)
	}
}

// lose takes side's Sieve scripts and activation away with no event, as a mail
// store from an old backup does.
func (w *world) lose(side, user string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	k := key(side, user)
	delete(w.scripts, k)
	delete(w.active, k)
	w.lost[k] = true
}

func (w *world) scriptNames(side, user string) (names []string, active string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	k := key(side, user)
	return slices.Sorted(maps.Keys(w.scripts[k])), w.active[k]
}

func (w *world) syncsOf(side string) []syncCall {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []syncCall
	for _, c := range w.syncs {
		if side == "" || c.side == side {
			out = append(out, c)
		}
	}
	return out
}

// fakeDoveadm is one side's doveadm HTTP API and its doveadm listener.
type fakeDoveadm struct {
	t     *testing.T
	side  string
	other string
	w     *world
	// events is the side's event file, for the doveadm events of Sieve commands.
	events  string
	srv     *httptest.Server
	mu      sync.Mutex
	down    bool
	tcp     net.Listener
	tcpAddr string
	users   []string
	reopen  func()
	// reopenFail makes statsReopen fail.
	reopenFail bool
	calls      []string
	// probes counts connections to the listener that sent the doveadm VERSION
	// line; early counts the ones closed before it.
	probes, early int
}

func newFakeDoveadm(t *testing.T, side, other string, w *world) *fakeDoveadm {
	f := &fakeDoveadm{t: t, side: side, other: other, w: w}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.tcpAddr = ln.Addr().String()
	f.setTCP(ln)
	t.Cleanup(func() { f.setListener(false) })
	return f
}

func (f *fakeDoveadm) setTCP(ln net.Listener) {
	f.tcp = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serveTCP(c)
		}
	}()
}

// serveTCP answers the doveadm VERSION line as Dovecot does, then asks for the
// login, and counts a client that closed before sending the line.
func (f *fakeDoveadm) serveTCP(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	f.mu.Lock()
	defer f.mu.Unlock()
	if err != nil || line != "VERSION\tdoveadm-server\t1\t4\n" {
		f.early++
		return
	}
	f.probes++
	_, _ = io.WriteString(c, "VERSION\tdoveadm-client\t1\t4\n-\n")
}

// setListener opens or closes the fake doveadm listener on its port.
func (f *fakeDoveadm) setListener(up bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !up {
		if f.tcp != nil {
			if err := f.tcp.Close(); err != nil {
				f.t.Error(err)
			}
			f.tcp = nil
		}
		return
	}
	if f.tcp == nil {
		ln, err := (&net.ListenConfig{}).Listen(f.t.Context(), "tcp", f.tcpAddr)
		if err != nil {
			f.t.Error(err)
			return
		}
		f.setTCP(ln)
	}
}

func (f *fakeDoveadm) setDown(down bool) {
	f.mu.Lock()
	f.down = down
	f.mu.Unlock()
	f.setListener(!down)
}

func (f *fakeDoveadm) isDown() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.down
}

func (f *fakeDoveadm) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeDoveadm) serve(w http.ResponseWriter, req *http.Request) {
	if f.isDown() {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	if req.Header.Get("Authorization") != "X-Dovecot-API "+"bGFiLWtleQ==" {
		http.Error(w, "auth", http.StatusUnauthorized)
		return
	}
	if req.Method == http.MethodGet {
		f.w.mu.Lock()
		hang := f.w.hangGet[f.side]
		f.w.mu.Unlock()
		if hang {
			<-req.Context().Done()
			return
		}
		_, _ = io.WriteString(w, "[]")
		return
	}
	var in [][]json.RawMessage
	if err := json.NewDecoder(req.Body).Decode(&in); err != nil || len(in) != 1 {
		http.Error(w, "bad", http.StatusBadRequest)
		return
	}
	var cmd string
	var p map[string]any
	if err := json.Unmarshal(in[0][0], &cmd); err != nil {
		f.t.Error(err)
		http.Error(w, "bad", http.StatusBadRequest)
		return
	}
	if err := json.Unmarshal(in[0][1], &p); err != nil {
		f.t.Error(err)
		http.Error(w, "bad", http.StatusBadRequest)
		return
	}
	user, _ := p["user"].(string)
	if m, _ := p["userMask"].([]any); cmd == "user" && len(m) == 1 {
		user, _ = m[0].(string)
	}
	f.mu.Lock()
	f.calls = append(f.calls, cmd+" "+user)
	f.mu.Unlock()
	f.w.mu.Lock()
	hang, drop := cmd == "sieveList" && f.w.hang[key(f.side, user)], cmd == "sync" && f.w.dropSync[user]
	status, hangAfter, delay := f.w.cmdStatus[cmd], f.w.cmdHang[cmd], f.w.cmdDelay[cmd]
	f.w.mu.Unlock()
	if status != 0 {
		http.Error(w, "refused", status)
		return
	}
	if hang {
		<-req.Context().Done()
		return
	}
	if drop {
		if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			if err := c.Close(); err != nil {
				f.t.Error(err)
			}
		}
		return
	}
	time.Sleep(delay)
	started := time.Now()
	res, code := f.run(cmd, user, p)
	f.w.mu.Lock()
	hook, emit, hold, noTime, lag, own := f.w.onSieve, f.w.sieveEvents, f.w.holdEvents, f.w.noEventTime, f.w.endLag, f.w.ownField
	if f.w.noOwnField[key(f.side, user)] {
		own = ""
	}
	f.w.mu.Unlock()
	if c, ok := map[string]string{"sieveDelete": "delete", "sieveRename": "rename", "sieveActivate": "activate", "sieveDeactivate": "deactivate"}[cmd]; ok && emit {
		fields := map[string]any{"user": user, "reason_code": []string{"doveadm:cmd_sieve_" + c}}
		if own != "" {
			fields[own] = "yes"
		}
		ev := map[string]any{"event": "mail_user_session_finished", "start_time": dovecotTime(started), "end_time": dovecotTime(time.Now().Add(lag)),
			"fields": fields}
		if noTime {
			delete(ev, "start_time")
			delete(ev, "end_time")
		}
		line, _ := json.Marshal(ev)
		if hold {
			f.w.mu.Lock()
			f.w.heldLines[f.side] = append(f.w.heldLines[f.side], string(line))
			f.w.mu.Unlock()
		} else if ef, err := os.OpenFile(f.events, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			if _, err := ef.Write(append(line, '\n')); err != nil {
				f.t.Error(err)
			}
			if err := ef.Close(); err != nil {
				f.t.Error(err)
			}
		}
	}
	if hangAfter {
		<-req.Context().Done()
		return
	}
	if (cmd == "sieveList" || cmd == "sieveGet") && hook != nil {
		hook(cmd, f.side, user, p)
	}
	if code != 0 {
		_, _ = fmt.Fprintf(w, `[["error",{"type":"exitCode","exitCode":%d},"c"]]`, code)
		return
	}
	data, _ := json.Marshal([]any{[]any{"doveadmResponse", res, "c"}})
	_, _ = w.Write(data)
}

func (f *fakeDoveadm) run(cmd, user string, p map[string]any) (any, int) {
	w := f.w
	k := key(f.side, user)
	switch cmd {
	case "user":
		if !strings.ContainsAny(user, "*?") {
			w.mu.Lock()
			defer w.mu.Unlock()
			if w.unknown[k] || w.lookupUnknown[k] {
				return nil, 67
			}
			fields := map[string]string{"uid": "1000", "gid": "1000", "home": "/home/" + user}
			if w.ownField != "" && !w.noOwnField[k] {
				fields["event_"+w.ownField] = "yes"
			}
			return map[string]any{user: fields}, 0
		}
		return map[string]any{"userList": f.users}, 0
	case "statsReopen":
		f.mu.Lock()
		fail := f.reopenFail
		f.mu.Unlock()
		if fail {
			return nil, 75
		}
		if f.reopen != nil {
			f.reopen()
		}
		return []any{}, 0
	case "sync":
		return f.sync(user, p)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.unknown[k] {
		return nil, 67
	}
	switch cmd {
	case "sieveList":
		if w.failList[k] > 0 {
			w.failList[k]--
			return nil, 75
		}
		out := []map[string]string{}
		for _, n := range slices.Sorted(maps.Keys(w.scripts[k])) {
			a := ""
			if w.active[k] == n {
				a = "ACTIVE"
			}
			out = append(out, map[string]string{"script": n, "active": a})
		}
		return out, 0
	case "sieveGet":
		n, _ := p["scriptname"].(string)
		c, ok := w.scripts[k][n]
		if !ok {
			return nil, 68
		}
		return []map[string]string{{"sieve script": c}}, 0
	case "sieveDelete":
		names, _ := p["scriptname"].([]any)
		for _, x := range names {
			n := x.(string)
			if _, ok := w.scripts[k][n]; !ok {
				return nil, 68
			}
			if w.active[k] == n {
				if ia, _ := p["ignoreActive"].(bool); !ia {
					return nil, 65
				}
				delete(w.active, k)
			}
			delete(w.scripts[k], n)
		}
		return []any{}, 0
	case "sieveRename":
		o, _ := p["oldname"].(string)
		n, _ := p["newname"].(string)
		if _, ok := w.scripts[k][o]; !ok {
			return nil, 68
		}
		w.scripts[k][n] = w.scripts[k][o]
		delete(w.scripts[k], o)
		if w.active[k] == o {
			w.active[k] = n
		}
		return []any{}, 0
	case "sieveActivate":
		n, _ := p["scriptname"].(string)
		if _, ok := w.scripts[k][n]; !ok {
			return nil, 68
		}
		w.active[k] = n
		delete(w.lost, k)
		return []any{}, 0
	case "sieveDeactivate":
		delete(w.active, k)
		delete(w.lost, k)
		return []any{}, 0
	}
	return nil, 64
}

func (f *fakeDoveadm) sync(user string, p map[string]any) (any, int) {
	w := f.w
	w.mu.Lock()
	if full, _ := p["fullSync"].(bool); !full {
		w.mu.Unlock()
		f.t.Errorf("sync of %s without fullSync", user)
		return nil, 64
	}
	if code := w.exitFor[user]; code != 0 {
		w.mu.Unlock()
		return nil, code
	}
	if w.unknown[key(f.side, user)] || w.unknown[key(f.other, user)] {
		w.mu.Unlock()
		return nil, 67
	}
	unit := cmp.Or(w.lockUnit, time.Second)
	w.mu.Unlock()
	if lt, _ := p["lockTimeout"].(float64); lt > 0 {
		if !w.lockUser(user, time.Duration(lt)*unit) {
			return nil, 75
		}
		defer w.unlockUser(user)
	}
	w.mu.Lock()
	call := syncCall{side: f.side, user: user, start: time.Now()}
	w.running[user]++
	if w.running[user] > 1 {
		w.overlaps = append(w.overlaps, user)
	}
	delay, block := w.delay, w.block[user]
	w.mu.Unlock()
	time.Sleep(delay)
	if block != nil {
		<-block
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.running[user]--
	if code := w.exitAfter[user]; code != 0 {
		delete(w.exitAfter, user)
		return nil, code
	}
	a, b := key(f.side, user), key(f.other, user)
	for _, pair := range [][2]string{{a, b}, {b, a}} {
		if w.msgs[pair[1]] == nil {
			w.msgs[pair[1]] = map[string]bool{}
		}
		maps.Copy(w.msgs[pair[1]], w.msgs[pair[0]])
	}
	if w.scripts[a] == nil {
		w.scripts[a] = map[string]string{}
	}
	if w.scripts[b] == nil {
		w.scripts[b] = map[string]string{}
	}
	for n, c := range w.scripts[a] {
		if _, ok := w.scripts[b][n]; !ok && !w.nocopy[n] {
			w.scripts[b][n] = c
		}
	}
	for n, c := range w.scripts[b] {
		if _, ok := w.scripts[a][n]; !ok && !w.nocopy[n] {
			w.scripts[a][n] = c
		}
	}
	switch {
	case w.active[a] == "" && w.active[b] != "":
		if !w.lost[a] {
			w.active[a] = w.active[b]
		}
	case w.active[a] != "" && !w.lost[b]:
		w.active[b] = w.active[a]
	}
	call.end = time.Now()
	w.syncs = append(w.syncs, call)
	if w.changed[user] > 0 {
		w.changed[user]--
		return nil, 2
	}
	return []any{}, 0
}

// testCA makes an ML-DSA-87 CA and a leaf for each name, valid for 127.0.0.1.
func testCA(t *testing.T, dir string, names ...string) {
	t.Helper()
	writeCA(t, dir, func() crypto.Signer { return mldsaKey(t) }, names...)
}

// listenerCA makes the same files with P-384 keys, for listeners that stand in
// for Dovecot's, which can speak TLS 1.2.
func listenerCA(t *testing.T, dir string, names ...string) {
	t.Helper()
	writeCA(t, dir, func() crypto.Signer {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}, names...)
}

func writeCA(t *testing.T, dir string, newKey func() crypto.Signer, names ...string) {
	t.Helper()
	caKey := newKey()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA " + dir},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	writePEM(t, filepath.Join(dir, "ca.crt"), "CERTIFICATE", caDER)
	writeKey(t, filepath.Join(dir, "ca.key"), caKey)
	for i, n := range names {
		k := newKey()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: n},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, k.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		writePEM(t, filepath.Join(dir, n+".crt"), "CERTIFICATE", der)
		writeKey(t, filepath.Join(dir, n+".key"), k)
	}
}

func mldsaKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func writeKey(t *testing.T, path string, k crypto.Signer) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, path, "PRIVATE KEY", der)
}

// probeTLS is the TLS setup the probe takes for a tcps: listener: Dovecot's
// defaults, with ssl_client_require_valid_cert, the CA file and the CA directory
// given.
func probeTLS(t *testing.T, verify bool, caFile, caDir string) *dsyncTLS {
	t.Helper()
	c, err := (&dsyncTLS{caFile: caFile, set: ListenerTLS{Verify: verify, CADir: caDir, Tickets: true}}).settings()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func freePort(t *testing.T) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(porttest.Free(t)))
}

// syncBuf is a log buffer the replicator and the test share.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type side struct {
	t      *testing.T
	name   string
	cfg    config.Replicate
	dv     *fakeDoveadm
	r      *Replicator
	cancel context.CancelFunc
	done   chan struct{}
	log    *syncBuf
	held   func(name string, dev, ino uint64) (bool, error)
	other  *side
	// ln is the link's listener for the next start, open since newPair or the
	// last stop, so no other socket takes the port meanwhile.
	ln net.Listener
}

type pairOpts struct {
	ttl      time.Duration
	peerAck  bool
	rotate   int64
	parallel int
}

func newPair(t *testing.T, o pairOpts) (a, b *side, w *world) {
	t.Helper()
	dir := t.TempDir()
	testCA(t, dir, "a", "b")
	mustWriteFile(t, filepath.Join(dir, "key"), []byte("lab-key\n"))
	w = newWorld()
	lns := map[string]net.Listener{}
	addrs := map[string]string{}
	for _, n := range []string{"a", "b"} {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		lns[n], addrs[n] = ln, ln.Addr().String()
	}
	sides := map[string]*side{}
	for _, n := range []string{"a", "b"} {
		other := map[string]string{"a": "b", "b": "a"}[n]
		s := &side{t: t, name: n, dv: newFakeDoveadm(t, n, other, w), log: &syncBuf{}, ln: lns[n]}
		s.dv.events = filepath.Join(dir, n, "events", "replicate.jsonl")
		if o.rotate == 0 {
			o.rotate = 64 << 20
		}
		mustMkdirAll(t, filepath.Join(dir, n, "events"))
		s.cfg = config.Replicate{
			ID: n, StateDir: filepath.Join(dir, n, "state"), Listen: addrs[n],
			Peer:    config.ReplicatePeer{ID: other, Address: addrs[other]},
			TLS:     config.ReplicateTLS{CAFile: filepath.Join(dir, "ca.crt"), CertFile: filepath.Join(dir, n+".crt"), KeyFile: filepath.Join(dir, n+".key")},
			Doveadm: config.ReplicateDoveadm{URL: s.dv.srv.URL + "/doveadm/v1", APIKeyFile: filepath.Join(dir, "key")},
			Events:  config.ReplicateEvents{File: filepath.Join(dir, n, "events", "replicate.jsonl"), RotateBytes: o.rotate},
			Fsync:   config.ReplicateFsync{TTL: o.ttl, PeerAck: o.peerAck},
			Sync:    config.ReplicateSync{Parallel: cmp.Or(o.parallel, 4), Backoff: config.ReplicateBackoff{Min: 300 * time.Millisecond, Max: 2 * time.Second}},
			Sweep:   config.ReplicateSweep{Interval: time.Hour, MaxAge: 24 * time.Hour},
		}
		sides[n] = s
	}
	sides["a"].cfg.Peer.Doveadm = sides["b"].dv.tcpAddr
	sides["b"].cfg.Peer.Doveadm = sides["a"].dv.tcpAddr
	sides["a"].other, sides["b"].other = sides["b"], sides["a"]
	return sides["a"], sides["b"], w
}

func (s *side) start() {
	s.t.Helper()
	log := slog.New(slog.NewTextHandler(s.log, &slog.HandlerOptions{Level: slog.LevelDebug})).With("side", s.name)
	r, err := New(s.cfg, log)
	if err != nil {
		s.t.Fatalf("%s: %v", s.name, err)
	}
	if s.held != nil {
		r.held = s.held
	} else {
		r.held = func(string, uint64, uint64) (bool, error) { return false, nil }
	}
	if s.ln == nil {
		s.ln = relisten(s.t, s.cfg.Listen)
	}
	r.testListener, s.ln = s.ln, nil
	s.r = r
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel, s.done = cancel, make(chan struct{})
	go func() {
		defer close(s.done)
		if err := r.Run(ctx); err != nil {
			s.t.Errorf("%s: %v", s.name, err)
		}
	}()
	s.t.Cleanup(s.stop)
	s.t.Cleanup(func() {
		if s.t.Failed() {
			s.t.Logf("log of %s:\n%s", s.name, s.log.String())
		}
	})
}

// relisten listens on addr again after a stop. The other side's dials to the
// closed port can take it for an instant, as a connection to itself that Go's
// dialer then drops, so a bind that finds it in use tries again.
func relisten(t *testing.T, addr string) net.Listener {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
		if err == nil {
			t.Cleanup(func() { _ = ln.Close() })
			return ln
		}
		if !errors.Is(err, syscall.EADDRINUSE) || time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

func (s *side) stop() {
	if s.cancel == nil {
		return
	}
	s.cancel()
	<-s.done
	s.cancel = nil
}

// crash ends the replicator as a SIGKILL would: no shutdown commit, no flush of
// the outbox and no wait for running syncs, whose doveadm calls are cut.
func (s *side) crash() {
	s.t.Helper()
	s.r.crash.Store(true)
	s.stop()
}

// build makes a replicator for the side without running it, for tests that
// drive its parts by hand.
func (s *side) build() *Replicator {
	s.t.Helper()
	log := slog.New(slog.NewTextHandler(s.log, &slog.HandlerOptions{Level: slog.LevelDebug})).With("side", s.name)
	r, err := New(s.cfg, log)
	if err != nil {
		s.t.Fatalf("%s: %v", s.name, err)
	}
	if s.ln == nil {
		s.ln = relisten(s.t, s.cfg.Listen)
	}
	r.testListener, s.ln = s.ln, nil
	s.t.Cleanup(func() {
		closeAll(r.files)
		_ = r.st.close()
	})
	s.r = r
	return r
}

func (s *side) event(user string) {
	s.t.Helper()
	f, err := os.OpenFile(s.cfg.Events.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err = fmt.Fprintf(f, `{"event":"imap_command_finished","start_time":"2026-12-19T23:23:05.001507Z","end_time":"2026-12-19T23:23:05.007454Z","fields":{"user":%q}}`+"\n", user); err != nil {
		s.t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		s.t.Fatal(err)
	}
}

// sieveEvent writes the events of doveadm Sieve commands of every kind for user,
// so this side counts as having made any change to user's scripts.
func (s *side) sieveEvent(user string) {
	s.t.Helper()
	for _, cmd := range []string{"delete", "rename", "activate"} {
		s.doveadmSieve(user, cmd)
	}
}

// sieveCmd writes the event of a ManageSieve command with the fields the
// exporter passes: the command, and the script it names, or the old and new
// names of a RENAMESCRIPT.
func (s *side) sieveCmd(user, cmd string, names ...string) {
	s.t.Helper()
	fields := map[string]any{"user": user, "cmd_name": cmd}
	switch {
	case cmd == "RENAMESCRIPT" && len(names) == 2:
		fields["old_script_name"], fields["new_script_name"] = names[0], names[1]
	case cmd == "RENAMESCRIPT":
		s.t.Fatalf("RENAMESCRIPT takes the old and the new name, not %q", names)
	case len(names) > 0:
		fields["script_name"] = names[0]
	}
	line, _ := json.Marshal(map[string]any{"event": "managesieve_command_finished", "fields": fields})
	f, err := os.OpenFile(s.cfg.Events.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err = f.Write(append(line, '\n')); err != nil {
		s.t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		s.t.Fatal(err)
	}
}

// doveadmSieve writes the event of a doveadm Sieve command, which names only
// the command in reason_code, with the time now as its start_time and end_time.
func (s *side) doveadmSieve(user, cmd string) {
	s.t.Helper()
	now := dovecotTime(time.Now())
	line, _ := json.Marshal(map[string]any{"event": "mail_user_session_finished", "start_time": now, "end_time": now,
		"fields": map[string]any{"user": user, "reason_code": []string{"doveadm:cmd_sieve_" + cmd}}})
	f, err := os.OpenFile(s.cfg.Events.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err = f.Write(append(line, '\n')); err != nil {
		s.t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		s.t.Fatal(err)
	}
}

// change makes a change on this side and writes its event.
func (s *side) change(w *world, user, id string) {
	w.addMsg(s.name, user, id)
	s.event(user)
}

func (s *side) counter(name string, labels map[string]string) float64 {
	s.t.Helper()
	mfs, err := s.r.m.reg.Gather()
	if err != nil {
		s.t.Fatal(err)
	}
	var sum float64
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			if !labelsMatch(m, labels) {
				continue
			}
			switch {
			case m.Counter != nil:
				sum += m.Counter.GetValue()
			case m.Gauge != nil:
				sum += m.Gauge.GetValue()
			}
		}
	}
	return sum
}

func labelsMatch(m *dto.Metric, want map[string]string) bool {
	for k, v := range want {
		ok := false
		for _, lp := range m.GetLabel() {
			if lp.GetName() == k && lp.GetValue() == v {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func (s *side) state() (local, peer []string, synced map[string]time.Time) {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	return slices.Sorted(maps.Keys(s.r.local)), slices.Sorted(maps.Keys(s.r.copyOfPeer)), maps.Clone(s.r.synced)
}

// restoreAfterPair puts a package-level knob back to its value now when the test
// ends. Called before newPair, its cleanup runs after the pair's cleanups have
// stopped both sides, so no running side reads the knob while it is written; a
// deferred restore runs before any cleanup.
func restoreAfterPair[T any](t *testing.T, knob *T) {
	old := *knob
	t.Cleanup(func() { *knob = old })
}

// waitScale stretches every waitUntil limit, so the tests pass on a host busy
// with the other packages' tests under the race detector.
const waitScale = 4

func waitUntil(t *testing.T, limit time.Duration, what string, cond func() bool) {
	t.Helper()
	limit *= waitScale
	end := time.Now().Add(limit)
	for time.Now().Before(end) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", limit, what)
}

func (s *side) linked() bool {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	return s.r.readyLocked()
}

func waitLinked(t *testing.T, sides ...*side) {
	t.Helper()
	waitUntil(t, 10*time.Second, "both sides ready", func() bool {
		for _, s := range sides {
			if !s.linked() {
				return false
			}
		}
		return true
	})
}

// idle waits until neither side has a queue entry or a running sync.
func idle(t *testing.T, sides ...*side) {
	t.Helper()
	waitUntil(t, 5*time.Second, "both sides idle", func() bool {
		for _, s := range sides {
			l, p, _ := s.state()
			if len(l)+len(p) > 0 || s.counter("dovproxy_replicate_syncs_running", nil) > 0 {
				return false
			}
		}
		return true
	})
}

func (s *side) logHas(sub string) bool { return strings.Contains(s.log.String(), sub) }
