package replicate

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"dovproxy/internal/cluster"
	"dovproxy/internal/config"
)

// The link between the two replicators: HTTPS with mutual TLS, JSON bodies. The
// side with the lower ID starts every hello, which settles both queues; then
// each side posts batches of messages to the other and gets them acked in the
// reply.

type helloReq struct {
	From string `json:"from"`
	To   string `json:"to"`
	Inc  string `json:"inc"`
	// DB is the sender's state database ID and Gen its committed db_gen. Starts
	// are the sender database's process starts since its last hello that passed
	// both ways, the sender's own last. PeerDB is the receiver's current database
	// as the sender last heard of it; PeerGen is the highest db_gen the sender saw
	// from it and PeerGenInc the receiver process that sent it, and PeerMarkSeq
	// and PeerMarkInc are the same for the highest mark number.
	DB          string      `json:"db"`
	Gen         uint64      `json:"gen"`
	Starts      []procStart `json:"starts,omitempty"`
	PeerDB      string      `json:"peer_db,omitempty"`
	PeerGen     uint64      `json:"peer_gen,omitempty"`
	PeerGenInc  string      `json:"peer_gen_inc,omitempty"`
	PeerMarkSeq uint64      `json:"peer_mark_seq,omitempty"`
	PeerMarkInc string      `json:"peer_mark_inc,omitempty"`
	// Seq numbers the sender process's hellos; the receiver takes only a higher
	// one than the last it took from that process.
	Seq uint64 `json:"seq"`
	// LastSeen is the receiver's incarnation as the sender last saw it.
	LastSeen string               `json:"last_seen,omitempty"`
	Queue    []qItem              `json:"queue"`
	Copy     []qItem              `json:"copy"`
	Synced   map[string]time.Time `json:"synced"`
	// Removes are the marks the clears in the sender's outbox name.
	Removes []sieveMark `json:"removes,omitempty"`
}

type helloResp struct {
	From   string               `json:"from"`
	Inc    string               `json:"inc"`
	DB     string               `json:"db"`
	Gen    uint64               `json:"gen"`
	Starts []procStart          `json:"starts,omitempty"`
	Final  []assign             `json:"final"`
	Synced map[string]time.Time `json:"synced"`
}

// linkMsg is one message of a batch. Removes, on a clear, are the marks the sync
// used, which the receiver takes off its copy and its own entry for the user.
type linkMsg struct {
	Type     string      `json:"type"`
	User     string      `json:"user"`
	Queued   time.Time   `json:"queued,omitzero"`
	Priority bool        `json:"priority,omitempty"`
	SieveBy  []sieveMark `json:"sieve_by,omitempty"`
	Removes  []sieveMark `json:"removes,omitempty"`
	Synced   time.Time   `json:"synced,omitzero"`
	Rerun    bool        `json:"rerun,omitempty"`
	Forget   bool        `json:"forget,omitempty"`
	Sieve    *SieveList  `json:"sieve,omitempty"`
}

// batchReq is a batch; Gen is the sender's committed db_gen.
type batchReq struct {
	From string    `json:"from"`
	Link string    `json:"link"`
	Gen  uint64    `json:"gen"`
	Msgs []linkMsg `json:"msgs"`
}

// msgResult acks one message. Mine answers a queue message for a user the
// receiver keeps: the sender drops its own entry.
type msgResult struct {
	Mine    bool        `json:"mine,omitempty"`
	Queued  time.Time   `json:"queued,omitzero"`
	SieveBy []sieveMark `json:"sieve_by,omitempty"`
}

type batchResp struct {
	Results   []msgResult `json:"results"`
	DoveadmOK bool        `json:"doveadm_ok"`
}

type probeReq struct {
	From string `json:"from"`
	Link string `json:"link"`
}

type probeResp struct {
	DoveadmOK bool `json:"doveadm_ok"`
}

type sieveReq struct {
	Link string    `json:"link"`
	User string    `json:"user,omitempty"`
	Ops  []sieveOp `json:"ops,omitempty"`
}

// sieveResp answers the Sieve calls. Saved is the responder's saved list, in the
// answer to sieve/list. ScriptGone says that a script its list named was gone
// when doveadm came to it.
type sieveResp struct {
	List        *SieveList `json:"list,omitempty"`
	Saved       *SieveList `json:"saved,omitempty"`
	ExitCode    int        `json:"exit_code,omitempty"`
	Unreachable bool       `json:"unreachable,omitempty"`
	ScriptGone  string     `json:"script_gone,omitempty"`
	Error       string     `json:"error,omitempty"`
}

// errNeedHello is the peer's 409: the call does not carry its current link.
var errNeedHello = errors.New("peer needs a hello")

// errRolledBack is the peer's 412 to a hello: the db_gen it carried is lower
// than one the peer saw from the same state database, or a start the hello lists
// opened the database below a db_gen, or numbers Sieve marks from a base at or
// below a mark number, that an earlier process of it sent, so the database was
// rolled back.
var errRolledBack = errors.New("peer: this side's state database was rolled back")

// peerError is a link call that got no answer from the other replicator.
type peerError struct{ err error }

func (e *peerError) Error() string { return "peer: " + e.err.Error() }
func (e *peerError) Unwrap() error { return e.err }

// linkWriteTimeout is the link server's write deadline for a reply: a peer's client
// gives up on a call after as long.
var linkWriteTimeout = time.Minute

// probeTimeout bounds the link half of the probe. Tests shorten it.
var probeTimeout = 5 * time.Second

// maxReplacedIncs bounds the peer processes whose hellos stay refused after a
// newer process said hello.
const maxReplacedIncs = 16

func makeLinkID(inc string, seq uint64) string { return inc + "/" + strconv.FormatUint(seq, 10) }

// linkFiles is the link's key pair and CA pool, read again from their files when
// one of the files' mtimes changes, or on Reload.
type linkFiles struct {
	cfg     config.ReplicateTLS
	log     *slog.Logger
	mu      sync.Mutex
	stamp   [3]time.Time
	cert    *tls.Certificate
	pool    *x509.CertPool
	lastErr string
}

func newLinkFiles(c config.ReplicateTLS, log *slog.Logger) (*linkFiles, error) {
	f := &linkFiles{cfg: c, log: log}
	if err := f.load(true); err != nil {
		return nil, err
	}
	return f, nil
}

// load reads the files when one changed since the last load, or always with
// force. A failed read keeps what it had and logs each new error once.
func (f *linkFiles) load(force bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var stamp [3]time.Time
	err := func() error {
		for i, kv := range [][2]string{{"replicate.tls.ca_file", f.cfg.CAFile}, {"replicate.tls.cert_file", f.cfg.CertFile}, {"replicate.tls.key_file", f.cfg.KeyFile}} {
			fi, err := os.Stat(kv[1])
			if err != nil {
				return fmt.Errorf("%s: %w", kv[0], err)
			}
			stamp[i] = fi.ModTime()
		}
		if !force && f.cert != nil && stamp == f.stamp {
			return nil
		}
		ca, err := os.ReadFile(f.cfg.CAFile)
		if err != nil {
			return fmt.Errorf("replicate.tls.ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return fmt.Errorf("replicate.tls.ca_file %s: no PEM certificate", f.cfg.CAFile)
		}
		cert, err := tls.LoadX509KeyPair(f.cfg.CertFile, f.cfg.KeyFile)
		if err != nil {
			return fmt.Errorf("replicate.tls.cert_file and key_file: %w", err)
		}
		if f.cert != nil {
			f.log.Info("link TLS files loaded", "cert_file", f.cfg.CertFile, "ca_file", f.cfg.CAFile)
		}
		f.cert, f.pool, f.stamp, f.lastErr = &cert, pool, stamp, ""
		return nil
	}()
	if err != nil && f.cert != nil && err.Error() != f.lastErr {
		f.lastErr = err.Error()
		f.log.Warn("reading the link's TLS files failed; keeping the ones loaded before", "err", err)
	}
	return err
}

func (f *linkFiles) current() (*tls.Certificate, *x509.CertPool) {
	_ = f.load(false)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cert, f.pool
}

// serverConfig takes a client certificate only when it chains to the CA file.
func (f *linkFiles) serverConfig() *tls.Config {
	base := &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c, _ := f.current()
			return c, nil
		},
	}
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		_, pool := f.current()
		c := base.Clone()
		c.GetConfigForClient = nil
		c.ClientCAs = pool
		return c, nil
	}
	return base
}

// clientConfig checks the server's certificate against the CA file and host, the
// host of replicate.peer.address, in VerifyConnection, so a new CA file needs no
// restart.
func (f *linkFiles) clientConfig(host string) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c, _ := f.current()
			return c, nil
		},
		// Go's own check would use a pool fixed at start; VerifyConnection does it
		// with the current one.
		InsecureSkipVerify: true, // #nosec G402 -- VerifyConnection checks the peer's chain against the current CA pool
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("tls: the peer sent no certificate")
			}
			_, pool := f.current()
			opts := x509.VerifyOptions{DNSName: host, Roots: pool, Intermediates: x509.NewCertPool()}
			for _, c := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(opts)
			return err
		},
	}
}

type peerClient struct {
	base string
	http *http.Client
}

func newPeerClient(addr string, tc *tls.Config) *peerClient {
	return &peerClient{
		base: "https://" + addr,
		http: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
			TLSClientConfig: tc, MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second,
			DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
		}},
	}
}

func (p *peerClient) call(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.base+path, bytes.NewReader(body))
	if err != nil {
		return &peerError{err}
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.http.Do(req)
	if err != nil {
		return &peerError{err}
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return &peerError{err}
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusConflict:
		return errNeedHello
	case http.StatusPreconditionFailed:
		return errRolledBack
	default:
		return &peerError{fmt.Errorf("%s: HTTP %d: %s", path, resp.StatusCode, bytes.TrimSpace(data[:min(len(data), 200)]))}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return &peerError{fmt.Errorf("%s: %w", path, err)}
	}
	return nil
}

// sieveList reads user's scripts on the peer, and the peer's saved list.
func (p *peerClient) sieveList(ctx context.Context, link, user string) (list, saved *SieveList, err error) {
	var r sieveResp
	if err := p.call(ctx, "/v1/sieve/list", sieveReq{Link: link, User: user}, &r); err != nil {
		return nil, nil, err
	}
	if err := r.err("sieveList"); err != nil {
		return nil, r.Saved, err
	}
	if r.List == nil {
		r.List = &SieveList{}
	}
	return r.List, r.Saved, nil
}

func (p *peerClient) sieveApply(ctx context.Context, link, user string, ops []sieveOp) error {
	var r sieveResp
	if err := p.call(ctx, "/v1/sieve/apply", sieveReq{Link: link, User: user, Ops: ops}, &r); err != nil {
		return err
	}
	return r.err("sieve ops")
}

// err turns the peer's doveadm failure back into the error its call gave there.
func (r *sieveResp) err(what string) error {
	switch {
	case r.Unreachable:
		return &peerError{fmt.Errorf("its doveadm: %s", r.Error)}
	case r.ScriptGone != "":
		return &scriptGoneError{script: r.ScriptGone, err: fmt.Errorf("%s on the peer: %s", what, r.Error)}
	case r.ExitCode != 0:
		return &ExitError{Command: what + " on the peer", Type: typeExitCode, Code: r.ExitCode}
	case r.Error != "":
		return fmt.Errorf("%s on the peer: %s", what, r.Error)
	}
	return nil
}

// sieveErrResp turns a failed Sieve call into its answer. A dropped doveadm call
// counts as an outage only when a ping of the API right after gets no answer
// either.
func (r *Replicator) sieveErrResp(ctx context.Context, err error) sieveResp {
	var ue *UnreachableError
	var ee *ExitError
	var sg *scriptGoneError
	switch {
	case errors.As(err, &sg):
		return sieveResp{ScriptGone: sg.script, Error: err.Error()}
	case errors.As(err, &ue):
		if r.dv.Ping(ctx) == nil {
			return sieveResp{Error: err.Error()}
		}
		return sieveResp{Unreachable: true, Error: err.Error()}
	case errors.As(err, &ee) && ee.Type == typeExitCode:
		return sieveResp{ExitCode: ee.Code, Error: err.Error()}
	}
	return sieveResp{Error: err.Error()}
}

func (r *Replicator) listen(ctx context.Context) (*http.Server, error) {
	ln := r.testListener
	if ln == nil {
		var err error
		if ln, err = (&net.ListenConfig{}).Listen(ctx, "tcp", r.cfg.Listen); err != nil {
			return nil, fmt.Errorf("replicate.listen: %w", err)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/hello", r.handleHello)
	mux.HandleFunc("POST /v1/batch", r.handleBatch)
	mux.HandleFunc("POST /v1/probe", r.handleProbe)
	mux.HandleFunc("POST /v1/sieve/list", r.handleSieveList)
	mux.HandleFunc("POST /v1/sieve/apply", r.handleSieveApply)
	mux.HandleFunc("POST /v1/sieve/all", r.handleSieveAll)
	srv := &http.Server{Handler: mux, TLSConfig: r.tf.serverConfig(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
		WriteTimeout: linkWriteTimeout, ErrorLog: nil}
	wl, closing := cluster.WriteBoundListener(ln, func() time.Duration {
		return max(srv.WriteTimeout, srv.IdleTimeout) + srv.ReadHeaderTimeout + time.Second
	})
	r.linkClosing = closing
	go func() {
		if err := srv.ServeTLS(wl, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			r.log.Error("link listener failed", "err", err)
		}
	}()
	r.log.Info("link listening", "addr", ln.Addr().String())
	return srv, nil
}

func readJSON(w http.ResponseWriter, req *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 256<<20)).Decode(v); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// waitHelloLocked waits, with mu held, for this side's own hello to finish.
func (r *Replicator) waitHelloLocked() {
	for i := 0; i < 20 && r.helloing != nil; i++ {
		ch := r.helloing
		r.mu.Unlock()
		select {
		case <-ch:
		case <-time.After(500 * time.Millisecond):
		}
		r.mu.Lock()
	}
}

// peerCurrentLocked checks that a message comes from the peer over the link as
// the last hello set it up.
func (r *Replicator) peerCurrentLocked(from, link string) bool {
	return r.linkUp && from == r.cfg.Peer.ID && link != "" && link == r.linkID
}

// linkCurrent checks a Sieve call's link, after this side's own hello finished.
// A call on the link shows that the other side took the answer to its hello, so
// both ways passed.
func (r *Replicator) linkCurrent(w http.ResponseWriter, link string) bool {
	r.mu.Lock()
	r.waitHelloLocked()
	ok := r.linkUp && link != "" && link == r.linkID
	if ok {
		r.trimStartsLocked()
	}
	r.mu.Unlock()
	if !ok {
		http.Error(w, "hello first", http.StatusConflict)
	}
	return ok
}

func (r *Replicator) currentLink() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.linkID
}

func (r *Replicator) handleHello(w http.ResponseWriter, req *http.Request) {
	var in helloReq
	if !readJSON(w, req, &in) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if in.From != r.cfg.Peer.ID || in.To != r.cfg.ID || r.initiator() {
		msg := fmt.Sprintf("hello from %q to %q: this side is %q with peer %q", in.From, in.To, r.cfg.ID, r.cfg.Peer.ID)
		r.log.Warn("hello refused", "err", msg)
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	if in.Inc == r.acceptedInc && in.Seq <= r.acceptedSeq {
		r.log.Info("stale hello refused", "seq", in.Seq, "last_seq", r.acceptedSeq)
		http.Error(w, "stale hello", http.StatusConflict)
		return
	}
	if slices.Contains(r.replacedIncs, in.Inc) {
		r.log.Warn("hello from a replaced peer process refused", "inc", in.Inc, "seq", in.Seq)
		http.Error(w, "hello from a replaced process", http.StatusConflict)
		return
	}
	if seen, ok := r.peerGens[in.DB]; ok && in.Gen < seen.Gen {
		msg := fmt.Sprintf("the sender's state database %s was rolled back: db_gen %d, and %d seen before", in.DB, in.Gen, seen.Gen)
		r.log.Warn("hello refused", "err", msg)
		http.Error(w, msg, http.StatusPreconditionFailed)
		return
	}
	if how := rolledBack(in.Starts, r.peerGens[in.DB], r.peerMarks[in.DB]); how != "" {
		msg := fmt.Sprintf("the sender's state database %s was rolled back: %s", in.DB, how)
		r.log.Warn("hello refused", "err", msg)
		http.Error(w, msg, http.StatusPreconditionFailed)
		return
	}
	why := ""
	if in.PeerDB != "" && in.PeerDB == r.dbID {
		if in.PeerGen > r.st.gen.Load() {
			why = fmt.Sprintf("the peer saw db_gen %d from this side's state database, which is at %d, so it was rolled back", in.PeerGen, r.st.gen.Load())
		} else if how := rolledBack(r.starts, peerGen{Gen: in.PeerGen, Inc: in.PeerGenInc}, peerMark{Seq: in.PeerMarkSeq, Inc: in.PeerMarkInc}); how != "" {
			why = "the peer's records of this side's state database show it rolled back: " + how
		}
	}
	if why != "" {
		if ok, undo := r.newDBIDLocked(why); !ok {
			undo()
			http.Error(w, "the new state database ID was not saved", http.StatusInternalServerError)
			return
		}
	}
	if r.acceptedInc != "" && r.acceptedInc != in.Inc {
		r.replacedIncs = append(r.replacedIncs, r.acceptedInc)
		if len(r.replacedIncs) > maxReplacedIncs {
			r.replacedIncs = slices.Delete(r.replacedIncs, 0, len(r.replacedIncs)-maxReplacedIncs)
		}
	}
	r.acceptedInc, r.acceptedSeq = in.Inc, in.Seq
	peerRestarted := r.lastSeen != "" && r.lastSeen != in.Inc
	meRestarted := in.LastSeen != "" && in.LastSeen != r.inc
	r.notePeerGenLocked(in.DB, in.Gen, in.Inc)
	r.setPeerDBLocked(in.DB)
	r.dropOutboxLocked()
	r.keepStateMarksLocked(in.Removes)
	done := append(r.outboxRemovesLocked(), in.Removes...)
	for _, items := range [][]qItem{in.Queue, in.Copy} {
		for i := range items {
			items[i].SieveBy = r.keepMarksDoneLocked(items[i].SieveBy, done)
			r.notePeerMarksLocked(items[i].SieveBy, in.Inc)
		}
	}
	final := decide(r.cfg.ID, r.cfg.Peer.ID, r.local, r.copyOfPeer, in.Queue, in.Copy, peerRestarted, meRestarted)
	r.applyFinalLocked(final, time.Time{})
	r.mergeSyncedLocked(in.Synced)
	r.upLocked(in.Inc, makeLinkID(in.Inc, in.Seq))
	r.log.Info("hello from peer", "peer_restarted", peerRestarted, "this_side_restarted", meRestarted, "queue", len(r.local), "peer_queue", len(r.copyOfPeer))
	writeJSON(w, helloResp{From: r.cfg.ID, Inc: r.inc, DB: r.dbID, Gen: r.st.gen.Load(), Starts: slices.Clone(r.starts), Final: final, Synced: cloneTimes(r.synced)})
}

// applyFinalLocked takes a hello's decision. An entry the decision gives to the
// other side stays here, unacked, when it saw an event after since, and its queue
// message tells the other side of that event. A kept entry whose sync is running
// gets a rerun when the other side dropped its own entry for the user. A clear for
// a user given to this side, still in the outbox, keeps the other side's copy.
func (r *Replicator) applyFinalLocked(final []assign, since time.Time) {
	now := time.Now()
	seen := map[string]bool{}
	for _, a := range final {
		seen[a.User] = true
		if a.Owner == r.cfg.ID {
			e := r.local[a.User]
			if e == nil {
				e = newEntry(a.User, a.Queued)
				e.first, e.last = now, now
				r.local[a.User] = e
			}
			e.acked = true
			e.priority = a.Priority
			e.sieveBy = unionMarks(e.sieveBy, a.SieveBy)
			if a.Rerun {
				e.event(now)
			}
			r.dLocal[a.User] = true
			if _, ok := r.copyOfPeer[a.User]; ok {
				delete(r.copyOfPeer, a.User)
				r.dPeer[a.User] = true
			}
			for i := range r.outbox {
				if r.outbox[i].kind == kindClear && r.outbox[i].user == a.User {
					r.outbox[i].rerun = true
				}
			}
			continue
		}
		if e := r.local[a.User]; e != nil {
			if e.running {
				r.log.Error("hello gave a running sync to the peer; keeping it", "user", a.User)
				continue
			}
			if !since.IsZero() && e.last.After(since) {
				e.acked = false
				r.copyOfPeer[a.User] = &peerEntry{queued: a.Queued, priority: a.Priority, sieveBy: a.SieveBy}
				r.dPeer[a.User] = true
				r.enqueueLocked(intent{kind: kindQueue, user: a.User})
				continue
			}
			delete(r.local, a.User)
			r.dLocal[a.User] = true
		}
		r.copyOfPeer[a.User] = &peerEntry{queued: a.Queued, priority: a.Priority, sieveBy: a.SieveBy}
		r.dPeer[a.User] = true
	}
	for u, e := range r.local {
		if !seen[u] {
			e.acked = false
			r.enqueueLocked(intent{kind: kindQueue, user: u})
		}
	}
	for u := range r.copyOfPeer {
		if !seen[u] {
			delete(r.copyOfPeer, u)
			r.dPeer[u] = true
		}
	}
}

func (r *Replicator) mergeSyncedLocked(m map[string]time.Time) {
	for u, t := range m {
		if t.After(r.synced[u]) {
			r.synced[u] = t
			r.dSynced[u] = true
		}
	}
}

func (r *Replicator) upLocked(peerInc, link string) {
	r.linkUp, r.linkID = true, link
	r.m.linkUp.Set(1)
	r.peerInc, r.lastSeen = peerInc, peerInc
	r.changedLocked(true)
	signal(r.workSig)
	signal(r.outSig)
	signal(r.probeSig)
}

func (r *Replicator) handleBatch(w http.ResponseWriter, req *http.Request) {
	var in batchReq
	if !readJSON(w, req, &in) {
		return
	}
	localOK := r.localDoveadmOK(req.Context())
	r.mu.Lock()
	defer r.mu.Unlock()
	r.waitHelloLocked()
	if !r.peerCurrentLocked(in.From, in.Link) {
		http.Error(w, "hello first", http.StatusConflict)
		return
	}
	r.trimStartsLocked()
	r.notePeerGenLocked(r.peerDB, in.Gen, r.peerInc)
	now := time.Now()
	out := batchResp{Results: make([]msgResult, len(in.Msgs))}
	sieves := map[string]*SieveList{}
	for i, m := range in.Msgs {
		m.SieveBy = r.keepMarksLocked(m.SieveBy, false)
		r.notePeerMarksLocked(m.SieveBy, r.peerInc)
		switch m.Type {
		case kindQueue:
			if e := r.local[m.User]; e != nil {
				keep := r.lowerID() == r.cfg.ID
				if e.priority != m.Priority {
					keep = e.priority
				}
				if e.running || e.acked || keep {
					e.event(now)
					e.acked = true
					if marks := unionMarks(e.sieveBy, m.SieveBy); !marksEqual(marks, e.sieveBy) {
						e.sieveBy = marks
						r.dLocal[m.User] = true
					}
					out.Results[i] = msgResult{Mine: true, Queued: e.queued, SieveBy: e.sieveBy}
					continue
				}
				delete(r.local, m.User)
				r.dLocal[m.User] = true
				m.SieveBy = unionMarks(m.SieveBy, e.sieveBy)
				out.Results[i].SieveBy = m.SieveBy
			}
			r.copyOfPeer[m.User] = &peerEntry{queued: m.Queued, priority: m.Priority, sieveBy: m.SieveBy}
			r.dPeer[m.User] = true
		case kindClear:
			if p, ok := r.copyOfPeer[m.User]; ok {
				switch {
				case !m.Rerun:
					delete(r.copyOfPeer, m.User)
					r.dPeer[m.User] = true
				case !m.Queued.IsZero():
					p.queued, p.sieveBy = m.Queued, unionMarks(removeMarks(p.sieveBy, m.Removes), m.SieveBy)
					r.dPeer[m.User] = true
				default:
					if marks := removeMarks(p.sieveBy, m.Removes); !marksEqual(marks, p.sieveBy) {
						p.sieveBy = marks
						r.dPeer[m.User] = true
					}
				}
			}
			if e := r.local[m.User]; e != nil {
				if marks := removeMarks(e.sieveBy, m.Removes); !marksEqual(marks, e.sieveBy) {
					e.sieveBy = marks
					r.dLocal[m.User] = true
				}
			}
			if m.Forget {
				delete(r.synced, m.User)
				r.dSynced[m.User] = true
			} else if m.Synced.After(r.synced[m.User]) {
				r.synced[m.User] = m.Synced
				r.dSynced[m.User] = true
			}
		case kindSieve:
			if m.Sieve != nil {
				sieves[m.User] = m.Sieve
			}
		}
	}
	r.changedLocked(true)
	if len(sieves) > 0 {
		if _, err := r.saveSieve(sieves, false); err != nil {
			r.log.Error("saving sieve lists from the peer failed", "err", err)
			http.Error(w, "sieve lists not saved", http.StatusInternalServerError)
			return
		}
	}
	out.DoveadmOK = localOK
	signal(r.workSig)
	writeJSON(w, out)
}

func (r *Replicator) handleProbe(w http.ResponseWriter, req *http.Request) {
	var in probeReq
	if !readJSON(w, req, &in) {
		return
	}
	localOK := r.localDoveadmOK(req.Context())
	r.mu.Lock()
	defer r.mu.Unlock()
	r.waitHelloLocked()
	if !r.peerCurrentLocked(in.From, in.Link) {
		http.Error(w, "hello first", http.StatusConflict)
		return
	}
	r.trimStartsLocked()
	writeJSON(w, probeResp{DoveadmOK: localOK})
}

// localDoveadmOK is whether the local doveadm answers, for the other side: the
// probe loop's last check, or a check made now before the loop's first one,
// which waits for the first sweep at start. That check gives up after half of
// probeTimeout, so a doveadm that hangs is reported down before the other side's
// probe gives up on this side.
func (r *Replicator) localDoveadmOK(ctx context.Context) bool {
	r.mu.Lock()
	ok, checked := r.localOK, r.localChecked
	r.mu.Unlock()
	if !checked {
		pctx, cancel := context.WithTimeout(ctx, probeTimeout/2)
		defer cancel()
		ok = r.dv.Ping(pctx) == nil
	}
	return ok
}

func (r *Replicator) handleSieveList(w http.ResponseWriter, req *http.Request) {
	var in sieveReq
	if !readJSON(w, req, &in) || !r.linkCurrent(w, in.Link) {
		return
	}
	if r.refuse(in.User, "peer") {
		writeJSON(w, sieveResp{Error: (&refusedNameError{user: in.User}).Error()})
		return
	}
	saved, err := r.st.sieve(in.User)
	if err != nil {
		writeJSON(w, sieveResp{Error: fmt.Sprintf("saved sieve list: %v", err)})
		return
	}
	l, err := readSieve(req.Context(), r.dv, in.User)
	if err != nil {
		resp := r.sieveErrResp(req.Context(), err)
		resp.Saved = saved
		writeJSON(w, resp)
		return
	}
	writeJSON(w, sieveResp{List: l, Saved: saved})
}

func (r *Replicator) handleSieveApply(w http.ResponseWriter, req *http.Request) {
	var in sieveReq
	if !readJSON(w, req, &in) || !r.linkCurrent(w, in.Link) {
		return
	}
	if r.refuse(in.User, "peer") {
		writeJSON(w, sieveResp{Error: (&refusedNameError{user: in.User}).Error()})
		return
	}
	if err := r.applySieve(req.Context(), in.User, in.Ops); err != nil {
		writeJSON(w, r.sieveErrResp(req.Context(), err))
		return
	}
	for _, op := range in.Ops {
		r.m.sieveOps.WithLabelValues(op.Op).Inc()
	}
	r.log.Info("sieve replayed here for the peer", "user", in.User, "ops", fmt.Sprint(in.Ops))
	writeJSON(w, sieveResp{})
}

func (r *Replicator) handleSieveAll(w http.ResponseWriter, req *http.Request) {
	var in sieveReq
	if !readJSON(w, req, &in) || !r.linkCurrent(w, in.Link) {
		return
	}
	all, err := r.st.allSieve()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, all)
}

// senderLoop says hello while the link is down, on the initiator, copies the
// sieve lists once after an empty start, and sends the outbox.
func (r *Replicator) senderLoop(ctx context.Context) {
	tick := time.NewTicker(probeEvery)
	defer tick.Stop()
	for ctx.Err() == nil {
		r.mu.Lock()
		up, ready := r.linkUp, r.sieveReady
		r.mu.Unlock()
		switch {
		case !up && r.initiator():
			r.hello(ctx)
		case up && !ready:
			r.copySieve(ctx)
		case up:
			if r.sendBatch(ctx) {
				continue
			}
		}
		select {
		case <-ctx.Done():
		case <-r.outSig:
		case <-tick.C:
		}
	}
}

func (r *Replicator) hello(ctx context.Context) {
	r.mu.Lock()
	r.helloSeq++
	pg, pm := r.peerGens[r.peerDB], r.peerMarks[r.peerDB]
	in := helloReq{From: r.cfg.ID, To: r.cfg.Peer.ID, Inc: r.inc, DB: r.dbID, Gen: r.st.gen.Load(), Starts: slices.Clone(r.starts),
		PeerDB: r.peerDB, PeerGen: pg.Gen, PeerGenInc: pg.Inc, PeerMarkSeq: pm.Seq, PeerMarkInc: pm.Inc,
		Seq: r.helloSeq, LastSeen: r.lastSeen, Queue: queueItems(r.local), Copy: copyItems(r.copyOfPeer), Synced: cloneTimes(r.synced),
		Removes: r.outboxRemovesLocked()}
	if r.peerDB != "" {
		// The other side's marks of a database other than peer_db can be left here,
		// and it would take them as its own when it answers with that database.
		for _, items := range [][]qItem{in.Queue, in.Copy} {
			for i := range items {
				items[i].SieveBy = r.keepMarksDoneLocked(items[i].SieveBy, nil)
			}
		}
		in.Removes = r.keepMarksDoneLocked(in.Removes, nil)
	}
	since := time.Now()
	ch := make(chan struct{})
	r.helloing = ch
	r.mu.Unlock()
	var out helloResp
	err := r.peer.call(ctx, "/v1/hello", in, &out)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.helloing = nil
	close(ch)
	if err == nil && out.From != r.cfg.Peer.ID {
		err = fmt.Errorf("hello answered by %q, not %q", out.From, r.cfg.Peer.ID)
	}
	if errors.Is(err, errRolledBack) {
		r.m.helloFailures.Inc()
		if ok, undo := r.newDBIDLocked("the peer found this side's state database rolled back"); !ok {
			undo()
			return
		}
		signal(r.outSig)
		return
	}
	if err != nil {
		r.m.helloFailures.Inc()
		if k := errKey(err); k != r.helloErr {
			r.helloErr = k
			r.log.Warn("hello failed; retrying", "err", err)
		} else {
			r.log.Debug("hello failed", "err", err)
		}
		return
	}
	how := ""
	if g, ok := r.peerGens[out.DB]; ok && out.Gen < g.Gen {
		how = fmt.Sprintf("db_gen %d, and %d seen before", out.Gen, g.Gen)
	} else {
		how = rolledBack(out.Starts, r.peerGens[out.DB], r.peerMarks[out.DB])
	}
	if how != "" {
		r.m.helloFailures.Inc()
		r.log.Warn("the peer's state database was rolled back; saying hello again with that database", "db", out.DB, "how", how)
		r.setPeerDBLocked(out.DB)
		signal(r.outSig)
		return
	}
	r.helloErr = ""
	r.trimStartsLocked()
	peerRestarted := r.lastSeen != "" && r.lastSeen != out.Inc
	r.notePeerGenLocked(out.DB, out.Gen, out.Inc)
	r.setPeerDBLocked(out.DB)
	r.keepStateMarksLocked(nil)
	for i := range out.Final {
		out.Final[i].SieveBy = r.keepMarksLocked(out.Final[i].SieveBy, true)
		r.notePeerMarksLocked(out.Final[i].SieveBy, out.Inc)
	}
	r.applyFinalLocked(out.Final, since)
	r.mergeSyncedLocked(out.Synced)
	r.upLocked(out.Inc, makeLinkID(r.inc, in.Seq))
	r.log.Info("hello answered", "peer_restarted", peerRestarted, "queue", len(r.local), "peer_queue", len(r.copyOfPeer))
}

func (r *Replicator) copySieve(ctx context.Context) {
	all := map[string]*SieveList{}
	if err := r.peer.call(ctx, "/v1/sieve/all", sieveReq{Link: r.currentLink()}, &all); err != nil {
		r.log.Warn("copying the sieve lists from the peer failed", "err", err)
		return
	}
	if _, err := r.saveSieve(all, true); err != nil {
		r.log.Error("saving the sieve lists from the peer failed", "err", err)
		return
	}
	r.mu.Lock()
	r.sieveReady = true
	r.mu.Unlock()
	signal(r.workSig)
	r.log.Info("sieve lists copied from the peer", "users", len(all))
}

// sendBatch sends the outbox and reports whether it sent anything.
func (r *Replicator) sendBatch(ctx context.Context) bool {
	r.mu.Lock()
	if !r.linkUp || len(r.outbox) == 0 {
		r.mu.Unlock()
		return false
	}
	items := r.outbox
	r.outbox = nil
	now := time.Now()
	var msgs []linkMsg
	var sent []intent
	for _, it := range items {
		var m linkMsg
		switch it.kind {
		case kindQueue:
			e := r.local[it.user]
			if e == nil || e.acked {
				continue
			}
			e.sentAt = now
			m = linkMsg{Type: kindQueue, User: it.user, Queued: e.queued, Priority: e.priority, SieveBy: e.sieveBy}
		case kindClear:
			m = linkMsg{Type: kindClear, User: it.user, Synced: it.synced, Rerun: it.rerun, Forget: it.forget, Queued: it.queued, SieveBy: it.sieveBy, Removes: it.removes}
		case kindSieve:
			m = linkMsg{Type: kindSieve, User: it.user, Sieve: it.sieve}
		}
		msgs = append(msgs, m)
		sent = append(sent, it)
	}
	in := batchReq{From: r.cfg.ID, Link: r.linkID, Gen: r.st.gen.Load(), Msgs: msgs}
	r.mu.Unlock()
	if len(msgs) == 0 {
		return false
	}
	var out batchResp
	err := r.peer.call(ctx, "/v1/batch", in, &out)
	if err == nil && len(out.Results) != len(msgs) {
		err = &peerError{fmt.Errorf("batch: %d results for %d messages", len(out.Results), len(msgs))}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.linkID != in.Link {
		// A hello settled the queues while this batch was out, or the link went
		// down: its results belong to the old link. Its Sieve lists and clears go
		// again. A clear for a user this side has an entry for keeps the other
		// side's copy, and the marks it names leave what the hello brought back.
		for _, it := range sent {
			switch it.kind {
			case kindSieve:
				r.enqueueLocked(it)
			case kindClear:
				if r.local[it.user] != nil {
					it.rerun = true
				}
				r.enqueueLocked(it)
				r.keepStateMarksLocked(nil)
			}
		}
		return true
	}
	if err != nil {
		r.outbox = append(sent, r.outbox...)
		r.linkDownLocked("batch", err)
		return true
	}
	for i, res := range out.Results {
		m := msgs[i]
		if m.Type != kindQueue {
			continue
		}
		e := r.local[m.User]
		if e == nil {
			continue
		}
		if !e.queued.Equal(m.Queued) {
			// The result is for an entry that is gone; tell the other side of this one.
			r.enqueueLocked(intent{kind: kindQueue, user: m.User})
			continue
		}
		res.SieveBy = r.keepMarksLocked(res.SieveBy, false)
		r.notePeerMarksLocked(res.SieveBy, r.peerInc)
		if !res.Mine {
			e.acked = true
			if marks := unionMarks(e.sieveBy, res.SieveBy); !marksEqual(marks, e.sieveBy) {
				e.sieveBy = marks
				r.dLocal[m.User] = true
			}
			if _, ok := r.copyOfPeer[m.User]; ok {
				delete(r.copyOfPeer, m.User)
				r.dPeer[m.User] = true
			}
			continue
		}
		if e.running {
			continue
		}
		r.copyOfPeer[m.User] = &peerEntry{queued: res.Queued, sieveBy: unionMarks(res.SieveBy, e.sieveBy)}
		r.dPeer[m.User] = true
		if e.last.After(e.sentAt) {
			// Events came after the message went out: tell the other side again.
			r.enqueueLocked(intent{kind: kindQueue, user: m.User})
			continue
		}
		delete(r.local, m.User)
		r.dLocal[m.User] = true
	}
	r.peerOK = out.DoveadmOK
	r.changedLocked(true)
	signal(r.workSig)
	return true
}

// flushOutbox sends what is left at shutdown, once.
func (r *Replicator) flushOutbox() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r.sendBatch(ctx)
}

// probePeer is the link half of the probe. It reports whether the other side
// answered on the current link.
func (r *Replicator) probePeer(ctx context.Context) bool {
	r.mu.Lock()
	if !r.linkUp {
		r.mu.Unlock()
		return false
	}
	in := probeReq{From: r.cfg.ID, Link: r.linkID}
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var out probeResp
	err := r.peer.call(ctx, "/v1/probe", in, &out)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.linkID != in.Link {
		return false
	}
	if err != nil {
		r.linkDownLocked("probe", err)
		return false
	}
	r.peerOK = out.DoveadmOK
	return true
}
