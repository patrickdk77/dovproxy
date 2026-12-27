package cluster

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"
	"weak"
)

// issuer is a CA that issues agent certificates with the names a test gives.
type issuer struct {
	dir  string
	ca   string
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newIssuer(t *testing.T, dir, name string) *issuer {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	iss := &issuer{dir: dir, ca: filepath.Join(dir, name+"-ca.pem"), cert: cert, key: key}
	writePEM(t, iss.ca, "CERTIFICATE", der)
	return iss
}

// issue writes a client certificate with common name cn and the DNS SANs dns.
func (s *issuer) issue(t *testing.T, file, cn string, dns ...string) pemFiles {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, DNSNames: dns,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.cert, &key.PublicKey, s.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	f := pemFiles{s.ca, filepath.Join(s.dir, file+"-cert.pem"), filepath.Join(s.dir, file+"-key.pem")}
	writePEM(t, f.cert, "CERTIFICATE", der)
	writePEM(t, f.key, "PRIVATE KEY", keyDER)
	return f
}

// agentCluster starts one proxy whose cluster.tls.agent_ca_file names a second CA,
// and returns it with that CA and a certificate from it for backend b1.
func agentCluster(t *testing.T, withAgentCA bool) (*testCluster, *Node, pemFiles, *issuer) {
	t.Helper()
	c := newTestCluster(t, 1)
	iss := newIssuer(t, c.dir, "agent")
	agent := iss.issue(t, "agent-b1", "fence agent", "b1")
	cl := c.clusterConfig(0, c.peerList(1), 1)
	if withAgentCA {
		cl.TLS.AgentCAFile = iss.ca
	}
	n := c.start(0, cl, func(o *Options) {
		o.manual = true
		o.Backends = threeBackends
	})
	c.waitLeases(0)
	return c, n, agent, iss
}

// peerName is the name a test client checks a proxy's certificate against. newCA's
// leaf carries it, and Go sends no SNI for it, as the peers send none.
const peerName = "127.0.0.1"

// clientOf is a client config with certs that checks the server's certificate
// against n's cluster CA.
func clientOf(n *Node, certs ...tls.Certificate) *tls.Config {
	return &tls.Config{RootCAs: n.tls.cur.Load().pool, ServerName: peerName, Certificates: certs, MinVersion: tls.VersionTLS13}
}

func tlsClient(t *testing.T, n *Node, cert, key string) *http.Client {
	t.Helper()
	kp, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: clientOf(n, kp)},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func rpcStatus(t *testing.T, hc *http.Client, n *Node, path string) (int, error) {
	t.Helper()
	res, err := httpPost(t.Context(), hc, "https://"+n.cfg.Load().RPC.Listen+path, "application/json", bytes.NewReader([]byte(`{"id":"b1","side":"b1"}`)))
	if err != nil {
		return 0, err
	}
	defer func() { _ = res.Body.Close() }()
	if _, err := io.Copy(io.Discard, res.Body); err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, nil
}

// raftRefuses reports whether the Raft listener ends a connection with the client
// certificate, rather than waiting for raft's first message.
func raftRefuses(t *testing.T, n *Node, cert, key string) bool {
	t.Helper()
	kp, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: clientOf(n, kp)}
	conn, err := d.DialContext(t.Context(), "tcp", n.cfg.Load().Raft.Listen)
	if err != nil {
		return true
	}
	defer func() { _ = conn.Close() }()
	if derr := conn.SetReadDeadline(time.Now().Add(time.Second)); derr != nil {
		t.Fatal(derr)
	}
	_, err = conn.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && (!errors.As(err, &ne) || !ne.Timeout())
}

// A certificate from cluster.tls.agent_ca_file reaches the agent endpoints and the
// replicators' report only; a peer certificate reaches everything.
func TestAgentCertificateReachesOnlyTheAgentEndpoints(t *testing.T) {
	c, n, agent, _ := agentCluster(t, true)
	cl := c.opts[0].Config
	cl.TLS.CertFile, cl.TLS.KeyFile = agent.cert, agent.key
	if _, err := LoadTLS(&cl); err == nil || !strings.HasPrefix(err.Error(), "cluster.tls.cert_file:") {
		t.Fatalf("a proxy load of an agent certificate: %v", err)
	}
	at, err := LoadAgentTLS(&cl)
	if err != nil {
		t.Fatal(err)
	}
	ac := NewAgentClient(cl, at, nil, c.opts[0].Log)
	t.Cleanup(ac.Close)
	if _, _, _, err := ac.Renew(t.Context(), reportOf(AgentReport{ID: "b1"})); err != nil {
		t.Fatalf("an agent certificate's renewal: %v", err)
	}
	agentHC := tlsClient(t, n, agent.cert, agent.key)
	peerHC := tlsClient(t, n, c.pem.cert, c.pem.key)
	for path, want := range map[string]bool{"/v1/agent/lease": true, "/v1/agent/watch": true, "/v1/replica/report": true,
		"/v1/lease": false, "/v1/assign": false, "/v1/set": false, "/v1/backend": false, "/v1/move/ack": false, "/v1/agent/../lease": false} {
		code, err := rpcStatus(t, agentHC, n, path)
		if err != nil || (code != http.StatusForbidden) == !want {
			t.Errorf("agent certificate, %s: %d %v", path, code, err)
		}
		if code, err := rpcStatus(t, peerHC, n, path); err != nil || code == http.StatusForbidden {
			t.Errorf("peer certificate, %s: %d %v", path, code, err)
		}
	}
	if !raftRefuses(t, n, agent.cert, agent.key) {
		t.Error("the Raft listener took an agent certificate")
	}
	if raftRefuses(t, n, c.pem.cert, c.pem.key) {
		t.Error("the Raft listener refused a peer certificate")
	}
}

// Without cluster.tls.agent_ca_file the proxies refuse every agent certificate, and a
// fence agent holding a peer certificate still gets its lease.
func TestNoAgentCARefusesAgentCertificates(t *testing.T) {
	c, n, agent, _ := agentCluster(t, false)
	if code, err := rpcStatus(t, tlsClient(t, n, agent.cert, agent.key), n, "/v1/agent/lease"); err == nil {
		t.Fatalf("an agent certificate reached the RPC without an agent CA: %d", code)
	}
	if _, _, _, err := c.agentClient(t).Renew(t.Context(), reportOf(AgentReport{ID: "b1"})); err != nil {
		t.Fatalf("an agent with a peer certificate: %v", err)
	}
	cl := c.opts[0].Config
	cl.TLS.AgentCAFile = agent.cert + ".missing"
	if _, err := LoadTLS(&cl); err == nil || !strings.HasPrefix(err.Error(), "cluster.tls.agent_ca_file:") {
		t.Fatalf("a missing agent CA file: %v", err)
	}
}

// rpcAsk posts {"id": id} to path and returns the status and the error code.
func rpcAsk(t *testing.T, hc *http.Client, n *Node, path, id string) (int, string) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"id": id})
	res, err := httpPost(t.Context(), hc, "https://"+n.cfg.Load().RPC.Listen+path, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var e rpcErr
	if err := json.NewDecoder(res.Body).Decode(&e); err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, e.Code
}

// An agent certificate renews and watches only the backend it names: a DNS SAN equal
// to the backend ID, or its CN when it has no DNS SAN. A peer certificate may ask about
// any backend.
func TestAgentCertificateBoundToItsBackend(t *testing.T) {
	c, n, _, iss := agentCluster(t, true)
	san := iss.issue(t, "san", "b2", "b1")
	cn := iss.issue(t, "cn", "b2")
	for _, tc := range []struct {
		what string
		f    pemFiles
		id   string
		ok   bool
	}{{"DNS SAN b1, CN b2", san, "b1", true}, {"DNS SAN b1, CN b2", san, "b2", false}, {"CN b2", cn, "b2", true}, {"CN b2", cn, "b1", false}} {
		hc := tlsClient(t, n, tc.f.cert, tc.f.key)
		for _, p := range []string{"/v1/agent/lease", "/v1/agent/watch"} {
			code, ec := rpcAsk(t, hc, n, p, tc.id)
			if tc.ok && code != http.StatusOK || !tc.ok && (code != http.StatusForbidden || ec != codeForbidden) {
				t.Errorf("%s asking for %s on %s: %d %q", tc.what, tc.id, p, code, ec)
			}
		}
	}
	peer := tlsClient(t, n, c.pem.cert, c.pem.key)
	for _, id := range []string{"b1", "b2"} {
		if code, ec := rpcAsk(t, peer, n, "/v1/agent/lease", id); code != http.StatusOK {
			t.Errorf("a peer certificate renewing %s: %d %q", id, code, ec)
		}
	}
	log := c.logs[0].String()
	if !strings.Contains(log, "does not name the backend it asked for") || !strings.Contains(log, "backend=b2 dns_names=[b1] common_name=b2") ||
		!strings.Contains(log, "backend=b1 dns_names=[] common_name=b2") {
		t.Errorf("the refusals' log lines:\n%s", lastLines(log, 20))
	}
	cl := c.opts[0].Config
	cl.TLS.CertFile, cl.TLS.KeyFile = san.cert, san.key
	at, err := LoadAgentTLS(&cl)
	if err != nil {
		t.Fatal(err)
	}
	ac := NewAgentClient(cl, at, nil, c.opts[0].Log)
	t.Cleanup(ac.Close)
	if _, _, _, err := ac.Renew(t.Context(), reportOf(AgentReport{ID: "b2"})); err == nil || !strings.Contains(err.Error(), `does not name backend "b2"`) {
		t.Fatalf("an agent renewing a backend its certificate does not name: %v", err)
	}
}

// A follower refuses an agent certificate that does not name the backend it asks
// about, and logs it, as the leader does, rather than send it to the leader.
func TestFollowerRefusesAnAgentCertificateForAnotherBackend(t *testing.T) {
	iss := newIssuer(t, t.TempDir(), "agent")
	other := iss.issue(t, "agent-b2", "b2", "b2")
	c, l, _ := threeManual(t, func(o *Options) {
		o.Config.TLS.AgentCAFile = iss.ca
		tl, err := LoadTLS(&o.Config)
		if err != nil {
			t.Fatal(err)
		}
		o.TLS = tl
	})
	hc := tlsClient(t, l, other.cert, other.key)
	for i, n := range c.nodes {
		if n == l {
			continue
		}
		for _, p := range []string{"/v1/agent/lease", "/v1/agent/watch"} {
			if code, ec := rpcAsk(t, hc, n, p, "b1"); code != http.StatusForbidden || ec != codeForbidden {
				t.Errorf("follower p%d answered b2's certificate on %s for b1 with %d %q", i+1, p, code, ec)
			}
		}
		if !strings.Contains(c.logs[i].String(), "backend=b1 dns_names=[b2] common_name=b2") {
			t.Errorf("follower p%d logged no refusal:\n%s", i+1, lastLines(c.logs[i].String(), 20))
		}
	}
}

// A proxy logs the refusal of one certificate asking about one backend at most once a
// minute.
func TestAgentRefusalLoggedOnceAMinute(t *testing.T) {
	c, n, agent, iss := agentCluster(t, true)
	second := iss.issue(t, "agent-b1-second", "fence agent", "b1")
	hc, hc2 := tlsClient(t, n, agent.cert, agent.key), tlsClient(t, n, second.cert, second.key)
	lines := func(id string) int {
		k := 0
		for _, l := range strings.Split(c.logs[0].String(), "\n") {
			if strings.Contains(l, "does not name the backend it asked for") && strings.Contains(l, "backend="+id+" ") {
				k++
			}
		}
		return k
	}
	ask := func(hc *http.Client, p, id string) {
		t.Helper()
		if code, ec := rpcAsk(t, hc, n, p, id); code != http.StatusForbidden || ec != codeForbidden {
			t.Fatalf("b1's certificate asking for %s on %s: %d %q", id, p, code, ec)
		}
	}
	for range 3 {
		ask(hc, "/v1/agent/lease", "b2")
		ask(hc, "/v1/agent/watch", "b2")
	}
	if got := lines("b2"); got != 1 {
		t.Fatalf("%d lines for one certificate asking about b2 six times, want 1", got)
	}
	ask(hc, "/v1/agent/lease", "b3")
	ask(hc2, "/v1/agent/lease", "b2")
	if b2, b3 := lines("b2"), lines("b3"); b2 != 2 || b3 != 1 {
		t.Fatalf("lines for b2 %d and b3 %d, want 2 for the two certificates and 1", b2, b3)
	}
	n.refused.mu.Lock()
	for k, at := range n.refused.at {
		n.refused.at[k] = at.Add(-refusalEvery)
	}
	n.refused.mu.Unlock()
	ask(hc, "/v1/agent/watch", "b2")
	if got := lines("b2"); got != 3 {
		t.Fatalf("%d lines for b2 a minute later, want 3", got)
	}
}

// The refusal log tracks at most refusalMax pairs within a minute, and forgets the
// ones older than a minute.
func TestRefusalLogIsBounded(t *testing.T) {
	var l refusalLog
	now := time.Now()
	for i := range refusalMax {
		if !l.due(nil, fmt.Sprint(i), now) {
			t.Fatalf("pair %d not due", i)
		}
	}
	if l.due(nil, "one more", now) || len(l.at) != refusalMax {
		t.Fatalf("a pair past the bound was logged, %d tracked", len(l.at))
	}
	if !l.due(nil, "one more", now.Add(refusalEvery)) || len(l.at) != 1 {
		t.Fatalf("a minute later: %d tracked, want the one new pair", len(l.at))
	}
}

// The refusal log keeps no backend ID a request carried, so made-up IDs cost it a
// hash each, whatever their size.
func TestRefusalLogHoldsNoBackendID(t *testing.T) {
	var l refusalLog
	var wp weak.Pointer[byte]
	func() {
		id := strings.Repeat("x", 1<<20)
		wp = weak.Make(unsafe.StringData(id)) // #nosec G103 -- the test checks the log keeps no reference to these bytes
		if !l.due(nil, id, time.Now()) {
			t.Fatal("the first refusal not due")
		}
	}()
	for range 10 {
		runtime.GC()
		if wp.Value() == nil {
			break
		}
	}
	if wp.Value() != nil {
		t.Fatal("the refusal log holds the backend ID")
	}
	runtime.KeepAlive(&l)
}

// A refusal's line carries the first 255 bytes of the backend ID asked for.
func TestAgentRefusalLineCutsALongBackendID(t *testing.T) {
	c, n, agent, _ := agentCluster(t, true)
	hc := tlsClient(t, n, agent.cert, agent.key)
	id := strings.Repeat("x", 4096)
	if code, ec := rpcAsk(t, hc, n, "/v1/agent/lease", id); code != http.StatusForbidden || ec != codeForbidden {
		t.Fatalf("b1's certificate asking about a 4096-byte ID: %d %q", code, ec)
	}
	var line string
	for _, l := range strings.Split(c.logs[0].String(), "\n") {
		if strings.Contains(l, "does not name the backend it asked for") {
			line = l
		}
	}
	if !strings.Contains(line, " backend="+strings.Repeat("x", 255)+" ") {
		t.Fatalf("the refusal line, want the ID's first 255 bytes: %.400q", line)
	}
}

// A refusal's reply carries the first 255 bytes of the backend ID asked for, so a long
// ID gets a short reply.
func TestAgentRefusalReplyCutsALongBackendID(t *testing.T) {
	_, n, agent, _ := agentCluster(t, true)
	hc := tlsClient(t, n, agent.cert, agent.key)
	b, _ := json.Marshal(map[string]string{"id": strings.Repeat("<", 1<<17)})
	res, err := httpPost(t.Context(), hc, "https://"+n.cfg.Load().RPC.Listen+"/v1/agent/lease", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	var e rpcErr
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("the reply %.200q: %v", body, err)
	}
	want := fmt.Sprintf("this agent certificate does not name backend %q", strings.Repeat("<", 255))
	if res.StatusCode != http.StatusForbidden || e.Code != codeForbidden || !strings.HasSuffix(e.Error, want) || len(body) > 4096 {
		t.Fatalf("b1's certificate asking about a 128 KiB ID: %d %q, %d bytes, error %.400q", res.StatusCode, e.Code, len(body), e.Error)
	}
}

// rpcBody posts body to path and returns the status and the error the reply carries.
func rpcBody(t *testing.T, hc *http.Client, n *Node, path string, body []byte) (int, rpcErr) {
	t.Helper()
	res, err := httpPost(t.Context(), hc, "https://"+n.cfg.Load().RPC.Listen+path, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(res.Body)
	if cerr := res.Body.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatal(err)
	}
	var e rpcErr
	if err := json.Unmarshal(reply, &e); err != nil {
		t.Fatalf("the reply to %s: %.200q: %v", path, reply, err)
	}
	return res.StatusCode, e
}

// sizedReport is a renewal for backend id whose body is size bytes long.
func sizedReport(t *testing.T, id string, size int) []byte {
	t.Helper()
	rep := AgentReport{ID: id, Storage: StorageReport{State: StorageReportFailed}}
	b, _ := json.Marshal(rep)
	rep.Storage.Error = strings.Repeat("x", size-len(b)-len(`,"error":""`))
	b, _ = json.Marshal(rep)
	if len(b) != size {
		t.Fatalf("a report of %d bytes, want %d", len(b), size)
	}
	return b
}

// A client with an agent certificate may send a request body of up to 1 MiB. A larger
// one gets 413 and a log line, and the agent's next renewal with a normal body goes
// through. A peer certificate may send more.
func TestAgentRequestBodyIsCappedAt1MiB(t *testing.T) {
	c, n, agent, _ := agentCluster(t, true)
	hc := tlsClient(t, n, agent.cert, agent.key)
	record := func() *agentRecord {
		ls := n.ls.Load()
		ls.mu.Lock()
		defer ls.mu.Unlock()
		if r := ls.agents["b1"]; r != nil {
			cp := *r
			return &cp
		}
		return nil
	}
	const limit = 1 << 20
	over := sizedReport(t, "b1", limit+1)
	paths := []string{"/v1/agent/lease", "/v1/agent/watch"}
	for _, p := range paths {
		code, e := rpcBody(t, hc, n, p, over)
		if code != http.StatusRequestEntityTooLarge || e.Code != codeBad || e.Error != "the request body is over the limit of 1048576 bytes" {
			t.Errorf("b1's certificate posting %d bytes to %s: %d %+v", len(over), p, code, e)
		}
	}
	if r := record(); r != nil {
		t.Fatalf("a renewal over the limit reached b1's lease: %s", r.report.Storage.State)
	}
	log := c.logs[0].String()
	for _, p := range paths {
		want := `msg="refused an agent request body over the size limit" component=cluster path=` + p + ` limit=1048576 dns_names=[b1] common_name="fence agent"`
		if !strings.Contains(log, want) {
			t.Errorf("no line for the body over the limit on %s:\n%s", p, lastLines(log, 20))
		}
	}
	cl := c.opts[0].Config
	cl.TLS.CertFile, cl.TLS.KeyFile = agent.cert, agent.key
	at, err := LoadAgentTLS(&cl)
	if err != nil {
		t.Fatal(err)
	}
	ac := NewAgentClient(cl, at, nil, c.opts[0].Log)
	t.Cleanup(ac.Close)
	if _, _, _, err := ac.Renew(t.Context(), reportOf(AgentReport{ID: "b1", Storage: StorageReport{State: StorageReportOK}})); err != nil {
		t.Fatalf("the agent's renewal with a normal body: %v", err)
	}
	if r := record(); r == nil || r.report.Storage.State != StorageReportOK {
		t.Fatalf("b1's lease after a normal renewal: %+v", r)
	}
	if code, e := rpcBody(t, hc, n, "/v1/agent/lease", sizedReport(t, "b1", limit)); code != http.StatusOK {
		t.Fatalf("b1's certificate posting a body of exactly the limit: %d %+v", code, e)
	}
	if code, e := rpcBody(t, tlsClient(t, n, c.pem.cert, c.pem.key), n, "/v1/agent/lease", over); code != http.StatusOK {
		t.Fatalf("a peer certificate posting %d bytes: %d %+v", len(over), code, e)
	}
}

// A renewal whose dovecot value is neither "" nor the decimal form of a positive PID
// gets 400 and a log line, at most once a minute for each certificate and backend,
// and the leader keeps the renewal before it.
func TestAgentRenewalWithADovecotValueThatIsNotAPID(t *testing.T) {
	c, n, agent, _ := agentCluster(t, true)
	hc := tlsClient(t, n, agent.cert, agent.key)
	renew := func(v string) (int, rpcErr) {
		t.Helper()
		b, err := json.Marshal(AgentReport{ID: "b1", Storage: StorageReport{State: StorageReportOK}, Dovecot: v})
		if err != nil {
			t.Fatal(err)
		}
		return rpcBody(t, hc, n, "/v1/agent/lease", b)
	}
	lines := func() int {
		return strings.Count(c.logs[0].String(), "refused an agent renewal whose dovecot value is not a PID")
	}
	for _, v := range []string{"4194303", "42"} {
		if code, e := renew(v); code != http.StatusOK {
			t.Fatalf("a renewal with dovecot %s: %d %+v", v, code, e)
		}
	}
	long := strings.Repeat("9", 4096)
	for _, v := range []string{long, "+42", "042", "0", "-42", "4x", " 42", "42 ", "9223372036854775808"} {
		if code, e := renew(v); code != http.StatusBadRequest || e.Code != codeBad || e.Error != "dovecot is not a PID" {
			t.Errorf("a renewal with dovecot %.20q: %d %+v", v, code, e)
		}
	}
	ls := n.ls.Load()
	ls.mu.Lock()
	got := ls.agents["b1"].report.Dovecot
	ls.mu.Unlock()
	if got != "42" {
		t.Fatalf("b1's record holds dovecot %.20q after the refused renewals, want 42", got)
	}
	n.evalAgents(t.Context(), ls, time.Now())
	if r, _ := n.fsm.Backend("b1"); r.Dovecot != "42" {
		t.Fatalf("b1's row holds dovecot %.20q, want 42", r.Dovecot)
	}
	log := c.logs[0].String()
	if k := lines(); k != 1 {
		t.Fatalf("%d lines for nine refused renewals of b1 by one certificate, want 1:\n%s", k, lastLines(log, 20))
	}
	want := "backend=b1 dovecot=" + strings.Repeat("9", reportTextLog) + ` dns_names=[b1] common_name="fence agent"`
	if !strings.Contains(log, want) {
		t.Fatalf("the refusal's line does not carry the first %d bytes of the value:\n%.2000s", reportTextLog, lastLines(log, 5))
	}
	n.dovecotRefused.mu.Lock()
	for k, at := range n.dovecotRefused.at {
		n.dovecotRefused.at[k] = at.Add(-refusalEvery)
	}
	n.dovecotRefused.mu.Unlock()
	if code, e := renew("+42"); code != http.StatusBadRequest {
		t.Fatalf("a renewal with dovecot +42 a minute later: %d %+v", code, e)
	}
	if k := lines(); k != 2 {
		t.Fatalf("%d lines a minute later, want 2", k)
	}
	if code, e := renew(""); code != http.StatusOK {
		t.Fatalf("a renewal with no dovecot value: %d %+v", code, e)
	}
}

// An agent's certificate may speak for its fence.id when it chains to ca_file, or when
// it names the ID in a DNS SAN, or in its CN when it has no DNS SAN.
func TestAgentCertificateNamesItsBackend(t *testing.T) {
	c := newTestCluster(t, 1)
	iss := newIssuer(t, c.dir, "agent")
	load := func(f pemFiles) *TLS {
		t.Helper()
		cl := c.clusterConfig(0, c.peerList(1), 1)
		cl.TLS.AgentCAFile = iss.ca
		cl.TLS.CertFile, cl.TLS.KeyFile = f.cert, f.key
		tl, err := LoadAgentTLS(&cl)
		if err != nil {
			t.Fatal(err)
		}
		return tl
	}
	san, cn := load(iss.issue(t, "san", "b2", "b1")), load(iss.issue(t, "cn", "b2"))
	peer := load(c.pem)
	for _, tc := range []struct {
		what string
		tl   *TLS
		id   string
		ok   bool
	}{{"DNS SAN b1, CN b2", san, "b1", true}, {"DNS SAN b1, CN b2", san, "b2", false}, {"CN b2", cn, "b2", true}, {"CN b2", cn, "b1", false},
		{"a peer certificate", peer, "b3", true}} {
		err := tc.tl.NamesAgent(tc.id)
		if tc.ok != (err == nil) || err != nil && !strings.Contains(err.Error(), fmt.Sprintf("does not name fence.id %q", tc.id)) {
			t.Errorf("%s for %s: %v", tc.what, tc.id, err)
		}
	}
}

// Peers and agents drop an idle RPC connection before the server does, whatever
// cluster.lease.ttl each side started with. The server keeps one for four TTLs and at
// least 60 s, which is also its WriteTimeout, and a peer's or an agent's client for
// two TTLs and at most 30 s, even for a TTL whose double overflows.
func TestRPCClientsDropIdleConnectionsBeforeTheServer(t *testing.T) {
	var servers, clients []time.Duration
	for _, tc := range []struct{ ttl, server, peer time.Duration }{
		{2 * time.Second, time.Minute, 4 * time.Second},
		{30 * time.Second, 2 * time.Minute, 30 * time.Second},
	} {
		c := newTestCluster(t, 1)
		cl := c.clusterConfig(0, c.peerList(1), 1)
		cl.Lease.TTL = tc.ttl
		n := c.start(0, cl, nil)
		srv, peer := n.rpcSrv.IdleTimeout, n.client.Transport.(*http.Transport).IdleConnTimeout
		if srv != tc.server || peer != tc.peer {
			t.Errorf("with a TTL of %s the server keeps idle connections %s and the peer client %s, want %s and %s", tc.ttl, srv, peer, tc.server, tc.peer)
		}
		if wt := n.rpcSrv.WriteTimeout; wt != tc.server {
			t.Errorf("with a TTL of %s the server's WriteTimeout is %s, want %s", tc.ttl, wt, tc.server)
		}
		servers, clients = append(servers, srv), append(clients, peer)
		if tc.ttl != 2*time.Second {
			continue
		}
		for _, ac := range []struct{ ttl, idle time.Duration }{
			{time.Second, 2 * time.Second}, {2 * time.Second, 4 * time.Second}, {10 * time.Second, 20 * time.Second},
			{15 * time.Second, 30 * time.Second}, {30 * time.Second, 30 * time.Second}, {10 * time.Minute, 30 * time.Second},
			{1_500_000 * time.Hour, 30 * time.Second},
		} {
			acl := cl
			acl.Lease.TTL = ac.ttl
			a := NewAgentClient(acl, c.opts[0].TLS, nil, c.opts[0].Log)
			idle := a.http.Transport.(*http.Transport).IdleConnTimeout
			a.Close()
			if idle != ac.idle {
				t.Errorf("an agent client with a TTL of %s keeps idle connections %s, want %s", ac.ttl, idle, ac.idle)
			}
			clients = append(clients, idle)
		}
	}
	for _, s := range servers {
		for _, ci := range clients {
			if ci <= 0 || ci >= s {
				t.Errorf("a client keeps idle connections %s against a server that keeps them %s", ci, s)
			}
		}
	}
}

// A replicator's report is taken only from a certificate that names the side it
// reports, in a DNS SAN or in its CN when it has no DNS SAN, as an agent certificate
// names its backend. A peer certificate may report any side.
func TestReplicaReportNeedsACertificateThatNamesItsSide(t *testing.T) {
	c, _, _, iss := agentCluster(t, true)
	san := iss.issue(t, "san", "sb", "sa")
	cn := iss.issue(t, "cn", "sb")
	report := func(f pemFiles, side string) error {
		t.Helper()
		cl := c.opts[0].Config
		cl.TLS.CertFile, cl.TLS.KeyFile = f.cert, f.key
		at, err := LoadAgentTLS(&cl)
		if err != nil {
			t.Fatal(err)
		}
		ac := NewAgentClient(cl, at, nil, c.opts[0].Log)
		defer ac.Close()
		return ac.ReportReplica(t.Context(), ReplicaReport{Side: side, Peer: "sz", Backends: []string{"b1"}})
	}
	for _, tc := range []struct {
		what string
		f    pemFiles
		side string
		ok   bool
	}{{"DNS SAN sa, CN sb", san, "sa", true}, {"DNS SAN sa, CN sb", san, "sb", false}, {"CN sb", cn, "sb", true}, {"CN sb", cn, "sa", false}} {
		err := report(tc.f, tc.side)
		if tc.ok && err != nil || !tc.ok && (err == nil || !strings.Contains(err.Error(), "does not name side")) {
			t.Errorf("%s reporting side %s: %v", tc.what, tc.side, err)
		}
	}
	if err := report(c.pem, "sq"); err != nil {
		t.Errorf("a peer certificate reporting side sq: %v", err)
	}
	if log := c.logs[0].String(); !strings.Contains(log, "does not name the side it reported") || !strings.Contains(log, "side=sb dns_names=[sa] common_name=sb") {
		t.Errorf("the refusals' log lines:\n%s", lastLines(log, 20))
	}
}
