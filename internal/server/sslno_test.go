package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
	"dovproxy/internal/frontend"
	"dovproxy/internal/tlsconf"
)

// sampleSnapshot loads the sample fixture with every context on a certificate the test
// made.
func sampleSnapshot(t *testing.T) *doveconf.Snapshot {
	t.Helper()
	return fixtureSnapshot(t, "../doveconf/testdata/sample.txt")
}

// fixtureSnapshot loads a recorded fixture with every context on a certificate the test
// made.
func fixtureSnapshot(t *testing.T, path string) *doveconf.Snapshot {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	fx, err := doveconf.ReadFixture(data)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := (&doveconf.Loader{Runner: fx, Expand: frontend.MasterExpand}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	mustWriteFile(t, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	mustWriteFile(t, key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600)
	for _, st := range snap.AllSettings() {
		st.CertFile, st.KeyFile, st.AltCertFile, st.AltKeyFile, st.CAFile, st.DHFile = cert, key, "", "", "", ""
		st.RequestClientCert = "no"
	}
	return snap
}

// namedPair is the imap settings of the sample's local_name imap.example.com block and
// those of the same addresses without a name.
func namedPair(t *testing.T, snap *doveconf.Snapshot) (st, base *doveconf.Settings) {
	t.Helper()
	st = snap.Settings("imap", netip.Addr{}, netip.Addr{}, "imap.example.com")
	base = snap.Settings("imap", netip.Addr{}, netip.Addr{}, "")
	if st == base || base.SSL == "no" {
		t.Fatal("imap.example.com has no settings of its own")
	}
	return st, base
}

// Client_sni_callback switches to the context of a local_name block with
// ssl = no, so a setting Go's handshake cannot honor there fails the load. Settings with
// ssl = no that no handshake reaches still load.
func TestNamedSSLNoUnsupportedFailsLoad(t *testing.T) {
	const suite = "TLS_AES_128_CCM_SHA256"
	for _, c := range []struct {
		what string
		set  func(snap *doveconf.Snapshot)
		fail bool
	}{
		{"local_name block with ssl = no", func(snap *doveconf.Snapshot) {
			st, _ := namedPair(t, snap)
			st.SSL, st.CipherSuites = "no", suite
		}, true},
		{"control, the setting under ssl = no everywhere", func(snap *doveconf.Snapshot) {
			for _, st := range snap.AllSettings() {
				st.SSL, st.CipherSuites = "no", suite
			}
		}, false},
		{"control, local_name block with ssl = no alone", func(snap *doveconf.Snapshot) {
			st, _ := namedPair(t, snap)
			st.SSL = "no"
		}, false},
	} {
		snap := sampleSnapshot(t)
		c.set(snap)
		_, err := BuildFrontendConfig(snap)
		var uns *tlsconf.Unsupported
		if c.fail != (err != nil) || err != nil && (!errors.As(err, &uns) || !strings.Contains(err.Error(), "ssl_cipher_suites '"+suite+"'")) {
			t.Errorf("%s: %v", c.what, err)
		}
	}
	// Two configs, recorded from the image's doveconf. In the
	// first a handshake starts on local_name a.lab.test's settings, which have ssl on
	// where imap's without a name have it off, and the SNI name b.lab.test has ssl = no.
	// In the second the global ssl = no keeps every handshake from starting.
	for _, c := range []struct {
		fixture string
		fail    bool
	}{{"testdata/named-ssl.txt", true}, {"testdata/global-ssl-no.txt", false}} {
		_, err := BuildFrontendConfig(fixtureSnapshot(t, c.fixture))
		var uns *tlsconf.Unsupported
		if c.fail != (err != nil) || err != nil && (!errors.As(err, &uns) || !strings.Contains(err.Error(), "ssl_cipher_suites '"+suite+"'")) {
			t.Errorf("%s: %v", c.fixture, err)
		}
	}
}

// Settings with ssl = no whose ssl settings do not expand get a Built with the
// expansion error, which a handshake that reaches them logs.
func TestSSLNoExpansionErrorIsBuilt(t *testing.T) {
	snap := sampleSnapshot(t)
	st, _ := namedPair(t, snap)
	st.SSL, st.CipherList = "no", "%{nosuch}"
	fc, err := BuildFrontendConfig(snap)
	if err != nil {
		t.Fatal(err)
	}
	if b := fc.TLS[st]; b == nil || b.Err == nil || !errors.Is(b.Err, fc.SSLErr[st]) {
		t.Errorf("Built %+v, want the expansion error %v", b, fc.SSLErr[st])
	}
}

// A context with ssl = no that does not build logs nothing, as the image never
// builds it. The test server's settings all have ssl = no and no certificate.
func TestSSLNoContextsLogNothing(t *testing.T) {
	e := newTestServer(t)
	if n := e.log.count("TLS context failed to load"); n != 0 {
		t.Errorf("%d errors for contexts with ssl = no", n)
	}
}

// The watcher fingerprints a <file target, not its directory.
func TestFileTargetDirectoryNotWatched(t *testing.T) {
	e := newTestServer(t)
	dir := t.TempDir()
	ref := filepath.Join(dir, "greeting")
	mustWriteFile(t, ref, []byte("hello\n"), 0o600)
	t.Setenv(fakeEnv+"_FILEREF", ref)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	before := e.log.count("configuration loaded")
	mustWriteFile(t, filepath.Join(dir, "other"), nil, 0o600)
	e.s.checkWatched()
	if e.log.count("configuration loaded") != before {
		t.Error("a new file next to the <file target reloaded")
	}
}

// The logged doveconf runs count the dump at the end of the load.
func TestLoadedRunsCountEndDump(t *testing.T) {
	runs := filepath.Join(t.TempDir(), "runs")
	t.Setenv(fakeEnv+"_LOG", runs)
	e := newTestServer(t)
	data, _ := os.ReadFile(filepath.Clean(runs))
	m := regexp.MustCompile(`doveconf_runs=(\d+)`).FindStringSubmatch(e.log.buf.String())
	if m == nil {
		t.Fatal("no doveconf_runs logged")
	}
	if n, _ := strconv.Atoi(m[1]); n != strings.Count(string(data), "\n") {
		t.Errorf("logged %d runs, doveconf ran %d times", n, strings.Count(string(data), "\n"))
	}
}

// A relative <file path counts from the directory of the file that holds it. The
// watcher takes it in dovecot.conf's directory only where that file holds what the -x
// dump shows; otherwise the load says the file is read at SIGHUP.
func TestRelativeFileTarget(t *testing.T) {
	const notWatched = "a relative <file target is not watched; changes to it are read at SIGHUP"
	e := newTestServer(t)
	dir := filepath.Dir(e.conf)
	mustWriteFile(t, filepath.Join(dir, "greeting"), []byte("in dovecot.conf's directory\n"), 0o600)
	t.Setenv(fakeEnv+"_FILEREF", "greeting")
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if e.log.count(notWatched) != 0 {
		t.Error("the target in dovecot.conf's directory is not watched")
	}
	before := e.log.count("configuration loaded")
	mustWriteFile(t, filepath.Join(dir, "greeting.tmp"), []byte("changed\n"), 0o600)
	mustRename(t, filepath.Join(dir, "greeting.tmp"), filepath.Join(dir, "greeting"))
	e.s.checkWatched()
	if e.log.count("configuration loaded") != before+1 {
		t.Error("a change to the watched relative target did not reload")
	}

	other := t.TempDir()
	mustWriteFile(t, filepath.Join(other, "greeting"), []byte("in an included file's directory\n"), 0o600)
	t.Setenv(fakeEnv+"_FILEDIR", other)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if e.log.count(notWatched) != 1 {
		t.Errorf("%d notes that the relative target is not watched, want 1", e.log.count(notWatched))
	}
	before = e.log.count("configuration loaded")
	mustWriteFile(t, filepath.Join(dir, "greeting"), []byte("not the file doveconf reads\n"), 0o600)
	e.s.checkWatched()
	if e.log.count("configuration loaded") != before {
		t.Error("a change to the file in dovecot.conf's directory reloaded, which doveconf does not read")
	}
}
