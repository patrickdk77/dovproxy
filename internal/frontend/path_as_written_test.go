package frontend

import (
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// testAsWritten makes dir/link, a symlink to dir/sub/inner, writes data to
// dir/sub/name and returns dir/link/../name. The kernel opens that path as
// dir/sub/name, while filepath.Clean would make it dir/name, which does not exist.
func testAsWritten(t *testing.T, name string, data []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub", "inner"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("sub", "inner"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", name), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir + "/link/../" + name
}

func TestClientTLSFilesOpenAsWritten(t *testing.T) {
	caFile, _ := tlsCA(t)
	ca := mustRead(t, caFile)
	s, err := NewDirectTLS(sslRunner{testAsWritten(t, "ca.crt", ca)}).settings(t.Context(), "imap")
	if err != nil || s.CA != string(ca) {
		t.Errorf("the direct hosts' ssl_client_ca_file: %q %v", s.CA, err)
	}
	good, goodPEM := relayCert(t, []net.IP{net.IPv4(127, 0, 0, 1)})
	h := newSubmHarness(t, "dovecot", submLn, relayEHLO, func(_ *Deps, cfg *Config) {
		cfg.Submission.Relay.TLS, cfg.Submission.Relay.Verify = "implicit", true
		cfg.Snap.RelayTLS = map[string]string{"ssl_client_require_valid_cert": "yes", "ssl_client_ca_file": testAsWritten(t, "relay-ca.crt", []byte(goodPEM))}
	})
	h.relay.set(func(f *fakeRelay) { f.tls = &tls.Config{Certificates: []tls.Certificate{good}} })
	cl := relayLogin(t, h, "alice@example.com", "lab-alice-pass")
	cl.send("MAIL FROM:<alice@example.com>\r\n")
	if r := cl.reply(); r[0] != "250 2.1.0 Ok" {
		t.Errorf("the relay's ssl_client_ca_file: %q", r)
	}
}
