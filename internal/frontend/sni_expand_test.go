package frontend

import (
	"crypto/tls"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
)

// A first statement with arguments still reads the variable.
func TestFirstStatementWithArgumentsReadsVariable(t *testing.T) {
	for _, v := range []string{"%{env:PATH(1)}", "[%{env:PATH(1) | default('none')}]", "%{home(1)}", "%{process:pid(1)}"} {
		if err := VarExpandCheck("login_greeting", v); err == nil || !strings.HasSuffix(err.Error(), "is not supported by dovproxy") {
			t.Errorf("%q: %v", v, err)
		}
	}
	if names, _ := vxNames("%{local_name(1) | default('HIGH')}"); len(names) != 1 || names[0] != "local_name" {
		t.Errorf("names %v", names)
	}
	_, _, err := TLSAtLoad(&doveconf.Settings{SSL: "yes", CipherList: "%{local_name(1) | default('HIGH')}"})
	if err == nil {
		t.Error("ssl_cipher_list with a client variable written with arguments loaded")
	}
}

// Default() does not clear the run-time refusal.
func TestDefaultKeepsRefusal(t *testing.T) {
	vars := map[string]string{"user": "env:X"}
	for _, v := range []string{"%{lookup(user) | default('d')}", "%{lookup(user) | lower | default('d')}"} {
		if out, err := varExpand(v, vars); err == nil || err.Error() != "lookup: %{env:X} is not supported by dovproxy" {
			t.Errorf("%q: %q %v", v, out, err)
		}
	}
	if out, err := varExpand("%{lookup('nosuch') | default('d')}", vars); err != nil || out != "d" {
		t.Errorf("an unknown name: %q %v", out, err)
	}
}

// The login settings are expanded again before the context lookup, so a failing
// expansion ends the handshake with internal_error where the context has no usable
// certificate.
func TestSNIExpandsBeforeNoCert(t *testing.T) {
	const name = "alt.lab.test"
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, withTLS(t), func(d *Deps, cfg *Config) {
		noKeyForName(t, name)(d, cfg)
		cfg.Snap.Settings("imap", netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1"), name).LoginGreeting = "%{nosuch}"
	})
	nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nc.Close() }()
	if err := nc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(nc, &tls.Config{ServerName: name, RootCAs: testRoots(), MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(t.Context()); err == nil || !strings.Contains(err.Error(), "internal error") {
		t.Errorf("handshake: %v, want internal_error (80)", err)
	}
}
