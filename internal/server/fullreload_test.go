package server

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	"dovproxy/internal/doveconf"
)

// A routing file broken on its own does not hold up a full reload, which goes
// on with the running routes while the routing file path keeps retrying.
func TestBrokenRoutesDoNotBlockFullReload(t *testing.T) {
	for _, c := range []struct {
		name, routes string
		hup          bool
	}{
		{"YAML typo, watcher", "alice@example.com: [b1\n", false},
		{"YAML typo, SIGHUP", "alice@example.com: [b1\n", true},
		{"default names no backend", "\"*\": nosuch\n", false},
		{"empty", "", false},
	} {
		e := newTestServer(t)
		os.WriteFile(e.routes, []byte(c.routes), 0o644)
		e.s.checkWatched()
		e.s.checkWatched()
		before := e.log.count("configuration loaded")
		f, _ := os.OpenFile(e.conf, os.O_APPEND|os.O_WRONLY, 0)
		f.WriteString("# renewed\n")
		f.Close()
		e.elapse()
		if c.hup {
			e.s.Reload("SIGHUP")
		} else {
			e.s.checkWatched()
		}
		if n := e.log.count("configuration loaded") - before; n != 1 {
			t.Errorf("%s: %d full reloads, want 1", c.name, n)
		}
		if b, err := e.s.router.Route("alice@example.com"); err != nil || b.ID != "b1" {
			t.Errorf("%s: running routes lost: %v %v", c.name, b, err)
		}
		before = e.log.count("routing file reload failed")
		e.elapse()
		e.s.checkWatched()
		if e.log.count("routing file reload failed") == before {
			t.Errorf("%s: the routing file path stopped retrying", c.name)
		}
	}
}

type tlsFilesRunner struct{ files map[string]string }

func (r tlsFilesRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	q := strings.Join(args, " ")
	switch {
	case q == "-P -n":
		return []byte("protocols = imap\n"), nil
	case strings.HasPrefix(q, "-d -P"):
		return []byte("listen = * ::\nprotocols = imap\nssl = yes\nlogin_trusted_networks = \nmanagesieve_sieve_capability = \nmanagesieve_notify_capability = \nmanagesieve_extlists_capability = \nimap_id_send {\n  name = Dovecot\n}\n"), nil
	case strings.HasPrefix(q, "-P -f protocol=master listen protocols"):
		return []byte("listen = 127.0.0.1\nprotocols = imap\nservice imap-login {\n}\n"), nil
	}
	var sb strings.Builder
	for _, n := range []string{"ssl = yes", "ssl_server_key_password =", "ssl_server_request_client_cert = no", "ssl_server_require_crl = no",
		"ssl_server_cert_username_field = commonName", "ssl_min_protocol = TLSv1.2", "ssl_cipher_list =", "ssl_cipher_suites =", "ssl_curve_list =",
		"ssl_server_prefer_ciphers = client", "ssl_options =", "ssl_crypto_device =", "auth_ssl_require_client_cert = no", "auth_ssl_username_from_cert = no", "auth_allow_cleartext = yes",
		"login_trusted_networks =", "haproxy_trusted_networks =", "haproxy_timeout = 3 secs", "login_greeting = x", "managesieve_sieve_capability =",
		"managesieve_notify_capability =", "managesieve_implementation_string = x", "ssl_peer_certificate_fingerprint_hash =",
		"managesieve_extlists_capability =", "imap_capability =", "imap_literal_minus = no", "imap4rev2_enable = no", "imap_id_retain = no",
		"ssl_client_ca_file =", "ssl_client_ca_dir =", "ssl_client_cert_file =", "ssl_client_key_file =", "ssl_client_key_password =",
		"imap_id_send {\n  name = Dovecot\n}"} {
		sb.WriteString(n + "\n")
	}
	for k, v := range r.files {
		sb.WriteString(k + " = " + v + "\n")
	}
	return []byte(sb.String()), nil
}

// The watcher covers both certificates and keys, the DH file and the CA file.
func TestWatcherCoversEveryTLSFile(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{}
	for _, k := range []string{"ssl_server_cert_file", "ssl_server_key_file", "ssl_server_alt_cert_file", "ssl_server_alt_key_file", "ssl_server_dh_file", "ssl_server_ca_file"} {
		files[k] = dir + "/" + k
		os.WriteFile(files[k], []byte("x\n"), 0o644)
	}
	snap, err := (&doveconf.Loader{Runner: tlsFilesRunner{files}}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for k, p := range files {
		before := certFP(snap)
		os.WriteFile(p, []byte("changed, longer\n"), 0o644)
		if certFP(snap) == before {
			t.Errorf("%s changed and the fingerprint did not", k)
		}
	}
}

// Ssl listeners follow the global ssl, as service_create_inet_listeners does.
func TestSSLListenersFollowGlobalSSL(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	for _, global := range []string{"no", "yes"} {
		e := newTestServer(t)
		e.s.setListeners(&doveconf.Snapshot{GlobalSSL: global, Listeners: []doveconf.Listener{{Protocol: "imap", Name: "imaps", Port: port, SSL: true, Listen: []string{"127.0.0.1"}}}})
		e.s.mu.Lock()
		n := len(e.s.bound)
		for _, b := range e.s.bound {
			b.ln.Close()
		}
		e.s.mu.Unlock()
		if want := map[string]int{"no": 0, "yes": 1}[global]; n != want {
			t.Errorf("global ssl = %s: %d listeners on port %s, want %d", global, n, strconv.Itoa(port), want)
		}
	}
}
