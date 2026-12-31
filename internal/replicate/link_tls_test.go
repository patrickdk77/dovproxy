package replicate

import (
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"time"

	"dovproxy/internal/config"
)

// Both sides of the link take only the SecP384r1MLKEM1024 key exchange: they agree on
// it, and a peer that offers only X25519MLKEM768 fails, as a client and as a server.
func TestLinkTLSKeyExchange(t *testing.T) {
	dir := t.TempDir()
	testCA(t, dir, "a")
	f, err := newLinkFiles(config.ReplicateTLS{CAFile: filepath.Join(dir, "ca.crt"), CertFile: filepath.Join(dir, "a.crt"), KeyFile: filepath.Join(dir, "a.key")},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := f.current()
	client := f.clientConfig("127.0.0.1")
	x25519 := client.Clone()
	x25519.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	for _, tc := range []struct {
		name           string
		client, server *tls.Config
		ok             bool
	}{
		{"both sides", client, f.serverConfig(), true},
		{"a client that offers only X25519MLKEM768", x25519, f.serverConfig(), false},
		{"a server that offers only X25519MLKEM768", client,
			&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*cert}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer func() { _ = a.Close(); _ = b.Close() }()
			for _, c := range []net.Conn{a, b} {
				if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			cc, sc := tls.Client(a, tc.client), tls.Server(b, tc.server)
			serr := make(chan error, 1)
			go func() {
				err := sc.HandshakeContext(t.Context())
				if err != nil {
					_ = b.Close()
				}
				serr <- err
			}()
			cerr := cc.HandshakeContext(t.Context())
			if cerr != nil {
				_ = a.Close()
			}
			err := errors.Join(cerr, <-serr)
			switch id := cc.ConnectionState().CurveID; {
			case tc.ok && err != nil:
				t.Fatal(err)
			case tc.ok && id != tls.SecP384r1MLKEM1024:
				t.Fatalf("key exchange %v", id)
			case !tc.ok && err == nil:
				t.Fatalf("the handshake worked with %v", id)
			}
		})
	}
}
