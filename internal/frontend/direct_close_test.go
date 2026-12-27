package frontend

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"dovproxy/internal/userfields"
)

// Close of a TLS connection to a direct host returns at once while a write to a host
// that stopped reading blocks, and while another goroutine has TLS output waiting
// behind that write.
func TestDirectTLSCloseDoesNotWaitForABlockedWrite(t *testing.T) {
	caFile, cert := tlsCA(t)
	cc, sc := net.Pipe()
	t.Cleanup(func() { _ = cc.Close(); _ = sc.Close() })
	go func() {
		_ = tls.Server(sc, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true}).HandshakeContext(t.Context())
	}()
	s := &Session{cfg: &Config{DirectTLS: NewDirectTLS(sslRunner{caFile})}, ln: Listener{Proto: "imap"}}
	tc, err := s.directTLS(context.Background(), cc, cc, &target{f: userfields.Result{Host: "elsewhere.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	writes := make(chan error, 2)
	go func() {
		_, err := tc.Write(make([]byte, 1<<20))
		writes <- err
	}()
	time.Sleep(200 * time.Millisecond)
	go func() {
		_, err := tc.Write([]byte("a NOOP\r\n"))
		writes <- err
	}()
	time.Sleep(200 * time.Millisecond)
	closed := make(chan struct{})
	go func() {
		_ = tc.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close waited behind the blocked write")
	}
	for range 2 {
		select {
		case err := <-writes:
			if err == nil {
				t.Error("a write to the closed connection returned no error")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("a write still blocks after Close")
		}
	}
}
