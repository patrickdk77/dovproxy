package frontend

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"dovproxy/internal/ossl"
)

// Close of the relay's TLS connection gives its close_notify a short write deadline of
// its own: a relay that stopped reading does not hold the session for the deadline an
// earlier write left on the socket.
func TestRelayTLSCloseDoesNotWaitOutAnOldDeadline(t *testing.T) {
	_, cert := tlsCA(t)
	cc, sc := net.Pipe()
	t.Cleanup(func() { _ = cc.Close(); _ = sc.Close() })
	go func() {
		_ = tls.Server(sc, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true}).HandshakeContext(t.Context())
	}()
	cl, err := ossl.NewClientNoALPN(ossl.ClientSettings{})
	if err != nil {
		t.Fatal(err)
	}
	o := &osslConn{Conn: cc, c: cl, buf: make([]byte, 16*1024)}
	if err := o.handshake(); err != nil {
		t.Fatal(err)
	}
	if err := cc.SetWriteDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	closed := make(chan struct{})
	go func() {
		_ = o.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close waited for the relay to read its close_notify")
	}
	if d := time.Since(start); d > noticeWait+time.Second {
		t.Errorf("Close took %s", d)
	}
}
