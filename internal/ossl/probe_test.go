package ossl

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"syscall"
	"testing"
	"time"
)

func be16(n int) []byte {
	if n < 0 || n > math.MaxUint16 {
		panic(fmt.Sprintf("%d does not fit in 16 bits", n))
	}
	return binary.BigEndian.AppendUint16(nil, uint16(n))
}

func helloExt(typ uint16, data []byte) []byte {
	ext := binary.BigEndian.AppendUint16(nil, typ)
	ext = append(ext, be16(len(data))...)
	return append(ext, data...)
}

// rawHello is a ClientHello record with these suites and extensions.
func rawHello(suites []uint16, exts ...[]byte) []byte {
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0)
	body = append(body, be16(2*len(suites))...)
	for _, s := range suites {
		body = binary.BigEndian.AppendUint16(body, s)
	}
	body = append(body, 1, 0)
	var e []byte
	for _, x := range exts {
		e = append(e, x...)
	}
	body = append(body, be16(len(e))...)
	body = append(body, e...)
	hs := append([]byte{1, 0}, be16(len(body))...)
	hs = append(hs, body...)
	rec := append([]byte{0x16, 3, 1}, be16(len(hs))...)
	return append(rec, hs...)
}

// The JA3 string ssl_clienthello_callback builds: SSL_version()-1 before a
// version is picked, every suite, the extensions OpenSSL collects without GREASE, the
// groups without GREASE through ssl_ja3_nid_to_cid, and the point formats.
func TestProbeJA3(t *testing.T) {
	cert, key := selfSigned(t)
	c, err := NewCtx(baseSettings(cert, key))
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ks := append([]byte{0, 0x1d, 0, 32}, k.PublicKey().Bytes()...)
	hello := rawHello([]uint16{0x0a0a, 0x1301, 0xc02b, 0x00ff},
		helloExt(0x1a1a, nil),
		helloExt(0, []byte{0, 9, 0, 0, 6, 'a', '.', 't', 'e', 's', 't'}),
		helloExt(23, nil),
		helloExt(65281, []byte{0}),
		helloExt(10, []byte{0, 10, 0x2a, 0x2a, 0x11, 0xec, 0, 29, 0, 23, 0, 24}),
		helloExt(11, []byte{1, 0}),
		helloExt(35, nil),
		helloExt(16, []byte{0, 5, 4, 'i', 'm', 'a', 'p'}),
		helloExt(13, []byte{0, 4, 4, 3, 8, 4}),
		helloExt(17513, nil),
		helloExt(51, append(be16(len(ks)), ks...)),
		helloExt(45, []byte{1, 1}),
		helloExt(43, []byte{4, 3, 4, 3, 3}),
		helloExt(21, make([]byte, 8)))
	p, err := NewProbe(c, "imap")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Free()
	if r, err := p.Feed(hello); r != ProbeName || err != nil {
		t.Fatalf("Feed: %v %v", r, err)
	}
	if host, ok := p.Host(); !ok || host != "a.test" {
		t.Errorf("host %q %v", host, ok)
	}
	want := "771,2570-4865-49195-255,0-23-65281-10-11-35-16-13-51-45-43-21,4588-29-23-24,0"
	if got := p.JA3(); got != want {
		t.Errorf("ja3 %q, want %q", got, want)
	}
	// X25519MLKEM768 comes first in OpenSSL's default groups, and the key share is
	// X25519's: OpenSSL asks for another.
	p.Answer(c, 0)
	if r, err := p.Feed(nil); r != ProbeRetry || err != nil || p.Group() != 0x11ec {
		t.Errorf("after the answer: %v %v, group %#x", r, err, p.Group())
	}
}

func rsaSelfSigned(t testing.TB) (certPEM, keyPEM string) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ossl rsa test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

// goHello is the first flight of a crypto/tls client limited to max, with Go's default
// groups or the ones given.
func goHello(t testing.TB, max uint16, groups ...tls.CurveID) []byte {
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	go func() {
		_ = tls.Client(a, &tls.Config{ServerName: "lab.test", MaxVersion: max, CurvePreferences: groups}).HandshakeContext(t.Context())
	}()
	if err := b.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var hdr [5]byte
	if _, err := io.ReadFull(b, hdr[:]); err != nil {
		t.Fatal(err)
	}
	rec := make([]byte, 5+(int(hdr[3])<<8|int(hdr[4])))
	copy(rec, hdr[:])
	if _, err := io.ReadFull(b, rec[5:]); err != nil {
		t.Fatal(err)
	}
	return rec
}

func cpuTime(t testing.TB) time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// BenchmarkProbe measures one check of a crypto/tls client's ClientHello, from SSL_new
// to the stop before the Certificate message, and reports the process CPU time.
func BenchmarkProbe(b *testing.B) {
	ecCert, ecKey := selfSigned(b)
	rsaCert, rsaKey := rsaSelfSigned(b)
	for _, k := range []struct {
		name       string
		cert, key  string
		maxVersion uint16
		groups     []tls.CurveID
	}{
		{"ECDSA/TLS1.3", ecCert, ecKey, tls.VersionTLS13, nil},
		{"ECDSA/TLS1.3-X25519", ecCert, ecKey, tls.VersionTLS13, []tls.CurveID{tls.X25519}},
		{"ECDSA/TLS1.2", ecCert, ecKey, tls.VersionTLS12, nil},
		{"RSA/TLS1.3", rsaCert, rsaKey, tls.VersionTLS13, nil},
		{"RSA/TLS1.3-X25519", rsaCert, rsaKey, tls.VersionTLS13, []tls.CurveID{tls.X25519}},
		{"RSA/TLS1.2", rsaCert, rsaKey, tls.VersionTLS12, nil},
	} {
		c, err := NewCtx(baseSettings(k.cert, k.key))
		if err != nil {
			b.Fatal(err)
		}
		hello := goHello(b, k.maxVersion, k.groups...)
		b.Run(k.name, func(b *testing.B) {
			start := cpuTime(b)
			for b.Loop() {
				p, err := NewProbe(c, "imap")
				if err != nil {
					b.Fatal(err)
				}
				r, _ := p.Feed(hello)
				if r == ProbeName {
					p.Answer(c, 0)
					r, _ = p.Feed(nil)
				}
				if r != ProbeAccept {
					b.Fatalf("result %v: % x", r, p.Output())
				}
				p.Free()
			}
			b.ReportMetric(float64(cpuTime(b)-start)/float64(b.N)/1e3, "cpu-us/op")
		})
	}
}

// The check stops as OpenSSL starts its Certificate message: for TLS 1.2 the output
// has the ServerHello and no ServerKeyExchange, which an ECDHE suite needs a signature
// for.
func TestProbeStopsAtCertificate(t *testing.T) {
	cert, key := selfSigned(t)
	c, err := NewCtx(baseSettings(cert, key))
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProbe(c, "imap")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Free()
	r, _ := p.Feed(goHello(t, tls.VersionTLS12))
	if r == ProbeName {
		p.Answer(c, 0)
		r, _ = p.Feed(nil)
	}
	if r != ProbeAccept {
		t.Fatalf("result %v", r)
	}
	var types []byte
	for out := p.Output(); len(out) >= 5; {
		n := int(out[3])<<8 | int(out[4])
		if out[0] == 0x16 && len(out) > 5 {
			types = append(types, out[5])
		}
		out = out[min(len(out), 5+n):]
	}
	if len(types) == 0 || types[0] != 2 || bytes.Contains(types, []byte{12}) || bytes.Contains(types, []byte{14}) {
		t.Errorf("handshake messages OpenSSL wrote: %v", types)
	}
}
