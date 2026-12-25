// memround runs TestReloadsKeepMemoryFlat's rounds in a process built without the
// race detector, and prints its RSS in KiB after each round. Arguments: rounds,
// contexts per round, calls per context.
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math"
	"math/big"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"dovproxy/internal/ossl"
)

func selfSigned() (string, string) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fail(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ossl test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		fail(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		fail(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

func baseSettings(cert, key string) *ossl.Settings {
	return &ossl.Settings{MinProtocol: "TLSv1.2", CipherList: "ALL:!kRSA:!SRP:!kDHd:!DSS:!aNULL:!eNULL:!EXPORT:!DES:!3DES:!MD5:!PSK:!RC4:!ADH:!LOW@STRENGTH",
		Tickets: true, Cert: cert, Key: key, AllowInvalidCert: true, CertUsernameField: "commonName"}
}

func rss() int {
	debug.FreeOSMemory()
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		fail(err)
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		fail("statm:", string(b))
	}
	n, err := strconv.Atoi(f[1])
	if err != nil || n <= 0 {
		fail("statm:", string(b))
	}
	return n * os.Getpagesize() / 1024
}

func be16(n int) []byte {
	if n < 0 || n > math.MaxUint16 {
		panic(fmt.Sprintf("%d does not fit in 16 bits", n))
	}
	return binary.BigEndian.AppendUint16(nil, uint16(n))
}

func record(typ byte, body []byte) []byte {
	hs := append([]byte{typ, 0}, be16(len(body))...)
	hs = append(hs, body...)
	rec := append([]byte{0x16, 3, 1}, be16(len(hs))...)
	return append(rec, hs...)
}

// hello is a TLS 1.2 ClientHello for ECDHE-ECDSA-AES128-GCM-SHA256 with a session ID
// of sid bytes; OpenSSL refuses one above 32.
func hello(sid int) []byte {
	if sid < 0 || sid > math.MaxUint8 {
		panic(fmt.Sprintf("session ID length %d does not fit in a byte", sid))
	}
	exts := []byte{0, 10, 0, 4, 0, 2, 0, 0x17, 0, 11, 0, 2, 1, 0, 0, 13, 0, 4, 0, 2, 4, 3}
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, byte(sid))
	body = append(body, make([]byte, sid)...)
	body = append(body, 0, 2, 0xc0, 0x2b, 1, 0)
	body = append(body, be16(len(exts))...)
	body = append(body, exts...)
	return record(1, body)
}

// hello13 is a TLS 1.3 ClientHello for TLS_AES_128_GCM_SHA256 and X25519, with an
// empty key_share list or with share.
func hello13(share []byte) []byte {
	ks := []byte{0, 0}
	if share != nil {
		ks = append(be16(4+len(share)), 0, 0x1d)
		ks = append(ks, be16(len(share))...)
		ks = append(ks, share...)
	}
	exts := []byte{0, 10, 0, 4, 0, 2, 0, 0x1d, 0, 13, 0, 4, 0, 2, 4, 3, 0, 43, 0, 3, 2, 3, 4, 0, 51}
	exts = append(exts, be16(len(ks))...)
	exts = append(exts, ks...)
	body := []byte{3, 3}
	body = append(body, make([]byte, 33)...)
	body = append(body, 0, 2, 0x13, 0x01, 1, 0)
	body = append(body, be16(len(exts))...)
	body = append(body, exts...)
	return record(1, body)
}

func fail(v ...any) {
	fmt.Fprintln(os.Stderr, v...)
	os.Exit(1)
}

func main() {
	if len(os.Args) != 4 {
		fail("usage: memround rounds contexts calls")
	}
	rounds, _ := strconv.Atoi(os.Args[1])
	contexts, _ := strconv.Atoi(os.Args[2])
	calls, _ := strconv.Atoi(os.Args[3])
	cert, key := selfSigned()
	other, _ := selfSigned()
	der, _ := pem.Decode([]byte(cert))
	bad, _ := pem.Decode([]byte(other))
	accepted, refused := hello(0), hello(33)
	probe := func(c *ossl.Ctx, in []byte, want ossl.ProbeResult) {
		p, err := ossl.NewProbe(c, "imap")
		if err != nil {
			fail(err)
		}
		r, err := p.Feed(in)
		if r == ossl.ProbeName {
			p.Answer(c, 0)
			r, err = p.Feed(nil)
		}
		if r != want || err != nil || want == ossl.ProbeRefuse && p.Reason() == "" || want == ossl.ProbeAccept && p.Leaf() == nil {
			fail("probe:", r, err)
		}
		p.Free()
	}
	// A HelloRetryRequest: OpenSSL asks for an X25519 share, and the second ClientHello
	// has one.
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		fail(err)
	}
	first, second := hello13(nil), hello13(k.PublicKey().Bytes())
	second[2] = 3
	retry := func(c *ossl.Ctx) {
		p, err := ossl.NewProbe(c, "imap")
		if err != nil {
			fail(err)
		}
		r, err := p.Feed(first)
		if r == ossl.ProbeName {
			p.Answer(c, 0)
			r, err = p.Feed(nil)
		}
		if r != ossl.ProbeRetry || err != nil {
			fail("retry, first ClientHello:", r, err)
		}
		r, err = p.Feed(second)
		if r == ossl.ProbeName {
			p.Answer(nil, 0)
			r, err = p.Feed(nil)
		}
		if r != ossl.ProbeAccept || err != nil || p.Leaf() == nil {
			fail("retry, second ClientHello:", r, err)
		}
		p.Free()
	}
	round := func() {
		for range contexts {
			s := baseSettings(cert, key)
			s.VerifyRemoteCert = true
			s.CA = cert
			s.CertHashAlgo = "sha256"
			c, err := ossl.NewCtx(s)
			if err != nil {
				fail(err)
			}
			ns := baseSettings(cert, key)
			ns.VerifyRemoteCert = true
			ns.CA = cert
			n, err := ossl.NewCtx(ns)
			if err != nil {
				fail(err)
			}
			if _, err := ossl.NewCtx(&ossl.Settings{Cert: cert, Key: key, CipherList: "NOSUCH", CertUsernameField: "commonName"}); err == nil {
				fail("a bad cipher list loaded")
			}
			for range calls {
				if _, err := ossl.ParamsFor(c, c); err != nil {
					fail(err)
				}
				sl, err := c.Slots()
				if err != nil || len(sl) != 1 || sl[0].Leaf == nil {
					fail(sl, err)
				}
				if ch, _, err := c.Chain(sl[0].Leaf); err != nil || len(ch) != 1 {
					fail(ch, err)
				}
				if n, err := c.CANames(); err != nil || len(n) != 1 {
					fail(n, err)
				}
				v, err := ossl.VerifyClient(c, c, [][]byte{der.Bytes}, true)
				if err != nil || !v.Valid() || v.Username == nil || v.CertFP == "" {
					fail(v, err)
				}
				v, err = ossl.VerifyClient(n, n, [][]byte{bad.Bytes}, true)
				if err != nil || v.Valid() || v.Error == "" || v.FPError != "No hash algorithm configured" {
					fail(v, err)
				}
				if g, err := ossl.Groups("X25519:P-256", 2); err != nil || len(g) != 2 {
					fail(g, err)
				}
				if name, _, _, ok := ossl.CipherInfo(0x1301); !ok || name != "TLS_AES_128_GCM_SHA256" {
					fail(name, ok)
				}
				probe(c, accepted, ossl.ProbeAccept)
				probe(c, refused, ossl.ProbeRefuse)
				probe(c, []byte("a NOOP\r\n"), ossl.ProbeRefuse)
				retry(c)
			}
		}
		// Finalizers run on their own goroutine after a collection.
		runtime.GC()
		time.Sleep(100 * time.Millisecond)
		runtime.GC()
	}
	for i := range rounds {
		round()
		fmt.Println(i, rss())
	}
}
