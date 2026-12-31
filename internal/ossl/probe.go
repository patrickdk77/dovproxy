package ossl

/*
#include <stdlib.h>
#include "ossl.h"

static void dp_openssl_free(void *p)
{
	OPENSSL_free(p);
}
*/
import "C"

import (
	"bytes"
	"errors"
	"math"
	"runtime"
	"unsafe"
)

// ProbeResult is what OpenSSL made of the client's bytes so far.
type ProbeResult int

const (
	// ProbeMore: OpenSSL needs more bytes.
	ProbeMore ProbeResult = C.DP_PROBE_MORE
	// ProbeName: the client hello callback waits for Answer.
	ProbeName ProbeResult = C.DP_PROBE_NAME
	// ProbeAccept: OpenSSL got past the point where it sends its ServerHello.
	ProbeAccept ProbeResult = C.DP_PROBE_ACCEPT
	// ProbeRefuse: OpenSSL failed the handshake; Output holds what it sent.
	ProbeRefuse ProbeResult = C.DP_PROBE_REFUSE
	// ProbeRetry: OpenSSL sent a HelloRetryRequest and waits for the second
	// ClientHello. What it wrote is dropped.
	ProbeRetry ProbeResult = C.DP_PROBE_RETRY
)

// Probe runs a server handshake on an SSL made from a context before SNI, with
// Dovecot's client hello callback and its ALPN callback for one protocol, until
// OpenSSL has decided on the ClientHello. Free releases it.
type Probe struct {
	p        *C.struct_dp_probe
	pre, sni *Ctx
}

func NewProbe(pre *Ctx, proto string) (*Probe, error) {
	cp := C.CString(proto)
	defer C.free(unsafe.Pointer(cp))
	p := C.dp_probe_new(pre.p, cp)
	runtime.KeepAlive(pre)
	if p == nil {
		return nil, errors.New("OpenSSL: SSL_new failed")
	}
	return &Probe{p: p, pre: pre}, nil
}

// Feed adds the client's bytes and runs SSL_accept.
func (p *Probe) Feed(b []byte) (ProbeResult, error) {
	n := len(b)
	if n > math.MaxInt32 {
		return ProbeRefuse, errNoMem
	}
	var in *C.uchar
	if n > 0 {
		in = (*C.uchar)(unsafe.Pointer(&b[0]))
	}
	cn := C.int(n)
	r := C.dp_probe_feed(p.p, in, cn)
	runtime.KeepAlive(b)
	runtime.KeepAlive(p)
	if r < 0 {
		return ProbeRefuse, errors.New("OpenSSL: out of memory")
	}
	return ProbeResult(r), nil
}

// Host is the name extract_server_name takes from the server_name extension, as the C
// string Dovecot makes of it; ok is false where Dovecot's callback gets NULL.
func (p *Probe) Host() (name string, ok bool) {
	h := new(*C.char)
	if C.dp_probe_host(p.p, h) == 0 {
		return "", false
	}
	return C.GoString(*h), true
}

// JA3 is the string ssl_clienthello_callback stores.
func (p *Probe) JA3() string { return C.GoString(C.dp_probe_ja3(p.p)) }

// Answer ends the client hello callback: with alert 0 OpenSSL switches to sni, otherwise
// the callback fails with that alert. For the second ClientHello sni is nil.
func (p *Probe) Answer(sni *Ctx, alert byte) {
	var c *C.struct_dp_ctx
	if sni != nil {
		c = sni.p
		p.sni = sni
	}
	C.dp_probe_answer(p.p, c, C.int(alert))
}

// Group is the key_share group of OpenSSL's first ServerHello or HelloRetryRequest, 0
// before it wrote one or when it has none, as in TLS 1.2.
func (p *Probe) Group() uint16 {
	g := C.dp_probe_group(p.p)
	if g > math.MaxUint16 {
		return 0
	}
	return uint16(g)
}

// Suite13 is the TLS 1.3 suite OpenSSL chose for the ClientHello, with tls13 false when
// it chose an older version. tls13 with a suite of 0 is a TLS 1.3 choice with no suite.
func (p *Probe) Suite13() (suite uint16, tls13 bool) {
	s := C.dp_probe_suite13(p.p)
	runtime.KeepAlive(p)
	if s < 0 {
		return 0, false
	}
	if s > math.MaxUint16 {
		return 0, true
	}
	return uint16(s), true
}

// Reason is the error Dovecot logs for the failed SSL_accept: "SSL_accept() failed: "
// and OpenSSL's error queue.
func (p *Probe) Reason() string { return C.GoString(C.dp_probe_reason(p.p)) }

// Leaf is the DER of the certificate OpenSSL chose for the ClientHello it accepted, or
// nil when it chose none.
func (p *Probe) Leaf() []byte {
	der := new(*C.uchar)
	n := C.dp_probe_leaf(p.p, der)
	runtime.KeepAlive(p)
	if n <= 0 {
		return nil
	}
	defer C.dp_openssl_free(unsafe.Pointer(*der))
	return C.GoBytes(unsafe.Pointer(*der), n)
}

// Output is everything OpenSSL wrote.
func (p *Probe) Output() []byte {
	out := new(*C.char)
	n := C.dp_probe_output(p.p, out)
	if n <= 0 {
		return nil
	}
	return bytes.Clone(unsafe.Slice((*byte)(unsafe.Pointer(*out)), n))
}

func (p *Probe) Free() {
	C.dp_probe_free(p.p)
	p.p = nil
	runtime.KeepAlive(p.pre)
	runtime.KeepAlive(p.sni)
}
