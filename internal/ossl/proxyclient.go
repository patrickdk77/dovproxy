package ossl

/*
#include <stdlib.h>
#include "ossl.h"

int dp_client_cert_refused(struct dp_client *c);
*/
import "C"

import (
	"math"
	"runtime"
	"unsafe"
)

// NewProxyClient makes the client a Dovecot login process makes to proxy a login
// over TLS, as io_stream_autocreate_ssl_client does for login_proxy_starttls: the
// context from s without ssl_client_ca_dir, ALPN the login binary's protocol, and a
// client SSL for s.Host. allowInvalid is the any-cert flag, which leaves the server's
// certificate unchecked. The error is the text Dovecot logs.
func NewProxyClient(s ClientSettings, alpn string, allowInvalid bool) (*Client, error) {
	if !initOK {
		return nil, errNotInit
	}
	if err := loadProvider(s.CryptoDevice); err != nil {
		return nil, err
	}
	var strs []*C.char
	cs := func(v string) *C.char {
		p := C.CString(v)
		strs = append(strs, p)
		return p
	}
	defer func() {
		for _, p := range strs {
			C.free(unsafe.Pointer(p))
		}
	}()
	set := &C.struct_dp_client_settings{
		verify_remote_cert: cbool(s.Verify), ca: cs(s.CA), ca_dir: cs(""),
		cert: cs(s.Cert), key: cs(s.Key), key_password: cs(s.KeyPassword),
		min_protocol: cs(s.MinProtocol), cipher_list: cs(s.CipherList), ciphersuites: cs(s.CipherSuites),
		curve_list: cs(s.CurveList), cert_hash_algo: cs(s.CertHashAlgo),
		compression: cbool(s.Compression), tickets: cbool(s.Tickets),
	}
	cerr := new(*C.char)
	ctx := C.dp_client_ctx_new(set, cerr)
	if ctx == nil {
		return nil, cError(*cerr)
	}
	defer C.SSL_CTX_free(ctx)
	if alpn != "" {
		n := len(alpn)
		if n > math.MaxUint8 {
			return nil, errNoMem
		}
		protos := append([]byte{byte(n)}, alpn...)
		plen := C.uint(n + 1)
		cp := C.CBytes(protos)
		defer C.free(cp)
		if C.SSL_CTX_set_alpn_protos(ctx, (*C.uchar)(cp), plen) != 0 {
			return nil, errNoMem
		}
	}
	p := C.dp_client_new(ctx, cs(s.Host), cbool(s.Verify && !allowInvalid), cerr)
	if p == nil {
		return nil, cError(*cerr)
	}
	c := &Client{p: p}
	runtime.SetFinalizer(c, func(c *Client) { C.dp_client_free(c.p) })
	return c, nil
}

// CertRefused reports, after Handshake failed, a handshake that finished and then
// failed on the server's certificate, which Dovecot's login proxy counts as a failure
// of its own configuration.
func (c *Client) CertRefused() bool {
	r := C.dp_client_cert_refused(c.p)
	runtime.KeepAlive(c)
	return r != 0
}
