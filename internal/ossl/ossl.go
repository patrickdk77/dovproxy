// Package ossl calls the OpenSSL 3.5 library the Dovecot image links for everything
// about TLS except the proxy's handshake: whether a TLS setup loads, what it
// enables, client certificate verification, the certificate fields sent to auth,
// and the client handshake dsync makes to a doveadm listener, on memory buffers.
// It makes CPU calls only, never socket I/O, and every OpenSSL object belongs to
// one Go object.
package ossl

/*
#cgo LDFLAGS: -lssl -lcrypto
#include <stdlib.h>
#include "ossl.h"
*/
import "C"

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"runtime"
	"sync"
	"unsafe"
)

const OptCipherServerPreference = uint64(C.SSL_OP_CIPHER_SERVER_PREFERENCE)

var errNoMem = errors.New("OpenSSL: out of memory")

// cError takes an error string the C side allocated; NULL means an allocation failed.
func cError(cerr *C.char) error {
	if cerr == nil {
		return errNoMem
	}
	defer C.free(unsafe.Pointer(cerr))
	return errors.New(C.GoString(cerr))
}

var initOK = C.dp_init() == 1

// Version is OpenSSL_version(OPENSSL_VERSION) of the library in use.
func Version() string { return C.GoString(C.dp_version()) }

// Check refuses a library whose major and minor version differ from the headers
// dovproxy was built with.
func Check() error {
	if C.dp_version_matches() == 0 {
		return fmt.Errorf("OpenSSL library %s differs from the headers dovproxy was built with, %s", Version(), C.OPENSSL_VERSION_TEXT)
	}
	if !initOK {
		return errors.New("OpenSSL initialization failed")
	}
	return nil
}

// Settings are the server fields of Dovecot's struct ssl_iostream_settings. File
// settings hold the content.
type Settings struct {
	MinProtocol, CipherList, CipherSuites, CurveList string
	Compression, Tickets                             bool
	CertHashAlgo                                     string
	Cert, Key, KeyPassword                           string
	AltCert, AltKey, AltKeyPassword                  string
	DH, CA                                           string
	PreferServerCiphers                              bool
	VerifyRemoteCert, AllowInvalidCert, SkipCRLCheck bool
	CertUsernameField                                string
}

// Ctx is one SSL_CTX with Dovecot's context fields. A finalizer frees it.
type Ctx struct {
	p *C.struct_dp_ctx
}

func cbool(b bool) C.int {
	if b {
		return 1
	}
	return 0
}

// NewCtx builds the context as openssl_iostream_context_init_server does. The error
// is the text Dovecot logs when that context fails.
func NewCtx(s *Settings) (*Ctx, error) {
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
	set := &C.struct_dp_settings{
		min_protocol: cs(s.MinProtocol), cipher_list: cs(s.CipherList), ciphersuites: cs(s.CipherSuites),
		curve_list: cs(s.CurveList), compression: cbool(s.Compression), tickets: cbool(s.Tickets),
		cert_hash_algo: cs(s.CertHashAlgo), cert: cs(s.Cert), key: cs(s.Key), key_password: cs(s.KeyPassword),
		alt_cert: cs(s.AltCert), alt_key: cs(s.AltKey), alt_key_password: cs(s.AltKeyPassword),
		dh: cs(s.DH), ca: cs(s.CA), prefer_server_ciphers: cbool(s.PreferServerCiphers),
		verify_remote_cert: cbool(s.VerifyRemoteCert), allow_invalid_cert: cbool(s.AllowInvalidCert),
		skip_crl_check: cbool(s.SkipCRLCheck), cert_username_field: cs(s.CertUsernameField),
	}
	cerr := new(*C.char)
	p := C.dp_ctx_new(set, cerr)
	if p == nil {
		return nil, cError(*cerr)
	}
	c := &Ctx{p: p}
	runtime.SetFinalizer(c, func(c *Ctx) { C.dp_ctx_free(c.p) })
	return c, nil
}

// Slot is a certificate slot OpenSSL can serve: the key as unencrypted PKCS#8 and the
// leaf followed by its chain. Leaf is set when the file had no chain, so OpenSSL builds
// it from the context's store at each handshake (Chain); Certs then holds the leaf.
type Slot struct {
	Key   []byte
	Certs [][]byte
	Leaf  *Leaf
}

// Leaf is a slot's certificate, held until a finalizer frees it.
type Leaf struct {
	x *C.X509
}

func (c *Ctx) Slots() ([]Slot, error) {
	cs := new(*C.struct_dp_slot)
	cn := C.dp_ctx_slots(c.p, cs)
	runtime.KeepAlive(c)
	n := int(cn)
	if n < 0 {
		return nil, errors.New("OpenSSL: reading the certificate slots failed")
	}
	if n == 0 {
		return nil, nil
	}
	defer C.dp_slots_free(*cs, cn)
	var out []Slot
	all := unsafe.Slice(*cs, n)
	for k := range all {
		s := &all[k]
		slot := Slot{Key: C.GoBytes(unsafe.Pointer(s.key), s.key_len)}
		if s.leaf != nil {
			slot.Leaf = &Leaf{x: s.leaf}
			s.leaf = nil
			runtime.SetFinalizer(slot.Leaf, func(l *Leaf) { C.X509_free(l.x) })
		}
		certs := unsafe.Slice(s.certs, int(s.ncerts))
		lens := unsafe.Slice(s.cert_lens, int(s.ncerts))
		for i := range certs {
			slot.Certs = append(slot.Certs, C.GoBytes(unsafe.Pointer(certs[i]), lens[i]))
		}
		out = append(out, slot)
	}
	return out, nil
}

// Chain is the chain a handshake that serves leaf, a slot of c, sends: leaf first, built
// from c's store with the current time, as ssl_add_cert_chain does. bad is a CA key in it
// below c's security level, which fails the handshake with internal_error.
func (c *Ctx) Chain(leaf *Leaf) (certs [][]byte, bad bool, err error) {
	bufs := new(**C.uchar)
	lens := new(*C.int)
	var cbad C.int
	cn := C.dp_ctx_chain(c.p, leaf.x, bufs, lens, &cbad)
	runtime.KeepAlive(c)
	runtime.KeepAlive(leaf)
	n := int(cn)
	if n < 0 {
		return nil, false, errors.New("OpenSSL: building the certificate chain failed")
	}
	defer C.dp_bufs_free(*bufs, *lens, cn)
	ls := unsafe.Slice(*lens, n)
	for i, p := range unsafe.Slice(*bufs, n) {
		certs = append(certs, C.GoBytes(unsafe.Pointer(p), ls[i]))
	}
	return certs, cbad != 0, nil
}

// CANames are the DER subject names of the client CA list, in order.
func (c *Ctx) CANames() ([][]byte, error) {
	names := new(**C.uchar)
	lens := new(*C.int)
	cn := C.dp_ctx_ca_names(c.p, names, lens)
	runtime.KeepAlive(c)
	n := int(cn)
	if n < 0 {
		return nil, errors.New("OpenSSL: reading the client CA list failed")
	}
	if n == 0 {
		return nil, nil
	}
	defer C.dp_bufs_free(*names, *lens, cn)
	var out [][]byte
	ls := unsafe.Slice(*lens, n)
	for i, p := range unsafe.Slice(*names, n) {
		out = append(out, C.GoBytes(unsafe.Pointer(p), ls[i]))
	}
	return out, nil
}

// Params is what a handshake on an SSL made from pre and switched to sni by the SNI
// callback would use. Suites are the enabled ones of both TLS 1.3 and older, after the
// security level.
type Params struct {
	Level                     int
	Options                   uint64
	MinVersion, MaxVersion    uint16
	TicketsAllowed            bool
	CompressionUsable, SuiteB bool
	Verify                    bool
	Suites                    []uint16
}

func ParamsFor(pre, sni *Ctx) (Params, error) {
	var p C.struct_dp_params
	r := C.dp_params_get(pre.p, sni.p, &p)
	runtime.KeepAlive(pre)
	runtime.KeepAlive(sni)
	if r != 0 {
		return Params{}, errors.New("SSL_new failed")
	}
	minVersion, maxVersion := p.min_version, p.max_version
	if minVersion < 0 || minVersion > math.MaxUint16 || maxVersion < 0 || maxVersion > math.MaxUint16 {
		return Params{}, errors.New("OpenSSL: protocol version out of range")
	}
	out := Params{
		Level: int(p.level), Options: uint64(p.options), MinVersion: uint16(minVersion), MaxVersion: uint16(maxVersion),
		TicketsAllowed: p.tickets_allowed != 0, CompressionUsable: p.compression_usable != 0, SuiteB: p.suiteb != 0,
		Verify: p.verify_mode != 0,
	}
	for _, id := range p.suites[:p.nsuites] {
		out.Suites = append(out.Suites, uint16(id))
	}
	return out, nil
}

// Groups are the group IDs a context with curveList offers at a security level, in order.
func Groups(curveList string, level int) ([]uint16, error) {
	cl := C.CString(curveList)
	defer C.free(unsafe.Pointer(cl))
	var buf [128]C.uint16_t
	cerr := new(*C.char)
	n := int(C.dp_groups(cl, C.int(min(max(level, math.MinInt32), math.MaxInt32)), &buf[0], C.int(len(buf)), cerr))
	if n < 0 {
		return nil, cError(*cerr)
	}
	out := []uint16{}
	for _, g := range buf[:n] {
		out = append(out, uint16(g))
	}
	return out, nil
}

// Verified is a client certificate as the login process sees it. Username is nil
// where Dovecot's openssl_iostream_get_peer_username returns NULL. FPResult is
// openssl_iostream_get_peer_cert_fingerprint's return value.
type Verified struct {
	Received, Broken bool
	Error            string
	Username         *string
	FPResult         int
	CertFP, PubkeyFP string
	FPError          string
}

// Valid is ssl_iostream_has_valid_cert.
func (v Verified) Valid() bool { return v.Received && !v.Broken }

// ErrHandshake is a certificate list OpenSSL fails the handshake on.
var ErrHandshake = errors.New("OpenSSL refuses the client certificate list")

// VerifyClient checks the DER certificates a client sent, leaf first.
func VerifyClient(pre, sni *Ctx, ders [][]byte, wantFP bool) (Verified, error) {
	n := len(ders)
	if n > math.MaxInt32 {
		return Verified{}, ErrHandshake
	}
	ptrs := C.malloc(C.size_t(max(n, 1)) * C.size_t(unsafe.Sizeof(uintptr(0))))
	lens := C.malloc(C.size_t(max(n, 1)) * C.size_t(unsafe.Sizeof(C.int(0))))
	defer C.free(ptrs)
	defer C.free(lens)
	ps := unsafe.Slice((**C.uchar)(ptrs), max(n, 1))
	ls := unsafe.Slice((*C.int)(lens), max(n, 1))
	clear(ps)
	defer func() {
		for i := range ders {
			C.free(unsafe.Pointer(ps[i]))
		}
	}()
	for i, d := range ders {
		dn := len(d)
		if dn > math.MaxInt32 {
			return Verified{}, ErrHandshake
		}
		ps[i] = (*C.uchar)(C.CBytes(d))
		ls[i] = C.int(dn)
	}
	cn := C.int(n)
	out := new(C.struct_dp_verify)
	r := C.dp_verify_client(pre.p, sni.p, (**C.uchar)(ptrs), (*C.int)(lens), cn, cbool(wantFP), out)
	runtime.KeepAlive(pre)
	runtime.KeepAlive(sni)
	defer C.dp_verify_clear(out)
	switch r {
	case 0:
	case -2:
		return Verified{}, errNoMem
	default:
		return Verified{}, ErrHandshake
	}
	certFP, pubkeyFP := unsafe.Pointer(&out.cert_fp[0]), unsafe.Pointer(&out.pubkey_fp[0])
	v := Verified{
		Received: out.received != 0, Broken: out.broken != 0, Error: C.GoString(out.error),
		FPResult: int(out.fp_ret), CertFP: hex.EncodeToString(C.GoBytes(certFP, out.cert_fp_len)),
		PubkeyFP: hex.EncodeToString(C.GoBytes(pubkeyFP, out.pubkey_fp_len)), FPError: C.GoString(out.fp_error),
	}
	if out.username != nil {
		u := C.GoString(out.username)
		v.Username = &u
	}
	return v, nil
}

// ClientSettings are the TLS settings of a Dovecot 2.4.5 client, dsync's connection
// to a doveadm listener among them: whether it requires a valid certificate
// (ssl_client_require_valid_cert), the content of ssl_client_ca_file,
// ssl_client_ca_dir, the client certificate and key as content and the key's
// password, ssl_min_protocol, ssl_cipher_list, ssl_cipher_suites, ssl_curve_list,
// ssl_peer_certificate_fingerprint_hash, ssl_options parsed into Compression and
// Tickets, ssl_crypto_device, and the host the client connects to. Its fields
// match replicate.ListenerTLS.
type ClientSettings struct {
	Verify                                bool
	CA, CADir                             string
	Cert, Key, KeyPassword                string
	MinProtocol, CipherList, CipherSuites string
	CurveList, CertHashAlgo               string
	Compression, Tickets                  bool
	CryptoDevice                          string
	Host                                  string
}

var (
	providerMu sync.Mutex
	// providers holds the ssl_crypto_device providers loaded, by name;
	// providerTries counts the loads tried.
	providers     = map[string]*C.OSSL_PROVIDER{}
	providerTries int
)

// loadProvider loads the OpenSSL provider ssl_crypto_device names, as Dovecot's
// openssl_iostream_global_init does, once per name for the process, and keeps it
// loaded while the process runs. An empty name loads none. The error is Dovecot's.
func loadProvider(name string) error {
	if name == "" {
		return nil
	}
	providerMu.Lock()
	defer providerMu.Unlock()
	if providers[name] != nil {
		return nil
	}
	providerTries++
	cs := C.CString(name)
	defer C.free(unsafe.Pointer(cs))
	p := C.dp_provider_load(cs)
	if p == nil {
		return unknownDeviceError(name)
	}
	providers[name] = p
	return nil
}

type unknownDeviceError string

func (e unknownDeviceError) Error() string { return "Unknown ssl_crypto_device: " + string(e) }

// providerAvailable is OSSL_PROVIDER_available for name in the default library
// context.
func providerAvailable(name string) bool {
	cs := C.CString(name)
	defer C.free(unsafe.Pointer(cs))
	return C.dp_provider_available(cs) == 1
}

// Client is a TLS client OpenSSL runs on memory buffers, set up as a Dovecot
// client is, for a caller that moves the bytes to and from the socket. Free
// releases it.
type Client struct {
	p *C.struct_dp_client
}

var errNotInit = errors.New("OpenSSL initialization failed")

// NewClient makes the client context Dovecot's ssl_iostream_context_init_client
// makes from s, with ALPN "doveadm", and a client SSL on it for s.Host, after it
// loaded the provider s.CryptoDevice names. The error is the text Dovecot logs when
// the context fails.
func NewClient(s ClientSettings) (*Client, error) { return newClient(s, false) }

// NewClientNoALPN is NewClient without ALPN, as Dovecot's SMTP client sets it up.
func NewClientNoALPN(s ClientSettings) (*Client, error) { return newClient(s, true) }

func newClient(s ClientSettings, noALPN bool) (*Client, error) {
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
		verify_remote_cert: cbool(s.Verify), ca: cs(s.CA), ca_dir: cs(s.CADir),
		cert: cs(s.Cert), key: cs(s.Key), key_password: cs(s.KeyPassword),
		min_protocol: cs(s.MinProtocol), cipher_list: cs(s.CipherList), ciphersuites: cs(s.CipherSuites),
		curve_list: cs(s.CurveList), cert_hash_algo: cs(s.CertHashAlgo),
		compression: cbool(s.Compression), tickets: cbool(s.Tickets), no_alpn: cbool(noALPN),
	}
	cerr := new(*C.char)
	ctx := C.dp_client_ctx_new(set, cerr)
	if ctx == nil {
		return nil, cError(*cerr)
	}
	defer C.SSL_CTX_free(ctx)
	p := C.dp_client_new(ctx, cs(s.Host), cbool(s.Verify), cerr)
	if p == nil {
		return nil, cError(*cerr)
	}
	c := &Client{p: p}
	runtime.SetFinalizer(c, func(c *Client) { C.dp_client_free(c.p) })
	return c, nil
}

// Feed gives the client bytes the socket read.
func (c *Client) Feed(b []byte) error {
	for len(b) > 0 {
		n := min(len(b), math.MaxInt32)
		cn := C.int(n)
		r := C.dp_client_feed(c.p, (*C.uchar)(unsafe.Pointer(&b[0])), cn)
		runtime.KeepAlive(b)
		runtime.KeepAlive(c)
		if r < 0 {
			return errNoMem
		}
		b = b[n:]
	}
	return nil
}

// Output takes the bytes the client wrote for the socket.
func (c *Client) Output() []byte {
	n := C.dp_client_pending(c.p)
	if n <= 0 {
		return nil
	}
	out := make([]byte, n)
	got := int(C.dp_client_take(c.p, (*C.uchar)(unsafe.Pointer(&out[0])), n))
	runtime.KeepAlive(c)
	return out[:got]
}

// Handshake runs SSL_connect on the bytes fed so far. done is set once the
// handshake finished and passed the certificate checks Dovecot makes after it;
// until then the client wants more bytes. The error is the text Dovecot logs.
func (c *Client) Handshake() (done bool, err error) {
	cerr := new(*C.char)
	r := C.dp_client_handshake(c.p, cerr)
	runtime.KeepAlive(c)
	switch r {
	case 1:
		return true, nil
	case 0:
		return false, nil
	case -1:
		return false, cError(*cerr)
	}
	return false, errNoMem
}

// Write runs SSL_write: 0 with no error means the client wants more bytes.
func (c *Client) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	cerr := new(*C.char)
	r := int(C.dp_client_write(c.p, (*C.uchar)(unsafe.Pointer(&b[0])), C.int(min(len(b), math.MaxInt32)), cerr))
	runtime.KeepAlive(b)
	runtime.KeepAlive(c)
	switch {
	case r >= 0:
		return r, nil
	case r == -1:
		return 0, cError(*cerr)
	}
	return 0, errNoMem
}

// Read runs SSL_read: 0 with no error means the client wants more bytes, and
// io.EOF that the server closed the session.
func (c *Client) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	cerr := new(*C.char)
	r := int(C.dp_client_read(c.p, (*C.uchar)(unsafe.Pointer(&b[0])), C.int(min(len(b), math.MaxInt32)), cerr))
	runtime.KeepAlive(c)
	switch {
	case r >= 0:
		return r, nil
	case r == -3:
		return 0, io.EOF
	case r == -1:
		return 0, cError(*cerr)
	}
	return 0, errNoMem
}

// Shutdown starts SSL_shutdown; Output then holds its close_notify.
func (c *Client) Shutdown() {
	C.dp_client_shutdown(c.p)
	runtime.KeepAlive(c)
}

func (c *Client) Free() {
	if c.p == nil {
		return
	}
	runtime.SetFinalizer(c, nil)
	C.dp_client_free(c.p)
	c.p = nil
}

// CipherInfo is SSL_CIPHER_get_name and SSL_CIPHER_get_bits for a suite ID.
func CipherInfo(id uint16) (name string, bits, algBits int, ok bool) {
	var buf [128]C.char
	var b, ab C.int
	if C.dp_cipher_info(C.uint16_t(id), &buf[0], C.int(len(buf)), &b, &ab) != 0 {
		return "", 0, 0, false
	}
	return C.GoString(&buf[0]), int(b), int(ab), true
}
