// Package tlsconf turns the ssl settings into crypto/tls configs. OpenSSL decides
// everything but the handshake: internal/ossl builds each TLS context as Dovecot
// does, and this package reads back what it enables and maps it to Go.
package tlsconf

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"weak"

	"dovproxy/internal/doveconf"
	"dovproxy/internal/ossl"
)

// Built is the TLS context for one Settings.
type Built struct {
	Settings *doveconf.Settings
	// Err is why Dovecot's TLS context for these settings fails to load; every
	// handshake that picks it fails.
	Err error
	*core
}

// core is one OpenSSL context. Settings with the same TLS fields share it.
type core struct {
	ctx   *ossl.Ctx
	set   ossl.Settings
	certs []tls.Certificate
	// leaves are the slots whose chain OpenSSL builds from the context's store at each
	// handshake, nil for a slot whose file had its own chain.
	leaves []*ossl.Leaf
	caPool *x509.CertPool
	level  int
	mu     sync.Mutex
	// pairs hold the SNI contexts weakly, so a context only another one points to goes
	// once nothing else holds it.
	pairs map[weak.Pointer[core]]*pairConfig
}

type pairConfig struct {
	cfg *tls.Config
	err error
}

type Cache struct {
	cores map[ossl.Settings]*coreResult
}

type coreResult struct {
	c   *core
	err error
	uns error
}

func NewCache() *Cache { return &Cache{cores: map[ossl.Settings]*coreResult{}} }

// Unsupported is a setting Go's TLS handshake has no way to honor; the load fails.
type Unsupported struct{ Msg string }

func (e *Unsupported) Error() string { return e.Msg }

// readFile reads a SET_FILE setting: "inline:" and the content, or a path.
func readFile(v string) ([]byte, error) {
	if c, ok := strings.CutPrefix(v, "inline:"); ok {
		return []byte(c), nil
	}
	if v == "" {
		return nil, nil
	}
	return os.ReadFile(v) // #nosec G304 -- the operator's path, opened as written, as Dovecot does; filepath.Clean would open another file after a symlink
}

// sslOptions follows ssl_settings_check: "compression" and "no_ticket", split on
// spaces and commas, in any case. doveconf refuses any other flag.
func sslOptions(s string) (compression, tickets bool, err error) {
	tickets = true
	for _, opt := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' }) {
		switch doveconf.ASCIILower(opt) {
		case "compression":
			compression = true
		case "no_ticket":
			tickets = false
		default:
			return false, false, fmt.Errorf("ssl_options: unknown flag: '%s'", opt)
		}
	}
	return compression, tickets, nil
}

// osslSettings follows ssl_server_settings_to_iostream_set and the server context's
// allow_invalid_cert, which ssl_iostream_context_init_server always sets.
// ssl_server_settings_check parses request_client_cert only where ssl is not no.
func osslSettings(st *doveconf.Settings) (ossl.Settings, error) {
	compression, tickets, err := sslOptions(st.SSLOptions)
	if err != nil {
		return ossl.Settings{}, err
	}
	s := ossl.Settings{
		MinProtocol: st.MinProtocol, CipherList: st.CipherList, CipherSuites: st.CipherSuites, CurveList: st.CurveList,
		Compression: compression, Tickets: tickets, CertHashAlgo: st.FingerprintHash, KeyPassword: st.KeyPassword,
		PreferServerCiphers: st.PreferCiphers == "server",
		VerifyRemoteCert:    st.SSL != "no" && (st.RequestClientCert == "yes" || st.RequestClientCert == "any-cert"),
		AllowInvalidCert:    true, SkipCRLCheck: !st.RequireCRL, CertUsernameField: st.CertUsernameField,
	}
	files := []struct {
		dst  *string
		path string
		set  string
	}{
		{&s.Cert, st.CertFile, "ssl_server_cert_file"}, {&s.Key, st.KeyFile, "ssl_server_key_file"},
		{&s.DH, st.DHFile, "ssl_server_dh_file"}, {&s.CA, st.CAFile, "ssl_server_ca_file"},
	}
	if st.AltCertFile != "" && st.AltCertFile != "inline:" {
		files = append(files, struct {
			dst  *string
			path string
			set  string
		}{&s.AltCert, st.AltCertFile, "ssl_server_alt_cert_file"}, struct {
			dst  *string
			path string
			set  string
		}{&s.AltKey, st.AltKeyFile, "ssl_server_alt_key_file"})
		s.AltKeyPassword = st.KeyPassword
	}
	for _, f := range files {
		b, err := readFile(f.path)
		if err != nil {
			return ossl.Settings{}, fmt.Errorf("%s: %w", f.set, err)
		}
		*f.dst = string(b)
	}
	return s, nil
}

// Build makes the context for ssl = no too: client_sni_callback switches to the
// context for an SNI name whatever its ssl setting. Where Dovecot's TLS context would
// fail to load, Build returns a Built with Err set, and every handshake for those
// settings fails, as in Dovecot. A setting Go's handshake cannot honor is an error,
// except for ssl = no, where only a handshake that switches to the context fails.
func (c *Cache) Build(st *doveconf.Settings) (*Built, error) {
	if st.CryptoDevice != "" {
		err := &Unsupported{fmt.Sprintf("ssl_crypto_device '%s': Go's TLS handshake cannot use an OpenSSL provider", st.CryptoDevice)}
		if st.SSL == "no" {
			return &Built{Settings: st, Err: err}, nil
		}
		return nil, err
	}
	set, err := osslSettings(st)
	if err != nil {
		return &Built{Settings: st, Err: contextErr(err)}, nil
	}
	r, ok := c.cores[set]
	if !ok {
		r = &coreResult{}
		r.c, r.err, r.uns = newCore(set)
		c.cores[set] = r
	}
	if r.uns != nil {
		if st.SSL == "no" {
			return &Built{Settings: st, Err: r.uns}, nil
		}
		return nil, r.uns
	}
	if r.err != nil {
		return &Built{Settings: st, Err: contextErr(r.err)}, nil
	}
	return &Built{Settings: st, core: r.c}, nil
}

// contextErr is a context that fails to load as ssl_iostream_server_context_cache_get
// reports it.
func contextErr(err error) error {
	return contextError{err}
}

type contextError struct{ err error }

func (e contextError) Error() string {
	return "Couldn't initialize SSL server context: " + e.err.Error()
}

func (e contextError) Unwrap() error { return e.err }

var goTLS12Suites = func() map[uint16]bool {
	m := map[uint16]bool{}
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if slices.ContainsFunc(s.SupportedVersions, func(v uint16) bool { return v <= tls.VersionTLS12 }) {
			m[s.ID] = true
		}
	}
	return m
}()

var goTLS13Suites = []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256}

var goGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521,
	tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}

// noGroup is a group Go does not implement; a list of only such groups turns off every group.
const noGroup = tls.CurveID(0xfefe)

func newCore(set ossl.Settings) (*core, error, error) {
	ctx, err := ossl.NewCtx(&set)
	if err != nil {
		return nil, err, nil
	}
	c := &core{ctx: ctx, set: set, pairs: map[weak.Pointer[core]]*pairConfig{}}
	altLeaf := firstCertificate(set.AltCert)
	slots, err := ctx.Slots()
	if err != nil {
		return nil, err, nil
	}
	for _, slot := range slots {
		name := "ssl_server_cert_file"
		if altLeaf != nil && bytes.Equal(slot.Certs[0], altLeaf) {
			name = "ssl_server_alt_cert_file"
		}
		key, perr := x509.ParsePKCS8PrivateKey(slot.Key)
		if perr != nil {
			return nil, nil, &Unsupported{fmt.Sprintf("%s: Go's TLS handshake cannot use its key: %v", name, perr)}
		}
		leaf, perr := x509.ParseCertificate(slot.Certs[0])
		if perr != nil {
			return nil, nil, &Unsupported{fmt.Sprintf("%s: Go's parser refuses the certificate: %v", name, perr)}
		}
		c.certs = append(c.certs, tls.Certificate{Certificate: slot.Certs, PrivateKey: key, Leaf: leaf})
		c.leaves = append(c.leaves, slot.Leaf)
	}
	names, err := ctx.CANames()
	if err != nil {
		return nil, err, nil
	}
	for i, n := range names {
		if c.caPool == nil {
			c.caPool = x509.NewCertPool()
		}
		// crypto/tls sends the subjects of ClientCAs; nothing else reads this pool.
		c.caPool.AddCert(&x509.Certificate{Raw: append([]byte{byte(i >> 8), byte(i)}, n...), RawSubject: n})
	}
	p, err := ossl.ParamsFor(ctx, ctx)
	if err != nil {
		return nil, err, nil
	}
	c.level = p.Level
	if err := unsupported(p, set); err != nil {
		return nil, nil, err
	}
	return c, nil, nil
}

func firstCertificate(content string) []byte {
	data := []byte(content)
	for {
		var blk *pem.Block
		blk, data = pem.Decode(data)
		if blk == nil {
			return nil
		}
		if blk.Type == "CERTIFICATE" || blk.Type == "X509 CERTIFICATE" || blk.Type == "TRUSTED CERTIFICATE" {
			return blk.Bytes
		}
	}
}

// unsupported is what OpenSSL enables or drops that Go's handshake cannot.
func unsupported(p ossl.Params, set ossl.Settings) error {
	level := "the OpenSSL default security level"
	if strings.Contains(set.CipherList, "@SECLEVEL") {
		level = fmt.Sprintf("ssl_cipher_list '%s'", set.CipherList)
	}
	switch {
	case p.Level >= 4:
		return &Unsupported{fmt.Sprintf("%s: security level %d drops TLS 1.3 suites and signature algorithms, which Go cannot do", level, p.Level)}
	case p.SuiteB:
		return &Unsupported{fmt.Sprintf("ssl_cipher_list '%s': Suite B mode, which Go cannot do", set.CipherList)}
	case p.CompressionUsable:
		return &Unsupported{"ssl_options = compression: TLS compression, which Go does not have"}
	}
	if p.MaxVersion != tls.VersionTLS13 {
		return nil
	}
	if !tls13Suites() {
		for _, id := range goTLS13Suites {
			if !slices.Contains(p.Suites, id) {
				return &Unsupported{fmt.Sprintf("ssl_cipher_suites '%s' with %s leaves out %s, which Go always offers and cannot drop",
					set.CipherSuites, strings.TrimPrefix(level, "the "), tls.CipherSuiteName(id))}
			}
		}
	}
	if !slices.ContainsFunc(p.Suites, func(id uint16) bool { return slices.Contains(goTLS13Suites, id) }) {
		return &Unsupported{fmt.Sprintf("ssl_cipher_suites '%s' with %s holds no TLS 1.3 suite Go has",
			set.CipherSuites, strings.TrimPrefix(level, "the "))}
	}
	return nil
}

// Level is the security level of the context.
func (b *Built) Level() int { return b.level }

// Probe starts OpenSSL's check of a ClientHello on pre, for a login process whose
// ALPN protocol is proto.
func (pre *Built) Probe(proto string) (*ossl.Probe, error) { return ossl.NewProbe(pre.ctx, proto) }

// Use answers p's client hello callback with b's context.
func (b *Built) Use(p *ossl.Probe) { p.Answer(b.ctx, 0) }

// HandshakeConfig is the crypto/tls config for a handshake whose context before SNI
// is pre and whose SNI context is b. SSL_new copies the options, the minimum version,
// the groups and the verify mode from pre, and SSL_set_SSL_CTX takes the cipher
// list, the certificates, the CA list and the security level from b.
func (pre *Built) HandshakeConfig(b *Built) (*tls.Config, error) {
	pre.mu.Lock()
	defer pre.mu.Unlock()
	wb := weak.Make(b.core)
	if pc, ok := pre.pairs[wb]; ok {
		return pc.cfg, pc.err
	}
	cfg, err := pre.handshakeConfig(b)
	pre.pairs[wb] = &pairConfig{cfg, err}
	if b.core != pre.core {
		wpre := weak.Make(pre.core)
		runtime.AddCleanup(b.core, func(wb weak.Pointer[core]) {
			if p := wpre.Value(); p != nil {
				p.mu.Lock()
				delete(p.pairs, wb)
				p.mu.Unlock()
			}
		}, wb)
	}
	return cfg, err
}

func (pre *Built) handshakeConfig(b *Built) (*tls.Config, error) {
	p, err := ossl.ParamsFor(pre.ctx, b.ctx)
	if err != nil {
		return nil, err
	}
	if err = unsupported(p, b.set); err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: p.MinVersion, MaxVersion: p.MaxVersion, CipherSuites: []uint16{}}
	for _, id := range p.Suites {
		if goTLS12Suites[id] || slices.Contains(goTLS13Suites, id) {
			cfg.CipherSuites = append(cfg.CipherSuites, id)
		}
	}
	groups, err := ossl.Groups(pre.set.CurveList, p.Level)
	if err != nil {
		return nil, fmt.Errorf("ssl_curve_list '%s': %w", pre.set.CurveList, err)
	}
	for _, g := range groups {
		if slices.Contains(goGroups, tls.CurveID(g)) {
			cfg.CurvePreferences = append(cfg.CurvePreferences, tls.CurveID(g))
		}
	}
	if len(cfg.CurvePreferences) == 0 {
		cfg.CurvePreferences = []tls.CurveID{noGroup}
	}
	if p.Verify {
		cfg.ClientAuth = tls.RequestClientCert
		cfg.ClientCAs = b.caPool
	}
	// SSL_OP_NO_TICKET or a level that refuses SSL_SECOP_TICKET turns off stateless
	// tickets; Resumption keeps TLS 1.3's.
	cfg.SessionTicketsDisabled = !p.TicketsAllowed
	// Otherwise Certificates stays empty, and the handshake serves the certificate OpenSSL
	// chose with Certificate.
	if len(b.certs) == 1 && b.leaves[0] == nil {
		cfg.Certificates = b.certs
	}
	return cfg, nil
}

// Certificate is the slot whose leaf is leaf, the certificate OpenSSL chose for the
// handshake, with the chain OpenSSL sends with it.
func (b *Built) Certificate(leaf []byte) (*tls.Certificate, error) {
	for i := range b.certs {
		if bytes.Equal(b.certs[i].Certificate[0], leaf) {
			if b.leaves[i] != nil {
				return b.chain(i)
			}
			return &b.certs[i], nil
		}
	}
	return nil, errors.New("OpenSSL chose no certificate of the context")
}

// chain is slot i with the chain ssl_add_cert_chain builds for this handshake, which it
// fails with internal_error when a CA key is below the security level.
func (b *Built) chain(i int) (*tls.Certificate, error) {
	certs, bad, err := b.ctx.Chain(b.leaves[i])
	if err != nil {
		return nil, err
	}
	if bad {
		return nil, errors.New("ca key too small")
	}
	return &tls.Certificate{Certificate: certs, PrivateKey: b.certs[i].PrivateKey, Leaf: b.certs[i].Leaf}, nil
}

// TLS13Suite keeps suite, the TLS 1.3 suite OpenSSL chose for the handshake, as the
// only TLS 1.3 suite of cfg, a clone of a config HandshakeConfig made. A suite that
// cfg does not list, one Go lacks, fails the handshake where Go would pick another.
func TLS13Suite(cfg *tls.Config, suite uint16) error {
	if !slices.Contains(cfg.CipherSuites, suite) {
		return fmt.Errorf("OpenSSL chose the TLS 1.3 suite %s, which Go's handshake cannot serve", tls.CipherSuiteName(suite))
	}
	cfg.CipherSuites = slices.DeleteFunc(slices.Clone(cfg.CipherSuites), func(id uint16) bool {
		return id != suite && slices.Contains(goTLS13Suites, id)
	})
	return nil
}

// Resumption sets up tickets for one handshake on cfg, which HandshakeConfig made, for
// a client with these versions. Without stateless tickets OpenSSL still issues TLS 1.3
// ones from its session cache, and Go picks the highest version both sides have. No
// session resumes, as in the image's login processes with restart_request_count = 1,
// where each process serves one connection (a user decision).
func (pre *Built) Resumption(cfg *tls.Config, versions []uint16) {
	if slices.Contains(versions, tls.VersionTLS13) && (cfg.MaxVersion == 0 || cfg.MaxVersion >= tls.VersionTLS13) {
		cfg.SessionTicketsDisabled = false
	}
	if cfg.SessionTicketsDisabled {
		return
	}
	cfg.WrapSession = func(tls.ConnectionState, *tls.SessionState) ([]byte, error) {
		id := make([]byte, 32)
		rand.Read(id)
		return id, nil
	}
	cfg.UnwrapSession = func([]byte, tls.ConnectionState) (*tls.SessionState, error) { return nil, nil }
}

// maxCertList is SSL_MAX_CERT_LIST_DEFAULT, the longest Certificate message OpenSSL
// reads from a client; Dovecot leaves max_cert_list at it.
const maxCertList = 100 * 1024

// Verify checks the client's certificates, leaf first, as the handshake on pre switched
// to b does, and takes the fields the login process asks for. The fingerprints come
// with b's hash, or an error without one, as openssl_iostream_get_peer_cert_fingerprint
// gives them.
func (pre *Built) Verify(b *Built, raw [][]byte) (ossl.Verified, error) {
	return ossl.VerifyClient(pre.ctx, b.ctx, raw, true)
}

// CertListTooLong is a client Certificate message longer than max_cert_list, which
// OpenSSL refuses before it looks at the certificates. The body is a 3 byte length and
// each certificate with its own 3 byte length; TLS 1.3 adds a context of one byte and
// each entry's 2 byte extension length. Go does not show the extensions themselves.
func CertListTooLong(version uint16, raw [][]byte) bool {
	n := 3
	if version >= tls.VersionTLS13 {
		n++
	}
	for _, c := range raw {
		n += 3 + len(c)
		if version >= tls.VersionTLS13 {
			n += 2
		}
	}
	return n > maxCertList
}

var tlsVersions = map[uint16]string{tls.VersionTLS10: "TLSv1", tls.VersionTLS11: "TLSv1.1", tls.VersionTLS12: "TLSv1.2", tls.VersionTLS13: "TLSv1.3"}

// SecurityString is openssl_iostream_get_security_string after the handshake:
// "<version> with cipher <OpenSSL name> (<bits>/<algorithm bits> bits)".
func SecurityString(cs tls.ConnectionState) string {
	name, bits, algBits, ok := ossl.CipherInfo(cs.CipherSuite)
	if !ok {
		name = tls.CipherSuiteName(cs.CipherSuite)
	}
	return fmt.Sprintf("%s with cipher %s (%d/%d bits)", tlsVersions[cs.Version], name, bits, algBits)
}
