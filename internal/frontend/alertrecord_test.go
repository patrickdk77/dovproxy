package frontend

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
	"dovproxy/internal/tlsconf"
)

// rawHello is a ClientHello with legacy version vers, supported_versions when sv is not
// empty and SNI when name is not empty.
func rawHello(vers uint16, sv []uint16, name string) []byte {
	ext := func(t uint16, d []byte) []byte {
		e := append(binary.BigEndian.AppendUint16(nil, t), chU16(len(d))...)
		return append(e, d...)
	}
	exts := ext(10, []byte{0, 4, 0, 29, 0, 23})
	exts = append(exts, ext(11, []byte{1, 0})...)
	exts = append(exts, ext(13, []byte{0, 4, 4, 3, 8, 4})...)
	if len(sv) > 0 {
		d := []byte{testU8(2 * len(sv))}
		for _, v := range sv {
			d = binary.BigEndian.AppendUint16(d, v)
		}
		exts = append(exts, ext(43, d)...)
	}
	if name != "" {
		n := append([]byte{0}, chU16(len(name))...)
		n = append(n, name...)
		exts = append(exts, ext(0, append(chU16(len(n)), n...))...)
	}
	body := binary.BigEndian.AppendUint16(nil, vers)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, 0, 6, 0xc0, 0x2b, 0x13, 0x01, 0x00, 0x2f, 1, 0)
	body = append(body, chU16(len(exts))...)
	body = append(body, exts...)
	hs := append([]byte{1, 0}, chU16(len(body))...)
	hs = append(hs, body...)
	rec := append([]byte{0x16, 3, 1}, chU16(len(hs))...)
	return append(rec, hs...)
}

// firstRecord sends hello to an imaps harness and reads the first 7 bytes of the reply.
func firstRecord(t *testing.T, hello []byte, opts ...func(*Deps, *Config)) []byte {
	t.Helper()
	h := newListenerHarness(t, Listener{Proto: "imap", Name: "imaps", SSL: true}, labUsers, append([]func(*Deps, *Config){withTLS(t)}, opts...)...)
	nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nc.Close() }()
	if err := nc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := nc.Write(hello); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 7)
	n, _ := io.ReadFull(nc, b)
	return b[:n]
}

func namedSettings(cfg *Config, name string) *doveconf.Settings {
	return cfg.Snap.Settings("imap", netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1"), name)
}

// An internal_error from the client hello callback goes out in a TLS 1.2
// record, as ssl3_dispatch_alert writes it before a version is picked.
func TestSNIRefusalRecordVersion(t *testing.T) {
	const name = "alt.lab.test"
	for _, c := range []struct {
		what string
		set  func(*Deps, *Config)
	}{
		{"expansion fails", func(_ *Deps, cfg *Config) { namedSettings(cfg, name).LoginGreeting = "%{nosuch}" }},
		{"invalid settings", func(_ *Deps, cfg *Config) {
			st := namedSettings(cfg, name)
			st.SSL, st.AllowCleartext = "required", true
		}},
		{"no TLS context", func(_ *Deps, cfg *Config) { delete(cfg.TLS, namedSettings(cfg, name)) }},
	} {
		got := firstRecord(t, rawHello(0x0303, []uint16{0x0304, 0x0303}, name), c.set)
		if want := []byte{0x15, 3, 3, 0, 2, 2, 80}; !bytes.Equal(got, want) {
			t.Errorf("%s: % x, want % x", c.what, got, want)
		}
	}
}

// Protocol_version goes out in a record with the client's legacy_version, and
// an SSL 3.0 client gets handshake_failure in an SSL 3.0 record.
func TestProtocolVersionRecord(t *testing.T) {
	minTLS13 := func(_ *Deps, cfg *Config) {
		c := tlsconf.NewCache()
		for _, st := range cfg.Snap.AllSettings() {
			st.MinProtocol = "TLSv1.3"
			b, err := c.Build(st)
			if err != nil {
				t.Fatal(err)
			}
			cfg.TLS[st] = b
		}
	}
	none := func(*Deps, *Config) {}
	for _, c := range []struct {
		what  string
		hello []byte
		set   func(*Deps, *Config)
		want  []byte
	}{
		{"control, TLS 1.2", rawHello(0x0303, nil, ""), none, []byte{0x16, 3, 3}},
		{"TLS 1.1 below the security level", rawHello(0x0302, nil, ""), none, []byte{0x15, 3, 2, 0, 2, 2, 70}},
		{"TLS 1.2 with a TLSv1.3 minimum", rawHello(0x0303, nil, ""), minTLS13, []byte{0x15, 3, 3, 0, 2, 2, 70}},
		{"TLS 1.1 to a name without a usable certificate", rawHello(0x0302, nil, "alt.lab.test"), noKeyForName(t, "alt.lab.test"), []byte{0x15, 3, 2, 0, 2, 2, 70}},
		{"SSL 3.0", rawHello(0x0300, nil, ""), none, []byte{0x15, 3, 0, 0, 2, 2, 40}},
	} {
		got := firstRecord(t, c.hello, c.set)
		if len(got) > len(c.want) {
			got = got[:len(c.want)]
		}
		if !bytes.Equal(got, c.want) {
			t.Errorf("%s: % x, want % x", c.what, got, c.want)
		}
	}
}
