package frontend

import (
	"bytes"
	"encoding/binary"
	"testing"

	"dovproxy/internal/tlsconf"
)

// namesHello is a ClientHello with legacy version vers, supported_versions when sv is
// not empty and one SNI entry for each name. With split > 0 the first record holds the
// first split bytes of the handshake message and a second record the rest.
func namesHello(vers uint16, sv []uint16, names []string, split int) []byte {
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
	if len(names) > 0 {
		var list []byte
		for _, n := range names {
			list = append(append(list, 0), chU16(len(n))...)
			list = append(list, n...)
		}
		exts = append(exts, ext(0, append(chU16(len(list)), list...))...)
	}
	body := binary.BigEndian.AppendUint16(nil, vers)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, 0, 6, 0xc0, 0x2b, 0x13, 0x01, 0x00, 0x2f, 1, 0)
	body = append(body, chU16(len(exts))...)
	body = append(body, exts...)
	hs := append([]byte{1, 0}, chU16(len(body))...)
	hs = append(hs, body...)
	parts := [][]byte{hs}
	if split > 0 {
		parts = [][]byte{hs[:split], hs[split:]}
	}
	var out []byte
	for _, p := range parts {
		out = append(append(out, 0x16, 3, 1), chU16(len(p))...)
		out = append(out, p...)
	}
	return out
}

func withMinTLS13(t *testing.T) func(*Deps, *Config) {
	return func(_ *Deps, cfg *Config) {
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
}

func checkRecords(t *testing.T, cases []recordCase) {
	t.Helper()
	for _, c := range cases {
		got := firstRecord(t, c.hello, c.set)
		if len(got) > len(c.want) {
			got = got[:len(c.want)]
		}
		if !bytes.Equal(got, c.want) {
			t.Errorf("%s: % x, want % x", c.what, got, c.want)
		}
	}
}

type recordCase struct {
	what  string
	hello []byte
	set   func(*Deps, *Config)
	want  []byte
}

// Ssl_choose_server_version reads the legacy_version, and
// tls_early_post_process_client_hello sends protocol_version in a record with it. The
// bytes are the image's, from raw ClientHellos sent to its Dovecot.
func TestLegacyVersionAsOpenSSLReadsIt(t *testing.T) {
	none := func(*Deps, *Config) {}
	sv := []uint16{0x0304, 0x0303}
	checkRecords(t, []recordCase{
		{"TLS 1.3 without key_share", namesHello(0x0303, sv, nil, 0), none, []byte{0x15, 3, 3, 0, 2, 2, 109}},
		{"legacy_version SSL 3.0 with supported_versions", namesHello(0x0300, sv, nil, 0), none, []byte{0x15, 3, 0, 0, 2, 2, 40}},
		{"legacy_version 0x0200 with supported_versions", namesHello(0x0200, sv, nil, 0), none, []byte{0x15, 2, 0, 0, 2, 2, 70}},
		{"legacy_version TLS 1.2, supported_versions TLS 1.1", namesHello(0x0303, []uint16{0x0302}, nil, 0), none, []byte{0x15, 3, 3, 0, 2, 2, 70}},
		{"legacy_version 0x0304 without supported_versions, TLSv1.3 minimum", namesHello(0x0304, nil, nil, 0), withMinTLS13(t), []byte{0x15, 3, 3, 0, 2, 2, 70}},
		{"legacy_version 0x0305 without supported_versions, TLSv1.3 minimum", namesHello(0x0305, nil, nil, 0), withMinTLS13(t), []byte{0x15, 3, 5, 0, 2, 2, 70}},
	})
}

// OpenSSL sends the decode_error of tls_parse_ctos_server_name for a
// server_name extension with two host names, and refuses a TLS 1.1 or 1.0 client below
// the minimum before that with protocol_version.
func TestParserAlertRecord(t *testing.T) {
	none := func(*Deps, *Config) {}
	two := []string{"a.test", "b.test"}
	checkRecords(t, []recordCase{
		{"TLS 1.2", namesHello(0x0303, nil, two, 0), none, []byte{0x15, 3, 3, 0, 2, 2, 50}},
		{"TLS 1.3", namesHello(0x0303, []uint16{0x0304, 0x0303}, two, 0), none, []byte{0x15, 3, 3, 0, 2, 2, 50}},
		{"TLS 1.1", namesHello(0x0302, nil, two, 0), none, []byte{0x15, 3, 2, 0, 2, 2, 70}},
		{"TLS 1.1, legacy_version split across two records", namesHello(0x0302, nil, two, 5), none, []byte{0x15, 3, 2, 0, 2, 2, 70}},
		{"TLS 1.0", namesHello(0x0301, nil, two, 0), none, []byte{0x15, 3, 1, 0, 2, 2, 70}},
	})
}

// Handshake_failure from a context without a usable certificate goes out in a
// record of the version OpenSSL picked.
func TestNoCertAlertRecord(t *testing.T) {
	const name = "alt.lab.test"
	dir := t.TempDir()
	alt, _ := writeSelfSigned(t, dir, "alt")
	tls10 := func(_ *Deps, cfg *Config) {
		named := namedSettings(cfg, name)
		c := tlsconf.NewCache()
		for _, st := range cfg.Snap.AllSettings() {
			st.MinProtocol = "TLSv1"
			if st == named {
				st.CipherList, st.AltCertFile = "DEFAULT@SECLEVEL=0", alt
			}
			b, err := c.Build(st)
			if err != nil {
				t.Fatal(err)
			}
			cfg.TLS[st] = b
		}
	}
	checkRecords(t, []recordCase{
		{"control, TLS 1.2", namesHello(0x0303, nil, []string{name}, 0), tls10, []byte{0x15, 3, 3, 0, 2, 2, 40}},
		{"TLS 1.1", namesHello(0x0302, nil, []string{name}, 0), tls10, []byte{0x15, 3, 2, 0, 2, 2, 40}},
		{"TLS 1.0", namesHello(0x0301, nil, []string{name}, 0), tls10, []byte{0x15, 3, 1, 0, 2, 2, 40}},
	})
}
