package doveconf

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

// Doveconf -f applies the filter blocks that are not nested first and
// the nested ones after them, and merges a nested block into a top-level block with
// the same filter; the login process applies the blocks in the order of the file. Each
// fixture is dovproxy config -record in the image, on a config with imap only and an
// ssl listener that takes PROXY headers, and the blocks its name says. A nested block
// sets ssl_cipher_list to ECDHE-ECDSA-AES256-GCM-SHA384. In a refused layout a
// top-level block with its filter before it ("twin"), or another block after it
// ("after", "sibling"), sets ECDHE-ECDSA-CHACHA20-POLY1305; in "before" protocol imap
// sets that first. Every nesting Dovecot 2.4.5 allows is here.
func TestNestedFilterBlocks(t *testing.T) {
	const twin = "dovproxy does not support a nested filter block with the filter of a top-level block"
	const after = "dovproxy does not support a nested filter block that sets ssl_cipher_list where "
	for _, c := range []struct{ fixture, refused, other string }{
		{"name-rem-twin", "local_name a.lab.test { remote 198.51.100.0/24 { } }: " + twin, "remote 198.51.100.0/24 { }"},
		{"rem-proto-twin", "remote 198.51.100.0/24 { protocol imap { } }: " + twin, "protocol imap { }"},
		{"loc-name-twin", "local 192.0.2.0/24 { local_name a.lab.test { } }: " + twin, "local_name a.lab.test { }"},
		{"rem16-rem-twin", "remote 198.51.100.0/24 { remote 198.51.100.4/30 { } }: " + twin, "remote 198.51.100.4/30 { }"},
		{"loc-rem-after", "local 192.0.2.0/24 { remote 198.51.100.0/24 { } }: " + after, "protocol imap { } sets it too"},
		{"name-proto-after", "local_name a.lab.test { protocol imap { } }: " + after, "remote 198.51.100.0/24 { } sets it too"},
		{"loc-proto-after", "local 192.0.2.0/24 { protocol imap { } }: " + after, "remote 198.51.100.0/24 { } sets it too"},
		{"loc16-loc-after", "local 192.0.2.0/24 { local 192.0.2.16/28 { } }: " + after, "protocol imap { } sets it too"},
		{"loc-name-rem-sibling", "local 192.0.2.0/24 { local_name a.lab.test { remote 198.51.100.0/24 { } } }: " + after,
			"local 192.0.2.0/24 { remote 198.51.100.0/24 { } } sets it too"},
		{"name-rem-alone", "", ""},
		{"rem-proto-alone", "", ""},
		{"loc-name-alone", "", ""},
		{"rem16-rem-alone", "", ""},
		{"loc-rem-alone", "", ""},
		{"name-proto-alone", "", ""},
		{"loc-proto-alone", "", ""},
		{"loc16-loc-alone", "", ""},
		{"name-rem-before", "", ""},
	} {
		t.Run(c.fixture, func(t *testing.T) {
			fx, err := ReadFixture(readFile(t, "testdata/"+c.fixture+".txt"))
			if err != nil {
				t.Fatal(err)
			}
			snap, err := (&Loader{Runner: fx}).Load(context.Background())
			if c.refused != "" {
				if err == nil || !strings.HasPrefix(err.Error(), c.refused) || !strings.Contains(err.Error(), c.other) {
					t.Fatalf("got %v, want an error starting %q and naming %q", err, c.refused, c.other)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			st := snap.Settings("imap", netip.MustParseAddr("192.0.2.30"), netip.MustParseAddr("198.51.100.7"), "a.lab.test")
			if st.CipherList != "ECDHE-ECDSA-AES256-GCM-SHA384" {
				t.Errorf("ssl_cipher_list %q, where the image applies the nested block's", st.CipherList)
			}
		})
	}
}
