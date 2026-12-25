package frontend

import (
	"testing"

	"dovproxy/internal/backend"
)

// The ORCPT rfc822 addresses and the Dovecot 2.4.5 image's submission service's answer
// to each: true for 250, false for 501 Invalid RFC822 address.
func TestORCPTRFC822Address(t *testing.T) {
	for _, c := range []struct {
		addr string
		ok   bool
	}{
		{"=?windows-1252?q?Bob?= <bob@example.com>", true},
		{"<@a.example:bob@example.com>", true},
		{"bob@example.com", true},
		{"Bob <bob@example.com>", true},
		{"a@example.com, c@example.com", false},
		{"group: a@example.com;", false},
		{"group:;", false},
		{"bob", false},
		{"\"b ob\"@example.com", true},
		{"\"b\tob\"@example.com", false},
		{"bob@[192.0.2.1]", true},
		{"bob (comment) @example.com", true},
		{"bob@example.com (Bob)", true},
		{"<bob@example.com", false},
		{"bob.@example.com", true},
		{".bob@example.com", true},
		{"bob..x@example.com", true},
		{"(c)bob@example.com", true},
		{"bob@example.com x", true},
		{"<>", false},
		{"Bob <>", false},
		{"\"bob\"", false},
		{"@example.com", false},
		{"bob@", false},
		{"bob@example..com", false},
		{"Bob <@a.example,@b.example:bob@example.com>", true},
		{"<@a.example bob@example.com>", true},
		{"=?utf-8?q?Bob?= <bob@example.com>", true},
		{"bob (Bob)", false},
		{"bob Bob", false},
		{"\"\"@example.com", true},
		{"bob@example.com,", true},
		{"bob@example.com, ", true},
		{"bob@example.com,x", false},
		{"Bob <bob@example.com> x", true},
		{"Bob <bob@example.com>, ", true},
		{"<bob@[a[b]>", false},
		{"<bob@[a\\]b]>", true},
		{"bob@(c)example.com", true},
		{"bob @ example . com", true},
		{"b\\ob@example.com", false},
		{"\"b\\\"ob\"@example.com", true},
		{"Bob. <bob@example.com>", true},
		{". <bob@example.com>", false},
		{"\"Bob\" <bob@example.com>", true},
		{"Bob \"x\" y <bob@example.com>", true},
		{"(unclosed bob@example.com", false},
		{"bob@example.com (unclosed", false},
		{"((a)b) bob@example.com", true},
		{"<bob@example.com>", true},
		{" bob@example.com ", true},
		{"bob@example.com\t", true},
		{"<bob>", false},
		{"Bob <bob>", false},
		{"<\"b\tob\"@example.com>", false},
		{"<@:bob@example.com>", false},
		{"<@a.example:>", false},
		{"g: bob@example.com, x;", false},
	} {
		if got := orcptRFC822(c.addr); got != c.ok {
			t.Errorf("%q: %v, want %v", c.addr, got, c.ok)
		}
		want := ""
		if !c.ok {
			want = "Invalid ORCPT= address value: Invalid RFC822 address"
		}
		if got := orcptParam("rfc822;" + backend.XtextEncode(c.addr)); got != want {
			t.Errorf("ORCPT=rfc822;%s: %q, want %q", backend.XtextEncode(c.addr), got, want)
		}
	}
}
