package frontend

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
)

// Submission's XCLIENT reads ADDR and DESTADDR with net_addr2ip after the IPV6:
// prefix: its short and zero-padded IPv4 forms and a bracketed IPv6 address are taken,
// and an IPv4-mapped address stays IPv6.
func TestSubmissionXclientAddressForms(t *testing.T) {
	for _, c := range []struct{ params, rip, lip string }{
		{"ADDR=192.000.002.010", "192.0.2.10", ""},
		{"ADDR=192.513", "192.0.2.1", ""},
		{"ADDR=IPV6:[2001:db8::1]", "2001:db8::1", ""},
		{"ADDR=IPV6:::ffff:198.51.100.7 DESTADDR=IPV6:::ffff:203.0.113.9", "::ffff:198.51.100.7", "::ffff:203.0.113.9"},
	} {
		h := newSubmHarness(t, "backend", submLn, relayEHLO)
		cl := h.dialFrom("127.0.0.1")
		cl.line()
		cl.send("EHLO client.example\r\n")
		cl.reply()
		cl.send("XCLIENT " + c.params + "\r\n")
		if r := cl.reply(); r[0] != "220 proxy.example Dovecot ready." {
			t.Errorf("XCLIENT %s: %q", c.params, r)
			continue
		}
		cl.send("AUTH PLAIN " + plainIR("alice@example.com", "lab-alice-pass") + "\r\n")
		if r := cl.reply(); r[0] != "235 2.7.0 Logged in." {
			t.Errorf("AUTH after XCLIENT %s: %q", c.params, r)
			continue
		}
		a := h.auth.find("AUTH\t") + "\t"
		if !strings.Contains(a, "\trip="+c.rip+"\t") || c.lip != "" && !strings.Contains(a, "\tlip="+c.lip+"\t") {
			t.Errorf("XCLIENT %s reached auth as %q", c.params, a)
		}
	}
}

// The relay's XCLIENT ADDR and DESTADDR and the Received header write the addresses as
// net_ip2addr does, with a link-local address's zone as its interface name.
func TestRelayAddressesKeepTheZoneName(t *testing.T) {
	if _, err := net.InterfaceByName("lo"); err != nil {
		t.Skip("no lo interface")
	}
	ll := netip.AddrFrom16([16]byte{0: 0xfe, 1: 0x80, 15: 2}).WithZone("lo")
	named := ll.String()
	ll = doveconf.ScopeZone(ll)
	if ll.Zone() == "lo" {
		t.Fatal("ScopeZone left the interface name")
	}
	if got := smtpAddr(ll); got != "IPV6:"+named {
		t.Errorf("XCLIENT address %q, want %q", got, "IPV6:"+named)
	}
	s := &Session{cfg: &Config{Submission: &SubmissionConfig{Hostname: "proxy.example"}}, client: netip.AddrPortFrom(ll, 40001)}
	rs := &relaySess{s: s, st: &smtpState{}, trans: &smtpTrans{id: "t1", from: "sender@example.com", when: time.Unix(0, 0)}}
	if got := rs.received(); !strings.HasPrefix(got, "Received: from unknown (["+named+"])\r\n") {
		t.Errorf("Received header %q", got)
	}
}
