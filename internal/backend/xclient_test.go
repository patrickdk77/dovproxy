package backend

import (
	"bufio"
	"net"
	"strings"
	"testing"
)

// Pop3_proxy_parse_line takes XCLIENT only from a banner that starts
// "+OK [XCLIENT]", not from a greeting that holds the text elsewhere.
func TestPOP3XCLIENTOnlyAtBannerStart(t *testing.T) {
	got := make(chan string, 1)
	addr := serve(t, func(c net.Conn, r *bufio.Reader) {
		writeString(t, c, "+OK Welcome [XCLIENT] ready.\r\n")
		got <- line(r)
		writeString(t, c, "+OK Logged in.\r\n")
	})
	res, err := run(t, login("pop3"), addr)
	if err != nil {
		t.Fatal(err)
	}
	if l := <-got; !strings.HasPrefix(l, "AUTH PLAIN ") || res.Trusted {
		t.Errorf("sent %q, trusted %v", l, res.Trusted)
	}
}
