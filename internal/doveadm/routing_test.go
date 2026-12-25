package doveadm

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	"dovproxy/internal/doveconf"
)

// parseOne reads body as the one command of a request.
func parseOne(body string) (httpCmd, error) {
	rd, err := newRequestReader([]byte("["+body+"]"), nil, "192.0.2.1")
	if err != nil {
		return httpCmd{}, err
	}
	c, _, err := rd.next()
	return c, err
}

func TestHTTPRouting(t *testing.T) {
	for body, want := range map[string]string{
		`["mailboxList",{"user":"alice@example.com"},"a"]`:                          "user alice@example.com",
		`["mailboxList",{"user":"*"},"a"]`:                                          "mask *",
		`["mailboxList",{"user":"al?ce@example.com"},"a"]`:                          "mask al?ce@example.com",
		`["mailboxList",{"allUsers":true,"user":"alice@example.com"},"a"]`:          "all",
		`["mailboxList",{"all-users":"true"},"a"]`:                                  "all",
		`["mailboxList",{"allUsers":false,"user":"bob@example.com"},"a"]`:           "user bob@example.com",
		`["mailboxList",{"userFile":"a@example.com\r\n\nb@example.com"},"a"]`:       "file [a@example.com b@example.com]",
		`["mailboxList",{"userFile":"a@example.com","user":"bob@example.com"},"a"]`: "file [a@example.com]",
		`["mailboxList",{},"a"]`:                                                    "none",
		`["mailboxList",{"user":7},"a"]`:                                            "user 7",
		`["who",{"user":"alice@example.com"},"a"]`:                                  "every",
		`["proxyKick",{},"a"]`:                                                      "unknown",
		`["reload",{"allUsers":true},"a"]`:                                          "unknown",
		`["indexerAdd",{"user":"a*","mailbox":"INBOX"},"a"]`:                        "unknown",
		`["nosuch",[1,2],"a"]`:                                                      "unknown",
		`["nosuch",{"user":"a","user":"b"},"a"]`:                                    "unknown",
		`["kick",{"mask":["*"]},"a"]`:                                               "every",
	} {
		c, err := parseOne(body)
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		rt, err := c.route()
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		got := "none"
		switch {
		case rt.unknown:
			got = "unknown"
		case rt.every:
			got = "every"
		case rt.all:
			got = "all"
		case rt.fromFile:
			got = fmt.Sprint("file ", rt.list)
		case rt.mask != "":
			got = "mask " + rt.mask
		case rt.user != "":
			got = "user " + rt.user
		}
		if got != want {
			t.Errorf("%s: %s, want %s", body, got, want)
		}
	}
	c, _ := parseOne(`["mailboxList",{"allUsers":true,"mailboxMask":["*"],"user":"*"},"id"]`)
	rt, _ := c.route()
	if got := string(userCommand(c, rt, "bob@example.com")); got != `["mailboxList",{"mailboxMask":["*"],"user":"bob@example.com"},"id"]` {
		t.Errorf("user command %s", got)
	}
}

// A haproxy listener takes the PROXY header only from haproxy_trusted_networks, and the
// secrets follow the socket's addresses, not the header's, as in the doveadm server.
func TestHAProxyListener(t *testing.T) {
	a, b := twoBackends()
	tp := newTestProxy(t, testUsers, a, b)
	ln := listenOn(t, "127.0.0.1", 0)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go tp.p.Serve(ctx, c, false, true)
		}
	}()
	header := "PROXY TCP4 203.0.113.5 192.0.2.1 40000 24245\r\n"
	for _, c := range []struct {
		trusted string
		ok      bool
	}{{"127.0.0.0/8", true}, {"192.0.2.0/24", false}} {
		nc := *tp.cfg
		nets, _, _ := doveconf.TrustedNetworks([]string{c.trusted})
		nc.HAProxyNets, nc.HAProxyTimeout = nets, 3*time.Second
		tp.p.SetConfig(&nc)
		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		cl := &client{t: t, c: conn, r: bufioReader("")}
		cl.r.Reset(conn)
		cl.send(header + "VERSION\tdoveadm-server\t1\t4\n")
		if !c.ok {
			if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			_, err := cl.r.ReadByte()
			var ne net.Error
			if err == nil || errors.As(err, &ne) && ne.Timeout() {
				t.Errorf("untrusted PROXY source left open: %v", err)
			}
			continue
		}
		cl.expect("VERSION\tdoveadm-client\t1\t4\n-\n")
		cl.send("PLAIN\t" + base64.StdEncoding.EncodeToString([]byte("\x00doveadm\x00"+clientPass)) + "\n")
		cl.expect("+\n")
		cl.send(mailboxListLine + "\n")
		cl.expect(hdr + "INBOX\t\n+\n")
	}
	if got := a.got(); !slices.Equal(got, []string{mailboxListLine}) {
		t.Errorf("mail1 got %q", got)
	}
}
