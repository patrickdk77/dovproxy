package doveadm

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A fan-out over HTTP runs every user's command when the client goes away while the
// first commands run, as the doveadm server runs a started request to its end.
func TestHTTPFanoutOutlivesTheClient(t *testing.T) {
	release := make(chan struct{})
	a := &fakeBackend{addr: "127.0.0.2", password: "secret-2", tcp: mailboxes}
	hf := httpFake("a")
	a.http = func(cmd string) string {
		<-release
		return hf(cmd)
	}
	users := map[string]string{}
	names := make([]string, 0, FanoutPerBackend+2)
	for i := range FanoutPerBackend + 2 {
		u := fmt.Sprintf("u%d@example.com", i)
		users[u], names = "mail1", append(names, u)
	}
	tp := newHTTPProxy(t, users, a)
	db, _ := userdbWith(t, names...)
	nc := *tp.cfg
	nc.Users = db
	tp.p.SetConfig(&nc)
	ctx, cancel := context.WithCancel(t.Context())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+tp.ln.Addr().String()+"/doveadm/v1",
		strings.NewReader(`[["mailboxList",{"allUsers":true},"all"]]`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", basicOK)
	gone := make(chan error, 1)
	go func() {
		res, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = res.Body.Close()
		}
		gone <- err
	}()
	for end := time.Now().Add(10 * time.Second); len(a.posts()) < FanoutPerBackend; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d commands reached mail1, want %d", len(a.posts()), FanoutPerBackend)
		}
	}
	cancel()
	if err := <-gone; err == nil {
		t.Fatal("the client's request ended without its cancel")
	}
	time.Sleep(500 * time.Millisecond)
	close(release)
	for end := time.Now().Add(10 * time.Second); len(a.posts()) < len(names); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d of %d users' commands reached mail1 after the client went away", len(a.posts()), len(names))
		}
	}
}

// The doveadm log lines and HTTP texts name a link-local client with its zone, as
// net_ip2addr does.
func TestIPStringKeepsTheZone(t *testing.T) {
	if _, err := net.InterfaceByName("lo"); err != nil {
		t.Skip("no lo interface")
	}
	ll := netip.AddrFrom16([16]byte{0: 0xfe, 1: 0x80, 15: 2}).WithZone("lo")
	if got := ipString(ll); got != ll.String() {
		t.Errorf("ipString %q, want %q", got, ll.String())
	}
	if got := ipString(netip.Addr{}); got != "" {
		t.Errorf("ipString of no address %q", got)
	}
}
