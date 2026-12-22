package ossl

import "testing"

// A client asked for when the package did not initialise fails with a
// plain error.
func TestNewClientNeedsInit(t *testing.T) {
	defer func(ok bool) { initOK = ok }(initOK)
	initOK = false
	if _, err := NewClient(ClientSettings{Host: "127.0.0.1", Tickets: true}); err == nil || err.Error() != "OpenSSL initialization failed" {
		t.Fatalf("got %v", err)
	}
	initOK = true
	c, err := NewClient(ClientSettings{Host: "127.0.0.1", Tickets: true})
	if err != nil {
		t.Fatal(err)
	}
	c.Free()
}
