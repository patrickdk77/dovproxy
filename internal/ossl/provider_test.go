package ossl

import "testing"

// Ssl_crypto_device loads an OpenSSL provider once per name
// for the process, and a name OpenSSL cannot load fails with Dovecot's text.
func TestCryptoDeviceLoadedOnce(t *testing.T) {
	providerMu.Lock()
	clear(providers)
	providerTries = 0
	providerMu.Unlock()
	for range 2 {
		c, err := NewClient(ClientSettings{Host: "127.0.0.1", Tickets: true, CryptoDevice: "default"})
		if err != nil {
			t.Fatal(err)
		}
		c.Free()
	}
	providerMu.Lock()
	n := providerTries
	providerMu.Unlock()
	if n != 1 {
		t.Fatalf("%d loads of the default provider for two clients, want 1", n)
	}
	if _, err := NewClient(ClientSettings{Host: "127.0.0.1", Tickets: true, CryptoDevice: "nosuchprovider"}); err == nil || err.Error() != "Unknown ssl_crypto_device: nosuchprovider" {
		t.Fatalf("got %v", err)
	}
}

// A provider loaded for ssl_crypto_device stays loaded while the process runs, through
// later clients with another ssl_crypto_device or none, whichever client loaded it.
func TestCryptoDeviceStaysLoaded(t *testing.T) {
	p, err := NewProxyClient(ClientSettings{Host: "127.0.0.1", Tickets: true, CryptoDevice: "legacy"}, "imap", false)
	if err != nil {
		t.Fatal(err)
	}
	p.Free()
	if !providerAvailable("legacy") {
		t.Fatal("the legacy provider did not load")
	}
	for _, device := range []string{"", "default"} {
		c, err := NewClient(ClientSettings{Host: "127.0.0.1", Tickets: true, CryptoDevice: device})
		if err != nil {
			t.Fatal(err)
		}
		c.Free()
		if !providerAvailable("legacy") {
			t.Fatalf("the legacy provider went away after a client with ssl_crypto_device %q", device)
		}
	}
}
