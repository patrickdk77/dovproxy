package tlsconf

import "testing"

// Ssl_settings_check compares ssl_options flags with strcasecmp, which folds
// ASCII only.
func TestSSLOptionsASCIIOnly(t *testing.T) {
	if comp, tickets, err := sslOptions("NO_TICKET,Compression"); err != nil || !comp || tickets {
		t.Errorf("NO_TICKET,Compression: compression %v, tickets %v, %v", comp, tickets, err)
	}
	for _, v := range []string{"no_tic\u212aet", "compress\u0130on"} {
		if _, _, err := sslOptions(v); err == nil {
			t.Errorf("%q: no error", v)
		}
	}
}
