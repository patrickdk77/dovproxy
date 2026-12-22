package authclient

import (
	"bufio"
	"strings"
	"testing"
)

// Auth_server_input_mech keeps a mechanism's name as auth sends it.
func TestMechNameAsSent(t *testing.T) {
	in := "VERSION\t1\t3\nMECH\tscram-sha-1\tmutual-auth\nMECH\tX\u0131Y\nDONE\n"
	hs, err := readHandshake(bufio.NewReader(strings.NewReader(in)), &conn{})
	if err != nil || len(hs.Mechs) != 2 || hs.Mechs[0].Name != "scram-sha-1" || hs.Mechs[1].Name != "X\u0131Y" {
		t.Errorf("%+v %v", hs.Mechs, err)
	}
}
