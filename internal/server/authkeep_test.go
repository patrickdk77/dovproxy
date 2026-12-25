package server

import (
	"os"
	"strings"
	"testing"
)

// A reload that changes only dovecot.auth.timeout keeps the auth client, so
// SASL exchanges in progress go on; a new client_socket replaces it.
func TestAuthClientKeptWhenOnlyTimeoutChanges(t *testing.T) {
	e := newTestServer(t)
	before := e.s.currentAuth()
	data, _ := os.ReadFile(e.s.ConfigPath)
	mustWriteFile(t, e.s.ConfigPath, []byte(strings.Replace(string(data), "dovecot:\n", "dovecot:\n  auth:\n    timeout: 7s\n", 1)), 0o600)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if e.s.currentAuth() != before {
		t.Error("a timeout change replaced the auth client")
	}
	data, _ = os.ReadFile(e.s.ConfigPath)
	mustWriteFile(t, e.s.ConfigPath, []byte(strings.Replace(string(data), "    timeout: 7s\n", "    timeout: 7s\n    client_socket: /nonexistent/auth\n", 1)), 0o600)
	if err := e.s.Reload("test"); err != nil {
		t.Fatal(err)
	}
	if e.s.currentAuth() == before {
		t.Error("a new client_socket kept the old client")
	}
}
