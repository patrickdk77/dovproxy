package doveadm

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// A parameter's type is checked at the first token of its value, and each item of an
// array as it comes, so a syntax error later in the value comes second. A syntax error
// where a parameter's name belongs is a JSON parse error. Numbers are read as their
// text, so one too large for a float64 fails the check of its place.
func TestHTTPReaderOrderOfChecks(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{`[["mailboxList",{"mailboxMask":{"a":x}},"l"]]`, "Parameter `mailbox-mask' must be string or array"},
		{`[["mailboxList",{"mailboxMask":["a",1,x]},"l"]]`, "Command parameter array can only containstring values"},
		{`[["mailboxList",{"mailboxMask":["a",["b"]]},"l"]]`, "Command parameter array can only containstring values"},
		{`[["save",{"user":"bob","file":[1,x]},"l"]]`, "Parameter `file' must be a string"},
		{`[["save",{"user":"bob","file":{"a":x}},"l"]]`, "Parameter `file' must be a string"},
		{`[["mailboxList",{"user":"bob@example.com",},"l"]]`, "JSON parse error: Expected string, but encountered '}'"},
		{`[["mailboxList",{"user":"bob@example.com" "mailboxMask":"x"},"l"]]`, "JSON parse error: Expected ',' or '}', but encountered '\"'"},
		{`[["mailboxList",{1:2},"l"]]`, "JSON parse error: Expected string, but encountered '1'"},
		{`[["mailboxList",{"user":"bob"},1e999]]`, "Command ID must be a string"},
		{`[1e999]`, "Command must be a JSON array"},
		{`[[1e999]]`, "Command name must be a string"},
		{`[["mailboxList",1e999]]`, "Parameters must be contained in a JSON object"},
	} {
		if _, err := readRequest(c.body); errText(err) != c.want {
			t.Errorf("%s: got %q, want %q", c.body, errText(err), c.want)
		}
	}
}

// Dovecot skips an unknown command's parameters; with nothing after its name it takes
// the command's "]" as them. At the end of the request that ends the request, with no
// result for the command, and before anything else it stops the doveadm server's
// process, which leaves the client no response.
func TestHTTPUnknownCommandWithoutParameters(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	if out := tp.post(t, `[["nosuch"]]`); out != `[]` {
		t.Errorf("alone: %s", out)
	}
	if out := tp.post(t, `[["mailboxList",{"user":"bob@example.com"},"l"],["nosuch"]]`); !strings.HasPrefix(out, `[["doveadmResponse",`) || strings.Contains(out, "unknownMethod") {
		t.Errorf("last: %s", out)
	}
	resp, body := tp.do(t, http.MethodPost, "/doveadm/v1", basicOK, `[["nosuch"],]`)
	if resp.StatusCode != http.StatusBadRequest || body != "JSON parse error: Expected value, but encountered ']'\r\n" {
		t.Errorf("trailing comma: %d %q", resp.StatusCode, body)
	}
	posts := len(b.posts())
	for _, body := range []string{`[["nosuch"],["mailboxList",{"user":"bob@example.com"},"l"]]`, `[["nosuch"],"x"]`} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+tp.ln.Addr().String()+"/doveadm/v1", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", basicOK)
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err == nil {
			if err := resp.Body.Close(); err != nil {
				t.Error(err)
			}
			t.Errorf("%s: got %d, want no response", body, resp.StatusCode)
		}
	}
	if len(b.posts()) != posts {
		t.Errorf("a command after the unknown one ran: %q", b.posts()[posts:])
	}
}

// A plugin's mail command has the common parameters too, and the doveadm server finds a
// duplicate of one as it reads the names, before the command's ID. quota get has no
// quotaRoot, so the server skips the rest after it, as with the quota plugin loaded. A
// plugin outside the server's command lists may have it, so its duplicate after it counts.
func TestHTTPPluginDuplicateBeforeID(t *testing.T) {
	a, b := httpBackends()
	tp := newHTTPProxy(t, testUsers, a, b)
	tp.cfg.Commands = NewCommands([]string{"quota get", "example get"})
	for _, c := range []struct{ body, want string }{
		{`[["quotaGet",{"user":"a@example.com","user":"b@example.com"},5]]`, "Parameter `user' is duplicated"},
		{`[["quotaGet",{"user":"a@example.com","quotaRoot":"x","user":"b@example.com"},5]]`, "Command ID must be a string"},
		{`[["exampleGet",{"user":"a@example.com","quotaRoot":"x","user":"b@example.com"},5]]`, "Parameter `user' is duplicated"},
	} {
		resp, out := tp.do(t, http.MethodPost, "/doveadm/v1", basicOK, c.body)
		if resp.StatusCode != http.StatusBadRequest || out != c.want+"\r\n" {
			t.Errorf("%s: %d %q", c.body, resp.StatusCode, out)
		}
	}
}

// The access log line of a request the proxy aborts gives status 0, since the client
// got no response.
func TestHTTPAbortedRequestLogsNoStatus(t *testing.T) {
	a, b := httpBackends()
	var logs syncBuffer
	testLogOut = &logs
	tp := newHTTPProxy(t, testUsers, a, b)
	testLogOut = nil
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+tp.ln.Addr().String()+"/doveadm/v1", strings.NewReader(`[["nosuch"],"x"]`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", basicOK)
	if resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req); err == nil {
		if err := resp.Body.Close(); err != nil {
			t.Error(err)
		}
		t.Fatalf("got %d, want no response", resp.StatusCode)
	}
	var line string
	for end := time.Now().Add(5 * time.Second); line == "" && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		for _, l := range strings.Split(logs.String(), "\n") {
			if strings.Contains(l, `msg="doveadm http" `) {
				line = l
			}
		}
	}
	if !strings.Contains(line, " status=0") {
		t.Errorf("access log line %q", line)
	}
}
