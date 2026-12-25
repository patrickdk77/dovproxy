package cluster

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The leader's write routes run under a context their caller cannot cancel: a write
// whose caller has gone by the time the leader works on it still commits and gets its
// answer, where the caller's own context would end it with "context canceled".
func TestRPCWritesOutliveTheirCaller(t *testing.T) {
	c, l, _ := threeManual(t, func(o *Options) { o.Admin = &fakeAdmin{} })
	ctx := t.Context()
	for _, id := range []string{"b1", "b2"} {
		mustCommit(t, l, opBackendHealth, backendCmd{ID: id, Value: HealthUp, At: time.Now()})
	}
	users := make([]string, 20)
	for i := range users {
		users[i] = fmt.Sprintf("u%d@example.com", i)
	}
	if _, err := l.Import(ctx, "b1", users); err != nil {
		t.Fatal(err)
	}
	var follower string
	for _, n := range c.nodes {
		if n != l {
			follower = n.self()
		}
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	h := l.rpcHandler()
	for _, rc := range []struct{ path, body string }{
		{"/v1/assign", `{"user":"carol@example.com","backend":"b1"}`},
		{"/v1/set", `{"user":"dave@example.com","backend":"b2"}`},
		{"/v1/import", `{"backend":"b1","users":["erin@example.com"]}`},
		{"/v1/move", `{"user":"u0@example.com","to":"b2"}`},
		{"/v1/backend", `{"op":"maintenance","id":"b3"}`},
		{"/v1/kick", `{"user":"u1@example.com"}`},
		{"/v1/want", `{"user":"u2@example.com","backend":"b2"}`},
		{"/v1/rebalance", `{"dry_run":false}`},
		{"/v1/job/start", `{"job":"purge"}`},
		{"/v1/replica/report", `{"side":"s1","backends":["b1"],"peer":"s2"}`},
		{"/v1/peer/remove", `{"id":"` + follower + `"}`},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(gone, http.MethodPost, rc.path, strings.NewReader(rc.body)))
		if body := rec.Body.String(); rec.Code != http.StatusOK || strings.Contains(body, "context canceled") {
			t.Errorf("%s with its caller gone: %d %s", rc.path, rec.Code, body)
		}
	}
}
