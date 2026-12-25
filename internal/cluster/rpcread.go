package cluster

import (
	"math"
	"net/http"
	"time"
)

// rpcServerIdle is how long the RPC server keeps an idle connection, and
// rpcClientIdle how long a peer's or an agent's RPC client keeps one. Each side takes
// its own cluster.lease.ttl at start, and with the fixed bounds a client drops an
// idle connection before the server closes it whatever TTL each side started with.
// rpcServerIdle is also the server's WriteTimeout, which bounds every reply serve
// doesn't write; readDeadline sets it again from the current TTL for a request with
// a body, and serve's writeDeadline replaces it before each of serve's writes.
func rpcServerIdle(ttl time.Duration) time.Duration {
	return max(4*min(ttl, math.MaxInt64/4), time.Minute)
}

func rpcClientIdle(ttl time.Duration) time.Duration { return 2 * min(ttl, 15*time.Second) }

// readDeadline gives a request one lease TTL to send its body. net/http clears the
// deadline when the body has been read to its end, so a handler may wait after its
// decode, as the agents' watch does. A body that stops short ends the request at the
// deadline, whether serve's decode or the server's own read after the handler waits
// for it. The write deadline is set again from the same TTL: a reload may have
// raised it past the WriteTimeout, and a reply that goes out after the read must
// still have time.
func (n *Node) readDeadline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != http.NoBody {
			now, ttl, rc := time.Now(), n.ttl(), http.NewResponseController(w)
			_ = rc.SetReadDeadline(now.Add(ttl))
			_ = rc.SetWriteDeadline(now.Add(rpcServerIdle(ttl)))
		}
		next.ServeHTTP(w, r)
	})
}

// writeDeadline readies the reply serve is about to write. It closes the request
// body first: net/http would read what the handler left of it just before the reply
// goes out, and closing it makes that read now, under the read deadline, so it can't
// take the reply's time. Then it gives the reply one lease TTL, so a client that
// stops reading can't hold the handler. net/http clears that deadline after the
// request.
func (n *Node) writeDeadline(w http.ResponseWriter, r *http.Request) {
	_ = r.Body.Close()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(n.ttl()))
}
