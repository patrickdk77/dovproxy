package replicate

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// Until its probe loop has checked its own doveadm, which waits for the first
// sweep at start, a side answers the other side's probe and batch with what its
// doveadm says when asked. The other side does not log it as down, and its
// worker runs while that first sweep still fails.
func TestProbeAnsweredBeforeFirstCheck(t *testing.T) {
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.start()
	waitUntil(t, 5*time.Second, "a's first sweep", func() bool { return a.logHas("msg=sweep") })
	w.mu.Lock()
	w.cmdStatus["user"] = http.StatusInternalServerError
	w.mu.Unlock()
	b.start()
	waitUntil(t, 5*time.Second, "a's worker running", func() bool { return a.linked() })
	link := a.r.currentLink()
	var probe probeResp
	if err := a.r.peer.call(context.Background(), "/v1/probe", probeReq{From: "a", Link: link}, &probe); err != nil || !probe.DoveadmOK {
		t.Fatalf("b's probe answer %+v, %v", probe, err)
	}
	var batch batchResp
	if err := a.r.peer.call(context.Background(), "/v1/batch", batchReq{From: "a", Link: link}, &batch); err != nil || !batch.DoveadmOK {
		t.Fatalf("b's batch answer %+v, %v", batch, err)
	}
	if b.logHas("msg=sweep") || b.logHas("worker running") {
		t.Fatalf("b's first sweep ended or its probe ran; the case needs neither:\n%s", b.log.String())
	}
	if a.logHas("peer_doveadm=false") || a.logHas("peer doveadm: down") {
		t.Fatalf("a's log:\n%s", a.log.String())
	}
	w.mu.Lock()
	delete(w.cmdStatus, "user")
	w.mu.Unlock()
	waitLinked(t, a, b)
}

// Before its probe loop's first check, a side whose doveadm takes the request
// and never answers reports it down before the other side's probe gives up, so
// the other side keeps the link up and pauses its worker.
func TestProbeAnsweredWhileDoveadmHangs(t *testing.T) {
	restoreAfterPair(t, &probeTimeout)
	probeTimeout = time.Second
	a, b, w := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	a.start()
	waitUntil(t, 5*time.Second, "a's first sweep", func() bool { return a.logHas("msg=sweep") })
	w.mu.Lock()
	w.cmdStatus["user"] = http.StatusInternalServerError
	w.hangGet["b"] = true
	w.mu.Unlock()
	b.start()
	waitUntil(t, 5*time.Second, "a's probe answered with b's doveadm down", func() bool { return a.logHas("peer_doveadm=false") })
	if a.logHas("link to peer down") || b.logHas("msg=sweep") {
		t.Fatalf("a's log:\n%s\nb's log:\n%s", a.log.String(), b.log.String())
	}
	w.mu.Lock()
	delete(w.cmdStatus, "user")
	delete(w.hangGet, "b")
	w.mu.Unlock()
	waitLinked(t, a, b)
}
