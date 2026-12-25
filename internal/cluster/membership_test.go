package cluster

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A proxy that removes itself returns once the removal commits; it need not hear of the
// commit, which the leader no longer sends it.
func TestRemovingItselfReturns(t *testing.T) {
	c := newTestCluster(t, 3)
	r := &fakeResolver{}
	for i := range 3 {
		r.recs = append(r.recs, &net.SRV{Target: fmt.Sprintf("p%d.raft.example.", i+1), Port: port16(t, c.port[0])})
	}
	mapAddr := func(a string) string {
		host, port, _ := net.SplitHostPort(a)
		n, _ := strconv.Atoi(strings.TrimPrefix(strings.SplitN(host, ".", 2)[0], "p"))
		return net.JoinHostPort(peerHost(n-1), port)
	}
	for i := range 3 {
		cl := c.clusterConfig(i, nil, 3)
		cl.Raft.DNS, cl.Raft.Bootstrap = "raft.example", []string{"p1", "p2", "p3"}
		c.start(i, cl, func(o *Options) { o.Resolver, o.mapAddr = r, mapAddr })
	}
	c.waitLeases(0, 1, 2)
	i, f := c.follower()
	id := fmt.Sprintf("p%d", i+1)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := f.RemovePeer(ctx, id); err != nil {
		t.Fatalf("%s removing itself: %v after %s", id, err, time.Since(start))
	}
	if _, in := members(t, c.leader())[id]; in {
		t.Fatalf("%s is still a member", id)
	}
}
