package cluster

import (
	"context"
	"slices"
	"testing"
	"time"
)

// samePool puts the configured backends that no fence agent has reported in storage
// pools, one per group, as agents on one shared volume per group would, and waits
// until peers idx have applied it.
func (c *testCluster) samePool(idx ...int) {
	c.t.Helper()
	var l *Node
	waitUntil(c.t, 20*time.Second, "a leader", func() bool { l = c.leader(); return l != nil })
	poolByGroup(c.t, l)
	waitUntil(c.t, 20*time.Second, "the backends' pools", func() bool {
		for _, i := range idx {
			for _, b := range l.settings().Backends {
				if r, ok := c.nodes[i].fsm.Backend(b.ID); !ok || r.Pool == "" {
					return false
				}
			}
		}
		return true
	})
}

// poolByGroup commits, on leader l, a report for each configured backend without one
// in which it sees the other configured backends of its group.
func poolByGroup(t *testing.T, l *Node) {
	t.Helper()
	bs := l.settings().Backends
	waitUntil(t, 20*time.Second, "the configured backends in the table", func() bool {
		for _, b := range bs {
			if _, ok := l.fsm.Backend(b.ID); !ok {
				return false
			}
		}
		return true
	})
	for _, b := range bs {
		if _, ok := l.fsm.sees(b.ID); ok {
			continue
		}
		var others []string
		for _, o := range bs {
			if o.ID != b.ID && o.Group == b.Group {
				others = append(others, o.ID)
			}
		}
		reportSees(t, l, b.ID, others...)
	}
}

// reportSees commits backend id's agent report of the check files it sees.
func reportSees(t testing.TB, n *Node, id string, sees ...string) {
	t.Helper()
	if _, _, err := n.apply(context.Background(), command{Op: opPoolSees, P: &poolCmd{ID: id, Sees: slices.Clone(sees), At: time.Now()}}); err != nil {
		t.Fatalf("pool_sees %s: %v", id, err)
	}
}
