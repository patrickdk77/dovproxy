package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/admin"
)

func TestCtlStatusShowsPools(t *testing.T) {
	st := admin.Status{ID: "p1", State: "leader", StoragePools: admin.StoragePools{
		Pools: []admin.PoolInfo{{Name: "b1", Backends: []string{"b1", "b2"}}, {Name: "m1", Backends: []string{"m1"}, Mirror: "q1"},
			{Name: "q1", Backends: []string{"q1"}, Mirror: "m1"}},
		Unpooled: []string{"b5", "b6"},
		Waiting:  []admin.AgentWait{{Backend: "b5", Moves: 3}},
		Mirrors:  []admin.MirrorInfo{{Pools: [2]string{"m1", "q1"}, Replicators: [2]string{"store-m", "store-q"}}},
		Replicators: []admin.ReplicatorClaim{{Side: "store-m", Backends: []string{"m1"}, Peer: "store-q", State: "mirror"},
			{Side: "store-q", Backends: []string{"q1"}, Peer: "store-m", State: "mirror"},
			{Side: "store-x", Backends: []string{"b1"}, Peer: "store-y", State: "one_sided", Problem: "replicator store-y has not reported",
				Since: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}},
	}}
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var back admin.Status
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	(&ctl{out: &out}).printStatus(&printer{w: &out}, back)
	text := out.String()
	for _, want := range []string{"pools:\n", "  b1    b1,b2     -\n", "  m1    m1        q1\n",
		"  in no pool yet, their fence agents have not reported: b5, b6\n", "  queued moves that wait until these fence agents report: b5 (3)\n", "mirrors:\n", "  m1 q1  store-m store-q\n",
		"replicator claims that make no mirror:\n", "  store-x  b1        store-y  one_sided  2026-01-0", "replicator store-y has not reported\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "  store-m  m1") {
		t.Errorf("a claim that makes a mirror is listed as a problem:\n%s", text)
	}
	out.Reset()
	(&ctl{out: &out}).printStatus(&printer{w: &out}, admin.Status{ID: "p1"})
	if strings.Contains(out.String(), "pools:") {
		t.Errorf("pools printed with no storage layout:\n%s", out.String())
	}
}
