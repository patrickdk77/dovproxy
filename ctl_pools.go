package main

import (
	"fmt"
	"strings"

	"dovproxy/internal/admin"
)

// printPools prints the storage pools, the mirrors and the replicator claims that make
// no mirror.
func (c *ctl) printPools(p *printer, sp admin.StoragePools) {
	if len(sp.Pools) == 0 && len(sp.Unpooled) == 0 && len(sp.Replicators) == 0 {
		return
	}
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	p.println("\npools:")
	tw := p.table()
	tw.println("  POOL\tBACKENDS\tMIRROR")
	for _, pool := range sp.Pools {
		tw.printf("  %s\t%s\t%s\n", pool.Name, strings.Join(pool.Backends, ","), dash(pool.Mirror))
	}
	p.flush(tw)
	if len(sp.Unpooled) > 0 {
		p.printf("  in no pool yet, their fence agents have not reported: %s\n", strings.Join(sp.Unpooled, ", "))
	}
	if len(sp.Waiting) > 0 {
		var ws []string
		for _, w := range sp.Waiting {
			ws = append(ws, fmt.Sprintf("%s (%d)", w.Backend, w.Moves))
		}
		p.printf("  queued moves that wait until these fence agents report: %s\n", strings.Join(ws, ", "))
	}
	if len(sp.Mirrors) > 0 {
		p.println("\nmirrors:")
		tw = p.table()
		tw.println("  POOLS\tREPLICATORS")
		for _, m := range sp.Mirrors {
			tw.printf("  %s %s\t%s %s\n", m.Pools[0], m.Pools[1], m.Replicators[0], m.Replicators[1])
		}
		p.flush(tw)
	}
	var bad []admin.ReplicatorClaim
	for _, r := range sp.Replicators {
		if r.State != "mirror" {
			bad = append(bad, r)
		}
	}
	if len(bad) > 0 {
		p.println("\nreplicator claims that make no mirror:")
		tw = p.table()
		tw.println("  SIDE\tBACKENDS\tPEER\tSTATE\tSINCE\tPROBLEM")
		for _, r := range bad {
			tw.printf("  %s\t%s\t%s\t%s\t%s\t%s\n", r.Side, strings.Join(r.Backends, ","), r.Peer, r.State, when(r.Since), r.Problem)
		}
		p.flush(tw)
	}
}
