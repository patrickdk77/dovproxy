package cluster

// StorageFailsFor reports whether the storage check fails in a pool that holds the
// mail of one of users, as this proxy's table holds it: the pool of the user's own
// backend, or its mirror pool, or the user's own backend when it is in no pool. Until a
// fence agent has reported its pool, every backend counts as mounting the same volume.
func (n *Node) StorageFailsFor(users []string) bool {
	v := n.fsm.PoolView()
	pools, backends := map[string]bool{}, map[string]bool{}
	for _, r := range n.fsm.BackendRows() {
		if !storageFails(r) {
			continue
		}
		if !v.reported {
			return true
		}
		backends[r.ID] = true
		if p, ok := v.PoolOf(r.ID); ok {
			pools[p.Name] = true
		}
	}
	if len(backends) == 0 {
		return false
	}
	for _, ts := range n.PoolTargets(users) {
		for _, t := range ts {
			if t.Pool != "" && pools[t.Pool] || backends[t.Backend.ID] {
				return true
			}
		}
	}
	return false
}
