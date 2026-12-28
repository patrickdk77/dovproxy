package cluster

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"dovproxy/internal/config"
	"dovproxy/internal/route"
)

const (
	leaderTick   = 250 * time.Millisecond
	confirmRetry = 30 * time.Second
)

// leaderState is what only the leader keeps, in memory: the proxies' probe reports
// and move acks, and the fence agents' renewals. A new leader starts empty.
type leaderState struct {
	n     *Node
	since time.Time
	// term is the Raft term this proxy leads in. Renewals are granted only while it is
	// the current term.
	term uint64
	wg   *sync.WaitGroup

	mu         sync.Mutex
	probes     map[string]*probeReport
	acks       map[string]map[string]uint64
	agents     map[string]*agentRecord
	confirms   map[string]*confirmRun
	failedOver map[string]time.Time
	workers    map[string]bool
	pools      leaderPools
}

// confirmRun is the confirmer's work on one backend's down period, which starts at
// since: when it may run next, whether a run is in flight, and the last answer.
type confirmRun struct {
	since   time.Time
	next    time.Time
	running bool
	done    bool
	dead    bool
	err     error
	logged  string
}

type probeReport struct {
	at   time.Time
	up   map[string]bool
	down map[string]int
}

type agentRecord struct {
	renewed time.Time
	// until is the end of the lease this leader granted the agent. It never moves
	// back.
	until   time.Time
	index   uint64
	watched bool
	report  AgentReport
}

func newLeaderState(n *Node, now time.Time, term uint64) *leaderState {
	ls := &leaderState{n: n, since: now, term: term, probes: map[string]*probeReport{}, acks: map[string]map[string]uint64{},
		agents: map[string]*agentRecord{}, confirms: map[string]*confirmRun{}, failedOver: map[string]time.Time{}, workers: map[string]bool{}}
	// An agent the table holds as valid may hold a lease the last leader granted.
	// It counts as renewed now with a lease of newLeaderWait, so it expires no
	// earlier than that lease.
	for _, r := range n.fsm.BackendRows() {
		if r.Lease == LeaseValid {
			ls.agents[r.ID] = &agentRecord{renewed: now, until: now.Add(n.newLeaderWait())}
		}
	}
	return ls
}

// settled reports whether a new leader has waited out newLeaderWait, so every lease
// the last leader granted has ended.
func (ls *leaderState) settled(now time.Time) bool {
	return !now.Before(ls.since.Add(ls.n.newLeaderWait()))
}

// newLeaderWait is how long a new leader waits before it advances a move: the longest
// lease an earlier leader can have granted, which every leader's term entry raises to
// its TTL, and at least this proxy's own TTL.
func (n *Node) newLeaderWait() time.Duration { return max(n.ttl(), n.fsm.MaxLeaseTTL()) }

func (n *Node) runLeader(ctx context.Context, ls *leaderState) {
	t := time.NewTicker(leaderTick)
	defer t.Stop()
	for {
		now := time.Now()
		n.evalAgents(ctx, ls, now)
		n.evalHealth(ctx, ls, now)
		n.cancelDeadCopies(ctx, ls, now)
		n.evalFailover(ctx, ls, now)
		n.runMoves(ctx, ls, now)
		n.expireClaims(ctx, ls, now)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (n *Node) commitB(ctx context.Context, op string, b backendCmd) error {
	_, _, err := n.apply(ctx, command{Op: op, B: &b})
	return err
}

// reconcileBackends brings the table in line with backend.static or backend.dns. A
// failed DNS lookup changes nothing.
func (n *Node) reconcileBackends(ctx context.Context) {
	if !n.isLeader() {
		return
	}
	st := n.settings()
	want := map[string]backendCmd{}
	source := SourceConfig
	if len(st.DNS) > 0 {
		source = SourceDNS
		target := map[string]string{}
		var dups []string
		for _, d := range st.DNS {
			dctx, cancel := context.WithTimeout(ctx, discoverEvery)
			found, err := n.dnsBackends(dctx, d)
			cancel()
			if err != nil {
				n.log.Warn("backend discovery failed; the table keeps its backends", "dns", d.Name, "err", err)
				return
			}
			for _, b := range found {
				if first, dup := target[b.ID]; dup {
					dups = append(dups, b.ID+" "+first+" "+b.target)
					continue
				}
				target[b.ID] = b.target
				want[b.ID] = b.backendCmd
			}
		}
		n.warnDuplicates(dups)
	} else {
		for _, b := range st.Backends {
			want[b.ID] = backendCmd{ID: b.ID, Address: b.Address, Group: b.Group, Weight: b.Weight()}
		}
	}
	now := time.Now()
	for id, b := range want {
		r, ok := n.fsm.Backend(id)
		if ok && r.Present && r.Address == b.Address && r.Group == b.Group && (r.WeightAdmin || r.Weight == b.Weight) && r.Source == source {
			continue
		}
		b.Source, b.Present, b.At = source, true, now
		if err := n.commitB(ctx, opBackendConf, b); err != nil {
			n.log.Warn("could not update the backend table", "backend", id, "err", err)
			return
		}
		if !ok {
			n.log.Info("backend added to the table", "backend", id, "address", b.Address, "group", b.Group, "source", source)
		}
	}
	counts := n.fsm.Counts()
	moving := map[string]bool{}
	for _, m := range n.fsm.Moves() {
		moving[m.From], moving[m.To] = true, true
	}
	for _, r := range n.fsm.BackendRows() {
		if _, ok := want[r.ID]; ok || r.Source == SourceCLI {
			continue
		}
		if !r.Present && (counts[r.ID] > 0 || moving[r.ID]) {
			continue
		}
		if err := n.commitB(ctx, opBackendConf, backendCmd{ID: r.ID, Source: r.Source, At: now}); err != nil {
			return
		}
		if r.Present {
			n.log.Info("backend left the configuration", "backend", r.ID, "source", r.Source)
		} else {
			n.log.Info("backend that left the configuration has no users left; removed from the table", "backend", r.ID)
		}
	}
}

// warnDuplicates logs DNS targets whose first labels give one backend ID, once for
// each set of them.
func (n *Node) warnDuplicates(dups []string) {
	key := strings.Join(dups, "|")
	n.dmu.Lock()
	same := key == n.dupWarned
	n.dupWarned = key
	n.dmu.Unlock()
	if same || len(dups) == 0 {
		return
	}
	for _, d := range dups {
		f := strings.Fields(d)
		n.log.Warn("two backend.dns targets give one backend ID; the second is left out", "backend", f[0], "kept", f[1], "left_out", f[2])
	}
}

// dnsBackend is one backend an SRV record names, with the record's target.
type dnsBackend struct {
	backendCmd
	target string
}

// dnsBackends lists the SRV records _imap._tcp.<name>. A backend's ID is the first
// label of the target and its address the target's address. A name with no SRV
// records has no backends.
func (n *Node) dnsBackends(ctx context.Context, d config.BackendDNS) ([]dnsBackend, error) {
	_, recs, err := n.o.Resolver.LookupSRV(ctx, "imap", "tcp", d.Name)
	if de := (*net.DNSError)(nil); errors.As(err, &de) && de.IsNotFound {
		return nil, nil
	}
	if err != nil && len(recs) == 0 {
		return nil, err
	}
	var out []dnsBackend
	for _, r := range recs {
		host := strings.TrimSuffix(r.Target, ".")
		id, _, _ := strings.Cut(host, ".")
		if id == "" {
			continue
		}
		addr := host
		if hr, ok := n.o.Resolver.(interface {
			LookupHost(ctx context.Context, host string) ([]string, error)
		}); ok {
			addrs, err := hr.LookupHost(ctx, host)
			if err == nil && len(addrs) == 0 {
				err = fmt.Errorf("%s has no address", host)
			}
			if err != nil {
				return nil, err
			}
			slices.Sort(addrs)
			addr = addrs[0]
		}
		out = append(out, dnsBackend{backendCmd{ID: id, Address: addr, Group: d.Group, Weight: 1}, host})
	}
	slices.SortFunc(out, func(a, b dnsBackend) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

// memberCount is the number of Raft members, which a majority of probe reports is
// counted against.
func (n *Node) memberCount() int {
	r := n.raft()
	if r == nil {
		return 1
	}
	cf := r.GetConfiguration()
	if cf.Error() != nil {
		return 1
	}
	return max(1, len(cf.Configuration().Servers))
}

// recordProbes takes one proxy's probe round.
func (ls *leaderState) recordProbes(proxy string, results map[string]bool, now time.Time) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	p := ls.probes[proxy]
	if p == nil {
		p = &probeReport{up: map[string]bool{}, down: map[string]int{}}
		ls.probes[proxy] = p
	}
	p.at = now
	for id, up := range results {
		p.up[id] = up
		if up {
			p.down[id] = 0
		} else {
			p.down[id]++
		}
	}
}

// probeCounts counts the proxies with a fresh report that see id down for at least
// rounds rounds in a row, and those that see it up.
func (ls *leaderState) probeCounts(id string, rounds int, fresh time.Time) (down, up int) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	for _, p := range ls.probes {
		if p.at.Before(fresh) {
			continue
		}
		v, ok := p.up[id]
		switch {
		case !ok:
		case v:
			up++
		case p.down[id] >= rounds:
			down++
		}
	}
	return down, up
}

// freshReports counts the proxies whose last probe report is not older than fresh.
func (ls *leaderState) freshReports(fresh time.Time) int {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	n := 0
	for _, p := range ls.probes {
		if !p.at.Before(fresh) {
			n++
		}
	}
	return n
}

// majorityUp lists the backends a majority of proxies report up. It is false until
// the leader holds fresh reports from a majority of the members.
func (n *Node) majorityUp(ls *leaderState, now time.Time) ([]string, bool) {
	st := n.settings()
	maj := n.memberCount()/2 + 1
	fresh := now.Add(-3 * st.Probe.Interval)
	if ls.freshReports(fresh) < maj {
		return nil, false
	}
	var out []string
	for _, r := range n.fsm.BackendRows() {
		if _, up := ls.probeCounts(r.ID, st.Probe.FailRounds, fresh); up >= maj {
			out = append(out, r.ID)
		}
	}
	return out, true
}

// evalAgents commits the changes the fence agents' renewals show: lease state,
// storage check state, Dovecot's anvil PID and the ssl doveadm listener.
func (n *Node) evalAgents(ctx context.Context, ls *leaderState, now time.Time) {
	for _, r := range n.fsm.BackendRows() {
		ls.mu.Lock()
		rec := ls.agents[r.ID]
		var report AgentReport
		var until, listed time.Time
		if rec != nil {
			report, until, listed = rec.report, rec.until, rec.listed()
		}
		ls.mu.Unlock()
		if rec == nil {
			continue
		}
		valid := now.Before(until)
		switch {
		case valid && r.Lease != LeaseValid:
			if res, _, err := n.apply(ctx, command{Op: opBackendLease, B: &backendCmd{ID: r.ID, Value: LeaseValid, At: now}}); err == nil && res.DeadCleared {
				n.log.Info("backend's fence agent holds a lease again and its dead mark is cleared", "backend", r.ID, "dead_by", res.DeadBy)
			}
		case !valid && r.Lease == LeaseValid:
			if n.commitB(ctx, opBackendLease, backendCmd{ID: r.ID, Value: LeaseExpired, At: until}) == nil {
				n.log.Warn("backend's fence lease expired", "backend", r.ID)
			}
		}
		if !valid {
			continue
		}
		switch st := storageState(report.Storage.State); {
		case st != "" && st != r.Storage:
			at := report.Storage.Since
			if at.IsZero() {
				at = now
			}
			if n.commitB(ctx, opBackendStorage, backendCmd{ID: r.ID, Value: st, At: at}) != nil {
				break
			}
			if st == StorageFailing {
				n.log.Warn("backend's storage check fails", "backend", r.ID, "state", report.Storage.State, "since", report.Storage.Since, "err", report.Storage.Error[:min(len(report.Storage.Error), reportTextLog)])
			} else {
				n.log.Info("backend's storage check passes again", "backend", r.ID)
			}
		}
		n.recordSees(ctx, ls, r.ID, report.Storage, listed, now)
		if report.Dovecot != "" && report.Dovecot != r.Dovecot {
			if n.commitB(ctx, opBackendDovecot, backendCmd{ID: r.ID, Value: report.Dovecot}) == nil && r.Dovecot != "" {
				n.log.Warn("Dovecot restarted on the backend", "backend", r.ID, "anvil_pid", report.Dovecot, "was", r.Dovecot)
			}
		}
		if report.ID != "" && report.Listener != r.Listener {
			_ = n.commitB(ctx, opBackendListen, backendCmd{ID: r.ID, Value: report.Listener})
		}
	}
}

func storageState(s string) string {
	switch s {
	case StorageReportOK:
		return StorageOK
	case StorageReportStalled, StorageReportFailed:
		return StorageFailing
	}
	return ""
}

// evalHealth marks a backend down once a majority of proxies have seen it down for
// backend.probe.fail_rounds rounds and its fence lease has lapsed or its storage
// check fails, and up again once a majority see it up and neither holds.
func (n *Node) evalHealth(ctx context.Context, ls *leaderState, now time.Time) {
	st := n.settings()
	maj := n.memberCount()/2 + 1
	fresh := now.Add(-3 * st.Probe.Interval)
	for _, r := range n.fsm.BackendRows() {
		down, up := ls.probeCounts(r.ID, st.Probe.FailRounds, fresh)
		failing := r.Storage == StorageFailing
		switch {
		case r.Health == HealthUp && down >= maj && (r.Lease != LeaseValid || failing):
			if n.commitB(ctx, opBackendHealth, backendCmd{ID: r.ID, Value: HealthDown, At: now}) == nil {
				n.log.Warn("backend marked down", "backend", r.ID, "proxies_down", down, "lease", r.Lease, "storage", r.Storage)
			}
		case r.Health == HealthDown && up >= maj && r.Lease != LeaseExpired && !failing:
			if n.commitB(ctx, opBackendHealth, backendCmd{ID: r.ID, Value: HealthUp, At: now}) == nil {
				n.log.Info("backend marked up", "backend", r.ID, "proxies_up", up)
			}
		}
	}
}

// StorageStalled reports whether the storage check fails on any backend whose fence
// agent holds a valid lease. A backend whose agent went away keeps its last storage
// state, which no longer counts.
func (n *Node) StorageStalled() bool {
	return slices.ContainsFunc(n.fsm.BackendRows(), storageFails)
}

// candidates are the backends first contact and moves may pick in group: up, active,
// still in the configuration or DNS, and in a storage pool.
func candidates(rows []BackendRow, group, except string) []Candidate {
	var out []Candidate
	for _, r := range rows {
		if r.Health == HealthUp && r.Admin == AdminActive && r.Present && r.Group == group && r.ID != except && r.Storage != StorageFailing && r.Pool != "" {
			out = append(out, Candidate{ID: r.ID, Weight: r.Weight})
		}
	}
	return out
}

// evalFailover moves a down backend's users once its fence lease has been expired for
// two TTLs and the confirmer reports it dead. Nothing happens while its pool's
// storage is stalled, unless confirm-dead names a backend of a stalled pool that has
// a mirror; its users then move to the mirror pool.
func (n *Node) evalFailover(ctx context.Context, ls *leaderState, now time.Time) {
	st := n.settings()
	ttl := n.ttl()
	rows := n.fsm.BackendRows()
	for _, r := range rows {
		if r.Admin == AdminMaintenance || r.Admin == AdminRemoved {
			continue
		}
		stall := r.Dead && n.mirroredStall(rows, r.ID)
		if !stall && (r.Health != HealthDown || r.Lease != LeaseExpired) {
			continue
		}
		if !stall && (n.failoverStalled(rows, r.ID) || now.Before(r.LeaseSince.Add(2*ttl))) {
			continue
		}
		if !r.Dead {
			c := n.confirmer(st)
			if c == nil {
				continue
			}
			if !n.confirmed(ctx, ls, c, r, now) {
				continue
			}
			if err := n.commitB(ctx, opBackendDead, backendCmd{ID: r.ID, Value: c.Name()}); err != nil {
				continue
			}
			n.log.Warn("backend confirmed dead; its users move", "backend", r.ID, "confirmer", c.Name())
			r.Dead, r.DeadBy = true, c.Name()
		}
		counted := slices.ContainsFunc(n.fsm.Moves(), func(m Move) bool {
			return m.From == r.ID && m.Reason == ReasonFailover && !m.Created.Before(r.HealthSince)
		})
		if n.queueFailover(ctx, rows, r, now) > 0 {
			ls.mu.Lock()
			first := !ls.failedOver[r.ID].Equal(r.HealthSince)
			ls.failedOver[r.ID] = r.HealthSince
			ls.mu.Unlock()
			if first && !counted {
				n.m.failover(r.DeadBy)
			}
		}
	}
}

// confirmed reports whether the confirmer's last answer for r's down period is dead.
// It starts a run in the background when one is due and none is in flight, so a slow
// confirmer never holds the leader loop.
func (n *Node) confirmed(ctx context.Context, ls *leaderState, c Confirmer, r BackendRow, now time.Time) bool {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	cr := ls.confirms[r.ID]
	if cr == nil || !cr.since.Equal(r.HealthSince) {
		cr = &confirmRun{since: r.HealthSince, running: cr != nil && cr.running}
		ls.confirms[r.ID] = cr
	}
	if cr.done {
		cr.done = false
		if cr.err == nil {
			cr.logged = ""
			return cr.dead
		}
		if msg := cr.err.Error(); msg != cr.logged {
			cr.logged = msg
			n.log.Warn("the confirmer could not settle whether the backend is dead; it waits for confirm-dead", "backend", r.ID,
				"confirmer", c.Name(), "err", cr.err)
		}
	}
	if cr.running || now.Before(cr.next) {
		return false
	}
	cr.running, cr.next = true, now.Add(c.Retry())
	var renewed time.Time
	if rec := ls.agents[r.ID]; rec != nil {
		renewed = rec.renewed
	}
	if ls.wg != nil {
		ls.wg.Add(1)
	}
	go func() {
		if ls.wg != nil {
			defer ls.wg.Done()
		}
		cctx, cancel := context.WithTimeout(ctx, commandTimeout)
		dead, err := c.Confirm(cctx, r.ID, r.HealthSince, renewed)
		cancel()
		ls.mu.Lock()
		cr.running, cr.done, cr.dead, cr.err = false, true, dead, err
		if cur := ls.confirms[r.ID]; cur != cr {
			cur.running = false
		}
		ls.mu.Unlock()
	}()
	return false
}

// failoverDest is where failover may send one user of a dead backend: the backend its
// database fields pin it to, or else its group, the candidates of that, and the
// failover moves metric's target label for them.
type failoverDest struct {
	pin, group string
	cands      []Candidate
	target     string
}

// allows reports whether the user's fields allow backend id: the pin, or a backend of
// the group.
func (d failoverDest) allows(byID map[string]BackendRow, id string) bool {
	if d.pin != "" {
		return id == d.pin
	}
	b, ok := byID[id]
	return ok && b.Group == d.group
}

// failoverDest gives where failover may send user off the dead backend r, by its
// database fields as RouteWant last saw them: the backend they pin it to when that
// backend takes users and failover reaches it, or else failover's candidates in their
// group, r's group when there is no record. Failover reaches r's storage pool, and the
// pool's mirror when no backend of the pool can take the users. groups caches each
// group's destination.
func (n *Node) failoverDest(byID map[string]BackendRow, rows []BackendRow, groups map[string]failoverDest, r BackendRow, user string) failoverDest {
	d := failoverDest{group: r.Group}
	if w, ok := n.fsm.wantOf(user); ok {
		d.group, d.pin = w.Group, w.Backend
	}
	if d.pin != "" {
		if t, ok := byID[d.pin]; d.pin != r.ID && usableTarget(t, ok) {
			if target, ok := n.failoverReaches(rows, r, d.pin); ok {
				d.cands, d.target = []Candidate{{ID: d.pin, Weight: t.Weight}}, target
			}
		}
		return d
	}
	g, ok := groups[d.group]
	if !ok {
		g.cands, g.target = n.failoverCandidates(rows, r, d.group)
		groups[d.group] = g
	}
	d.cands, d.target = g.cands, g.target
	return d
}

// failoverKeeps reports whether failover leaves a user's move m as it is wherever the
// user's database fields send it: a move that runs, or an admin or database-field move
// that copies no mail and whose target still takes users.
func (n *Node) failoverKeeps(m Move, byID map[string]BackendRow) bool {
	t, known := byID[m.To]
	return m.Running() || (m.Reason == ReasonAdmin || m.Reason == ReasonWant) && usableTarget(t, known) && !n.betweenPools(m)
}

// queueFailover queues a move for every user of a dead backend to where failoverDest
// sends it. It sends a queued move elsewhere when its target is not one of those. It
// leaves a move that copies mail, which cancelDeadCopies cancels, a move that runs, an
// admin or database-field move whose target still takes users, and a user with nowhere
// to go, whose queued failover, drain, flush or rebalance move it cancels when the
// fields rule its target out. A cancel or a redirect applies only to the move it read.
// It returns how many moves it queued.
func (n *Node) queueFailover(ctx context.Context, rows []BackendRow, r BackendRow, now time.Time) int {
	byID := map[string]BackendRow{}
	for _, b := range rows {
		byID[b.ID] = b
	}
	groups := map[string]failoverDest{}
	reqs, redirect := map[string][]MoveRequest{}, map[string][]MoveRequest{}
	var drop []Move
	for _, u := range n.fsm.Users(r.ID) {
		d := n.failoverDest(byID, rows, groups, r, u)
		m, busy := n.fsm.Move(u)
		switch {
		case busy && n.betweenPools(m):
		case busy && (n.failoverKeeps(m, byID) || slices.ContainsFunc(d.cands, func(c Candidate) bool { return c.ID == m.To })):
		case len(d.cands) == 0:
			if busy && (m.Reason == ReasonFailover || bulkReason(m.Reason)) && !d.allows(byID, m.To) {
				drop = append(drop, m)
			}
		case !busy:
			to, _ := Pick(u, d.cands)
			reqs[d.target] = append(reqs[d.target], MoveRequest{User: u, To: to, Reason: ReasonFailover})
		default:
			to, _ := Pick(u, d.cands)
			redirect[d.target] = append(redirect[d.target], MoveRequest{User: u, To: to, Reason: ReasonFailover, Replaces: m.Created})
		}
	}
	for _, m := range drop {
		n.cancelMove(ctx, m, now)
	}
	total := 0
	for _, target := range []string{targetPool, targetMirror} {
		q, _ := n.queueMoves(ctx, reqs[target], now)
		rq, replaced, _ := n.queueReqs(ctx, redirect[target], now, true)
		for range replaced {
			n.m.moveResult(moveCancelled)
		}
		n.m.failoverMoves(target, q+rq)
		total += q + rq
	}
	return total
}

// confirmer is the one failover.confirm names; manual has none.
func (n *Node) confirmer(st *Settings) Confirmer {
	if n.conf != nil {
		return n.conf
	}
	switch st.Failover.Confirm {
	case config.ConfirmCommand:
		return &commandConfirmer{path: st.Failover.Command}
	case config.ConfirmKubernetes:
		return n.kubeConfirmer(st.Failover.Kubernetes.Namespace)
	}
	return nil
}

func backendOf(r BackendRow) route.Backend { return route.Backend{ID: r.ID, Address: r.Address} }
