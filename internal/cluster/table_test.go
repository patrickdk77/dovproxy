package cluster

import (
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

// tableLog is an FSM with two backends, alice on b1 and the signals it sent.
type tableLog struct {
	fsmLog
	flushes []string
	kicks   []string
	changes []Change
}

func newTableLog(t *testing.T) *tableLog {
	l := &tableLog{fsmLog: fsmLog{f: NewFSM()}}
	l.f.OnFlush = func(b, r string) { l.flushes = append(l.flushes, b+":"+r) }
	l.f.OnKick = func(u string) { l.kicks = append(l.kicks, u) }
	l.f.OnChange = func(c []Change) { l.changes = append(l.changes, c...) }
	for _, id := range []string{"b1", "b2"} {
		l.ok(t, command{Op: opBackendConf, B: &backendCmd{ID: id, Address: "192.0.2.1" + id[1:], Weight: 1, Source: SourceConfig, Present: true, At: t0}})
	}
	l.ok(t, command{Op: opAssign, User: "alice@example.com", Backend: "b1"})
	l.changes = nil
	return l
}

func (l *tableLog) ok(t *testing.T, c command) *Result {
	t.Helper()
	r := l.apply(t, c)
	if r.Err != "" {
		t.Fatalf("%s: %s", c.Op, r.Err)
	}
	return r
}

func (l *tableLog) refused(t *testing.T, c command, want string) {
	t.Helper()
	if r := l.apply(t, c); !strings.Contains(r.Err, want) {
		t.Fatalf("%s: error %q, want %q", c.Op, r.Err, want)
	}
}

func (l *tableLog) row(t *testing.T, id string) BackendRow {
	t.Helper()
	r, ok := l.f.Backend(id)
	if !ok {
		t.Fatalf("backend %s is not in the table", id)
	}
	return r
}

func bc(op, id string, set func(*backendCmd)) command {
	b := &backendCmd{ID: id, At: t0}
	if set != nil {
		set(b)
	}
	return command{Op: op, B: b}
}

func TestTableBackendConf(t *testing.T) {
	l := newTableLog(t)
	r := l.row(t, "b1")
	if r.Admin != AdminActive || r.Health != HealthDown || !r.HealthSince.Equal(t0) || r.Lease != LeaseNone || r.Storage != StorageUnknown || !r.Present || r.Source != SourceConfig {
		t.Fatalf("new row %+v, want it down until a majority of proxies probe it up", r)
	}
	l.ok(t, bc(opBackendConf, "b1", func(b *backendCmd) {
		b.Address, b.Group, b.Weight, b.Source, b.Present = "192.0.2.11", "archive", 3, SourceConfig, true
	}))
	if len(l.flushes) != 0 {
		t.Fatalf("flushes %v with the address unchanged", l.flushes)
	}
	l.ok(t, bc(opBackendConf, "b1", func(b *backendCmd) {
		b.Address, b.Group, b.Weight, b.Source, b.Present = "192.0.2.99", "archive", 3, SourceConfig, true
	}))
	if r := l.row(t, "b1"); r.Address != "192.0.2.99" || r.Group != "archive" || r.Weight != 3 {
		t.Fatalf("updated row %+v", r)
	}
	if !slices.Equal(l.flushes, []string{"b1:address"}) {
		t.Fatalf("flushes %v, want one for b1's new address", l.flushes)
	}
	l.flushes = nil
	l.ok(t, bc(opBackendConf, "b1", func(b *backendCmd) {
		b.Address, b.Group, b.Weight, b.Source, b.Present = "192.0.2.99", "archive", 3, SourceDNS, true
	}))
	if r := l.row(t, "b1"); r.Source != SourceDNS {
		t.Fatalf("a row named by backend.dns after backend.static keeps source %s", r.Source)
	}
	l.ok(t, bc(opBackendConf, "b1", func(b *backendCmd) {
		b.Address, b.Group, b.Weight, b.Source, b.Present = "192.0.2.99", "archive", 3, SourceConfig, true
	}))
	l.ok(t, bc(opBackendWeight, "b1", func(b *backendCmd) { b.Weight = 5 }))
	l.ok(t, bc(opBackendConf, "b1", func(b *backendCmd) { b.Address, b.Weight, b.Source, b.Present = "192.0.2.99", 2, SourceConfig, true }))
	if r := l.row(t, "b1"); r.Weight != 5 || !r.WeightAdmin {
		t.Fatalf("the config changed an admin weight: %+v", r)
	}
	l.ok(t, bc(opBackendConf, "b1", func(b *backendCmd) { b.Source = SourceConfig }))
	if r := l.row(t, "b1"); r.Present {
		t.Fatal("a backend with users that left the config is still present")
	}
	l.ok(t, bc(opBackendConf, "b2", func(b *backendCmd) { b.Source = SourceDNS }))
	if r := l.row(t, "b2"); !r.Present {
		t.Fatal("a config backend left on a DNS change")
	}
	l.ok(t, bc(opBackendConf, "b2", func(b *backendCmd) { b.Source = SourceConfig }))
	if _, ok := l.f.Backend("b2"); ok {
		t.Fatal("a backend with no users that left the config stays")
	}
}

func TestTableAddRemove(t *testing.T) {
	l := newTableLog(t)
	l.ok(t, bc(opBackendAdd, "b3", func(b *backendCmd) { b.Address = "192.0.2.13" }))
	if r := l.row(t, "b3"); r.Source != SourceCLI || r.Weight != 1 || r.Admin != AdminActive {
		t.Fatalf("added row %+v", r)
	}
	l.refused(t, bc(opBackendAdd, "b3", func(b *backendCmd) { b.Address = "192.0.2.13" }), "already exists")
	l.refused(t, bc(opBackendRemove, "b1", nil), "still has 1 users")
	l.ok(t, bc(opBackendRemove, "b3", nil))
	if _, ok := l.f.Backend("b3"); ok {
		t.Fatal("a removed CLI backend stays")
	}
	l.ok(t, bc(opBackendRemove, "b2", nil))
	if r := l.row(t, "b2"); r.Admin != AdminRemoved {
		t.Fatalf("a removed config backend is %s", r.Admin)
	}
	l.ok(t, bc(opBackendAdmin, "b2", func(b *backendCmd) { b.Value = AdminActive }))
	l.ok(t, command{Op: opMoveQueue, M: &moveCmd{Queue: []MoveRequest{{User: "alice@example.com", To: "b2"}}, At: t0}})
	if r := l.ok(t, bc(opBackendRemove, "b2", nil)); r.Canceled != 1 {
		t.Fatalf("remove canceled %d moves, want alice's queued move to b2", r.Canceled)
	}
	if _, ok := l.f.Move("alice@example.com"); ok {
		t.Fatal("a queued move to a removed backend stays")
	}
	l.ok(t, bc(opBackendAdd, "b4", func(b *backendCmd) { b.Address = "192.0.2.14" }))
	l.ok(t, command{Op: opMoveQueue, M: &moveCmd{Queue: []MoveRequest{{User: "alice@example.com", To: "b4"}}, At: t0}})
	l.ok(t, mc(opMoveStart, "alice@example.com", t0, t0))
	l.refused(t, bc(opBackendRemove, "b4", nil), "in progress")
	l.refused(t, bc(opBackendRemove, "b9", nil), "not in the table")
}

func TestTableAdminWeightHealthLeaseStorage(t *testing.T) {
	l := newTableLog(t)
	for _, s := range []string{AdminDraining, AdminMaintenance, AdminActive} {
		l.ok(t, bc(opBackendAdmin, "b1", func(b *backendCmd) { b.Value = s }))
		if r := l.row(t, "b1"); r.Admin != s {
			t.Fatalf("admin %s", r.Admin)
		}
	}
	l.refused(t, bc(opBackendAdmin, "b1", func(b *backendCmd) { b.Value = AdminRemoved }), "not active")
	l.refused(t, bc(opBackendWeight, "b1", func(b *backendCmd) { b.Weight = 0 }), "greater than zero")

	l.ok(t, bc(opBackendHealth, "b1", func(b *backendCmd) { b.Value = HealthUp }))
	l.refused(t, bc(opBackendDead, "b1", func(b *backendCmd) { b.Value = "manual" }), "only a down backend")
	l.ok(t, bc(opBackendHealth, "b1", func(b *backendCmd) { b.Value = HealthDown; b.At = t0.Add(time.Second) }))
	if r := l.row(t, "b1"); r.Health != HealthDown || !r.HealthSince.Equal(t0.Add(time.Second)) {
		t.Fatalf("down: %+v", r)
	}
	l.ok(t, bc(opBackendHealth, "b1", func(b *backendCmd) { b.Value = HealthDown }))
	l.refused(t, bc(opBackendDead, "b1", func(b *backendCmd) { b.Value = "manual" }), "fence lease none")
	l.ok(t, bc(opBackendLease, "b1", func(b *backendCmd) { b.Value = LeaseExpired }))
	l.ok(t, bc(opBackendDead, "b1", func(b *backendCmd) { b.Value = "manual" }))
	if r := l.row(t, "b1"); !r.Dead || r.DeadBy != "manual" {
		t.Fatalf("dead: %+v", r)
	}
	l.ok(t, bc(opBackendHealth, "b1", func(b *backendCmd) { b.Value = HealthUp }))
	if r := l.row(t, "b1"); r.Dead || r.Health != HealthUp {
		t.Fatalf("a backend that is up again is still dead: %+v", r)
	}
	if !slices.Equal(l.flushes, []string{"b1:backend"}) {
		t.Fatalf("flushes %v, want one when b1 left up", l.flushes)
	}

	l.flushes = nil
	l.ok(t, bc(opBackendLease, "b1", func(b *backendCmd) { b.Value = LeaseValid }))
	l.ok(t, bc(opBackendLease, "b1", func(b *backendCmd) { b.Value = LeaseExpired; b.At = t0.Add(time.Minute) }))
	if r := l.row(t, "b1"); r.Lease != LeaseExpired || !r.LeaseSince.Equal(t0.Add(time.Minute)) {
		t.Fatalf("lease %+v", r)
	}
	l.refused(t, bc(opBackendLease, "b1", func(b *backendCmd) { b.Value = LeaseNone }), "not valid or expired")
	l.ok(t, bc(opBackendStorage, "b1", func(b *backendCmd) { b.Value = StorageOK }))
	l.ok(t, bc(opBackendStorage, "b1", func(b *backendCmd) { b.Value = StorageFailing }))
	l.ok(t, bc(opBackendStorage, "b1", func(b *backendCmd) { b.Value = StorageFailing }))
	l.ok(t, bc(opBackendStorage, "b1", func(b *backendCmd) { b.Value = StorageOK }))
	if !slices.Equal(l.flushes, []string{"b1:storage"}) {
		t.Fatalf("flushes %v, want one when b1's storage started failing", l.flushes)
	}

	l.flushes = nil
	for _, v := range []string{"100", "100", "200"} {
		l.ok(t, bc(opBackendDovecot, "b1", func(b *backendCmd) { b.Value = v }))
	}
	l.refused(t, bc(opBackendDovecot, "b1", nil), "needs a value")
	l.ok(t, bc(opFlushCache, "b2", nil))
	if !slices.Equal(l.flushes, []string{"b1:restart", "b2:flush"}) {
		t.Fatalf("flushes %v, want b1:restart once and b2:flush", l.flushes)
	}
	l.ok(t, command{Op: opKick, User: "Alice@Example.com"})
	if !slices.Equal(l.kicks, []string{"alice@example.com"}) {
		t.Fatalf("kicks %v", l.kicks)
	}
	l.refused(t, command{Op: opKick}, "needs a user")
}

func mc(op, user string, at time.Time, deadline time.Time) command {
	return command{Op: op, User: user, M: &moveCmd{At: at, Deadline: deadline, NotBefore: deadline}}
}

func (l *tableLog) assignment(t *testing.T, user string) Assignment {
	t.Helper()
	a, ok := l.f.Get(user)
	if !ok {
		t.Fatalf("%s has no assignment", user)
	}
	return a
}

func TestTableMoveSteps(t *testing.T) {
	l := newTableLog(t)
	l.ok(t, command{Op: opAssign, User: "bob@example.com", Backend: "b2"})
	r := l.ok(t, command{Op: opMoveQueue, M: &moveCmd{At: t0, Queue: []MoveRequest{
		{User: "alice@example.com", To: "b2", Reason: ReasonAdmin},
		{User: "bob@example.com", To: "b2"},
		{User: "nobody@example.com", To: "b2"},
		{User: "alice@example.com", To: "b2"},
		{User: "bob@example.com", To: "b9"},
	}}})
	if r.Queued != 1 {
		t.Fatalf("queued %d, want only alice", r.Queued)
	}
	if a := l.assignment(t, "alice@example.com"); a != (Assignment{"b1", 1, StateActive}) {
		t.Fatalf("a queued move changed the assignment: %+v", a)
	}
	l.refused(t, command{Op: opSet, User: "alice@example.com", Backend: "b2"}, "already assigned to b1")
	l.refused(t, mc(opMoveKick, "alice@example.com", t0, t0), "not stop")
	l.refused(t, mc(opMoveActivate, "alice@example.com", t0, t0), "cannot activate")

	l.changes = nil
	l.ok(t, mc(opMoveStart, "alice@example.com", t0, t0.Add(30*time.Second)))
	if a := l.assignment(t, "alice@example.com"); a != (Assignment{"b1", 2, StateMoving}) {
		t.Fatalf("after start %+v", a)
	}
	m, _ := l.f.Move("alice@example.com")
	if m.Step != StepStop || m.Epoch != 2 || m.Index != l.idx || !m.Deadline.Equal(t0.Add(30*time.Second)) || m.From != "b1" || m.To != "b2" {
		t.Fatalf("move after start %+v", m)
	}
	l.refused(t, mc(opMoveStart, "alice@example.com", t0, t0), "cannot start")
	l.refused(t, mc(opMoveActivate, "alice@example.com", t0, t0), "cannot activate")
	l.ok(t, mc(opMoveKick, "alice@example.com", t0, t0.Add(time.Minute)))
	l.refused(t, mc(opMoveDone, "alice@example.com", t0, t0), "not activate")
	l.ok(t, mc(opMoveActivate, "alice@example.com", t0, t0.Add(time.Minute)))
	if a := l.assignment(t, "alice@example.com"); a != (Assignment{"b2", 3, StateActive}) {
		t.Fatalf("after activate %+v", a)
	}
	if m, _ := l.f.Move("alice@example.com"); m.Step != StepActivate || m.Index != l.idx || m.Epoch != 3 {
		t.Fatalf("move after activate %+v", m)
	}
	l.refused(t, mc(opMoveRollback, "alice@example.com", t0, t0), "cannot roll back")
	l.ok(t, mc(opMoveDone, "alice@example.com", t0, t0))
	if _, ok := l.f.Move("alice@example.com"); ok {
		t.Fatal("a finished move stays")
	}
	if len(l.changes) != 2 || l.changes[0].New.State != StateMoving || l.changes[1].New.Backend != "b2" {
		t.Fatalf("changes %+v", l.changes)
	}
	if c := l.f.Counts(); c["b2"] != 2 || c["b1"] != 0 {
		t.Fatalf("counts %v", c)
	}
}

func TestTableMoveRollbackCancelAndDeadSource(t *testing.T) {
	l := newTableLog(t)
	l.ok(t, command{Op: opMoveQueue, M: &moveCmd{At: t0, Queue: []MoveRequest{{User: "alice@example.com", To: "b2"}}}})
	l.ok(t, mc(opMoveStart, "alice@example.com", t0, t0))
	l.ok(t, mc(opMoveKick, "alice@example.com", t0, t0))
	retry := t0.Add(5 * time.Minute)
	l.ok(t, command{Op: opMoveRollback, User: "alice@example.com", M: &moveCmd{At: t0, NotBefore: retry}})
	if a := l.assignment(t, "alice@example.com"); a != (Assignment{"b1", 3, StateActive}) {
		t.Fatalf("after rollback %+v", a)
	}
	m, _ := l.f.Move("alice@example.com")
	if m.Step != StepQueued || m.Tries != 1 || !m.NotBefore.Equal(retry) || m.Epoch != 3 {
		t.Fatalf("move after rollback %+v", m)
	}
	l.ok(t, mc(opMoveCancel, "alice@example.com", t0, t0))
	if _, ok := l.f.Move("alice@example.com"); ok {
		t.Fatal("a canceled move stays")
	}
	l.ok(t, command{Op: opMoveQueue, M: &moveCmd{At: t0, Queue: []MoveRequest{{User: "alice@example.com", To: "b2", Reason: ReasonFailover}}}})
	l.ok(t, mc(opMoveStart, "alice@example.com", t0, t0))
	l.refused(t, mc(opMoveCancel, "alice@example.com", t0, t0), "cannot be canceled")
	l.refused(t, mc(opMoveActivate, "alice@example.com", t0, t0), "cannot activate")
	l.ok(t, bc(opBackendHealth, "b1", func(b *backendCmd) { b.Value = HealthDown }))
	l.ok(t, bc(opBackendLease, "b1", func(b *backendCmd) { b.Value = LeaseExpired }))
	l.ok(t, bc(opBackendDead, "b1", func(b *backendCmd) { b.Value = "manual" }))
	l.ok(t, mc(opMoveActivate, "alice@example.com", t0, t0))
	if a := l.assignment(t, "alice@example.com"); a != (Assignment{"b2", 5, StateActive}) {
		t.Fatalf("a move off a dead and down backend did not activate from stop: %+v", a)
	}
}

// A request may take the place of a move that has not started, never of a running one.
func TestTableQueueReplacesAWaitingMove(t *testing.T) {
	l := newTableLog(t)
	l.ok(t, bc(opBackendAdd, "b3", func(b *backendCmd) { b.Address = "192.0.2.13" }))
	q := func(to string, replace bool) *Result {
		return l.ok(t, command{Op: opMoveQueue, M: &moveCmd{At: t0.Add(time.Minute), Replace: replace, Queue: []MoveRequest{{User: "alice@example.com", To: to, Reason: ReasonAdmin}}}})
	}
	l.ok(t, command{Op: opMoveQueue, M: &moveCmd{At: t0, Queue: []MoveRequest{{User: "alice@example.com", To: "b2", Reason: ReasonWant}}}})
	if r := q("b3", false); r.Queued != 0 {
		t.Fatal("a request without replace took the place of a queued move")
	}
	if r := q("b2", true); r.Queued != 0 || r.Replaced != 0 {
		t.Fatalf("a request to the same target replaced the move: %+v", r)
	}
	if r := q("b3", true); r.Queued != 1 || r.Replaced != 1 {
		t.Fatalf("replace %+v", r)
	}
	if m, _ := l.f.Move("alice@example.com"); m.To != "b3" || m.Reason != ReasonAdmin || !m.NotBefore.Equal(t0.Add(time.Minute)) || m.Step != StepQueued {
		t.Fatalf("the replaced move %+v", m)
	}
	l.ok(t, mc(opMoveStart, "alice@example.com", t0, t0))
	if r := q("b2", true); r.Replaced != 0 {
		t.Fatal("a request replaced a running move")
	}
}

// A cancel that names a move by its Created time leaves a move that took its place.
func TestTableCancelLeavesAMoveThatTookItsPlace(t *testing.T) {
	l := newTableLog(t)
	t1 := t0.Add(time.Minute)
	l.ok(t, command{Op: opMoveQueue, M: &moveCmd{At: t0, Queue: []MoveRequest{{User: "alice@example.com", To: "b2", Reason: ReasonFailover}}}})
	l.ok(t, command{Op: opMoveQueue, M: &moveCmd{At: t1, Replace: true, Queue: []MoveRequest{{User: "alice@example.com", To: "b2", Reason: ReasonAdmin, Replaces: t0}}}})
	l.refused(t, command{Op: opMoveCancel, User: "alice@example.com", M: &moveCmd{At: t1, Created: t0}}, "not the one the cancel names")
	if m, _ := l.f.Move("alice@example.com"); m.Reason != ReasonAdmin || !m.Created.Equal(t1) {
		t.Fatalf("the move after a cancel that named the one it replaced: %+v", m)
	}
	l.ok(t, command{Op: opMoveCancel, User: "alice@example.com", M: &moveCmd{At: t1, Created: t1}})
	if m, ok := l.f.Move("alice@example.com"); ok {
		t.Fatalf("a cancel that named the move left it: %+v", m)
	}
}

// A start that names a queued move by its Created time starts only that move: a move
// that took its place stays queued.
func TestTableStartLeavesAMoveThatTookItsPlace(t *testing.T) {
	l := newTableLog(t)
	l.ok(t, bc(opBackendAdd, "b3", func(b *backendCmd) { b.Address = "192.0.2.13" }))
	t1 := t0.Add(time.Minute)
	l.ok(t, command{Op: opMoveQueue, M: &moveCmd{At: t0, Queue: []MoveRequest{{User: "alice@example.com", To: "b2", Reason: ReasonDrain}}}})
	l.ok(t, command{Op: opMoveQueue, M: &moveCmd{At: t1, Replace: true, Queue: []MoveRequest{{User: "alice@example.com", To: "b3", Reason: ReasonAdmin}}}})
	l.refused(t, command{Op: opMoveStart, User: "alice@example.com", M: &moveCmd{At: t1, Created: t0}}, "not the one the start names")
	if m, _ := l.f.Move("alice@example.com"); m.Step != StepQueued || m.To != "b3" || !m.Created.Equal(t1) {
		t.Fatalf("the move after a start that named the one it replaced: %+v", m)
	}
	if a := l.assignment(t, "alice@example.com"); a.State != StateActive || a.Epoch != 1 {
		t.Fatalf("alice %+v after a refused start, want active at epoch 1", a)
	}
	l.ok(t, command{Op: opMoveStart, User: "alice@example.com", M: &moveCmd{At: t1, Created: t1}})
	if m, _ := l.f.Move("alice@example.com"); m.Step != StepStop || m.To != "b3" {
		t.Fatalf("a start that named the move: %+v", m)
	}
}

// A request that names the move it replaces takes the place of that move only, to
// whichever backend, and queues when the user has no move left.
func TestTableReplaceNamesItsMove(t *testing.T) {
	l := newTableLog(t)
	l.ok(t, bc(opBackendAdd, "b3", func(b *backendCmd) { b.Address = "192.0.2.13" }))
	q := func(at time.Time, to string, replaces time.Time) *Result {
		return l.ok(t, command{Op: opMoveQueue, M: &moveCmd{At: at, Replace: true, Queue: []MoveRequest{{User: "alice@example.com", To: to, Reason: ReasonAdmin, Replaces: replaces}}}})
	}
	l.ok(t, command{Op: opMoveQueue, M: &moveCmd{At: t0, Queue: []MoveRequest{{User: "alice@example.com", To: "b2", Reason: ReasonFailover}}}})
	if r := q(t0.Add(time.Minute), "b3", t0.Add(time.Second)); r.Queued != 0 || r.Replaced != 0 {
		t.Fatalf("a request naming another move replaced the queued one: %+v", r)
	}
	if r := q(t0.Add(time.Minute), "b2", t0); r.Queued != 1 || r.Replaced != 1 {
		t.Fatalf("a request naming the queued move, to its target: %+v", r)
	}
	if m, _ := l.f.Move("alice@example.com"); m.To != "b2" || m.Reason != ReasonAdmin || !m.Created.Equal(t0.Add(time.Minute)) {
		t.Fatalf("the move that took the place of the one named %+v", m)
	}
	l.ok(t, command{Op: opMoveCancel, User: "alice@example.com", M: &moveCmd{At: t0}})
	if r := q(t0.Add(2*time.Minute), "b3", t0); r.Queued != 1 || r.Replaced != 0 {
		t.Fatalf("a request naming a move that is gone: %+v", r)
	}
}

func TestTableSnapshotKeepsBackendsAndMoves(t *testing.T) {
	l := newTableLog(t)
	l.ok(t, bc(opBackendHealth, "b2", func(b *backendCmd) { b.Value = HealthDown }))
	l.ok(t, command{Op: opMoveQueue, M: &moveCmd{At: t0, Queue: []MoveRequest{{User: "alice@example.com", To: "b2"}}}})
	l.ok(t, command{Op: opWant, User: "Alice@Example.com", W: &wantRec{Backend: "b1"}})
	l.ok(t, command{Op: opWant, User: "bob@example.com", W: &wantRec{}})
	if w, ok := l.f.wantOf("alice@example.com"); !ok || w.Backend != "b1" {
		t.Fatalf("alice's fields %+v %v", w, ok)
	}
	snap, err := l.f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &bufSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	f := NewFSM()
	if err := f.Restore(io.NopCloser(&sink.Buffer)); err != nil {
		t.Fatal(err)
	}
	if r, _ := f.Backend("b2"); r.Health != HealthDown {
		t.Fatalf("restored b2 %+v", r)
	}
	if m, ok := f.Move("alice@example.com"); !ok || m.To != "b2" {
		t.Fatalf("restored move %+v %v", m, ok)
	}
	if w, ok := f.wantOf("alice@example.com"); !ok || w.Backend != "b1" {
		t.Fatalf("restored fields %+v %v", w, ok)
	}
	if _, ok := f.wantOf("bob@example.com"); !ok {
		t.Fatal("an empty record did not survive the snapshot")
	}
	if v := f.agentView("b1", 1); !v.Reset {
		t.Fatal("a watch from before the snapshot got a delta")
	}
}

func TestChangeLogSince(t *testing.T) {
	l := newTableLog(t)
	base := l.idx
	l.ok(t, command{Op: opAssign, User: "bob@example.com", Backend: "b2"})
	l.ok(t, command{Op: opImport, Backend: "b1", Users: []string{"carol@example.net", "dave@example.com"}})
	l.ok(t, command{Op: opMoveQueue, M: &moveCmd{At: t0, Queue: []MoveRequest{{User: "carol@example.net", To: "b2"}}}})
	l.ok(t, mc(opMoveStart, "carol@example.net", t0, t0))
	v := l.f.agentView("b1", base)
	if v.Reset || v.Index != l.idx {
		t.Fatalf("view %+v", v)
	}
	got := make([]string, 0, len(v.Users))
	for _, u := range v.Users {
		got = append(got, u.User+"="+u.Backend+"/"+u.State)
	}
	want := []string{"bob@example.com=b2/active", "carol@example.net=b1/moving", "dave@example.com=b1/active"}
	if !slices.Equal(got, want) {
		t.Fatalf("delta %v, want %v", got, want)
	}
	full := l.f.agentView("b1", 0)
	if !full.Reset || len(full.Users) != 2 {
		t.Fatalf("reset %+v, want alice and dave active on b1", full)
	}
	var cl changeLog
	for i := uint64(1); i <= changeLogMax+10; i++ {
		cl.add(i, "u")
	}
	if _, ok := cl.since(1); ok {
		t.Fatal("a trimmed log answers for an index it dropped")
	}
	if u, ok := cl.since(changeLogMax); !ok || len(u) != 1 {
		t.Fatalf("since a kept index: %v %v", u, ok)
	}
}

// A valid fence lease clears the dead mark, as health up does: an agent that renews
// shows the backend is not gone.
func TestTableValidLeaseClearsTheDeadMark(t *testing.T) {
	l := newTableLog(t)
	l.ok(t, bc(opBackendHealth, "b1", func(b *backendCmd) { b.Value = HealthDown }))
	l.ok(t, bc(opBackendLease, "b1", func(b *backendCmd) { b.Value = LeaseExpired }))
	l.ok(t, bc(opBackendDead, "b1", func(b *backendCmd) { b.Value = "manual" }))
	l.ok(t, bc(opBackendLease, "b1", func(b *backendCmd) { b.Value = LeaseValid }))
	if r := l.row(t, "b1"); r.Dead || r.DeadBy != "" || r.Health != HealthDown {
		t.Fatalf("b1 with a valid lease again: %+v", r)
	}
}

// An assign, set or import to a backend with no row is refused and assigns nobody, while
// a user who has an assignment gets the answer it gets now.
func TestAssignmentsNeedTheBackendsRow(t *testing.T) {
	l := newTableLog(t)
	l.ok(t, bc(opBackendConf, "b2", func(b *backendCmd) { b.Source = SourceConfig }))
	if _, ok := l.f.Backend("b2"); ok {
		t.Fatal("b2 kept its row")
	}
	const want = `backend "b2" is not in the backend table`
	l.refused(t, command{Op: opAssign, User: "bob@example.com", Backend: "b2"}, want)
	l.refused(t, command{Op: opSet, User: "bob@example.com", Backend: "b2"}, want)
	l.refused(t, command{Op: opImport, Backend: "b2", Users: []string{"alice@example.com", "bob@example.com"}}, want)
	if _, ok := l.f.Get("bob@example.com"); ok || len(l.changes) != 0 {
		t.Fatalf("bob got an assignment to a backend with no row: %+v", l.changes)
	}
	if r := l.ok(t, command{Op: opAssign, User: "alice@example.com", Backend: "b2"}); r.Changed || r.Assignment.Backend != "b1" {
		t.Errorf("assign of an assigned user: %+v", r)
	}
	if r := l.ok(t, command{Op: opImport, Backend: "b2", Users: []string{"alice@example.com"}}); r.Already != 1 || r.Elsewhere != 1 || r.Changed {
		t.Errorf("import of an assigned user: %+v", r)
	}
	l.refused(t, command{Op: opSet, User: "alice@example.com", Backend: "b2"}, "already assigned to b1")
}

// When a backend's row goes between the leader's check and the commit, the assignment
// the leader commits fails with an error and the user stays unassigned.
func TestAnAssignAfterTheRowWentFails(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	now := time.Now()
	mustCommit(t, n, opBackendAdd, backendCmd{ID: "b9", Address: "192.0.2.19", Weight: 1, At: now})
	mustCommit(t, n, opBackendRemove, backendCmd{ID: "b9", At: now})
	if _, ok := n.fsm.Backend("b9"); ok {
		t.Fatal("b9 kept its row")
	}
	for _, c := range []command{{Op: opAssign, User: "ivan@example.com", Backend: "b9"}, {Op: opSet, User: "ivan@example.com", Backend: "b9"},
		{Op: opImport, Backend: "b9", Users: []string{"ivan@example.com"}}} {
		if _, _, err := n.apply(t.Context(), c); err == nil || !strings.Contains(err.Error(), `backend "b9" is not in the backend table`) {
			t.Errorf("%s: %v", c.Op, err)
		}
		if a, ok := n.fsm.Get("ivan@example.com"); ok {
			t.Fatalf("%s assigned ivan to %+v", c.Op, a)
		}
	}
}
