package replicate

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"slices"
	"time"
)

// SieveList is one user's Sieve scripts on one side: each name with the sha256 of
// its content, and the active script's name. Gen orders the saved lists of a
// user: each list a sync saves takes the number after the one it planned from,
// so neither host's clock decides which list is newer. Time is when the sync
// that saved the list started.
type SieveList struct {
	Gen     uint64            `json:"gen,omitempty"`
	Time    time.Time         `json:"time"`
	Scripts map[string]string `json:"scripts,omitempty"`
	Active  string            `json:"active,omitempty"`
}

// next is the Gen of a list saved after l.
func (l *SieveList) next() uint64 {
	if l == nil {
		return 1
	}
	return l.Gen + 1
}

func (l *SieveList) empty() bool { return l == nil || (len(l.Scripts) == 0 && l.Active == "") }

// same compares the scripts and the active name, not Time.
func (l *SieveList) same(o *SieveList) bool {
	if l.empty() || o.empty() {
		return l.empty() && o.empty()
	}
	return l.Active == o.Active && maps.Equal(l.Scripts, o.Scripts)
}

func (l *SieveList) clone() *SieveList {
	c := &SieveList{Scripts: map[string]string{}}
	if l != nil {
		c.Gen, c.Time, c.Active = l.Gen, l.Time, l.Active
		maps.Copy(c.Scripts, l.Scripts)
	}
	return c
}

// readSieve lists user's scripts through doveadm and hashes each one.
func readSieve(ctx context.Context, d *Doveadm, user string) (*SieveList, error) {
	raw, err := d.Run(ctx, "sieveList", map[string]any{keyUser: user})
	if err != nil {
		return nil, err
	}
	var list []struct {
		Script string `json:"script"`
		Active string `json:"active"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("doveadm sieveList: %w", err)
	}
	l := &SieveList{Scripts: map[string]string{}}
	for _, s := range list {
		raw, err := d.Run(ctx, "sieveGet", map[string]any{keyUser: user, keyScriptName: s.Script})
		if exitCode(err) == exitNotFound {
			return nil, &scriptGoneError{script: s.Script, err: err}
		}
		if err != nil {
			return nil, err
		}
		var got []map[string]string
		if err := json.Unmarshal(raw, &got); err != nil || len(got) != 1 {
			return nil, fmt.Errorf("doveadm sieveGet %q: unexpected reply %q", s.Script, raw[:min(len(raw), 200)])
		}
		content, ok := got[0]["sieve script"]
		if !ok {
			return nil, fmt.Errorf("doveadm sieveGet %q: unexpected reply %q", s.Script, raw[:min(len(raw), 200)])
		}
		sum := sha256.Sum256([]byte(content))
		l.Scripts[s.Script] = hex.EncodeToString(sum[:])
		if s.Active == "ACTIVE" {
			l.Active = s.Script
		}
	}
	return l, nil
}

// scriptGoneError is a script a list just named that doveadm then did not find:
// it was deleted or renamed in between.
type scriptGoneError struct {
	script string
	err    error
}

func (e *scriptGoneError) Error() string {
	return fmt.Sprintf("sieve script %q changed while it was read: %v", e.script, e.err)
}
func (e *scriptGoneError) Unwrap() error { return e.err }

type sieveOp struct {
	Op      string `json:"op"`
	Name    string `json:"name,omitempty"`
	NewName string `json:"new_name,omitempty"`
	// IgnoreActive is doveadm sieve delete -a, for a script active on that side.
	IgnoreActive bool `json:"ignore_active,omitempty"`
}

// opKind is the kind of mark the doveadm event of a Sieve operation gives.
func opKind(op string) string {
	switch op {
	case opDelete:
		return markDelete
	case opRename:
		return markRename
	}
	return markActivate
}

// applySieve runs ops through this side's doveadm. Each command writes one doveadm
// event here, which names no script; it is expected before the command runs, so
// the reader does not take it for an admin's change. With
// replicate.doveadm.own_field set, the userdb lookup of user comes first, and
// the replay fails before its first command while that lacks the field.
func (r *Replicator) applySieve(ctx context.Context, user string, ops []sieveOp) error {
	if len(ops) == 0 {
		return nil
	}
	if err := r.ownFieldReady(ctx, user); err != nil {
		return err
	}
	if refusedName(user) {
		return &refusedNameError{user: user}
	}
	for _, op := range ops {
		var cmd string
		var params map[string]any
		switch op.Op {
		case opDelete:
			cmd, params = "sieveDelete", map[string]any{keyUser: user, keyScriptName: []string{op.Name}, "ignoreActive": op.IgnoreActive}
		case opRename:
			cmd, params = "sieveRename", map[string]any{keyUser: user, "oldname": op.Name, "newname": op.NewName}
		case opActivate:
			cmd, params = "sieveActivate", map[string]any{keyUser: user, keyScriptName: op.Name}
		case opDeactivate:
			cmd, params = "sieveDeactivate", map[string]any{keyUser: user}
		default:
			return fmt.Errorf("unknown sieve op %q", op.Op)
		}
		k, err := r.expectSieveEvent(user, opKind(op.Op))
		if err != nil {
			return fmt.Errorf("sieve %s %q: %w", op.Op, op.Name, err)
		}
		_, err = r.dv.Run(ctx, cmd, params)
		r.sieveCommandDone(k, err)
		if exitCode(err) == exitNotFound {
			err = &scriptGoneError{script: op.Name, err: err}
		}
		if err != nil {
			return fmt.Errorf("sieve %s %q: %w", op.Op, op.Name, err)
		}
	}
	return nil
}

// expectation is the doveadm event of a Sieve command this side runs itself: the
// user, the kind of mark the event gives, and the window its start_time falls
// in. The window runs from when the command was sent until the call returned,
// widened by expectMargin on each end. While the call runs, and after a timeout
// or a lost reply, it ends expectOpen after the command was sent.
type expectation struct {
	User  string    `json:"user"`
	Kind  string    `json:"kind"`
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// expectMargin widens an expected event's window on each end, for a clock step
// between the command and its event.
const expectMargin = time.Second

// expectOpen is how long after the command was sent the window of its expected
// event ends while the call runs, and after a timeout or a lost reply.
const expectOpen = time.Hour

// expectSieveEvent records and commits the expected event of a doveadm Sieve
// command of kind for user that is about to run, and returns its key. The
// command does not run when the commit fails.
func (r *Replicator) expectSieveEvent(user, kind string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	k := rand.Text()
	r.expected[k] = &expectation{User: user, Kind: kind, Start: now.Add(-expectMargin).Truncate(time.Microsecond), End: now.Add(expectOpen)}
	r.dExpect[k] = true
	if !r.commitLocked("expect") {
		delete(r.expected, k)
		return "", errors.New("the state database did not save the expected event, so the command did not run")
	}
	return k, nil
}

// sieveCommandDone ends the window of the expected event k when its call
// returned with an answer, and drops it when the call failed before Dovecot ran
// the command: HTTP 401, or no connection. A timeout or a lost reply leaves the
// window open, since the command may still run.
func (r *Replicator) sieveCommandDone(k string, err error) {
	var oe *net.OpError
	var ee *ExitError
	var ue *UnreachableError
	notRun := unauthorized(err) || (errors.As(err, &oe) && oe.Op == "dial")
	answered := err == nil || errors.As(err, &ee) || (errors.As(err, &ue) && ue.Status != 0)
	r.mu.Lock()
	defer r.mu.Unlock()
	x := r.expected[k]
	if x == nil {
		return
	}
	switch {
	case notRun:
		delete(r.expected, k)
	case answered:
		x.End = time.Now().Add(expectMargin)
	default:
		return
	}
	r.dExpect[k] = true
}

// takeExpectedLocked takes the expected event of kind for user whose window holds
// start, the start_time of a doveadm Sieve event, and reports whether there was
// one. With own set the event carries replicate.doveadm.own_field, so it is one
// of this side's own commands whenever it started, and the window is not
// checked.
func (r *Replicator) takeExpectedLocked(user, kind string, start time.Time, own bool) bool {
	best := ""
	for k, x := range r.expected {
		if x.User != user || x.Kind != kind || (!own && (start.Before(x.Start) || start.After(x.End))) {
			continue
		}
		if best == "" || x.Start.Before(r.expected[best].Start) {
			best = k
		}
	}
	if best == "" {
		return false
	}
	delete(r.expected, best)
	r.dExpect[best] = true
	return true
}

// sieveMark is a Sieve change one side's event file recorded for a user since
// the saved list: its kind and the scripts it named. A doveadm command names no
// script, and its mark covers every script of its kind; a ManageSieve event that
// the exporter did not pass with its command and names gets kind none, which
// covers nothing. DB is the ID of the state database that recorded it and Seq the
// number that database gave it; the side, DB and Seq name one mark, and Seq
// orders one database's marks.
type sieveMark struct {
	Side    string `json:"side"`
	Kind    string `json:"kind,omitempty"`
	Name    string `json:"name,omitempty"`
	NewName string `json:"new_name,omitempty"`
	DB      string `json:"db,omitempty"`
	Seq     uint64 `json:"seq,omitempty"`
}

// The kinds of Sieve change. markNone is a ManageSieve event that does not name
// one of the four commands that change scripts with that command's names, which
// allows nothing.
const (
	markPut      = "put"
	markDelete   = "delete"
	markRename   = "rename"
	markActivate = "activate"
	markNone     = "none"
)

const (
	opDelete     = "delete"
	opRename     = "rename"
	opActivate   = "activate"
	opDeactivate = "deactivate"
)

func (m sieveMark) key() [4]string { return [4]string{m.Side, m.Kind, m.Name, m.NewName} }

func (m sieveMark) covers(kind string) bool { return m.Kind == kind }

func (m sieveMark) same(o sieveMark) bool { return m.Side == o.Side && m.DB == o.DB && m.Seq == o.Seq }

// unionMarks merges two sets of marks, keeping the newer of two with the same
// kind and names, sorted.
func unionMarks(a, b []sieveMark) []sieveMark {
	if len(b) == 0 {
		return a
	}
	out := slices.Clone(a)
	for _, x := range b {
		i := slices.IndexFunc(out, func(o sieveMark) bool { return o.key() == x.key() })
		switch {
		case i < 0:
			out = append(out, x)
		case x.Seq > out[i].Seq:
			out[i] = x
		}
	}
	slices.SortFunc(out, func(x, y sieveMark) int {
		kx, ky := x.key(), y.key()
		return slices.Compare(kx[:], ky[:])
	})
	return out
}

// removeMarks drops from marks each mark in used, by its side, database and
// number.
func removeMarks(marks, used []sieveMark) []sieveMark {
	return slices.DeleteFunc(slices.Clone(marks), func(m sieveMark) bool {
		return slices.ContainsFunc(used, m.same)
	})
}

func marksEqual(a, b []sieveMark) bool {
	return slices.EqualFunc(a, b, sieveMark.same)
}

// marksBy are the marks side recorded.
func marksBy(marks []sieveMark, side string) []sieveMark {
	var out []sieveMark
	for _, m := range marks {
		if m.Side == side {
			out = append(out, m)
		}
	}
	return out
}

// deletedMark says whether marks hold a delete of name.
func deletedMark(marks []sieveMark, name string) bool {
	return slices.ContainsFunc(marks, func(m sieveMark) bool {
		return m.covers(markDelete) && (m.Name == "" || m.Name == name)
	})
}

// anyRename says whether marks hold a rename that names no script.
func anyRename(marks []sieveMark) bool {
	return slices.ContainsFunc(marks, func(m sieveMark) bool {
		return m.covers(markRename) && m.Name == ""
	})
}

// renameChain follows name along the named rename marks while src lacks the
// name it reached, one step per mark and each mark once. Each step takes the
// mark with the lowest number above the highest number of the steps before; a
// mark numbered 0, one the sync observed, needs no order. It returns every name
// on the way, name first, and the marks of the steps.
func renameChain(marks []sieveMark, name string, src *SieveList) ([]string, []sieveMark) {
	chain := []string{name}
	var steps []sieveMark
	used := map[int]bool{}
	var last uint64
	for cur := name; ; {
		if _, ok := src.Scripts[cur]; ok && cur != name {
			return chain, steps
		}
		next := -1
		var step sieveMark
		for i, m := range marks {
			if m.Kind != markRename || m.Name != cur || m.NewName == "" || used[i] || (m.Seq != 0 && m.Seq <= last) {
				continue
			}
			if next < 0 || m.Seq < step.Seq {
				next, step = i, m
			}
		}
		if next < 0 {
			return chain, steps
		}
		used[next] = true
		if step.Seq != 0 {
			last = step.Seq
		}
		steps = append(steps, step)
		cur = step.NewName
		chain = append(chain, cur)
	}
}

// renameCycle finds the cycle that the named rename marks of src form from n, a
// saved name src holds, as a swap through a name that is not saved does: n's
// chain ends at another saved name src holds, whose chain goes on, until one
// ends back at n. Every step needs a number, since the cycle replays in their
// order. It returns each saved name of the cycle with the name its chain ends
// at, the steps in number order, and the names on the way that are not saved.
func renameCycle(saved, src *SieveList, marks []sieveMark, n string) (ends map[string]string, steps []sieveMark, via []string, ok bool) {
	ends = map[string]string{}
	for cur := n; ; {
		chain, st := renameChain(marks, cur, src)
		end := chain[len(chain)-1]
		if _, held := src.Scripts[end]; !held || end == cur {
			return nil, nil, nil, false
		}
		if _, isSaved := saved.Scripts[end]; !isSaved {
			return nil, nil, nil, false
		}
		for _, m := range st {
			if m.Seq == 0 {
				return nil, nil, nil, false
			}
		}
		for _, v := range chain[1 : len(chain)-1] {
			if _, isSaved := saved.Scripts[v]; isSaved {
				return nil, nil, nil, false
			}
			via = append(via, v)
		}
		ends[cur] = end
		steps = append(steps, st...)
		if end == n {
			break
		}
		if _, seen := ends[end]; seen {
			return nil, nil, nil, false
		}
		cur = end
	}
	slices.SortFunc(steps, func(x, y sieveMark) int { return cmp.Compare(x.Seq, y.Seq) })
	return ends, slices.CompactFunc(steps, sieveMark.same), via, true
}

// movedAway says whether marks hold a named rename of name with a number below
// seq.
func movedAway(marks []sieveMark, name string, seq uint64) bool {
	return slices.ContainsFunc(marks, func(m sieveMark) bool {
		return m.Kind == markRename && m.Name == name && m.NewName != "" && m.NewName != name && m.Seq < seq
	})
}

// activationMark says whether marks hold an activation change. A doveadm upload
// counts as one: `doveadm sieve put -a` writes only doveadm:cmd_sieve_put.
func activationMark(marks []sieveMark) bool {
	return slices.ContainsFunc(marks, func(m sieveMark) bool {
		return m.covers(markActivate) || (m.Kind == markPut && m.Name == "")
	})
}

// observedMarks are the changes side made between two reads of its list: a
// script gone is a rename when a new script no other gone script took has its
// content and a delete otherwise, and another active script is an activation. db is the ID of side's
// state database.
func observedMarks(side, db string, before, after *SieveList) []sieveMark {
	var out []sieveMark
	taken := map[string]bool{}
	for _, n := range slices.Sorted(maps.Keys(before.Scripts)) {
		if _, ok := after.Scripts[n]; ok {
			continue
		}
		m := sieveMark{Side: side, Kind: markDelete, Name: n, DB: db}
		for _, nn := range slices.Sorted(maps.Keys(after.Scripts)) {
			if _, old := before.Scripts[nn]; !old && !taken[nn] && after.Scripts[nn] == before.Scripts[n] {
				m.Kind, m.NewName = markRename, nn
				taken[nn] = true
				break
			}
		}
		out = append(out, m)
	}
	if before.Active != after.Active {
		out = append(out, sieveMark{Side: side, Kind: markActivate, Name: after.Active, DB: db})
	}
	return out
}

// planSieve works out what dsync would undo: for each script, a delete or rename
// made on one side while the other side still has the saved copy, and a change of
// the active script made on one side while the other side still has the saved
// one. marksA and marksB are the changes each side's event file recorded since
// the saved list. A script missing on a side counts as deleted only with a delete
// mark for it, as renamed only with a rename mark for it, and a change of the
// active script needs an activation mark; a side that lost its scripts otherwise
// gets them back from dsync. It returns the operations to run on a and on b, and
// a and b as those operations leave them. dsync itself copies new scripts, edits
// and an activation of a script the other side lacks.
func planSieve(saved, a, b *SieveList, marksA, marksB []sieveMark) (opsA, opsB []sieveOp, a2, b2 *SieveList) {
	a2, b2 = a.clone(), b.clone()
	if saved.empty() {
		return nil, nil, a2, b2
	}
	// A delete or rename replayed from a needs b to hold the saved script, and the
	// reverse needs a to hold it, so the two directions never touch the same name.
	renamedA, goneA, opsB := replayScripts(saved, a, b2, marksA)
	renamedB, goneB, opsA := replayScripts(saved, b, a2, marksB)
	expect := func(renamed map[string]string, gone map[string]bool) string {
		if m, ok := renamed[saved.Active]; ok {
			return m
		}
		if gone[saved.Active] {
			return ""
		}
		return saved.Active
	}
	changedA := activationMark(marksA) && a.Active != expect(renamedA, goneA)
	changedB := activationMark(marksB) && b.Active != expect(renamedB, goneB)
	switch {
	case changedA && !changedB:
		opsB = append(opsB, activeOp(a.Active, b2)...)
	case changedB && !changedA:
		opsA = append(opsA, activeOp(b.Active, a2)...)
	}
	return opsA, opsB, a2, b2
}

// activeOp makes on's active script want, and changes on as the operation would.
func activeOp(want string, on *SieveList) []sieveOp {
	switch {
	case want == on.Active:
		return nil
	case want == "":
		on.Active = ""
		return []sieveOp{{Op: opDeactivate}}
	case on.Scripts[want] != "":
		on.Active = want
		return []sieveOp{{Op: opActivate, Name: want}}
	}
	return nil
}

// restoreOp is the activation a side gets back after dsync: when the side
// recorded no activation change and lacks the saved list's active script, while
// the other side still has that script active and the side has the script.
// dsync does not copy the activation to a side whose scripts went with no event.
func restoreOp(saved, on, other *SieveList, marks []sieveMark) []sieveOp {
	if saved.empty() || saved.Active == "" || activationMark(marks) || on.Active == saved.Active ||
		other.Active != saved.Active || on.Scripts[saved.Active] == "" {
		return nil
	}
	return activeOp(saved.Active, on)
}

// replayScripts finds the saved scripts that src deleted or renamed, as its
// marks record, while dst still holds them unchanged, and updates dst as the
// returned operations would. It does not change src. A missing script follows its
// named renames: it was renamed to the end of the chain when src holds that name
// and the saved list does not, and deleted when a delete mark names any name on
// the chain. The end may be a saved name too, when an earlier named rename moved
// that name away; that rename is replayed first. Saved names that src's renames
// swapped through names that are not saved replay as src ran them, through the
// same names, when dst lacks those names and holds the swapped scripts
// unchanged; otherwise they count as nothing.
func replayScripts(saved, src, dst *SieveList, marks []sieveMark) (renamed map[string]string, gone map[string]bool, ops []sieveOp) {
	renamed, gone = map[string]string{}, map[string]bool{}
	taken := map[string]bool{}
	done := map[string]bool{}
	any := anyRename(marks)
	for _, n := range slices.Sorted(maps.Keys(saved.Scripts)) {
		if _, ok := src.Scripts[n]; !ok || done[n] {
			continue
		}
		ends, steps, via, ok := renameCycle(saved, src, marks, n)
		if !ok {
			continue
		}
		for m := range ends {
			done[m] = true
		}
		clash := slices.ContainsFunc(via, func(v string) bool { _, ok := dst.Scripts[v]; return ok })
		for m := range ends {
			if dst.Scripts[m] != saved.Scripts[m] {
				clash = true
			}
		}
		if clash {
			continue
		}
		for _, m := range steps {
			ops = append(ops, sieveOp{Op: opRename, Name: m.Name, NewName: m.NewName})
			dst.Scripts[m.NewName] = dst.Scripts[m.Name]
			delete(dst.Scripts, m.Name)
			if dst.Active == m.Name {
				dst.Active = m.NewName
			}
		}
		for m, end := range ends {
			renamed[m] = end
			taken[end] = true
		}
	}
	var replay func(n string, moved bool)
	replay = func(n string, moved bool) {
		h := saved.Scripts[n]
		if _, ok := src.Scripts[n]; (ok && !moved) || done[n] {
			return
		}
		done[n] = true
		var newName string
		chain, steps := renameChain(marks, n, src)
		var last uint64
		if len(steps) > 0 {
			// A step the sync observed came after every numbered mark.
			if last = steps[len(steps)-1].Seq; last == 0 {
				last = math.MaxUint64
			}
		}
		if end := chain[len(chain)-1]; end != n {
			if _, ok := src.Scripts[end]; ok {
				_, old := saved.Scripts[end]
				if old && movedAway(marks, end, last) {
					replay(end, true)
					old = false
				}
				if !old && !taken[end] {
					newName = end
				}
			}
		}
		if newName == "" && any {
			for _, m := range slices.Sorted(maps.Keys(src.Scripts)) {
				if _, old := saved.Scripts[m]; !old && !taken[m] && src.Scripts[m] == h {
					newName = m
					break
				}
			}
		}
		switch {
		case newName != "":
			renamed[n] = newName
		case slices.ContainsFunc(chain, func(c string) bool { return deletedMark(marks, c) }):
			gone[n] = true
		default:
			return
		}
		// dst may hold it under a later name on the chain, from a replay whose sync failed.
		at := n
		if _, ok := dst.Scripts[n]; !ok {
			for i := len(chain) - 1; i > 0; i-- {
				if v, ok := dst.Scripts[chain[i]]; ok && v == h {
					at = chain[i]
					break
				}
			}
		}
		if dst.Scripts[at] != h {
			return
		}
		if newName != "" {
			if _, clash := dst.Scripts[newName]; clash {
				return
			}
			taken[newName] = true
			ops = append(ops, sieveOp{Op: opRename, Name: at, NewName: newName})
			dst.Scripts[newName] = h
			delete(dst.Scripts, at)
			if dst.Active == at {
				dst.Active = newName
			}
			return
		}
		ops = append(ops, sieveOp{Op: opDelete, Name: at, IgnoreActive: dst.Active == at})
		delete(dst.Scripts, at)
		if dst.Active == at {
			dst.Active = ""
		}
	}
	for _, n := range slices.Sorted(maps.Keys(saved.Scripts)) {
		replay(n, false)
	}
	return renamed, gone, ops
}
