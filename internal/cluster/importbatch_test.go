package cluster

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"dovproxy/internal/admin"
)

// An import commits its users in commands of at most admin.ImportBatch and sums their
// counts. One whose batch fails returns the counts of the batches before it with the
// error, and keeps their users.
func TestImportCommitsBatches(t *testing.T) {
	var mu sync.Mutex
	var batches []int
	_, n, _ := manualLeader(t, func(o *Options) {
		o.beforeApply = func(c command) {
			if c.Op == opImport {
				mu.Lock()
				batches = append(batches, len(c.Users))
				mu.Unlock()
			}
		}
	})
	seen := func() []int {
		mu.Lock()
		defer mu.Unlock()
		b := slices.Clone(batches)
		batches = nil
		return b
	}
	ctx := t.Context()
	users := []string{"user0@example.com"}
	if _, err := n.Import(ctx, "b2", users); err != nil {
		t.Fatal(err)
	}
	seen()
	for i := range 2*admin.ImportBatch + 500 {
		users = append(users, fmt.Sprintf("user%d@example.com", i))
	}
	res, err := n.Import(ctx, "b1", users)
	if err != nil || res != (admin.ImportResult{Assigned: 2*admin.ImportBatch + 499, Already: 1, Elsewhere: 1}) {
		t.Fatalf("import %+v %v", res, err)
	}
	if b := seen(); !slices.Equal(b, []int{admin.ImportBatch, admin.ImportBatch, 500}) {
		t.Fatalf("batches %v", b)
	}
	users = users[:0]
	for i := range 2 * admin.ImportBatch {
		users = append(users, fmt.Sprintf("more%d@example.com", i))
	}
	users = append(users, strings.Repeat("x", maxCommand)+"@example.com")
	res, err = n.Import(ctx, "b1", users)
	var se *admin.StatusError
	if !errors.As(err, &se) || se.Code != http.StatusBadRequest || res != (admin.ImportResult{Assigned: 2 * admin.ImportBatch}) {
		t.Fatalf("an import whose last batch is refused: %+v %v", res, err)
	}
	if b := seen(); !slices.Equal(b, []int{admin.ImportBatch, admin.ImportBatch, 1}) {
		t.Fatalf("batches %v", b)
	}
	if _, ok := n.fsm.Get(fmt.Sprintf("more%d@example.com", 2*admin.ImportBatch-1)); !ok {
		t.Fatal("the users of the batches before the failure are gone")
	}
}

// A command whose JSON encoding takes more than 1 MiB is refused before it reaches
// Raft; one of exactly 1 MiB commits.
func TestACommandOverAMiBIsRefused(t *testing.T) {
	_, n, _ := manualLeader(t, nil)
	ctx := t.Context()
	empty, err := json.Marshal(command{Op: opImport, Backend: "b1", Users: []string{""}})
	if err != nil {
		t.Fatal(err)
	}
	over := strings.Repeat("x", maxCommand-len(empty)+1)
	_, _, err = n.apply(ctx, command{Op: opImport, Backend: "b1", Users: []string{over}})
	var se *admin.StatusError
	if !errors.As(err, &se) || se.Code != http.StatusBadRequest || !strings.Contains(err.Error(), fmt.Sprintf("takes %d bytes, more than the %d", maxCommand+1, maxCommand)) {
		t.Fatalf("a command of 1 MiB and a byte: %v", err)
	}
	if _, ok := n.fsm.Get(over); ok {
		t.Fatal("the refused command reached the table")
	}
	fit := strings.Repeat("y", maxCommand-len(empty))
	if res, _, err := n.apply(ctx, command{Op: opImport, Backend: "b1", Users: []string{fit}}); err != nil || res.Assigned != 1 {
		t.Fatalf("a command of 1 MiB: %+v %v", res, err)
	}
	if _, ok := n.fsm.Get(fit); !ok {
		t.Fatal("the command of 1 MiB did not reach the table")
	}
}
