package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// batchCluster records the users of each Import call. The call numbered fail, from 1,
// fails and counts partial users as assigned; every other call counts its first user
// as already assigned and the rest as assigned.
type batchCluster struct {
	fakeCluster
	calls   [][]string
	fail    int
	partial int
}

func (b *batchCluster) Import(_ context.Context, _ string, users []string) (ImportResult, error) {
	b.calls = append(b.calls, slices.Clone(users))
	if len(b.calls) == b.fail {
		return ImportResult{Assigned: b.partial}, Unavailable("raft is not running yet")
	}
	return ImportResult{Assigned: len(users) - 1, Already: 1}, nil
}

func (b *batchCluster) sizes() []int {
	n := make([]int, 0, len(b.calls))
	for _, c := range b.calls {
		n = append(n, len(c))
	}
	return n
}

// An import from the userdb commits each ImportBatch users as the iterate lists them
// and sums the counts. When a batch or the iterate fails, the reply counts the users
// assigned before the failure, and the iterate stops at a failed batch. A user list
// whose import fails part way is answered the same way.
func TestImportGoesInBatches(t *testing.T) {
	e := newAPI(t, true)
	bc := &batchCluster{}
	e.a.Cluster = bc
	n, listed, callsAt, iterErr := 0, 0, -1, error(nil)
	e.a.Userdb = func(_ context.Context, fn func(string) error) error {
		for i := range n {
			if i == ImportBatch {
				callsAt = len(bc.calls)
			}
			if iterErr != nil && i == n/2 {
				return iterErr
			}
			listed++
			if err := fn(fmt.Sprintf("user%d@example.com", i)); err != nil {
				return err
			}
		}
		return nil
	}
	n = 2*ImportBatch + 500
	code, body := e.do(t, "POST", "/api/v1/import", "Bearer "+e.token, `{"backend":"b2","userdb":true}`)
	var res ImportResult
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatalf("%d %s: %v", code, body, err)
	}
	if code != 200 || res != (ImportResult{Assigned: n - 3, Already: 3}) || !slices.Equal(bc.sizes(), []int{ImportBatch, ImportBatch, 500}) {
		t.Fatalf("%d %+v, batches %v", code, res, bc.sizes())
	}
	if callsAt != 1 || bc.calls[0][0] != "user0@example.com" || bc.calls[2][499] != fmt.Sprintf("user%d@example.com", n-1) {
		t.Fatalf("%d batches before the iterate listed user %d; first %s, last %s", callsAt, ImportBatch, bc.calls[0][0], bc.calls[2][499])
	}

	bc.calls, bc.fail, listed, n = nil, 2, 0, 5*ImportBatch
	code, body = e.do(t, "POST", "/api/v1/import", "Bearer "+e.token, `{"backend":"b2","userdb":true}`)
	if code != 503 || !strings.Contains(body, fmt.Sprintf("assigned %d users before the failure: raft is not running yet", ImportBatch-1)) ||
		!slices.Equal(bc.sizes(), []int{ImportBatch, ImportBatch}) || listed != 2*ImportBatch {
		t.Fatalf("a failed batch: %d %s, batches %v, %d users listed", code, body, bc.sizes(), listed)
	}

	bc.calls, bc.fail, iterErr, n = nil, 0, errors.New("temporary failure"), 2*ImportBatch+2
	code, body = e.do(t, "POST", "/api/v1/import", "Bearer "+e.token, `{"backend":"b2","userdb":true}`)
	if code != 503 || !strings.Contains(body, fmt.Sprintf("assigned %d users before the failure: auth-userdb iterate: temporary failure", ImportBatch-1)) ||
		!slices.Equal(bc.sizes(), []int{ImportBatch}) {
		t.Fatalf("a failed iterate: %d %s, batches %v", code, body, bc.sizes())
	}

	bc.calls, bc.fail, bc.partial = nil, 1, 2*ImportBatch
	code, body = e.do(t, "POST", "/api/v1/import", "Bearer "+e.token, `{"backend":"b2","users":["alice@example.com"]}`)
	if code != 503 || !strings.Contains(body, fmt.Sprintf("assigned %d users before the failure: raft is not running yet", 2*ImportBatch)) {
		t.Fatalf("a failed list import: %d %s", code, body)
	}
}
