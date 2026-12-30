package cluster

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/config"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
)

// snapshotOften makes a peer snapshot and drop its log early, so a peer that comes back
// empty can only catch up from a snapshot.
func snapshotOften(o *Options) {
	o.tune = func(rc *raft.Config) {
		fastRaft(rc)
		rc.TrailingLogs, rc.SnapshotThreshold, rc.SnapshotInterval = 1, 2, 50*time.Millisecond
	}
}

// startStores starts n peers with store, every one a voter.
func (c *testCluster) startStores(n int, store func(i int, cl *config.Cluster)) {
	peers := c.peerList(n)
	for i := range n {
		cl := c.clusterConfig(i, peers, n)
		store(i, &cl)
		c.start(i, cl, snapshotOften)
	}
}

// restartFrom starts peer i again with its config, and returns where its log starts.
func (c *testCluster) restartFrom(i int) int {
	if c.nodes[i] != nil {
		c.stop(i)
	}
	mark := len(c.logs[i].String())
	c.start(i, c.opts[i].Config, snapshotOften)
	return mark
}

func (c *testCluster) logSince(i, mark int) string { return c.logs[i].String()[mark:] }

// sameMembers checks that the leader's configuration holds the n peers, each a voter at
// its own address, and nothing else.
func (c *testCluster) sameMembers(n int) {
	c.t.Helper()
	cf := c.leader().raft().GetConfiguration()
	if err := cf.Error(); err != nil {
		c.t.Fatal(err)
	}
	servers, peers := cf.Configuration().Servers, c.peerList(n)
	got, want := make([]string, 0, len(servers)), make([]string, 0, len(peers))
	for _, s := range servers {
		got = append(got, fmt.Sprintf("%s %s %s", s.ID, s.Address, s.Suffrage))
	}
	for _, p := range peers {
		want = append(want, fmt.Sprintf("%s %s Voter", p.ID, p.Address))
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		c.t.Fatalf("members %v, want %v", got, want)
	}
}

// sameTable checks that peer i's table assigns every user as the leader's does.
func (c *testCluster) sameTable(i int, users []string) {
	c.t.Helper()
	waitUntil(c.t, 10*time.Second, fmt.Sprintf("p%d's table to match the leader's", i+1), func() bool {
		l := c.leader()
		if l == nil {
			return false
		}
		for _, u := range users {
			a, ok := c.nodes[i].fsm.Get(u)
			b, lok := l.fsm.Get(u)
			if !ok || !lok || a != b {
				return false
			}
		}
		return true
	})
}

func (c *testCluster) route(i int, users ...string) {
	c.t.Helper()
	for _, u := range users {
		if _, err := c.nodes[i].Route(u); err != nil {
			c.t.Fatalf("p%d route %s: %v", i+1, u, err)
		}
	}
}

func startedWith(log string, existing bool) bool {
	return strings.Contains(log, `msg="raft started"`) && strings.Contains(log, fmt.Sprintf("existing_state=%t", existing))
}

// A proxy with the memory store comes back from a restart with nothing, waits to be
// added rather than bootstrap, and catches up from the leader's snapshot as the same
// member, with every assignment, those made while it was down included.
func TestMemoryStoreRejoinsAsTheSameMember(t *testing.T) {
	c := newTestCluster(t, 3)
	c.startStores(3, func(_ int, cl *config.Cluster) { cl.Raft.Store, cl.Raft.DataDir = config.RaftStoreMemory, "" })
	c.waitLeases(0, 1, 2)
	before := []string{"alice@example.com", "bob@example.com"}
	c.route(0, before...)
	f, _ := c.follower()
	c.stop(f)
	down := []string{"carol@example.com", "dave@example.com", "erin@example.com"}
	c.route((f+1)%3, down...)
	users := slices.Concat(before, down)
	l := c.leader()
	if err := l.raft().Snapshot().Error(); err != nil {
		t.Fatal(err)
	}
	if first, err := l.logs.FirstIndex(); err != nil || first <= 1 {
		t.Fatalf("the leader kept its log from index %d (%v); the test needs it dropped", first, err)
	}
	mark := c.restartFrom(f)
	waitUntil(t, 10*time.Second, "the restarted peer to start raft", func() bool { return strings.Contains(c.logSince(f, mark), `msg="raft started"`) })
	waitUntil(t, 10*time.Second, "the restarted peer to wait to be added", func() bool {
		return strings.Contains(c.logSince(f, mark), "a peer already has raft state; waiting to be added")
	})
	if lg := c.logSince(f, mark); !startedWith(lg, false) {
		t.Fatalf("p%d after the restart:\n%s", f+1, lastLines(lg, 30))
	}
	c.waitLeases(0, 1, 2)
	c.sameMembers(3)
	c.sameTable(f, users)
	if !strings.Contains(c.logSince(f, mark), "Installed remote snapshot") {
		t.Fatalf("p%d caught up without the leader's snapshot:\n%s", f+1, lastLines(c.logSince(f, mark), 30))
	}
}

// A proxy with the valkey store comes back from a restart with its own Raft state, and
// all three come back from a restart at once with the table.
func TestValkeyStoreKeepsStateAcrossRestarts(t *testing.T) {
	addr := valkeyAddr(t, valkeyEnv)
	prefix := valkeyPrefix(t)
	c := newTestCluster(t, 3)
	c.startStores(3, func(_ int, cl *config.Cluster) {
		v := valkeyConfig(addr, prefix)
		cl.Raft.Store, cl.Raft.DataDir, cl.Raft.Valkey, c.valkey = config.RaftStoreValkey, "", v.RaftValkey, v.Valkey
	})
	c.waitLeases(0, 1, 2)
	users := []string{"alice@example.com", "bob@example.com"}
	c.route(0, users...)
	f, _ := c.follower()
	mark := c.restartFrom(f)
	waitUntil(t, 10*time.Second, "the restarted peer to start raft", func() bool { return strings.Contains(c.logSince(f, mark), `msg="raft started"`) })
	if lg := c.logSince(f, mark); !startedWith(lg, true) {
		t.Fatalf("p%d after the restart:\n%s", f+1, lastLines(lg, 30))
	}
	c.waitLeases(0, 1, 2)
	c.sameMembers(3)
	c.sameTable(f, users)
	for i := range 3 {
		c.stop(i)
	}
	marks := make([]int, 3)
	for i := range 3 {
		marks[i] = c.restartFrom(i)
	}
	c.waitLeases(0, 1, 2)
	for i := range 3 {
		if lg := c.logSince(i, marks[i]); !startedWith(lg, true) || strings.Contains(lg, "bootstrapped the cluster") {
			t.Fatalf("p%d after all three restarted:\n%s", i+1, lastLines(lg, 30))
		}
		c.sameTable(i, users)
	}
	c.sameMembers(3)
}

// The memory store lists and opens only complete snapshots and keeps the newest. A
// snapshot can be read while a newer one is written, and an older one can't replace a
// newer one.
func TestMemorySnapshotsAreWholeAndNewest(t *testing.T) {
	st, err := openStores(config.Cluster{Raft: config.ClusterRaft{Store: config.RaftStoreMemory}}, nil, hclog.NewNullLogger(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	snaps := st.snaps
	_, trans := raft.NewInmemTransport("")
	conf := raft.Configuration{Servers: []raft.Server{{Suffrage: raft.Voter, ID: "p1", Address: "192.0.2.21:7000"}}}
	create := func(index uint64) raft.SnapshotSink {
		t.Helper()
		sink, cerr := snaps.Create(raft.SnapshotVersionMax, index, 1, conf, 1, trans)
		if cerr != nil {
			t.Fatal(cerr)
		}
		return sink
	}
	five := create(5)
	if _, err = io.WriteString(five, "five"); err != nil {
		t.Fatal(err)
	}
	l, err := snaps.List()
	if err != nil || len(l) != 0 {
		t.Fatalf("an incomplete snapshot is listed: %+v %v", l, err)
	}
	if err = five.Close(); err != nil {
		t.Fatal(err)
	}
	seven, nine := create(7), create(9)
	wrote := make(chan error, 1)
	go func() {
		var werr error
		for range 1000 {
			if _, werr = nine.Write([]byte("x")); werr != nil {
				break
			}
		}
		wrote <- werr
	}()
	l, err = snaps.List()
	if err != nil || len(l) != 1 || l[0].Index != 5 {
		t.Fatalf("list while 9 is written: %+v %v", l, err)
	}
	_, rc, err := snaps.Open(l[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(rc)
	if err != nil || string(b) != "five" {
		t.Fatalf("snapshot 5 while 9 is written: %q %v", b, err)
	}
	if err = <-wrote; err != nil {
		t.Fatal(err)
	}
	if err = nine.Close(); err != nil {
		t.Fatal(err)
	}
	if err = seven.Close(); err == nil {
		t.Fatal("snapshot 7 replaced snapshot 9")
	}
	l, err = snaps.List()
	if err != nil || len(l) != 1 || l[0].Index != 9 || l[0].Size != 1000 {
		t.Fatalf("list %+v %v", l, err)
	}
	if _, _, err = snaps.Open(five.ID()); err == nil {
		t.Fatal("opened a replaced snapshot")
	}
}

// A store with a term and a vote but no log and no snapshot counts as empty: the proxy
// drops them and bootstraps.
func TestStoreWithATermAndNoLogIsEmpty(t *testing.T) {
	c := newTestCluster(t, 1)
	cl := c.clusterConfig(0, c.peerList(1), 1)
	st, err := openDirStores(cl.Raft.DataDir, hclog.NewNullLogger())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"CurrentTerm", "LastVoteTerm"} {
		if err := st.stable.SetUint64([]byte(k), 5); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.close(); err != nil {
		t.Fatal(err)
	}
	c.start(0, cl, nil)
	c.waitLeases(0)
	if l := c.logs[0].String(); !startedWith(l, false) || !strings.Contains(l, "bootstrapped the cluster") {
		t.Fatalf("p1 log:\n%s", lastLines(l, 30))
	}
}
