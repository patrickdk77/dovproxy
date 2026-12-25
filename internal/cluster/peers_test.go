package cluster

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"testing"

	"dovproxy/internal/config"

	"github.com/hashicorp/raft"
)

type fakeResolver struct {
	mu    sync.Mutex
	recs  []*net.SRV
	err   error
	names []string
}

func (r *fakeResolver) LookupSRV(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.names = append(r.names, "_"+service+"._"+proto+"."+name)
	return "", slices.Clone(r.recs), r.err
}

func (r *fakeResolver) set(recs ...*net.SRV) {
	r.mu.Lock()
	r.recs = recs
	r.mu.Unlock()
}

func TestDiscoverStaticAndDNS(t *testing.T) {
	cl := &config.Cluster{Raft: config.ClusterRaft{Peers: []config.ClusterPeer{{ID: "p2", Address: "192.0.2.22:7000"}, {ID: "p1", Address: "192.0.2.21:7000"}}}}
	got, err := discover(t.Context(), cl, nil)
	if err != nil || len(got) != 2 || got[0] != (Peer{"p1", "192.0.2.21:7000"}) {
		t.Fatalf("static: %v %v", got, err)
	}
	r := &fakeResolver{recs: []*net.SRV{
		{Target: "dovproxy-1.dovproxy-raft.site.svc.cluster.test.", Port: 7000},
		{Target: "dovproxy-0.dovproxy-raft.site.svc.cluster.test.", Port: 7000},
		{Target: "dovproxy-0.dovproxy-raft.site.svc.cluster.test.", Port: 7000},
	}}
	cl = &config.Cluster{Raft: config.ClusterRaft{DNS: "dovproxy-raft.site.svc.cluster.test"}}
	got, err = discover(t.Context(), cl, r)
	if err != nil {
		t.Fatal(err)
	}
	want := []Peer{{"dovproxy-0", "dovproxy-0.dovproxy-raft.site.svc.cluster.test:7000"}, {"dovproxy-1", "dovproxy-1.dovproxy-raft.site.svc.cluster.test:7000"}}
	if !slices.Equal(got, want) {
		t.Fatalf("dns: %v", got)
	}
	if r.names[0] != "_raft._tcp.dovproxy-raft.site.svc.cluster.test" {
		t.Fatalf("looked up %v", r.names)
	}
	r.err = errors.New("no such host")
	r.recs = nil
	if _, err := discover(t.Context(), cl, r); err == nil {
		t.Fatal("a failed lookup gave peers")
	}
}

// The bootstrap voters are the IDs cluster.raft.bootstrap lists, whatever their order
// as strings.
func TestBootstrapList(t *testing.T) {
	known := []Peer{{"p1", "a1"}, {"p10", "a10"}, {"p11", "a11"}, {"p2", "a2"}, {"p3", "a3"}}
	set, missing := bootstrapPeers(known, []string{"p3", "p2", "p11"})
	if !slices.Equal(peerIDs(set), []string{"p11", "p2", "p3"}) || len(missing) != 0 {
		t.Fatalf("set %v missing %v", set, missing)
	}
	if set, missing := bootstrapPeers(known[:3], []string{"p3", "p2", "p11"}); !slices.Equal(peerIDs(set), []string{"p11"}) || !slices.Equal(missing, []string{"p3", "p2"}) {
		t.Fatalf("with p2 and p3 unknown: set %v missing %v", set, missing)
	}
	one := &config.Cluster{ID: "p1", Raft: config.ClusterRaft{Peers: []config.ClusterPeer{{ID: "p1", Address: "192.0.2.21:7000"}}}}
	if ids := bootstrapIDs(one); !slices.Equal(ids, []string{"p1"}) {
		t.Fatalf("a single static peer bootstraps %v", ids)
	}
	listed := &config.Cluster{ID: "p1", Raft: config.ClusterRaft{Peers: make([]config.ClusterPeer, 3), Bootstrap: []string{"p2", "p3"}}}
	if ids := bootstrapIDs(listed); !slices.Equal(ids, []string{"p2", "p3"}) {
		t.Fatalf("bootstrap list %v", ids)
	}
	if ids := bootstrapIDs(&config.Cluster{Raft: config.ClusterRaft{DNS: "raft.example"}}); len(ids) != 0 {
		t.Fatalf("dns without a list bootstraps %v", ids)
	}
}

func srv(id string, s raft.ServerSuffrage, addr string) raft.Server {
	return raft.Server{ID: raft.ServerID(id), Suffrage: s, Address: raft.ServerAddress(addr)}
}

func TestPlanMembership(t *testing.T) {
	known := []Peer{{"p1", "a1"}, {"p2", "a2"}, {"p3", "a3"}, {"p4", "a4"}}
	cases := []struct {
		name    string
		servers []raft.Server
		known   []Peer
		voters  int
		remove  bool
		want    []change
	}{
		{"new peers join as non-voters", []raft.Server{srv("p1", raft.Voter, "a1"), srv("p2", raft.Voter, "a2")}, known, 2, true,
			[]change{{addNonvoter, "p3", "a3"}, {addNonvoter, "p4", "a4"}}},
		{"non-voters are promoted by ID while voters are short", []raft.Server{srv("p1", raft.Voter, "a1"), srv("p4", raft.Nonvoter, "a4"), srv("p3", raft.Nonvoter, "a3")}, known, 2, true,
			[]change{{addNonvoter, "p2", "a2"}, {addVoter, "p3", "a3"}}},
		{"a peer the static list dropped leaves", []raft.Server{srv("p1", raft.Voter, "a1"), srv("p9", raft.Voter, "a9")}, known[:1], 1, true,
			[]change{{removeServer, "p9", "a9"}}},
		{"with DNS no peer leaves by itself", []raft.Server{srv("p1", raft.Voter, "a1"), srv("p9", raft.Voter, "a9")}, known[:1], 2, false, nil},
		{"a removed voter is replaced by a non-voter", []raft.Server{srv("p1", raft.Voter, "a1"), srv("p9", raft.Voter, "a9"), srv("p2", raft.Nonvoter, "a2")}, known[:2], 2, true,
			[]change{{removeServer, "p9", "a9"}, {addVoter, "p2", "a2"}}},
		{"a changed address is added again with its suffrage", []raft.Server{srv("p1", raft.Voter, "old1"), srv("p2", raft.Nonvoter, "old2")}, known[:2], 1, true,
			[]change{{addVoter, "p1", "a1"}, {addNonvoter, "p2", "a2"}}},
		{"nothing to do", []raft.Server{srv("p1", raft.Voter, "a1"), srv("p2", raft.Voter, "a2")}, known[:2], 5, true, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := plan(c.servers, c.known, c.voters, c.remove); !slices.Equal(got, c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}
