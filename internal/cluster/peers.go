package cluster

import (
	"cmp"
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"

	"dovproxy/internal/config"

	"github.com/hashicorp/raft"
)

// Peer is a proxy the configuration names: by the static list or by an SRV record.
type Peer struct {
	ID      string
	Address string
}

// Resolver looks up SRV records; net.Resolver is one.
type Resolver interface {
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
}

// discover returns the peers cl names, sorted by ID. With DNS they are the SRV records
// _raft._tcp.<name>, each peer's ID the first label of its target.
func discover(ctx context.Context, cl *config.Cluster, r Resolver) ([]Peer, error) {
	var out []Peer
	if cl.Raft.DNS == "" {
		for _, p := range cl.Raft.Peers {
			out = append(out, Peer{ID: p.ID, Address: p.Address})
		}
	} else {
		_, recs, err := r.LookupSRV(ctx, "raft", "tcp", cl.Raft.DNS)
		if err != nil && len(recs) == 0 {
			return nil, err
		}
		out = srvPeers(recs)
	}
	slices.SortFunc(out, func(a, b Peer) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

func srvPeers(recs []*net.SRV) []Peer {
	var out []Peer
	seen := map[string]bool{}
	for _, r := range recs {
		host := strings.TrimSuffix(r.Target, ".")
		id, _, _ := strings.Cut(host, ".")
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, Peer{ID: id, Address: net.JoinHostPort(host, strconv.Itoa(int(r.Port)))})
	}
	return out
}

func findPeer(peers []Peer, id string) (Peer, bool) {
	for _, p := range peers {
		if p.ID == id {
			return p, true
		}
	}
	return Peer{}, false
}

// bootstrapIDs is cluster.raft.bootstrap, or this proxy alone for a single static peer
// that leaves the key out.
func bootstrapIDs(cl *config.Cluster) []string {
	if len(cl.Raft.Bootstrap) == 0 && cl.Raft.DNS == "" && len(cl.Raft.Peers) == 1 {
		return []string{cl.Raft.Peers[0].ID}
	}
	return cl.Raft.Bootstrap
}

// bootstrapPeers is the voter set the bootstrap list names, in the order of known, and
// the IDs of the list that known lacks.
func bootstrapPeers(known []Peer, ids []string) ([]Peer, []string) {
	var set []Peer
	for _, p := range known {
		if slices.Contains(ids, p.ID) {
			set = append(set, p)
		}
	}
	var missing []string
	for _, id := range ids {
		if _, ok := findPeer(set, id); !ok {
			missing = append(missing, id)
		}
	}
	return set, missing
}

func raftConfiguration(peers []Peer) raft.Configuration {
	var c raft.Configuration
	for _, p := range peers {
		c.Servers = append(c.Servers, raft.Server{Suffrage: raft.Voter, ID: raft.ServerID(p.ID), Address: raft.ServerAddress(p.Address)})
	}
	return c
}

type changeKind int

const (
	addNonvoter changeKind = iota
	addVoter
	removeServer
)

func (k changeKind) String() string {
	switch k {
	case addNonvoter:
		return "add non-voter"
	case addVoter:
		return "add voter"
	default:
		return "remove"
	}
}

type change struct {
	kind changeKind
	id   string
	addr string
}

// plan is one membership reconcile on the leader. Known peers that are not members
// join as non-voters, and a member whose address changed is added again with its own
// suffrage. With removeUnknown, the static list's case, members the list no longer
// names leave. Then non-voters that were already members are promoted, by ID, while
// the cluster has fewer than voters voters.
func plan(servers []raft.Server, known []Peer, voters int, removeUnknown bool) []change {
	var out []change
	members := map[string]raft.Server{}
	for _, s := range servers {
		members[string(s.ID)] = s
	}
	knownIDs := map[string]bool{}
	for _, p := range known {
		knownIDs[p.ID] = true
		s, ok := members[p.ID]
		switch {
		case !ok:
			out = append(out, change{addNonvoter, p.ID, p.Address})
		case string(s.Address) != p.Address && s.Suffrage == raft.Voter:
			out = append(out, change{addVoter, p.ID, p.Address})
		case string(s.Address) != p.Address:
			out = append(out, change{addNonvoter, p.ID, p.Address})
		}
	}
	nVoters := 0
	var nonvoters []raft.Server
	for _, s := range servers {
		if removeUnknown && !knownIDs[string(s.ID)] {
			out = append(out, change{removeServer, string(s.ID), string(s.Address)})
			continue
		}
		if s.Suffrage == raft.Voter {
			nVoters++
		} else {
			nonvoters = append(nonvoters, s)
		}
	}
	slices.SortFunc(nonvoters, func(a, b raft.Server) int { return cmp.Compare(a.ID, b.ID) })
	for _, s := range nonvoters {
		if nVoters >= voters {
			break
		}
		addr := string(s.Address)
		if p, ok := findPeer(known, string(s.ID)); ok {
			addr = p.Address
		}
		out = slices.DeleteFunc(out, func(c change) bool { return c.id == string(s.ID) && c.kind == addNonvoter })
		out = append(out, change{addVoter, string(s.ID), addr})
		nVoters++
	}
	return out
}

var errUnknownSelf = errors.New("this proxy's own peer entry is not known yet")
