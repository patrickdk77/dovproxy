package server

import (
	"bufio"
	"context"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/config"
)

// banners are the first line each login service greets with, and for ManageSieve the
// line that ends its greeting.
var banners = map[string]string{"imap": "* OK", "pop3": "+OK", "sieve": "OK"}

// bannerProbe counts backend id at address reachable when every login port answers
// with its protocol's greeting before the timeout, over TLS when the TLS bt holds
// covers id.
func bannerProbe(bt *backend.TLSHolder, id, address string, ports map[string]int, timeout time.Duration) bool {
	if len(ports) == 0 {
		return false
	}
	deadline := time.Now().Add(timeout)
	for proto, port := range ports {
		if !banner(bt, id, net.JoinHostPort(address, strconv.Itoa(port)), banners[proto], deadline) {
			return false
		}
	}
	return true
}

func banner(bt *backend.TLSHolder, id, addr, want string, deadline time.Time) bool {
	c, err := bt.Load().Dial(context.Background(), &net.Dialer{Deadline: deadline}, id, addr)
	if err != nil {
		return false
	}
	defer func() { _ = c.Close() }()
	if c.SetDeadline(deadline) != nil {
		return false
	}
	r := bufio.NewReaderSize(c, 1024)
	for range 32 {
		line, err := r.ReadString('\n')
		if err != nil {
			return false
		}
		if strings.HasPrefix(line, want) {
			return true
		}
		if want != banners["sieve"] || !strings.HasPrefix(line, `"`) {
			return false
		}
	}
	return false
}

func portList(ports map[string]int) string {
	out := make([]string, 0, len(ports))
	for p, n := range ports {
		out = append(out, p+"="+strconv.Itoa(n))
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

// probeTargets are the backends the probe checks: the cluster's table, or
// backend.static without a cluster.
func (s *Server) probeTargets(cfg *config.Config) map[string]string {
	if s.cluster != nil {
		t := s.cluster.BackendIDs()
		s.rmu.Lock()
		s.reachIDs = map[string]bool{}
		for id := range t {
			s.reachIDs[id] = true
		}
		for id := range s.reach {
			if !s.reachIDs[id] {
				delete(s.reach, id)
				s.metrics.ForgetBackend(id)
			}
		}
		s.rmu.Unlock()
		return t
	}
	out := map[string]string{}
	for _, b := range cfg.Backend.Static {
		out[b.ID] = b.Address
	}
	return out
}
