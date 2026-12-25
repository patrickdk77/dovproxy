package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"dovproxy/internal/config"
	"dovproxy/internal/doveadm"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/frontend"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
)

// The listener protocols of the doveadm proxy's TCP protocol and HTTP API.
const (
	doveadmTCP  = "doveadm"
	doveadmHTTP = "doveadm-http"
)

func isDoveadm(proto string) bool { return proto == doveadmTCP || proto == doveadmHTTP }

// doveadmListeners are service doveadm's listeners for setListeners, with the protocol
// telling the TCP protocol from the HTTP API. They are bound only with doveadm.proxy on;
// jobs alone read the secrets and bind nothing.
func doveadmListeners(cfg *config.Config, snap *doveconf.Snapshot) []doveconf.Listener {
	if snap.Doveadm == nil || !cfg.Doveadm.Proxy {
		return nil
	}
	var out []doveconf.Listener
	for _, ln := range snap.Doveadm.Listeners {
		l := ln.Listener
		l.Protocol = doveadmTCP
		if ln.HTTP {
			l.Protocol = doveadmHTTP
		}
		out = append(out, l)
	}
	return out
}

// doveadmConfig builds the doveadm proxy's config from a load, or nil when the load read
// no doveadm settings. Each secret is expanded as the doveadm server's settings are, and
// one that does not expand fails the load. router routes per-user commands, known
// gives the users the routing table or the assignment table lists, and backends the
// backends who and kick run on.
func doveadmConfig(cfg *config.Config, snap *doveconf.Snapshot, router route.Router, known func() []string, backends func() []route.Backend) (*doveadm.Config, error) {
	d := snap.Doveadm
	if d == nil {
		return nil, nil
	}
	if cfg.Dovecot.Auth.UserdbSocket == "" && (cfg.Doveadm.Proxy || len(cfg.Jobs.Entries) > 0) {
		return nil, errors.New("dovecot.auth.userdb_socket is empty, and doveadm.proxy and jobs look users up and list them through it")
	}
	exp := map[string]string{"": ""}
	expand := func(setting, v string) error {
		if _, ok := exp[v]; ok {
			return nil
		}
		x := v
		if strings.Contains(v, "%") {
			var err error
			if x, err = frontend.StartupExpand(setting, v, "doveadm"); err != nil {
				return err
			}
		}
		exp[v] = x
		return nil
	}
	for _, s := range d.AllSecrets() {
		if err := expand("doveadm_password", s.Password); err != nil {
			return nil, err
		}
		if err := expand("doveadm_api_key", s.APIKey); err != nil {
			return nil, err
		}
	}
	dc := &doveadm.Config{
		Secrets: func(local, remote netip.Addr) doveadm.Secrets {
			s := d.Secrets(local, remote)
			return doveadm.Secrets{Password: exp[s.Password], APIKey: exp[s.APIKey], Allowed: s.Allowed}
		},
		Router:   router,
		Backends: backends,
		Connect:  cfg.Backend.Timeout.Connect,
		Known:    known,
		Commands: doveadm.NewCommands(cfg.Doveadm.ExtraMailCommands),
	}
	for _, ln := range d.Listeners {
		if ln.SSL || ln.HAProxy {
			continue
		}
		if ln.HTTP && dc.HTTPPort == 0 {
			dc.HTTPPort = ln.Port
		} else if !ln.HTTP && dc.TCPPort == 0 {
			dc.TCPPort = ln.Port
		}
	}
	if len(cfg.Jobs.Entries) > 0 && dc.TCPPort == 0 {
		return nil, errors.New("jobs: dovecot.conf has no doveadm inet_listener without ssl and haproxy, which the jobs need to reach the backends' doveadm servers")
	}
	nets := d.HAProxyTrustedNetworks
	if strings.Contains(nets, "%") {
		v, err := frontend.HAProxyExpand(nets, "doveadm")
		if err != nil {
			return nil, fmt.Errorf("doveadm: %w", err)
		}
		nets = v
	}
	dc.HAProxyNets, _ = doveconf.HAProxyNetworks(nets)
	timeout := d.HAProxyTimeout
	if strings.Contains(timeout, "%") {
		v, err := frontend.StartupExpand("haproxy_timeout", timeout, "doveadm")
		if err != nil {
			return nil, fmt.Errorf("doveadm: %w", err)
		}
		timeout = v
	}
	t, err := doveconf.ParseDuration(timeout)
	if err != nil {
		return nil, fmt.Errorf("doveadm: haproxy_timeout: %w", err)
	}
	dc.HAProxyTimeout = t
	if cfg.Dovecot.Auth.UserdbSocket != "" {
		u := &userdb.Client{Path: cfg.Dovecot.Auth.UserdbSocket, Timeout: cfg.Dovecot.Auth.Timeout}
		dc.Users, dc.Userdb = u, u
	}
	return dc, nil
}

// doveadmRouter routes doveadm commands and LMTP recipients as logins route: by the
// assignment table with first contact for an unassigned user, and the backend or group
// the user's fields ask for, or by the routing file without a cluster block.
type doveadmRouter struct{ s *Server }

func (r doveadmRouter) Route(user string) (route.Backend, error) {
	return r.s.sessionRouter().Route(user)
}

func (r doveadmRouter) RouteNow(user string) (route.Backend, error) {
	return route.Now(r.s.sessionRouter(), user)
}

func (r doveadmRouter) RouteWant(ctx context.Context, user string, w route.Want) (route.Backend, uint64, error) {
	if wr, ok := r.s.sessionRouter().(route.WantRouter); ok {
		return wr.RouteWant(ctx, user, w)
	}
	b, err := r.s.sessionRouter().Route(user)
	return b, 0, err
}

// knownUsers are the users the fan-out adds to the userdb iterate: the assignment table's
// with a cluster block, the routing file's without one.
func (s *Server) knownUsers() []string {
	if s.cluster != nil {
		return s.cluster.AllUsers()
	}
	return s.router.Users()
}

// CheckDoveadm checks a load's doveadm settings as the server's load does, for
// "dovproxy config".
func CheckDoveadm(cfg *config.Config, snap *doveconf.Snapshot) error {
	_, err := doveadmConfig(cfg, snap, nil, nil, nil)
	return err
}
