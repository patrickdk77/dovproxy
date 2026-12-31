package main

import (
	"context"
	"net"
	"net/netip"
	"strconv"

	"dovproxy/internal/backend"
	"dovproxy/internal/config"
	"dovproxy/internal/doveadm"
	"dovproxy/internal/fence"
	"dovproxy/internal/route"
)

func init() { fenceDovecot = localDoveadm }

// localDoveadm is the fence agent's link to the doveadm listener at f.Doveadm.Address,
// through the doveadm client the proxies use for the backends, with f.ID as the
// backend's ID. It reads f.Doveadm.PasswordFile at each call, so a new password takes
// effect without a restart.
func localDoveadm(f config.Fence, bt *backend.TLS) fence.LocalDovecot {
	host, port, _ := net.SplitHostPort(f.Doveadm.Address)
	p, _ := strconv.Atoi(port)
	return &fenceDoveadm{file: f.Doveadm.PasswordFile, port: p, tls: bt, b: route.Backend{ID: f.ID, Address: host}}
}

type fenceDoveadm struct {
	file string
	port int
	tls  *backend.TLS
	b    route.Backend
}

func (f *fenceDoveadm) client() (*doveadm.Client, error) {
	pw, err := config.ReadSecret(f.file)
	if err != nil {
		return nil, err
	}
	return doveadm.NewClient(&doveadm.Config{TCPPort: f.port, TLS: backend.HoldTLS(f.tls),
		Secrets: func(netip.Addr, netip.Addr) doveadm.Secrets { return doveadm.Secrets{Password: pw} }}), nil
}

func (f *fenceDoveadm) KickAll(ctx context.Context) (int, error) {
	c, err := f.client()
	if err != nil {
		return 0, err
	}
	return c.KickAll(ctx, f.b)
}

func (f *fenceDoveadm) Processes(ctx context.Context) ([]fence.Process, error) {
	c, err := f.client()
	if err != nil {
		return nil, err
	}
	ps, err := c.Processes(ctx, f.b)
	if err != nil {
		return nil, err
	}
	out := make([]fence.Process, len(ps))
	for i, p := range ps {
		out[i] = fence.Process{User: p.User, Service: p.Service, PID: p.PID}
	}
	return out, nil
}

func (f *fenceDoveadm) AnvilPID(ctx context.Context) (int, error) {
	c, err := f.client()
	if err != nil {
		return 0, err
	}
	return c.AnvilPID(ctx, f.b)
}
