package server

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strings"

	"dovproxy/internal/doveconf"
)

// proxySelf reads auth_proxy_self for each login protocol, as auth's settings for
// that protocol give it, and resolves each name in it, as auth_settings_set_self_ips
// does. A name that does not resolve adds nothing. runs counts the doveconf runs.
func proxySelf(ctx context.Context, r doveconf.Runner, snap *doveconf.Snapshot, log *slog.Logger) (out map[string][]netip.Addr, runs int, err error) {
	out = map[string][]netip.Addr{}
	for _, p := range snap.Protocols {
		runs++
		b, err := r.Run(ctx, "-P", "-f", "protocol="+p, "auth_proxy_self")
		if err != nil {
			return nil, runs, err
		}
		blk, err := doveconf.Parse(b)
		if err != nil {
			return nil, runs, err
		}
		v, _ := blk.Get("auth_proxy_self")
		for _, name := range strings.Fields(v) {
			if a, ok := doveconf.NetAddr2IP(name); ok {
				out[p] = append(out[p], a)
				continue
			}
			as, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
			if err != nil {
				log.Warn("auth_proxy_self: a name did not resolve", "protocol", p, "name", name, "err", err)
				continue
			}
			out[p] = append(out[p], as...)
		}
	}
	return out, runs, nil
}
