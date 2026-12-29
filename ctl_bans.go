package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"dovproxy/internal/admin"
)

// runBan is "ban list", "ban add ip|user <target> <duration>" and "ban remove ip|user
// <target>".
func (c *ctl) runBan(pos []string) error {
	switch {
	case len(pos) == 2 && pos[1] == "list":
		var l []admin.BanInfo
		return c.call(http.MethodGet, "/api/v1/bans", nil, &l, func(p *printer) { c.printBans(p, l) })
	case len(pos) == 5 && pos[1] == "add" && banKind(pos[2]):
		var b admin.BanInfo
		return c.call(http.MethodPost, "/api/v1/bans", admin.BanRequest{Kind: pos[2], Target: pos[3], Duration: pos[4]}, &b, func(p *printer) {
			p.printf("banned %s %s until %s\n", b.Kind, b.Target, when(b.Until))
		})
	case len(pos) == 4 && pos[1] == "remove" && banKind(pos[2]):
		var r admin.BanRemoveResult
		path := "/api/v1/bans/" + url.PathEscape(pos[2]) + "/" + url.PathEscape(pos[3])
		return c.call(http.MethodDelete, path, nil, &r, func(p *printer) {
			p.printf("removed %d bans of %s %s\n", r.Removed, pos[2], pos[3])
		})
	}
	return errUsage
}

func banKind(k string) bool { return k == "ip" || k == "user" }

func banCounts(b admin.BanInfo) string {
	var parts []string
	if b.Failures > 0 {
		parts = append(parts, fmt.Sprintf("%d failures", b.Failures))
	}
	if b.Users > 0 {
		parts = append(parts, fmt.Sprintf("%d users", b.Users))
	}
	if b.Connections > 0 {
		parts = append(parts, fmt.Sprintf("%d connections", b.Connections))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ", ")
}

func (c *ctl) printBans(p *printer, l []admin.BanInfo) {
	tw := p.table()
	tw.println("KIND\tTARGET\tSTART\tUNTIL\tCOUNTS\tSOURCE")
	for _, b := range l {
		tw.printf("%s\t%s\t%s\t%s\t%s\t%s\n", b.Kind, b.Target, when(b.Start), when(b.Until), banCounts(b), b.Source)
	}
	p.flush(tw)
}
