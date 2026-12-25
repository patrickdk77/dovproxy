package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"dovproxy/internal/admin"
)

// checkBackendFlags refuses -flush, -dry-run, -group and -weight outside the commands
// they go with.
func (c *ctl) checkBackendFlags(pos []string) error {
	cmd := strings.Join(pos[:min(2, len(pos))], " ")
	switch {
	case c.flush && cmd != "backend drain":
		return errors.New("-flush goes with backend drain only")
	case c.dryRun && pos[0] != "rebalance":
		return errors.New("-dry-run goes with rebalance only")
	case (c.group != "" || c.weight != 0) && cmd != "backend add":
		return errors.New("-group and -weight go with backend add only")
	}
	return nil
}

func (c *ctl) runBackends(pos []string) error {
	esc := url.PathEscape
	cmd := strings.Join(pos[:min(2, len(pos))], " ")
	var res admin.MovesResult
	op := func(path string, body any) error {
		return c.call(http.MethodPost, path, body, &res, func(p *printer) { c.printMoves(p, res) })
	}
	switch {
	case cmd == "backend list" && len(pos) == 2:
		var l []admin.BackendInfo
		return c.call(http.MethodGet, "/api/v1/backends", nil, &l, func(p *printer) { c.printBackends(p, l) })
	case cmd == "backend add" && len(pos) == 4:
		return op("/api/v1/backends", admin.BackendRequest{ID: pos[2], Address: pos[3], Group: c.group, Weight: c.weight})
	case cmd == "backend remove" && len(pos) == 3:
		return c.call(http.MethodDelete, "/api/v1/backends/"+esc(pos[2]), nil, &res, func(p *printer) { p.printf("removed backend %s\n", pos[2]) })
	case cmd == "backend drain" && len(pos) == 3:
		return op("/api/v1/backends/"+esc(pos[2])+"/drain", admin.BackendRequest{Flush: c.flush})
	case cmd == "backend weight" && len(pos) == 4:
		w, err := strconv.ParseFloat(pos[3], 64)
		if err != nil || w <= 0 {
			return fmt.Errorf("weight %q is not a number greater than zero", pos[3])
		}
		return op("/api/v1/backends/"+esc(pos[2])+"/weight", admin.BackendRequest{Weight: w})
	case len(pos) == 3 && pos[0] == "backend" && (pos[1] == "maintenance" || pos[1] == "activate" || pos[1] == "confirm-dead" || pos[1] == "flush-cache"):
		return op("/api/v1/backends/"+esc(pos[2])+"/"+pos[1], nil)
	case pos[0] == "flush" && len(pos) == 2:
		return op("/api/v1/backends/"+esc(pos[1])+"/flush", nil)
	case pos[0] == "rebalance" && len(pos) == 1:
		path := "/api/v1/rebalance"
		if c.dryRun {
			path += "?dry_run=true"
		}
		return op(path, nil)
	case cmd == "user move" && len(pos) == 4:
		var m admin.MoveInfo
		return c.call(http.MethodPost, "/api/v1/users/"+esc(pos[2])+"/move", admin.MoveUserRequest{Backend: pos[3]}, &m, func(p *printer) {
			p.printf("%s: move from %s to %s %s; user show follows it\n", m.User, m.From, m.To, m.Step)
		})
	case cmd == "user kick" && len(pos) == 3:
		var k admin.KickResult
		err := c.call(http.MethodPost, "/api/v1/users/"+esc(pos[2])+"/kick", nil, &k, func(p *printer) {
			if k.Error != "" {
				p.printf("%s: parked connections closed; the backend kick failed: %s\n", k.User, k.Error)
				return
			}
			p.printf("%s: %d sessions kicked\n", k.User, k.Kicked)
		})
		if err == nil && k.Error != "" {
			err = errors.New("the backend kick failed")
		}
		return err
	}
	return errUsage
}

func (c *ctl) printMoves(p *printer, res admin.MovesResult) {
	switch {
	case res.DryRun:
		p.printf("%d users would move\n", len(res.Moves))
	case len(res.Moves) == 0 && len(res.Skipped) == 0:
		if res.Note != "" {
			p.println(res.Note)
		} else {
			p.println("done")
		}
		return
	default:
		p.printf("%d moves planned, %d queued\n", len(res.Moves), res.Queued)
	}
	tw := p.table()
	for _, m := range res.Moves {
		tw.printf("  %s\t%s\t-> %s\n", m.User, m.From, m.To)
	}
	p.flush(tw)
	if len(res.Skipped) == 0 {
		return
	}
	p.printf("%d users stay where they are\n", len(res.Skipped))
	tw = p.table()
	for _, s := range res.Skipped {
		tw.printf("  %s\t%s\t%s\n", s.User, s.From, s.Reason)
	}
	p.flush(tw)
}

func (c *ctl) printBackends(p *printer, l []admin.BackendInfo) {
	tw := p.table()
	tw.println("ID\tADDRESS\tGROUP\tWEIGHT\tHEALTH\tADMIN\tLEASE\tSTORAGE\tUSERS\tSOURCE")
	for _, b := range l {
		g := b.Group
		if g == "" {
			g = "-"
		}
		health := b.Health
		if b.Dead {
			health += " (dead: " + b.DeadBy + ")"
		}
		src := b.Source
		if !b.Present {
			src += " (gone)"
		}
		tw.printf("%s\t%s\t%s\t%g\t%s\t%s\t%s\t%s\t%d\t%s\n", b.ID, b.Address, g, b.Weight, health, b.Admin, b.Lease, b.Storage, b.Users, src)
	}
	p.flush(tw)
}
