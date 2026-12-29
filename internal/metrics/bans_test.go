package metrics

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

type dashPanel struct {
	ID      int    `json:"id"`
	Type    string `json:"type"`
	Title   string `json:"title"`
	GridPos struct {
		X, Y, W, H int
	} `json:"gridPos"`
	Targets []struct {
		Expr string `json:"expr"`
	} `json:"targets"`
}

// The dashboard's Login bans row has a panel for each ban metric, whose queries name
// only metrics NewBans registers, with the dashboard's namespace and pod variables; the
// dashboard's panel ids are unique and no two panels overlap.
func TestBansDashboard(t *testing.T) {
	b, err := os.ReadFile("../../deploy/grafana/dovproxy.json")
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Panels []dashPanel `json:"panels"`
	}
	if err = json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	ids := map[int]bool{}
	for i, p := range d.Panels {
		if ids[p.ID] {
			t.Errorf("panel id %d twice", p.ID)
		}
		ids[p.ID] = true
		for _, q := range d.Panels[i+1:] {
			g, h := p.GridPos, q.GridPos
			if g.X < h.X+h.W && h.X < g.X+g.W && g.Y < h.Y+h.H && h.Y < g.Y+g.H {
				t.Errorf("panels %d and %d overlap", p.ID, q.ID)
			}
		}
	}
	reg := prometheus.NewRegistry()
	NewBans(reg, func() map[string]int { return map[string]int{"user": 1} })
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]bool{}
	for _, mf := range mfs {
		registered[mf.GetName()] = true
	}
	name := regexp.MustCompile(`dovproxy_[a-z_]+`)
	used := map[string]bool{}
	row := false
	for _, p := range d.Panels {
		if p.Type == "row" {
			row = p.Title == "Login bans"
			continue
		}
		if !row {
			continue
		}
		for _, tg := range p.Targets {
			if !strings.Contains(tg.Expr, `namespace="$namespace", pod=~"$pod"`) {
				t.Errorf("panel %d %q: %s lacks the variables", p.ID, p.Title, tg.Expr)
			}
			for _, m := range name.FindAllString(tg.Expr, -1) {
				if !registered[m] {
					t.Errorf("panel %d %q names %s, which NewBans does not register", p.ID, p.Title, m)
				}
				used[m] = true
			}
		}
	}
	for m := range registered {
		if !used[m] {
			t.Errorf("no Login bans panel shows %s", m)
		}
	}
	if len(used) != 6 {
		t.Errorf("the Login bans row shows %d metrics, want 6", len(used))
	}
}

// The counters count, and a nil *Bans counts nothing.
func TestBansCounters(t *testing.T) {
	var none *Bans
	none.Failure("user")
	none.DriveBy("imap", "timeout")
	none.Start("ip")
	none.Refused("imap", "ip")
	none.LetThrough("imap", "ip")
	m := NewBans(prometheus.NewRegistry(), nil)
	m.Failure("ip")
	m.DriveBy("sieve", "tls_handshake")
	m.Start("driveby")
	m.Refused("pop3", "user")
	m.LetThrough("submission", "ip")
	for _, c := range []struct {
		v    float64
		what string
	}{
		{testutil.ToFloat64(m.Failures.WithLabelValues("ip")), "failures"},
		{testutil.ToFloat64(m.DriveBys.WithLabelValues("sieve", "tls_handshake")), "drive-bys"},
		{testutil.ToFloat64(m.Started.WithLabelValues("driveby")), "started"},
		{testutil.ToFloat64(m.Refusals.WithLabelValues("pop3", "user")), "refusals"},
		{testutil.ToFloat64(m.KnownGood.WithLabelValues("submission", "ip")), "known good"},
	} {
		if c.v != 1 {
			t.Errorf("%s: %v", c.what, c.v)
		}
	}
}
