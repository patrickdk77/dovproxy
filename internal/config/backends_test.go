package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const oneProxy = `cluster:
  id: proxy1
  raft:
    peers:
      - id: proxy1
        address: 192.0.2.21:7000
`

const dnsBase = `
backend:
  master:
    user: dovproxy
    password_file: /etc/dovproxy/master-password
`

func TestBackendDNSForms(t *testing.T) {
	for _, tc := range []struct {
		name, dns string
		want      BackendDNSList
	}{
		{"one name", "  dns: dovecot.mail.example\n", BackendDNSList{{Name: "dovecot.mail.example"}}},
		{"a list of names", "  dns:\n    - a.example\n    - b.example\n", BackendDNSList{{Name: "a.example"}, {Name: "b.example"}}},
		{"entries", "  dns:\n    - name: a.example\n    - name: b.example\n      group: archive\n", BackendDNSList{{Name: "a.example"}, {Name: "b.example", Group: "archive"}}},
		{"mixed", "  dns:\n    - a.example\n    - {name: b.example, group: archive}\n", BackendDNSList{{Name: "a.example"}, {Name: "b.example", Group: "archive"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := strings.Replace(dnsBase, "backend:\n", "backend:\n"+tc.dns, 1) + oneProxy
			c, err := Parse([]byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(c.Backend.DNS, tc.want) {
				t.Fatalf("dns %+v, want %+v", c.Backend.DNS, tc.want)
			}
		})
	}
}

func TestBackendSourceErrors(t *testing.T) {
	for _, tc := range []struct {
		name, doc, want string
	}{
		{"both", strings.Replace(clusterBase, "backend:\n", "backend:\n  dns: a.example\n", 1) + oneProxy, "backend.static and backend.dns are both set"},
		{"dns without a cluster", strings.Replace(dnsBase, "backend:\n", "backend:\n  dns: a.example\n", 1) + "routing:\n  file: /r\n", "backend.dns needs a cluster block"},
		{"neither", dnsBase + oneProxy, "backend.static lists no backends"},
		{"empty name", strings.Replace(dnsBase, "backend:\n", "backend:\n  dns:\n    - group: x\n", 1) + oneProxy, "backend.dns[0].name is empty"},
		{"twice", strings.Replace(dnsBase, "backend:\n", "backend:\n  dns: [a.example, a.example]\n", 1) + oneProxy, `backend.dns[1].name "a.example" is listed twice`},
		{"unknown field", strings.Replace(dnsBase, "backend:\n", "backend:\n  dns:\n    - name: a.example\n      weight: 2\n", 1) + oneProxy, "field weight not found"},
		{"fail rounds", strings.Replace(clusterBase, "  master:", "  probe:\n    fail_rounds: 0\n  master:", 1) + oneProxy, "backend.probe.fail_rounds must be at least 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestGroupMovesFailoverDefaults(t *testing.T) {
	c, err := Parse([]byte(strings.Replace(clusterBase, "      address: 192.0.2.12\n", "      address: 192.0.2.12\n      group: archive\n", 1) + oneProxy))
	if err != nil {
		t.Fatal(err)
	}
	if c.Backend.Static[1].Group != "archive" || c.Backend.Static[0].Group != "" {
		t.Fatalf("groups %+v", c.Backend.Static)
	}
	if c.Backend.Probe.FailRounds != 3 {
		t.Fatalf("fail_rounds %d", c.Backend.Probe.FailRounds)
	}
	want := Moves{MaxParallel: 20, RetryAfter: 5 * time.Minute, Deadline: MoveDeadlines{Stop: 30 * time.Second, Kick: 30 * time.Second, Activate: 30 * time.Second, Copy: time.Hour}}
	if c.Moves != want {
		t.Fatalf("moves %+v", c.Moves)
	}
	if c.Failover.Confirm != ConfirmManual {
		t.Fatalf("failover %+v", c.Failover)
	}
}

func TestMovesAndFailoverErrors(t *testing.T) {
	for _, tc := range []struct {
		extra, want string
	}{
		{"moves:\n  max_parallel: 0\n", "moves.max_parallel must be at least 1"},
		{"moves:\n  deadline:\n    kick: -1s\n", "moves.deadline.kick must be greater than zero"},
		{"moves:\n  retry_after: 0s\n", "moves.retry_after must be greater than zero"},
		{"failover:\n  confirm: ipmi\n", `failover.confirm "ipmi" is not kubernetes, command or manual`},
		{"failover:\n  confirm: command\n", "failover.command is empty"},
	} {
		_, err := Parse([]byte(clusterBase + oneProxy + tc.extra))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: error %v, want %q", tc.extra, err, tc.want)
		}
	}
	c, err := Parse([]byte(clusterBase + oneProxy + "failover:\n  confirm: kubernetes\n  kubernetes:\n    namespace: mail\nmoves:\n  max_parallel: 5\n  deadline:\n    stop: 10s\n"))
	if err != nil || c.Failover.Kubernetes.Namespace != "mail" || c.Moves.MaxParallel != 5 || c.Moves.Deadline.Stop != 10*time.Second || c.Moves.Deadline.Kick != 30*time.Second {
		t.Fatalf("%+v %+v %v", c.Failover, c.Moves, err)
	}
}

const fenceBase = `cluster:
  raft:
    peers:
      - id: proxy1
        address: 192.0.2.21:7000
  tls:
    ca_file: /etc/dovproxy/ca.crt
    cert_file: /etc/dovproxy/peer.crt
    key_file: /etc/dovproxy/peer.key
fence:
  id: dovecot-0
  storage:
    path: /var/mail
  doveadm:
    address: 127.0.0.1:24245
    password_file: /etc/dovproxy/doveadm-password
`

func TestFenceConfig(t *testing.T) {
	c, err := ParseFence([]byte(fenceBase))
	if err != nil {
		t.Fatal(err)
	}
	f := c.Fence
	if f.ID != "dovecot-0" || f.Listen != "127.0.0.1:7002" || f.Metrics.Listen != ":7003" || f.Storage.Interval != 5*time.Second ||
		f.Storage.Timeout != 5*time.Second || c.Cluster.Lease.TTL != 10*time.Second || c.Cluster.RPCPort() != "7001" {
		t.Fatalf("fence %+v cluster %+v", f, c.Cluster)
	}
	if _, err = Parse([]byte(clusterBase + oneProxy + "fence:\n  storage:\n    path: /var/mail\n")); err != nil {
		t.Fatalf("a proxy's config with a fence block: %v", err)
	}
	host := HostID()
	c, err = ParseFence([]byte(strings.Replace(fenceBase, "  id: dovecot-0\n", "", 1)))
	if err != nil || c.Fence.ID != host {
		t.Fatalf("fence.id default %q, want the host label %q: %v", c.Fence.ID, host, err)
	}
	for _, tc := range []struct {
		from, to, want string
	}{
		{"    path: /var/mail\n", "", "fence.storage.path is empty"},
		{"    path: /var/mail\n", "    path: mail\n", "is not an absolute path"},
		{"    address: 127.0.0.1:24245\n", "", "fence.doveadm.address"},
		{"    password_file: /etc/dovproxy/doveadm-password\n", "", "fence.doveadm.password_file is empty"},
		{"    key_file: /etc/dovproxy/peer.key\n", "", "cluster.tls.key_file is required"},
		{"  raft:\n    peers:\n      - id: proxy1\n        address: 192.0.2.21:7000\n", "", "cluster.raft lists no peers and no dns"},
		{"  id: dovecot-0\n", "  id: dovecot-0\n  listen: nowhere\n", `fence.listen "nowhere" is not host:port`},
		{"    path: /var/mail\n", "    path: /var/mail\n    timeout: 0s\n", "fence.storage.interval and fence.storage.timeout must be greater than zero"},
	} {
		_, err := ParseFence([]byte(strings.Replace(fenceBase, tc.from, tc.to, 1)))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q -> %q: error %v, want %q", tc.from, tc.to, err, tc.want)
		}
	}
}

// fence.doveadm.listener is optional and takes only tcps:host:port.
func TestFenceSSLListener(t *testing.T) {
	if c, err := ParseFence([]byte(fenceBase)); err != nil || c.Fence.Doveadm.Listener != "" {
		t.Fatalf("no listener: %v %q", err, c.Fence.Doveadm.Listener)
	}
	with := func(v string) (*Config, error) {
		return ParseFence([]byte(fenceBase + "    listener: " + v + "\n"))
	}
	for v, want := range map[string]string{
		"tcps:dovecot-0.example.net:24245": "dovecot-0.example.net:24245",
		`"tcps:[2001:db8::12]:24245"`:      "[2001:db8::12]:24245",
	} {
		c, err := with(v)
		if err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		if a, ok := SSLListener(c.Fence.Doveadm.Listener); !ok || a != want {
			t.Errorf("%s: %q %v, want %q", v, a, ok, want)
		}
	}
	for _, v := range []string{"tcp:192.0.2.12:24245", "192.0.2.12:24245", "tcps:192.0.2.12", "tcps::24245", "tcps:192.0.2.12:"} {
		if _, err := with(`"` + v + `"`); err == nil || !strings.Contains(err.Error(), "fence.doveadm.listener") || !strings.Contains(err.Error(), "is not tcps:host:port") {
			t.Errorf("%s: error %v, want it refused", v, err)
		}
	}
}
