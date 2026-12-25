package config

import (
	"strings"
	"testing"
	"time"
)

const replFull = `
replicate:
  id: store1
  state_dir: /srv/replicate
  listen: "192.0.2.11:7200"
  peer:
    id: store2
    address: store2.example.com:7200
    doveadm: store2.example.com:24245
  tls:
    ca_file: /etc/dovproxy/replicate/ca.crt
    cert_file: /etc/dovproxy/replicate/store1.crt
    key_file: /etc/dovproxy/replicate/store1.key
  doveadm:
    url: http://127.0.0.1:8081/doveadm/v1
    api_key_file: /etc/dovproxy/doveadm-api-key
    own_field: dovproxy_replicate
  events:
    file: /var/lib/dovecot-events/replicate.jsonl
    rotate_bytes: 1048576
  fsync:
    ttl: 2s
    peer_ack: false
  sync:
    parallel: 8
    backoff:
      min: 5s
      max: 5m
  sweep:
    interval: 30m
    max_age: 12h
  metrics:
    listen: ":9200"
`

const replMinimal = `
replicate:
  id: store1
  peer:
    id: store2
    address: 192.0.2.12:7100
    doveadm: 192.0.2.12:24245
  tls:
    ca_file: /ca
    cert_file: /crt
    key_file: /key
  doveadm:
    password_file: /pw
  events:
    file: /var/lib/dovecot-events/replicate.jsonl
`

func TestParseReplicateFull(t *testing.T) {
	c, err := ParseReplicate([]byte(replFull))
	if err != nil {
		t.Fatal(err)
	}
	r := c.Replicate
	if r.ID != "store1" || r.StateDir != "/srv/replicate" || r.Listen != "192.0.2.11:7200" || r.Peer.ID != "store2" ||
		r.Peer.Address != "store2.example.com:7200" || r.Peer.Doveadm != "store2.example.com:24245" ||
		r.TLS.KeyFile != "/etc/dovproxy/replicate/store1.key" || r.Doveadm.URL != "http://127.0.0.1:8081/doveadm/v1" ||
		r.Doveadm.APIKeyFile != "/etc/dovproxy/doveadm-api-key" || r.Doveadm.OwnField != "dovproxy_replicate" || r.Events.RotateBytes != 1<<20 ||
		r.Fsync.TTL != 2*time.Second || r.Fsync.PeerAck || r.Sync.Parallel != 8 || r.Sync.Backoff.Min != 5*time.Second ||
		r.Sync.Backoff.Max != 5*time.Minute || r.Sweep.Interval != 30*time.Minute || r.Sweep.MaxAge != 12*time.Hour || r.Metrics.Listen != ":9200" {
		t.Fatalf("%+v", r)
	}
}

func TestParseReplicateDefaults(t *testing.T) {
	c, err := ParseReplicate([]byte(replMinimal))
	if err != nil {
		t.Fatal(err)
	}
	r, d := c.Replicate, ReplicateDefaults()
	if r.StateDir != "/var/lib/dovproxy/replicate" || r.Listen != d.Listen || r.Doveadm.URL != d.Doveadm.URL || r.Doveadm.OwnField != "" || r.Events.RotateBytes != d.Events.RotateBytes ||
		r.Fsync != (ReplicateFsync{TTL: 5 * time.Second, PeerAck: true}) || r.Sync != d.Sync || r.Sweep != (ReplicateSweep{Interval: time.Hour, MaxAge: 24 * time.Hour}) ||
		r.Metrics.Listen != ":7101" {
		t.Fatalf("%+v", r)
	}
	// The proxy's own settings are not needed, and the proxy's loader does not
	// check the replicate block.
	if _, err := Parse([]byte(minimal + replMinimal)); err != nil {
		t.Fatalf("proxy load with a replicate block: %v", err)
	}
}

func TestParseReplicateRejects(t *testing.T) {
	cases := []struct{ doc, key string }{
		{strings.Replace(replMinimal, "  id: store1\n", "", 1), "replicate.id is empty"},
		{strings.Replace(replMinimal, "    id: store2\n", "    id: store1\n", 1), "replicate.peer.id must differ"},
		{strings.Replace(replMinimal, "    address: 192.0.2.12:7100\n", "", 1), "replicate.peer.address is empty"},
		{strings.Replace(replMinimal, "192.0.2.12:7100", "192.0.2.12", 1), "replicate.peer.address"},
		{strings.Replace(replMinimal, "    doveadm: 192.0.2.12:24245\n", "", 1), "replicate.peer.doveadm is empty"},
		{strings.Replace(replMinimal, "192.0.2.12:24245", "tcps:192.0.2.12", 1), `replicate.peer.doveadm "tcps:192.0.2.12"`},
		{strings.Replace(replMinimal, "192.0.2.12:24245", "tls:192.0.2.12:24245", 1), "replicate.peer.doveadm"},
		{strings.Replace(replMinimal, "    ca_file: /ca\n", "", 1), "replicate.tls.ca_file is empty"},
		{strings.Replace(replMinimal, "    cert_file: /crt\n", "", 1), "replicate.tls.cert_file is empty"},
		{strings.Replace(replMinimal, "    key_file: /key\n", "", 1), "replicate.tls.key_file is empty"},
		{strings.Replace(replMinimal, "    password_file: /pw\n", "", 1), "api_key_file or password_file"},
		{strings.Replace(replMinimal, "    password_file: /pw\n", "    password_file: /pw\n    api_key_file: /k\n", 1), "both set"},
		{strings.Replace(replMinimal, "    password_file: /pw\n", "    password_file: /pw\n    url: ftp://x/\n", 1), "replicate.doveadm.url"},
		{strings.Replace(replMinimal, "    password_file: /pw\n", "    password_file: /pw\n    own_field: \"a b\"\n", 1), "replicate.doveadm.own_field"},
		{strings.Replace(replMinimal, "  events:\n    file: /var/lib/dovecot-events/replicate.jsonl\n", "", 1), "replicate.events.file is empty"},
		{strings.Replace(replMinimal, "/var/lib/dovecot-events/replicate.jsonl", "events.jsonl", 1), "replicate.events.file"},
		{replMinimal + "  state_dir: rel\n", "replicate.state_dir"},
		{replMinimal + "  listen: nope\n", "replicate.listen"},
		{replMinimal + "  fsync:\n    ttl: -1s\n", "replicate.fsync.ttl"},
		{replMinimal + "  sync:\n    parallel: 0\n", "replicate.sync.parallel"},
		{replMinimal + "  sync:\n    backoff:\n      min: 1m\n      max: 1s\n", "replicate.sync.backoff.max"},
		{replMinimal + "  sweep:\n    interval: 0s\n", "replicate.sweep.interval"},
		{replMinimal + "  sweep:\n    max_age: 0s\n", "replicate.sweep.max_age"},
		{replMinimal + "  metrics:\n    listen: x\n", "replicate.metrics.listen"},
		{replMinimal + "  events_file: /x\n", "events_file"},
		{replMinimal + "  fsync_ttl: 1s\n", "fsync_ttl"},
	}
	for _, c := range cases {
		_, err := ParseReplicate([]byte(c.doc))
		if err == nil || !strings.Contains(err.Error(), c.key) {
			t.Errorf("want an error naming %q, got %v", c.key, err)
		}
	}
	if _, err := ParseReplicate([]byte(replMinimal + "  metrics:\n    listen: \"\"\n")); err != nil {
		t.Errorf("metrics off: %v", err)
	}
}

// peer.doveadm takes tcps: for dsync over TLS, tcp:, or no scheme, which is tcp.
func TestReplicatePeerDoveadmSchemes(t *testing.T) {
	for v, want := range map[string][2]string{
		"192.0.2.12:24245":        {"tcp", "192.0.2.12:24245"},
		"tcp:192.0.2.12:24245":    {"tcp", "192.0.2.12:24245"},
		"tcps:store2.example:925": {"tcps", "store2.example:925"},
		"tcps:[2001:db8::2]:925":  {"tcps", "[2001:db8::2]:925"},
	} {
		c, err := ParseReplicate([]byte(strings.Replace(replMinimal, "192.0.2.12:24245", v, 1)))
		if err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		if s, a := c.Replicate.Peer.DoveadmDest(); s != want[0] || a != want[1] {
			t.Errorf("%s: %s %s, want %v", v, s, a, want)
		}
	}
	c, err := ParseReplicate([]byte(replMinimal + "dovecot:\n  config: /etc/dc/dovecot.conf\n  doveconf: /usr/sbin/doveconf\n"))
	if err != nil || c.Replicate.Dovecot.Config != "/etc/dc/dovecot.conf" || c.Replicate.Dovecot.Doveconf != "/usr/sbin/doveconf" {
		t.Fatalf("dovecot block for the replicator: %v %+v", err, c)
	}
}
