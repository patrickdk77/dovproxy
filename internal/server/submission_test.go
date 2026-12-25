package server

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"dovproxy/internal/config"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/frontend"
)

// own mode's listeners come from dovproxy.yaml, and every mode's sessions get the
// submission config of the snapshot.
func TestOwnModeListeners(t *testing.T) {
	data, err := os.ReadFile("../doveconf/testdata/sub-own.txt")
	if err != nil {
		t.Fatal(err)
	}
	fx, err := doveconf.ReadFixture(data)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := (&doveconf.Loader{Runner: fx, SubmissionMode: "own"}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Submission: &config.Submission{Mode: "own", MailSize: 5, Recipients: 2,
		Listeners: []config.SubmissionListener{{Listen: "*:587", TLS: "starttls"}, {Listen: "[::]:465", TLS: "implicit", HAProxy: true}},
		Relay:     config.SubmissionRelay{Host: "192.0.2.25", Port: 587, TLS: "starttls", Trusted: true}}}
	addOwnListeners(cfg, snap)
	var got []string
	for _, ln := range snap.Listeners {
		if ln.Protocol == "submission" {
			keys, err := listenTargets(ln)
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range keys {
				got = append(got, fmt.Sprintf("%s %s %s ssl=%v haproxy=%v", k.name, k.network, k.addr, ln.SSL, ln.HAProxy))
			}
		}
	}
	if strings.Join(got, "|") != "submission tcp4 0.0.0.0:587 ssl=false haproxy=false|submissions tcp6 [::]:465 ssl=true haproxy=true" {
		t.Errorf("listeners %q", got)
	}
	sc := frontend.NewSubmissionConfig(snap, cfg.Submission)
	if sc.Mode != "own" || sc.MaxMailSize != 5 || sc.MaxRecipients != 2 || sc.Relay.Host != "192.0.2.25" || !sc.Relay.Verify || sc.Dovecot {
		t.Errorf("config %+v", sc)
	}
}
