package server

import (
	"net"
	"strconv"

	"dovproxy/internal/config"
	"dovproxy/internal/doveconf"
)

// addOwnListeners adds own mode's listeners from dovproxy.yaml. A listen host of "*"
// is every IPv4 address and "::" every IPv6 one, as in Dovecot's listen.
func addOwnListeners(cfg *config.Config, snap *doveconf.Snapshot) {
	if snap.SubmissionMode != "own" {
		return
	}
	for _, l := range cfg.Submission.Listeners {
		host, port, _ := net.SplitHostPort(l.Listen)
		n, _ := strconv.Atoi(port)
		name := "submission"
		if l.TLS == "implicit" {
			name = "submissions"
		}
		snap.Listeners = append(snap.Listeners, doveconf.Listener{Protocol: "submission", Name: name, NameSetting: name,
			Port: n, SSL: l.TLS == "implicit", HAProxy: l.HAProxy, Listen: []string{host}, ListenSet: true})
	}
}
