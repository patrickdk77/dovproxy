package config

import (
	"strings"
	"testing"
)

const baseYAML = `
backend:
  static:
    - id: b1
      address: 192.0.2.11
  master:
    user: dovproxy
    password_file: /x
routing:
  file: /r
`

func TestSubmissionBlock(t *testing.T) {
	c, err := Parse([]byte(baseYAML))
	if err != nil || c.Submission != nil || c.SubmissionMode() != "" {
		t.Fatalf("no block: %v %+v", err, c.Submission)
	}
	c, err = Parse([]byte(baseYAML + `
submission:
  mode: own
  listeners:
    - listen: "*:587"
      tls: starttls
    - listen: "[::]:465"
      tls: implicit
      haproxy: true
  relay:
    host: 192.0.2.25
    master_user: relaymaster
    password_file: /p
`))
	if err != nil {
		t.Fatal(err)
	}
	s := c.Submission
	if s.MailSize != 40<<20 || s.Recipients != 0 || s.Relay.Port != 25 || s.Relay.TLS != "none" || !s.Listeners[1].HAProxy {
		t.Errorf("defaults %+v", s)
	}
	for _, v := range []string{"0", "unlimited"} {
		c, err := Parse([]byte(baseYAML + "submission:\n  mode: own\n  listeners: [{listen: \"*:587\", tls: starttls}]\n  max_mail_size: " + v +
			"\n  max_recipients: " + v + "\n  relay: {host: 192.0.2.25, trusted: true}\n"))
		if err != nil || c.Submission.MailSize != 0 || c.Submission.Recipients != 0 {
			t.Errorf("%s: %v %+v", v, err, c)
		}
	}
	for _, c := range []struct{ block, want string }{
		{"submission:\n  mode: dovecot\n  max_mail_size: 1M\n", "for own mode only"},
		{"submission:\n  mode: sideways\n", "is not backend, dovecot or own"},
		{"submission:\n  listeners: []\n", "submission.mode is empty"},
		{"submission:\n  mode: own\n  relay: {host: 192.0.2.25, trusted: true}\n", "lists no listeners"},
		{"submission:\n  mode: own\n  listeners: [{listen: \"587\", tls: starttls}]\n  relay: {host: 192.0.2.25, trusted: true}\n", "is not host:port"},
		{"submission:\n  mode: own\n  listeners: [{listen: \"*:587\", tls: plain}]\n  relay: {host: 192.0.2.25, trusted: true}\n", "is not starttls or implicit"},
		{"submission:\n  mode: own\n  listeners: [{listen: \"*:587\", tls: starttls}]\n  relay: {host: 192.0.2.25, tls: ssl, trusted: true}\n", "is not none, starttls or implicit"},
		{"submission:\n  mode: own\n  listeners: [{listen: \"*:587\", tls: starttls}]\n  relay: {host: 192.0.2.25, user: u}\n", "password_file is empty"},
		{"submission:\n  mode: own\n  listeners: [{listen: \"*:587\", tls: starttls}]\n  relay: {host: 192.0.2.25, user: u, master_user: m, password_file: /p}\n", "not both"},
		{"submission:\n  mode: own\n  listeners: [{listen: \"*:587\", tls: starttls}]\n  relay: {host: 192.0.2.25, trusted: true, user: u, password_file: /p}\n", "trusted relay gets XCLIENT"},
		{"submission:\n  mode: own\n  listeners: [{listen: \"*:587\", tls: starttls}]\n  max_recipients: lots\n  relay: {host: 192.0.2.25, trusted: true}\n", "max_recipients"},
	} {
		if _, err := Parse([]byte(baseYAML + c.block)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: want %q, got %v", c.block, c.want, err)
		}
	}
}
