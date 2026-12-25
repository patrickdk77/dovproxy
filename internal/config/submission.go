package config

import (
	"net"
	"strconv"
	"strings"

	"dovproxy/internal/doveconf"
)

// Submission is the submission block. Mode is backend, dovecot or own; the other keys
// are for own mode only.
type Submission struct {
	Mode          string               `yaml:"mode"`
	Listeners     []SubmissionListener `yaml:"listeners"`
	MaxMailSize   string               `yaml:"max_mail_size"`
	MaxRecipients string               `yaml:"max_recipients"`
	Relay         SubmissionRelay      `yaml:"relay"`

	// MailSize and Recipients are max_mail_size and max_recipients parsed; 0 is no limit.
	MailSize   uint64 `yaml:"-"`
	Recipients uint64 `yaml:"-"`
}

type SubmissionListener struct {
	Listen  string `yaml:"listen"`
	TLS     string `yaml:"tls"`
	HAProxy bool   `yaml:"haproxy"`
}

type SubmissionRelay struct {
	Host         string `yaml:"host"`
	Port         int    `yaml:"port"`
	TLS          string `yaml:"tls"`
	Trusted      bool   `yaml:"trusted"`
	User         string `yaml:"user"`
	MasterUser   string `yaml:"master_user"`
	PasswordFile string `yaml:"password_file"`
}

// SubmissionMode is submission.mode, or "" when dovproxy.yaml has no submission block.
func (c *Config) SubmissionMode() string {
	if c.Submission == nil {
		return ""
	}
	return c.Submission.Mode
}

func (c *Config) validateSubmission(add func(string, ...any)) {
	s := c.Submission
	if s == nil {
		return
	}
	switch s.Mode {
	case "backend", "dovecot":
		if len(s.Listeners) > 0 || s.MaxMailSize != "" || s.MaxRecipients != "" || s.Relay != (SubmissionRelay{}) {
			add("submission: listeners, max_mail_size, max_recipients and relay are for own mode only; mode %s reads them from dovecot.conf", s.Mode)
		}
		return
	case "own":
	case "":
		add("submission.mode is empty; it is backend, dovecot or own")
		return
	default:
		add("submission.mode %q is not backend, dovecot or own", s.Mode)
		return
	}
	if len(s.Listeners) == 0 {
		add("submission.listeners lists no listeners")
	}
	for i, ln := range s.Listeners {
		host, port, err := net.SplitHostPort(ln.Listen)
		if err != nil || host == "" {
			add("submission.listeners[%d].listen %q is not host:port", i, ln.Listen)
		} else if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			add("submission.listeners[%d].listen %q has no valid port", i, ln.Listen)
		}
		if ln.TLS != "starttls" && ln.TLS != "implicit" {
			add("submission.listeners[%d].tls %q is not starttls or implicit", i, ln.TLS)
		}
	}
	var err error
	if s.MaxMailSize == "" {
		s.MaxMailSize = "40M"
	}
	if s.MailSize, err = doveconf.ParseSizeLimit(s.MaxMailSize); err != nil {
		add("submission.max_mail_size: %v", err)
	}
	if s.MaxRecipients == "" {
		s.MaxRecipients = "unlimited"
	}
	if s.Recipients, err = doveconf.ParseCount(s.MaxRecipients); err != nil {
		add("submission.max_recipients: %v", err)
	}
	r := &s.Relay
	if r.Host == "" {
		add("submission.relay.host is empty")
	} else if strings.ContainsAny(r.Host, " /[]") {
		add("submission.relay.host %q is not a host or IP", r.Host)
	}
	if r.Port == 0 {
		r.Port = 25
	}
	if r.Port < 1 || r.Port > 65535 {
		add("submission.relay.port %d is not a port", r.Port)
	}
	if r.TLS == "" {
		r.TLS = "none"
	}
	if r.TLS != "none" && r.TLS != "starttls" && r.TLS != "implicit" {
		add("submission.relay.tls %q is not none, starttls or implicit", r.TLS)
	}
	if r.Trusted && (r.User != "" || r.MasterUser != "" || r.PasswordFile != "") {
		add("submission.relay: a trusted relay gets XCLIENT; user, master_user and password_file are for an untrusted one")
	}
	if r.MasterUser != "" && r.User != "" {
		add("submission.relay: set user or master_user, not both; master_user logs in for the user who logged in")
	}
	if (r.User != "" || r.MasterUser != "") && r.PasswordFile == "" {
		add("submission.relay.password_file is empty")
	}
	if r.PasswordFile != "" && r.User == "" && r.MasterUser == "" {
		add("submission.relay.password_file needs user or master_user")
	}
}
