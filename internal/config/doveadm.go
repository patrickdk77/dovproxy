package config

import "regexp"

// Doveadm is the doveadm proxy. With Proxy off, dovproxy binds no doveadm listener.
// ExtraMailCommands names plugin commands that act on the user the doveadm protocol
// names, next to the built-in mail commands, such as "quota get".
type Doveadm struct {
	Proxy             bool     `yaml:"proxy"`
	ExtraMailCommands []string `yaml:"extra_mail_commands"`
}

var commandName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*( [a-z0-9][a-z0-9-]*)*$`)

func (c *Config) validateDoveadm(add func(string, ...any)) {
	for i, n := range c.Doveadm.ExtraMailCommands {
		if !commandName.MatchString(n) {
			add("doveadm.extra_mail_commands[%d] %q is not a doveadm command name: lowercase words of letters, digits and '-', one space apart", i, n)
		}
	}
}
