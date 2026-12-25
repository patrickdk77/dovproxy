package fence

import (
	"context"
	"errors"
)

// Process is one row of doveadm who -1: a user's mail process.
type Process struct {
	User    string
	Service string
	PID     int
}

// LocalDovecot is the agent's doveadm link to the Dovecot next to it.
type LocalDovecot interface {
	// KickAll disconnects every user's sessions, as doveadm kick "*" does, and returns
	// how many it kicked.
	KickAll(ctx context.Context) (int, error)
	// Processes lists every user's mail processes, as doveadm who -1 does.
	Processes(ctx context.Context) ([]Process, error)
	// AnvilPID is the PID of Dovecot's anvil process, from doveadm process status
	// anvil. Anvil runs as long as Dovecot's master process, through reloads.
	AnvilPID(ctx context.Context) (int, error)
}

var errNoDoveadm = errors.New("no doveadm client to the local Dovecot")

type noDovecot struct{}

func (noDovecot) KickAll(context.Context) (int, error)         { return 0, errNoDoveadm }
func (noDovecot) Processes(context.Context) ([]Process, error) { return nil, errNoDoveadm }
func (noDovecot) AnvilPID(context.Context) (int, error)        { return 0, errNoDoveadm }
