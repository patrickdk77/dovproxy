package config

import "time"

// Moves is the moves block: how many user moves run at once, each step's deadline,
// and how long a rolled-back move waits before it runs again.
type Moves struct {
	MaxParallel int           `yaml:"max_parallel"`
	Deadline    MoveDeadlines `yaml:"deadline"`
	RetryAfter  time.Duration `yaml:"retry_after"`
}

// MoveDeadlines bound each step of a move: Stop the acks of the proxies and the old
// backend's fence agent, Kick the kick and the wait for the user's processes to end,
// and the final sync of a move between storage pools, Activate the new backend's
// fence agent's ack, Copy the copy of the user's mail before a move between storage
// pools starts.
type MoveDeadlines struct {
	Stop     time.Duration `yaml:"stop"`
	Kick     time.Duration `yaml:"kick"`
	Activate time.Duration `yaml:"activate"`
	Copy     time.Duration `yaml:"copy"`
}

func movesDefaults() Moves {
	return Moves{MaxParallel: 20, RetryAfter: 5 * time.Minute,
		Deadline: MoveDeadlines{Stop: 30 * time.Second, Kick: 30 * time.Second, Activate: 30 * time.Second, Copy: time.Hour}}
}

const (
	ConfirmKubernetes = "kubernetes"
	ConfirmCommand    = "command"
	ConfirmManual     = "manual"
)

// Failover picks what confirms that a down backend is dead.
type Failover struct {
	Confirm    string             `yaml:"confirm"`
	Command    string             `yaml:"command"`
	Kubernetes FailoverKubernetes `yaml:"kubernetes"`
}

type FailoverKubernetes struct {
	Namespace string `yaml:"namespace"`
}

func (c *Config) validateMoves(add func(string, ...any)) {
	m := c.Moves
	if m.MaxParallel < 1 {
		add("moves.max_parallel must be at least 1")
	}
	for _, kv := range []struct {
		k string
		v time.Duration
	}{{"moves.deadline.stop", m.Deadline.Stop}, {"moves.deadline.kick", m.Deadline.Kick},
		{"moves.deadline.activate", m.Deadline.Activate}, {"moves.deadline.copy", m.Deadline.Copy}, {"moves.retry_after", m.RetryAfter}} {
		if kv.v <= 0 {
			add("%s must be greater than zero", kv.k)
		}
	}
	switch c.Failover.Confirm {
	case ConfirmKubernetes, ConfirmManual:
	case ConfirmCommand:
		if c.Failover.Command == "" {
			add("failover.command is empty; failover.confirm = command needs it")
		}
	default:
		add("failover.confirm %q is not kubernetes, command or manual", c.Failover.Confirm)
	}
}
