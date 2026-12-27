package cluster

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// commandTimeout bounds one run of failover.command.
const commandTimeout = 60 * time.Second

// Confirmer settles whether a down backend is dead. An error means it cannot tell,
// and the move waits for confirm-dead.
type Confirmer interface {
	Name() string
	// Confirm reports whether backend id, down since downSince, is dead. renewed is
	// its fence agent's last renewal as this leader recorded it, zero for none.
	Confirm(ctx context.Context, id string, downSince, renewed time.Time) (bool, error)
	// Retry is how long the leader waits before it asks again.
	Retry() time.Duration
}

// commandConfirmer runs failover.command with the backend ID. Exit 0 means the
// backend is down and stays down.
type commandConfirmer struct{ path string }

func (c *commandConfirmer) Name() string         { return "command" }
func (c *commandConfirmer) Retry() time.Duration { return confirmRetry }

func (c *commandConfirmer) Confirm(ctx context.Context, id string, _, _ time.Time) (bool, error) {
	cmd := exec.CommandContext(ctx, c.path, id) // #nosec G204 -- runs the operator's failover.command, without a shell
	out := &headWriter{max: 500}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return false, fmt.Errorf("%s %s: %w: %s", c.path, id, err, strings.TrimSpace(string(out.buf)))
	}
	return true, nil
}

// headWriter keeps the first max bytes written to it and drops the rest.
type headWriter struct {
	buf []byte
	max int
}

func (w *headWriter) Write(p []byte) (int, error) {
	if n := w.max - len(w.buf); n > 0 {
		w.buf = append(w.buf, p[:min(n, len(p))]...)
	}
	return len(p), nil
}
