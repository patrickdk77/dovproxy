package config

import (
	"strings"
	"testing"
	"time"
)

func TestMovesCopyDeadline(t *testing.T) {
	c, err := Parse([]byte(clusterBase + oneProxy))
	if err != nil || c.Moves.Deadline.Copy != time.Hour {
		t.Fatalf("default moves.deadline.copy %v, %v", c.Moves.Deadline.Copy, err)
	}
	c, err = Parse([]byte(clusterBase + oneProxy + "moves:\n  deadline:\n    copy: 20m\n"))
	if err != nil || c.Moves.Deadline.Copy != 20*time.Minute || c.Moves.Deadline.Kick != 30*time.Second {
		t.Fatalf("moves.deadline.copy 20m: %+v, %v", c.Moves.Deadline, err)
	}
	if _, err := Parse([]byte(clusterBase + oneProxy + "moves:\n  deadline:\n    copy: 0s\n")); err == nil || !strings.Contains(err.Error(), "moves.deadline.copy must be greater than zero") {
		t.Fatalf("moves.deadline.copy 0s: %v", err)
	}
}
