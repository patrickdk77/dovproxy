package cluster

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestRaftLogsGoToSlog(t *testing.T) {
	var b bytes.Buffer
	l := raftLogger(slog.New(slog.NewTextHandler(&b, nil)))
	l.Named("net").Warn("failed to heartbeat", "peer", "p2")
	l.Debug("debug line")
	l.Trace("trace line")
	l.Error("an error")
	out := b.String()
	for _, w := range []string{`level=WARN msg="failed to heartbeat" component=raft.net peer=p2`, `level=ERROR msg="an error" component=raft`} {
		if !strings.Contains(out, w) {
			t.Errorf("log lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "debug line") || strings.Contains(out, "trace line") {
		t.Errorf("an info logger wrote raft's debug or trace lines:\n%s", out)
	}
	b.Reset()
	raftLogger(slog.New(slog.NewTextHandler(&b, &slog.HandlerOptions{Level: slog.LevelDebug}))).Debug("debug line")
	if !strings.Contains(b.String(), `level=DEBUG msg="debug line"`) {
		t.Errorf("a debug logger lost raft's debug line: %q", b.String())
	}
}
