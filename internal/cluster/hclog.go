package cluster

import (
	"context"
	"io"
	"log/slog"

	"github.com/hashicorp/go-hclog"
)

// slogSink takes raft's hclog entries into dovproxy's slog logger.
type slogSink struct{ log *slog.Logger }

func slogLevel(l hclog.Level) slog.Level {
	switch l {
	case hclog.Trace:
		return slog.LevelDebug - 4
	case hclog.Debug:
		return slog.LevelDebug
	case hclog.Warn:
		return slog.LevelWarn
	case hclog.Error:
		return slog.LevelError
	}
	return slog.LevelInfo
}

func (s slogSink) Accept(name string, level hclog.Level, msg string, args ...any) {
	l := slogLevel(level)
	ctx := context.Background()
	if !s.log.Enabled(ctx, l) {
		return
	}
	s.log.Log(ctx, l, msg, append([]any{"component", name}, args...)...)
}

// raftLogger is an hclog logger that writes nothing itself and hands every entry to log.
func raftLogger(log *slog.Logger) hclog.Logger {
	il := hclog.NewInterceptLogger(&hclog.LoggerOptions{Name: "raft", Output: io.Discard, Level: hclog.Off})
	il.RegisterSink(slogSink{log})
	return il
}
