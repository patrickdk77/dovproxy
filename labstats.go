//go:build lab

package main

import (
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"dovproxy/internal/server"
)

// labStats logs the cache counts with the goroutine and thread counts on SIGUSR1, for
// the lab tests. Only a build with the
// lab tag has it; the product keeps Go's default SIGUSR1 handling.
func labStats(srv *server.Server) {
	c := make(chan os.Signal, 4)
	signal.Notify(c, syscall.SIGUSR1)
	go func() {
		for range c {
			srv.LogStats()
		}
	}()
}

// fenceStats logs the fence agent's goroutine and thread counts on SIGUSR1, in a
// lab build only.
func fenceStats(log *slog.Logger) {
	c := make(chan os.Signal, 4)
	signal.Notify(c, syscall.SIGUSR1)
	go func() {
		for range c {
			log.Info("stats", "goroutines", runtime.NumGoroutine(), "threads", threadCount())
		}
	}()
}

// threadCount is the Threads line of /proc/self/status, or -1.
func threadCount() int {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return -1
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "Threads:"); ok {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err == nil {
				return n
			}
		}
	}
	return -1
}
