//go:build lab

package main

import (
	"os"
	"os/signal"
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
