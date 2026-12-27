//go:build !lab

package main

import (
	"log/slog"

	"dovproxy/internal/server"
)

func labStats(*server.Server) {}

func fenceStats(*slog.Logger) {}
