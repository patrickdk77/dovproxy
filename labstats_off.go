//go:build !lab

package main

import "dovproxy/internal/server"

func labStats(*server.Server) {}
