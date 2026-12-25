package lmtp

import (
	"context"
	"net"
	"os"
	"strings"
	"time"
)

// HostDomain follows my_hostdomain: the canonical name of the host name, or the host
// name when the lookup fails. It is the greeting's host when the hostname setting is
// empty.
func HostDomain() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "localhost"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, err := net.DefaultResolver.LookupCNAME(ctx, h); err == nil && c != "" {
		return strings.TrimSuffix(c, ".")
	}
	return h
}
