// Package kex holds the key exchanges of the TLS that dovproxy runs itself: to the
// backends, between the proxies, from the agents and between the replicators.
package kex

import "crypto/tls"

// Groups are the key exchanges those links offer and accept: SecP384r1MLKEM1024, and
// MLKEM1024 for peers that offer only that.
func Groups() []tls.CurveID { return []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024} }
