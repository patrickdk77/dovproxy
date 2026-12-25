package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"dovproxy/internal/cluster"
	"dovproxy/internal/config"
)

func certSerial(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode(b)
	if p == nil {
		t.Fatalf("no PEM block in %s", path)
	}
	c, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c.SerialNumber.String()
}

// The replicator's reports to the cluster leader present the certificate the cluster
// TLS files hold now: a renewed certificate replaces the old one with no restart.
func TestReplicaReportsTakeARenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, filepath.Join(dir, "ca.crt"))
	ca.issue(t, filepath.Join(dir, "leader.crt"), filepath.Join(dir, "leader.key"), "proxy1")
	leader, err := tls.LoadX509KeyPair(filepath.Join(dir, "leader.crt"), filepath.Join(dir, "leader.key"))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/replica/report" && len(r.TLS.PeerCertificates) > 0 {
			mu.Lock()
			seen = append(seen, r.TLS.PeerCertificates[0].SerialNumber.String())
			mu.Unlock()
		}
		_, _ = io.WriteString(w, "{}")
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{leader}, ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	crt, key := filepath.Join(dir, "side.crt"), filepath.Join(dir, "side.key")
	ca.issue(t, crt, key, "side-a")
	cfg := config.Defaults()
	cfg.ClusterSet = true
	cfg.Cluster.Raft.Peers = []config.ClusterPeer{{ID: "proxy1", Address: "127.0.0.1:7000"}}
	cfg.Cluster.RPC.Listen = ":" + port
	cfg.Cluster.TLS = config.ClusterTLS{CAFile: ca.path, CertFile: crt, KeyFile: key}
	cfg.Replicate.ID = "side-a"
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, err := startReplicaReports(ctx, &cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	presents := func(what, serial string) {
		t.Helper()
		wait := fenceTLSEvery + 2*cluster.ReplicaReportEvery
		for end := time.Now().Add(wait); ; time.Sleep(50 * time.Millisecond) {
			mu.Lock()
			ok := slices.Contains(seen, serial)
			mu.Unlock()
			if ok {
				return
			}
			if time.Now().After(end) {
				mu.Lock()
				defer mu.Unlock()
				t.Fatalf("the reports never presented the %s certificate, serial %s; they presented %q", what, serial, seen)
			}
		}
	}
	presents("first", certSerial(t, crt))
	ca.issue(t, crt, key, "side-a")
	presents("renewed", certSerial(t, crt))
}
