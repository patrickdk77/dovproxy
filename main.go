//go:debug x509negativeserial=1
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"dovproxy/internal/cluster"
	"dovproxy/internal/config"
	"dovproxy/internal/doveadm"
	"dovproxy/internal/doveconf"
	"dovproxy/internal/jobs"
	"dovproxy/internal/ossl"
	"dovproxy/internal/replicate"
	"dovproxy/internal/route"
	"dovproxy/internal/server"
)

const usage = `usage: dovproxy <command> [flags]

commands:
  proxy      run the proxy
  config     load dovproxy.yaml and doveconf, print what the proxy would use
  replicate  keep this storage server's mail in sync with its mirror
  fence      fence the Dovecot backend next to it for the proxies' cluster
  ctl        talk to a proxy's admin API; "dovproxy ctl -h" lists its commands
`

func main() {
	if filepath.Base(os.Args[0]) == "dovproxyctl" {
		os.Exit(runCtl(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "proxy":
		os.Exit(runProxy(os.Args[2:]))
	case "config":
		os.Exit(runConfig(os.Args[2:]))
	case "replicate":
		os.Exit(runReplicate(os.Args[2:]))
	case "fence":
		os.Exit(runFence(os.Args[2:]))
	case "ctl":
		os.Exit(runCtl(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "dovproxy: unknown command %q\n%s", os.Args[1], usage)
		os.Exit(2)
	}
}

// proxySignals are the signals runProxy handles.
var proxySignals = []os.Signal{syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT}

func runProxy(args []string) int {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	path := fs.String("config", "/etc/dovproxy/dovproxy.yaml", "path to dovproxy.yaml")
	debug := fs.Bool("debug", false, "log at debug level")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	log.Info("OpenSSL", "version", ossl.Version())
	if err := ossl.Check(); err != nil {
		log.Error("startup failed", "err", err)
		return 1
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, proxySignals...)
	srv := &server.Server{ConfigPath: *path, Log: log}
	if err := srv.Start(context.Background()); err != nil {
		log.Error("startup failed", "err", err)
		return 1
	}
	labStats(srv)
	for sig := range sigs {
		if sig == syscall.SIGHUP {
			srv.RequestReload()
			continue
		}
		log.Info("signal received", "signal", sig.String())
		go func() {
			for s := range sigs {
				if s != syscall.SIGHUP {
					log.Warn("second signal; exiting now", "signal", s.String())
					os.Exit(1)
				}
			}
		}()
		srv.Drain()
		srv.Close()
		return 0
	}
	return 0
}

func runConfig(args []string) int {
	fs := flag.NewFlagSet("config", flag.ExitOnError)
	path := fs.String("config", "/etc/dovproxy/dovproxy.yaml", "path to dovproxy.yaml")
	record := fs.String("record", "", "write every doveconf output to this fixture file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dovproxy:", err)
		return 1
	}
	var users map[string]string
	if cfg.ClusterSet {
		_, err = cluster.LoadTLS(&cfg.Cluster)
	} else if users, err = route.LoadFile(cfg.Routing.File); err != nil {
		err = fmt.Errorf("routing file: %w", err)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dovproxy:", err)
		return 1
	}
	var rec *doveconf.RecordRunner
	var wrap func(doveconf.OptsRunner) doveconf.OptsRunner
	if *record != "" {
		// Each attempt of the load records into a new fixture.
		wrap = func(r doveconf.OptsRunner) doveconf.OptsRunner {
			rec = &doveconf.RecordRunner{Inner: r}
			return rec
		}
	}
	start := time.Now()
	var snap *doveconf.Snapshot
	err = ossl.Check()
	if err == nil {
		snap, _, _, err = server.LoadDovecot(context.Background(), cfg, slog.New(slog.NewTextHandler(os.Stderr, nil)), wrap)
	}
	if err == nil {
		err = checkLoad(cfg, snap, users)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dovproxy:", err)
		return 1
	}
	fmt.Printf("doveconf runs: %d in %s\n", snap.Runs, time.Since(start).Round(time.Millisecond))
	fmt.Printf("protocols: %v\nlisten: %v\nlocal names: %d\n", snap.Protocols, snap.Listen, len(snap.LocalNames))
	for _, ln := range snap.Listeners {
		fmt.Printf("listener %s/%s port=%d ssl=%v haproxy=%v listen=%v\n", ln.Protocol, ln.Name, ln.Port, ln.SSL, ln.HAProxy, ln.Listen)
	}
	if snap.Doveadm != nil && cfg.Doveadm.Proxy {
		for _, ln := range snap.Doveadm.Listeners {
			fmt.Printf("doveadm listener %s port=%d ssl=%v haproxy=%v http=%v listen=%v\n", ln.Name, ln.Port, ln.SSL, ln.HAProxy, ln.HTTP, ln.Listen)
		}
	}
	fmt.Printf("distinct settings contexts: %d\n", len(snap.AllSettings()))
	for _, w := range snap.Warnings {
		fmt.Println("warning:", w)
	}
	if *record != "" {
		f, err := os.Create(*record)
		if err == nil {
			err = writeFixture(rec, f)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "dovproxy:", err)
			return 1
		}
	}
	return 0
}

// writeFixture writes rec's fixture to f and closes f. The fixture is whole only
// when the Close succeeds too.
func writeFixture(rec *doveconf.RecordRunner, f io.WriteCloser) error {
	if err := rec.WriteFixture(f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// listenerTLS is replicate.VerifyListenerCert: OpenSSL's client, set up as
// Dovecot sets up dsync's.
func listenerTLS(set replicate.ListenerTLS) (replicate.TLSClient, error) {
	c, err := ossl.NewClient(ossl.ClientSettings(set))
	if err != nil {
		return nil, err
	}
	return c, nil
}

func runReplicate(args []string) int {
	replicate.VerifyListenerCert = listenerTLS
	fs := flag.NewFlagSet("replicate", flag.ExitOnError)
	path := fs.String("config", "/etc/dovproxy/dovproxy.yaml", "path to dovproxy.yaml")
	debug := fs.Bool("debug", false, "log at debug level")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	// The signals are caught before New, which can wait seconds for the state
	// database's lock; a SIGHUP before the replicator exists has nothing to
	// reload.
	var rep atomic.Pointer[replicate.Replicator]
	var reports atomic.Pointer[tlsReloader]
	ctx, stop := replicateSignals(func() {
		if r := rep.Load(); r != nil {
			r.Reload()
		}
		if tr := reports.Load(); tr != nil {
			tr.reload("SIGHUP")
		}
	})
	defer stop()
	cfg, err := config.LoadReplicate(*path)
	if err != nil {
		log.Error("startup failed", "err", err)
		return 1
	}
	if scheme, _ := cfg.Replicate.Peer.DoveadmDest(); scheme == "tcps" {
		log.Info("OpenSSL", "version", ossl.Version())
		if err = ossl.Check(); err != nil {
			log.Error("startup failed", "err", err)
			return 1
		}
	}
	r, err := replicate.New(cfg.Replicate, log.With("side", cfg.Replicate.ID))
	if err != nil {
		log.Error("startup failed", "err", err)
		return 1
	}
	rep.Store(r)
	tr, err := startReplicaReports(ctx, cfg, log)
	if err != nil {
		log.Error("startup failed", "err", err)
		return 1
	}
	reports.Store(tr)
	if err := r.Run(ctx); err != nil {
		log.Error("replicator failed", "err", err)
		return 1
	}
	return 0
}

// replicateSignals ends the returned context on SIGTERM or SIGINT and calls
// reload on SIGHUP, which never ends the process.
func replicateSignals(reload func()) (context.Context, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		for sig := range sigs {
			if sig == syscall.SIGHUP {
				reload()
				continue
			}
			cancel()
		}
	}()
	return ctx, func() {
		signal.Stop(sigs)
		cancel()
	}
}

// checkLoad makes the checks of a load that need dovproxy.yaml and doveconf together, as
// the server makes them: the routing file's default, the doveadm settings and the jobs.
func checkLoad(cfg *config.Config, snap *doveconf.Snapshot, users map[string]string) error {
	backends := make([]route.Backend, 0, len(cfg.Backend.Static))
	for _, b := range cfg.Backend.Static {
		backends = append(backends, route.Backend{ID: b.ID, Address: b.Address})
	}
	if err := route.CheckDefault(users, backends); err != nil {
		return fmt.Errorf("routing file: %w", err)
	}
	if err := server.CheckDoveadm(cfg, snap); err != nil {
		return err
	}
	_, err := jobs.FromConfig(&cfg.Jobs, doveadm.NewCommands(cfg.Doveadm.ExtraMailCommands))
	return err
}
