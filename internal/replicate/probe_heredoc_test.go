package replicate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A heredoc in the doveconf -N dump that holds a line opening another heredoc
// is settled as the proxy's loader settles it, with doveconf -h for that key
// and the same filters, and without -x, as the dump runs, so the probe still
// reads its settings and passes.
func TestProbeSettlesAmbiguousHeredoc(t *testing.T) {
	_, b, _ := newPair(t, pairOpts{ttl: time.Second, peerAck: true})
	dest := tlsListener(t, b.cfg.TLS.CertFile, b.cfg.TLS.KeyFile)
	r := b.build()
	fakeDoveconf(t, r, map[string]string{"ssl_client_ca_file": b.cfg.TLS.CAFile})
	dir := filepath.Dir(r.cfg.Dovecot.Doveconf)
	f, err := os.OpenFile(filepath.Clean(filepath.Join(dir, "set")), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString("local 192.0.2.1 {\n  login_greeting = <<EOT\nx = <<END\nEOT\n}\n"); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(dir, "h"), []byte("<<EOT\nx = <<END\nEOT\n"))
	settling := filepath.Join(dir, "doveconf-h")
	// #nosec G306 -- the code under test runs this script
	if err = os.WriteFile(settling, fmt.Appendf(nil, `#!/bin/sh
case " $* " in
" -c %s -h -P -f protocol=doveadm -f local=192.0.2.1 login_greeting ") exec cat %s/h ;;
esac
exec %s "$@"
`, r.cfg.Dovecot.Config, dir, r.cfg.Dovecot.Doveconf), 0o700); err != nil {
		t.Fatal(err)
	}
	r.cfg.Dovecot.Doveconf = settling
	r.dest = dest
	if err := r.probeListener(context.Background()); err != nil {
		t.Fatalf("the probe with an ambiguous heredoc in the dump: %v", err)
	}
}
