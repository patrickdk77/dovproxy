package main

import (
	"bufio"
	"encoding/base64"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"dovproxy/internal/config"
)

// The fence agent's link to its Dovecot kicks every user with doveadm kick "*", which
// Kick refuses as a mask, with the password the file holds at the time of the call.
func TestFenceDoveadmKicksEveryone(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Error(err)
		}
	})
	var mu sync.Mutex
	var lines []string
	var errs []error
	serve := func(c net.Conn) error {
		r := bufio.NewReader(c)
		if _, err := r.ReadString('\n'); err != nil {
			return err
		}
		if _, err := io.WriteString(c, "VERSION\tdoveadm-client\t1\t0\n-\n"); err != nil {
			return err
		}
		if l, _ := r.ReadString('\n'); l != "PLAIN\t"+base64.StdEncoding.EncodeToString([]byte("\x00doveadm\x00secret"))+"\n" {
			_, err := io.WriteString(c, "-\n")
			return err
		}
		if _, err := io.WriteString(c, "+\n"); err != nil {
			return err
		}
		l, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		mu.Lock()
		lines = append(lines, strings.TrimSuffix(l, "\n"))
		mu.Unlock()
		_, err = io.WriteString(c, "\n+\n3\t")
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				err := serve(c)
				if cerr := c.Close(); err == nil {
					err = cerr
				}
				if err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
			}()
		}
	}()
	if fenceDovecot == nil {
		t.Fatal("dovproxy fence has no doveadm link to its Dovecot")
	}
	pw := filepath.Join(t.TempDir(), "doveadm-password")
	d := fenceDovecot(config.Fence{ID: "dovecot-1", Doveadm: config.FenceDoveadm{Address: ln.Addr().String(), PasswordFile: pw}}, nil)
	if _, err := d.KickAll(t.Context()); err == nil {
		t.Fatal("a kick without the password file")
	}
	if err := os.WriteFile(pw, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := d.KickAll(t.Context()); err != nil || n != 3 {
		t.Fatalf("kick: %d %v", n, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 1 || lines[0] != "\t\tkick\t*" || len(errs) != 0 {
		t.Fatalf("lines %q, errors %v", lines, errs)
	}
}
