package authclient

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// A line over AUTH_CLIENT_MAX_LINE_LENGTH is never sent, so the auth server,
// which closes a connection on one, keeps serving the other requests on it.
func TestLongLineRefused(t *testing.T) {
	f := newFake(t, func(r *bufio.Reader, c net.Conn, lines chan<- string) {
		lr := bufio.NewReaderSize(r, 16384)
		for {
			b, err := lr.ReadSlice('\n')
			if err != nil {
				lines <- "CLOSED"
				return
			}
			fl := strings.Split(strings.TrimSuffix(string(b), "\n"), "\t")
			switch fl[0] {
			case "AUTH":
				lines <- "AUTH " + fl[1]
				if !strings.Contains(string(b), "\tresp=") {
					if _, err := c.Write([]byte("CONT\t" + fl[1] + "\t\n")); err != nil {
						t.Error(err)
						return
					}
					continue
				}
				if _, err := c.Write([]byte("OK\t" + fl[1] + "\tuser=alice@example.com\n")); err != nil {
					t.Error(err)
					return
				}
			case "CONT":
				if _, err := c.Write([]byte("OK\t" + fl[1] + "\tuser=alice@example.com\n")); err != nil {
					t.Error(err)
					return
				}
			case "CANCEL":
				lines <- "CANCEL " + fl[1]
			}
		}
	})
	c := &Client{Path: f.path, Timeout: 5 * time.Second}
	ctx := context.Background()
	other, rep, err := c.Start(ctx, "PLAIN", nil, nil)
	if err != nil || rep.Kind != "CONT" {
		t.Fatalf("pending request: %v %v", rep, err)
	}
	next(t, f.lines)
	next(t, f.lines)
	next(t, f.lines)
	long := strings.Repeat("A", 16384)
	if _, _, err = c.Start(ctx, "PLAIN", nil, &long); !errors.Is(err, ErrTooLong) {
		t.Errorf("long AUTH: %v", err)
	}
	req, _, err := c.Start(ctx, "PLAIN", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	next(t, f.lines)
	if _, err := req.Continue(ctx, long); !errors.Is(err, ErrTooLong) {
		t.Errorf("long CONT: %v", err)
	}
	if l := next(t, f.lines); !strings.HasPrefix(l, "CANCEL ") {
		t.Errorf("after a long CONT the server got %q, want CANCEL", l)
	}
	if rep, err := other.Continue(ctx, "eA=="); err != nil || rep.Kind != "OK" {
		t.Errorf("the other request after the long lines: %v %v", rep, err)
	}
	fits := strings.Repeat("A", 16384-len("AUTH\t3\tPLAIN\tresp=")-1)
	if _, rep, err := c.Start(ctx, "PLAIN", nil, &fits); err != nil || rep.Kind != "OK" {
		t.Errorf("a line that fits with its LF: %v %v", rep, err)
	}
}
