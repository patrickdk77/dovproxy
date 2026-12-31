package doveadm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/route"

	"golang.org/x/sys/unix"
)

// backendConn is dovproxy as a doveadm client of one backend, as lib-doveadm's
// doveadm-client.c talks to a doveadm server.
type backendConn struct {
	id    string
	c     net.Conn
	r     *bufio.Reader
	mux   *muxReader
	minor int
}

// maxStatus bounds a reply's status line.
const maxStatus = 64 << 10

func dialTCP(ctx context.Context, cfg *Config, b route.Backend) (*backendConn, error) {
	if cfg.TCPPort == 0 {
		return nil, errNoListener
	}
	addr := net.JoinHostPort(b.Address, strconv.Itoa(cfg.TCPPort))
	c, err := cfg.TLS.Load().Dial(ctx, &net.Dialer{Timeout: cfg.Connect}, b.ID, addr)
	if err != nil {
		return nil, err
	}
	bc := &backendConn{id: b.ID, c: c, r: bufio.NewReaderSize(c, 64<<10)}
	if err := bc.handshake(cfg); err != nil {
		_ = c.Close()
		return nil, err
	}
	return bc, nil
}

func (b *backendConn) handshake(cfg *Config) error {
	if err := b.c.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return err
	}
	defer func() { _ = b.c.SetDeadline(time.Time{}) }()
	if _, err := io.WriteString(b.c, "VERSION\tdoveadm-server\t1\t"+strconv.Itoa(protocolMinor)+"\n"); err != nil {
		return err
	}
	sent, version := false, false
	for {
		line, err := readLine(b.r, maxStatus)
		if err != nil {
			return err
		}
		switch {
		case !version && len(line) > 8 && line[:8] == "VERSION\t":
			minor, ok := parseVersion(line, "doveadm-client")
			if !ok {
				return errors.New("doveadm server not compatible with this client")
			}
			b.minor, version = minor, true
		case line == "+":
			b.mux = newMuxReader(b.r, b.minor >= minMultiplex)
			if b.minor >= minLogPassthrough {
				if _, err := io.WriteString(b.c, "\t\tOPTION\tlog-passthrough\n"); err != nil {
					return err
				}
			}
			return nil
		case line == "-":
			if sent {
				return errors.New("doveadm authentication failed")
			}
			sec := cfg.Secrets(sockAddr(b.c.RemoteAddr()), sockAddr(b.c.LocalAddr()))
			if sec.Password == "" {
				return errors.New("doveadm_password not set, can't authenticate to remote server")
			}
			plain := base64.StdEncoding.EncodeToString([]byte("\x00doveadm\x00" + sec.Password))
			if _, err := io.WriteString(b.c, "PLAIN\t"+plain+"\n"); err != nil {
				return err
			}
			sent = true
		default:
			return fmt.Errorf("doveadm server sent invalid handshake: %q", line)
		}
	}
}

// reply is one command's reply from a backend: the output before the newline that ends
// it, the status line, and the log channel's bytes when the caller kept them.
type reply struct {
	out    []byte
	status string
	logs   []byte
}

func (b *backendConn) send(line string) error {
	if err := b.c.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	_, err := io.WriteString(b.c, line+"\n")
	return err
}

// run sends line and reads its reply.
func (b *backendConn) run(line string, out, logs func([]byte) error) (*reply, error) {
	if err := b.send(line); err != nil {
		return nil, err
	}
	return b.read(out, logs)
}

// errReplyTooLarge is more output or log bytes before a reply's status line than
// maxBody, when read keeps them.
var errReplyTooLarge = errors.New("doveadm server sent more output before the reply's status than the proxy takes")

// read reads a command's reply. out and logs, when set, get each run of output and log
// bytes as it arrives; otherwise read keeps them in the reply, up to maxBody bytes of
// each.
func (b *backendConn) read(out, logs func([]byte) error) (*reply, error) {
	rep := &reply{}
	inStatus := false
	var status []byte
	for {
		if err := b.c.SetReadDeadline(time.Now().Add(commandTimeout)); err != nil {
			return nil, err
		}
		ch, data, err := b.mux.next()
		if err != nil {
			return nil, err
		}
		if ch == logChanID {
			if logs != nil {
				err = logs(data)
			} else if rep.logs = append(rep.logs, data...); int64(len(rep.logs)) > maxBody {
				err = errReplyTooLarge
			}
			if err != nil {
				return nil, err
			}
			continue
		}
		if ch != 0 {
			continue
		}
		for len(data) > 0 {
			if !inStatus {
				i := bytes.IndexByte(data, '\n')
				part := data
				if i >= 0 {
					part = data[:i]
				}
				if out != nil {
					err = out(part)
				} else if rep.out = append(rep.out, part...); int64(len(rep.out)) > maxBody {
					err = errReplyTooLarge
				}
				if err != nil {
					return nil, err
				}
				if i < 0 {
					break
				}
				inStatus, data = true, data[i+1:]
				continue
			}
			i := bytes.IndexByte(data, '\n')
			if i < 0 {
				status = append(status, data...)
				if len(status) > maxStatus {
					return nil, errors.New("doveadm server sent a status line that is too long")
				}
				break
			}
			status = append(status, data[:i]...)
			if rest := data[i+1:]; len(rest) > 0 {
				return nil, &trailingError{rep: rep, status: string(status), rest: rest}
			}
			if len(status) == 0 || (status[0] != '+' && status[0] != '-') {
				return nil, fmt.Errorf("doveadm server sent broken input (expected cmd reply): %q", status)
			}
			rep.status = string(status)
			return rep, nil
		}
	}
}

// trailingError is output after a reply's status line, which kick sends: it prints its
// count only when the print stream is flushed after the reply.
type trailingError struct {
	rep    *reply
	status string
	rest   []byte
}

func (e *trailingError) Error() string { return "doveadm server sent output after the reply" }

// trailing reads the value kick prints after its reply, up to its tab, until end.
func (b *backendConn) trailing(have []byte, end time.Time) ([]byte, error) {
	val := have
	for bytes.IndexByte(val, '\t') < 0 {
		ch, data, err := b.nextBefore(handshakeTimeout, end)
		if err != nil {
			return nil, err
		}
		if ch == 0 {
			val = append(val, data...)
		}
		if len(val) > maxStatus {
			return nil, errors.New("doveadm server sent too much after the reply")
		}
	}
	i := bytes.IndexByte(val, '\t')
	if i+1 != len(val) {
		return nil, errors.New("doveadm server sent more than one value after the reply")
	}
	return val[:i], nil
}

// runCount sends line and keeps the reply. With count it also reads kick's count, which
// the doveadm server prints after the reply, or before it as the print stream allows.
// With after it also reads the output the server sends after the status line, which
// a doveadm server process that serves more than one connection (restart_request_count
// above 1) sends for a command that does not flush its print buffer before its reply:
// the print formatter's header count lives for the whole process
// (src/doveadm/doveadm-print-server.c), and doveadm_print_deinit flushes the rest after
// the reply.
func (b *backendConn) runCount(line string, count, after bool) (rep *reply, val []byte, err error) {
	rep, err = b.run(line, nil, nil)
	end := time.Now().Add(trailingLimit)
	var tr *trailingError
	if errors.As(err, &tr) {
		rep, err = tr.rep, nil
		rep.status = tr.status
	}
	if err == nil && count && rep.status == "+" {
		if len(rep.out) > 0 {
			val = []byte(strings.TrimSuffix(string(rep.out), "\t"))
		} else {
			var have []byte
			if tr != nil {
				have = tr.rest
			}
			val, err = b.trailing(have, end)
			tr = nil
		}
	}
	var rest []byte
	switch {
	case err == nil && tr != nil:
		rest, err = b.drain(tr.rest, end)
	case err == nil && after:
		rest, err = b.drain(nil, end)
	}
	if err != nil {
		return nil, nil, err
	}
	rep.out = append(rep.out, rest...)
	return rep, val, nil
}

// trailingQuiet is how long drain waits for more output after a reply's status line.
const trailingQuiet = 200 * time.Millisecond

// trailingLimit bounds the time that the reads after a reply's status line take in all.
var trailingLimit = 30 * time.Second

// errTrailingTooLarge is more output after a reply's status line than maxBody, or output
// that goes on past trailingLimit.
var errTrailingTooLarge = errors.New("doveadm server sent more output after the reply than the proxy takes")

// nextBefore reads the next run of bytes after a reply's status line. It waits at most
// wait, and fails with errTrailingTooLarge once end has passed, whatever the server
// still sends.
func (b *backendConn) nextBefore(wait time.Duration, end time.Time) (byte, []byte, error) {
	d, last := time.Now().Add(wait), false
	if !d.Before(end) {
		d, last = end, true
	}
	if err := b.c.SetReadDeadline(d); err != nil {
		return 0, nil, err
	}
	ch, data, err := b.mux.next()
	if last && errors.Is(err, os.ErrDeadlineExceeded) {
		return 0, nil, errTrailingTooLarge
	}
	return ch, data, err
}

// drain reads the output a server sends after a reply's status line, until it has been
// quiet for trailingQuiet. More than maxBody bytes fail it, and so does output that goes
// on past end or a connection that fails before the quiet.
func (b *backendConn) drain(have []byte, end time.Time) ([]byte, error) {
	out := have
	for int64(len(out)) <= maxBody {
		ch, data, err := b.nextBefore(trailingQuiet, end)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if ch == 0 {
			out = append(out, data...)
		}
	}
	return nil, errTrailingTooLarge
}

func (b *backendConn) close() { _ = b.c.Close() }

// reset closes the connection at once: what it has not sent yet is dropped, and the
// server gets a reset.
func (b *backendConn) reset() {
	raw := backend.Raw(b.c)
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = raw.Close()
}

// unsent is whether the connection's send queue still holds bytes the server has not
// acknowledged, TIOCOUTQ. A queue it cannot read counts as holding some.
func (b *backendConn) unsent() bool {
	sc, ok := backend.Raw(b.c).(syscall.Conn)
	if !ok {
		return true
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return true
	}
	n, qerr := 0, error(nil)
	if err := rc.Control(func(fd uintptr) { n, qerr = unix.IoctlGetInt(int(fd), unix.TIOCOUTQ) }); err != nil || qerr != nil {
		return true
	}
	return n > 0
}

// abort ends the command in progress for a canceled context. It closes the connection,
// which no read deadline set afterwards undoes.
func (b *backendConn) abort() { _ = b.c.Close() }

// readLine reads one line without its "\n" or "\r\n", of at most limit bytes.
func readLine(r *bufio.Reader, limit int) (string, error) {
	var line []byte
	for {
		frag, err := r.ReadSlice('\n')
		line = append(line, frag...)
		if len(line) > limit {
			return "", errors.New("line too long")
		}
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", err
		}
	}
	line = line[:len(line)-1]
	if n := len(line); n > 0 && line[n-1] == '\r' {
		line = line[:n-1]
	}
	return string(line), nil
}
