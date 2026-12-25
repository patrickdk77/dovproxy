// Package userdb is a client for the auth master protocol that Dovecot's
// auth-userdb socket speaks.
package userdb

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	"dovproxy/internal/authclient"
)

const (
	majorVersion = 1
	minorVersion = 4
	requestID    = 1
	// The reader holds as much as auth-master.c's MAX_INBUF_SIZE, so a reply
	// line fails where it fails for Dovecot's own processes.
	maxReplyLine = 8192
	// MASTER_AUTH_LOOKUP_TIMEOUT_SECS, the lookup timeout of Dovecot's own client.
	defaultTimeout = 155 * time.Second
	// connection.c retries a unix connect that gets EAGAIN or ECONNREFUSED for
	// unix_client_connect_msecs.
	connectRetry = time.Second
)

// Client talks the auth master protocol to Dovecot's auth-userdb socket.
type Client struct {
	Path    string
	Timeout time.Duration
}

// Request is one USER lookup. Zero addresses and ports are left out of the request.
// ForwardFields go as auth-master sends them, when there are any.
type Request struct {
	User          string
	Service       string
	RemoteIP      netip.Addr
	LocalIP       netip.Addr
	RemotePort    uint16
	LocalPort     uint16
	ForwardFields []string
}

// Field is one field of a USER reply, in the order Dovecot sent it. A key can repeat.
type Field struct{ Key, Value string }

// Reply is a found user. User is the name the reply carries, which is the canonical name.
type Reply struct {
	User   string
	Fields []Field
}

// Get returns the value of the first field named key, and whether there was one.
func (r *Reply) Get(key string) (string, bool) {
	for _, f := range r.Fields {
		if f.Key == key {
			return f.Value, true
		}
	}
	return "", false
}

// ErrNotFound is a NOTFOUND reply.
var ErrNotFound = errors.New("userdb: user not found")

// ErrTemp wraps every temporary failure: a FAIL reply, a socket error, a protocol
// error and a timeout. errors.Is(err, ErrTemp) is true for all of them.
var ErrTemp = errors.New("userdb: temporary failure")

// ErrFail is a FAIL reply, with a reason or without. errors.Is(err, ErrTemp) is true
// for it too.
var ErrFail = errors.New("lookup failed")

// FailError is a FAIL reply with a reason. errors.Is(err, ErrTemp) and
// errors.Is(err, ErrFail) are true for it.
type FailError struct{ Reason string }

func (e *FailError) Error() string { return ErrTemp.Error() + ": " + e.Reason }

func (e *FailError) Unwrap() []error { return []error{ErrTemp, ErrFail} }

func temp(err error) error { return fmt.Errorf("%w: %w", ErrTemp, err) }

func protoErr(format string, a ...any) error {
	return temp(fmt.Errorf(format, a...))
}

// Lookup sends one USER request.
func (c *Client) Lookup(ctx context.Context, r Request) (*Reply, error) {
	if !validName(r.User) || !validName(r.Service) {
		return nil, ErrNotFound
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "USER\t%d\t%s\tprotocol=%s", requestID, authclient.Escape(r.User), authclient.Escape(r.Service))
	if r.LocalIP.IsValid() {
		sb.WriteString("\tlip=" + r.LocalIP.String())
	}
	if r.LocalPort != 0 {
		sb.WriteString("\tlport=" + strconv.Itoa(int(r.LocalPort)))
	}
	if r.RemoteIP.IsValid() {
		sb.WriteString("\trip=" + r.RemoteIP.String())
	}
	if r.RemotePort != 0 {
		sb.WriteString("\trport=" + strconv.Itoa(int(r.RemotePort)))
	}
	if len(r.ForwardFields) > 0 {
		f := make([]string, len(r.ForwardFields))
		for i, v := range r.ForwardFields {
			f[i] = authclient.Escape(v)
		}
		sb.WriteString("\tforward_fields=" + authclient.Escape(strings.Join(f, "\t")))
	}
	cn, _, err := c.open(ctx, sb.String())
	if err != nil {
		return nil, err
	}
	defer cn.close()
	return cn.userReply("USER")
}

// LoginRequest is one REQUEST: the userdb lookup of a login that auth accepted on an
// auth-client connection of type login, as Dovecot's post-login process sends it.
type LoginRequest struct {
	// ClientPID is the CPID the login's auth-client connection sent, AuthID the
	// login's request ID on that connection, and Cookie the connection's COOKIE.
	ClientPID uint32
	AuthID    uint32
	Cookie    string
	// ServerPID is the connection's SPID. A master connection to another auth
	// process fails the request, as auth_request_check_spid does.
	ServerPID string
}

// Login sends one REQUEST and returns the userdb reply of the login's own auth
// request.
func (c *Client) Login(ctx context.Context, r LoginRequest) (*Reply, error) {
	cn, spid, err := c.open(ctx, fmt.Sprintf("REQUEST\t%d\t%d\t%d\t%s", requestID, r.ClientPID, r.AuthID, authclient.Escape(r.Cookie)))
	if err != nil {
		return nil, err
	}
	defer cn.close()
	if spid != r.ServerPID {
		return nil, temp(fmt.Errorf("auth server restarted (pid %s -> %s)", r.ServerPID, spid))
	}
	return cn.userReply("REQUEST")
}

// userReply reads the reply to a USER or REQUEST: user_callback and userdb_callback
// both answer USER, NOTFOUND or FAIL.
func (cn *conn) userReply(cmd string) (*Reply, error) {
	f, err := cn.reply()
	if err != nil {
		return nil, err
	}
	switch f[0] {
	case "USER":
		if len(f) < 3 || f[2] == "" {
			return nil, protoErr("USER reply without a user name")
		}
		rep := &Reply{User: f[2]}
		for _, kv := range f[3:] {
			if kv == "" {
				continue
			}
			k, v, _ := strings.Cut(kv, "=")
			rep.Fields = append(rep.Fields, Field{Key: k, Value: v})
		}
		return rep, nil
	case "NOTFOUND":
		return nil, ErrNotFound
	case "FAIL":
		for _, kv := range f[2:] {
			if reason, ok := strings.CutPrefix(kv, "reason="); ok {
				return nil, &FailError{Reason: reason}
			}
		}
		return nil, temp(ErrFail)
	}
	return nil, protoErr("unknown reply %q to %s", f[0], cmd)
}

// Iterate sends one LIST request and calls fn for each user, in the order Dovecot
// sends them. mask "" lists every user. An error from fn stops the listing and
// Iterate returns it. A listing that ends without DONE returns an ErrTemp error.
func (c *Client) Iterate(ctx context.Context, mask string, fn func(user string) error) error {
	if strings.IndexByte(mask, 0) >= 0 {
		return nil
	}
	if mask == "" {
		mask = "*"
	}
	cn, _, err := c.open(ctx, fmt.Sprintf("LIST\t%d\tuser=%s", requestID, authclient.Escape(mask)))
	if err != nil {
		return err
	}
	defer cn.close()
	for {
		f, err := cn.reply()
		if err != nil {
			return err
		}
		switch f[0] {
		case "LIST":
			if len(f) < 3 {
				return protoErr("LIST reply without a user name")
			}
			if f[2] == "" {
				continue
			}
			if err := fn(f[2]); err != nil {
				return err
			}
		case "DONE":
			if len(f) > 2 && f[2] == "fail" {
				return temp(errors.New("user listing failed"))
			}
			return nil
		default:
			return protoErr("unknown reply %q to LIST", f[0])
		}
	}
}

// validName is auth-master.c's is_valid_string, which turns such a name into
// NOTFOUND without asking. A NUL would cut the name short on the server.
func validName(s string) bool {
	return !strings.ContainsAny(s, "\x00\t\r\n")
}

type conn struct {
	ctx     context.Context
	path    string
	nc      net.Conn
	r       *bufio.Reader
	timeout time.Duration
	stop    func() bool
}

func (c *Client) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return defaultTimeout
}

// open connects, sends the handshake and the request in one write, as
// auth-master.c does, and reads the server's handshake. It returns the server's SPID.
func (c *Client) open(ctx context.Context, request string) (*conn, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", temp(err)
	}
	to := c.timeout()
	nc, err := dial(ctx, c.Path, to)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", temp(ctx.Err())
		}
		return nil, "", temp(err)
	}
	cn := &conn{ctx: ctx, path: c.Path, nc: nc, r: bufio.NewReaderSize(nc, maxReplyLine), timeout: to}
	cn.stop = context.AfterFunc(ctx, func() { _ = nc.Close() })
	err = nc.SetWriteDeadline(time.Now().Add(to))
	if err == nil {
		_, err = io.WriteString(nc, fmt.Sprintf("VERSION\t%d\t%d\n%s\n", majorVersion, minorVersion, request))
	}
	if err != nil {
		cn.close()
		return nil, "", cn.ioErr(err)
	}
	spid, err := cn.handshake()
	if err != nil {
		cn.close()
		return nil, "", err
	}
	return cn, spid, nil
}

func dial(ctx context.Context, path string, to time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	var d net.Dialer
	end := time.Now().Add(connectRetry)
	for {
		nc, err := d.DialContext(ctx, "unix", path)
		if err == nil || !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.ECONNREFUSED) || !time.Now().Before(end) {
			return nc, err
		}
		n, rerr := rand.Int(rand.Reader, big.NewInt(10))
		if rerr != nil {
			return nil, rerr
		}
		t := time.NewTimer(time.Duration(n.Int64()+1) * 10 * time.Millisecond)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return nil, err
		}
	}
}

func (cn *conn) close() {
	cn.stop()
	_ = cn.nc.Close()
}

func (cn *conn) ioErr(err error) error {
	if cerr := cn.ctx.Err(); cerr != nil {
		return temp(cerr)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return temp(errors.New("auth server closed the connection"))
	}
	return temp(err)
}

// line reads one line and splits it into tab-unescaped fields, as
// t_strsplit_tabescaped does.
func (cn *conn) line() ([]string, error) {
	if err := cn.nc.SetReadDeadline(time.Now().Add(cn.timeout)); err != nil {
		return nil, cn.ioErr(err)
	}
	b, err := cn.r.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			return nil, protoErr("auth server sent a line longer than %d bytes", maxReplyLine-1)
		}
		return nil, cn.ioErr(err)
	}
	f := strings.Split(strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"), "\t")
	for i := range f {
		f[i] = authclient.Unescape(f[i])
	}
	return f, nil
}

// handshake reads up to SPID and returns it. auth_master_handshake_line skips other
// lines.
func (cn *conn) handshake() (string, error) {
	sawVersion := false
	for {
		f, err := cn.line()
		if err != nil {
			return "", err
		}
		switch {
		case f[0] == "VERSION" && len(f) >= 3:
			major, err1 := strconv.ParseUint(f[1], 10, 32)
			_, err2 := strconv.ParseUint(f[2], 10, 32)
			if err1 != nil || err2 != nil {
				return "", protoErr("auth server sent an invalid VERSION line")
			}
			if major != majorVersion {
				return "", protoErr("auth server speaks major version %d, not %d", major, majorVersion)
			}
			sawVersion = true
		case f[0] == "SPID":
			if !sawVersion {
				return "", protoErr("auth server sent SPID before VERSION")
			}
			if len(f) < 2 {
				return "", protoErr("auth server sent an invalid SPID line")
			}
			if _, err := strconv.ParseUint(f[1], 10, 31); err != nil {
				return "", protoErr("auth server sent an invalid SPID line")
			}
			return f[1], nil
		}
	}
}

// reply reads the next reply line for the request, as auth_master_handle_input
// checks it.
func (cn *conn) reply() ([]string, error) {
	f, err := cn.line()
	if err != nil {
		return nil, err
	}
	if f[0] == "CUID" {
		return nil, protoErr("%s is an auth client socket, not a userdb socket", cn.path)
	}
	if len(f) < 2 {
		return nil, protoErr("unexpected input %q from auth server", f[0])
	}
	id, err := strconv.ParseUint(f[1], 10, 32)
	if err != nil {
		return nil, protoErr("unexpected input %q from auth server", f[0])
	}
	if id != requestID {
		return nil, protoErr("auth server replied with ID %d, not %d", id, requestID)
	}
	return f, nil
}
