package authclient

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	majorVersion = 1
	minorVersion = 3
	maxLine      = 1 << 20
	// AUTH_CLIENT_MAX_LINE_LENGTH: the auth server closes the whole connection on a
	// line that does not fit in its 16384 byte input buffer with its LF.
	maxSendLine = 16384
	replyCont   = "CONT"
)

var (
	ErrClosed  = errors.New("auth connection closed")
	ErrTooLong = errors.New("auth request line too long")
)

type Mech struct {
	Name  string
	Flags []string
}

func (m Mech) Has(flag string) bool {
	return slices.Contains(m.Flags, flag)
}

type Handshake struct {
	Minor  int
	Mechs  []Mech
	SPID   string
	CUID   string
	Cookie string
}

type Param struct {
	Key   string
	Value string
	Flag  bool
}

func KV(k, v string) Param { return Param{Key: k, Value: v} }
func Flag(k string) Param  { return Param{Key: k, Flag: true} }

func (p Param) enc() string {
	if p.Flag {
		return Escape(p.Key)
	}
	return Escape(p.Key) + "=" + Escape(p.Value)
}

type Reply struct {
	Kind   string
	Data   string
	Fields []Param
}

func (r Reply) Get(key string) (string, bool) {
	for _, f := range r.Fields {
		if f.Key == key {
			return f.Value, true
		}
	}
	return "", false
}

func (r Reply) Has(key string) bool {
	_, ok := r.Get(key)
	return ok
}

type Client struct {
	Path    string
	Timeout time.Duration

	mu      sync.Mutex
	conn    *conn
	dialing *dialResult
	closed  bool
	// once is auth_connected_once: a handshake has succeeded. lastDial is
	// last_connect, which spaces reconnects.
	once     bool
	lastDial time.Time
	// to replaces Timeout once SetTimeout is called.
	to atomic.Int64
}

// ErrBroken is a connection attempt that failed before any succeeded, which
// auth_connect_notify reports to every client as "Auth process broken".
var ErrBroken error = brokenError{}

type brokenError struct{}

func (brokenError) Error() string { return "Auth process broken" }

// reconnectWait is AUTH_SERVER_RECONNECT_TIMEOUT_SECS.
const reconnectWait = 5 * time.Second

// Connected is auth_client_is_connected: the handshake is done and the connection is up.
func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return false
	}
	select {
	case <-c.conn.dead:
		return false
	default:
		return true
	}
}

// WaitConnected waits for a connection. It dials as lib-auth-client reconnects: at
// once, then reconnectWait after the last attempt. A failed attempt before any
// handshake succeeded is ErrBroken.
func (c *Client) WaitConnected(ctx context.Context) error {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return ErrClosed
		}
		if c.conn != nil {
			select {
			case <-c.conn.dead:
				c.conn = nil
			default:
				c.mu.Unlock()
				return nil
			}
		}
		d := c.dialing
		var wait time.Duration
		if d == nil {
			if wait = time.Until(c.lastDial.Add(reconnectWait)); wait <= 0 {
				d = &dialResult{done: make(chan struct{})}
				c.dialing = d
				go c.dial(context.WithoutCancel(ctx), d)
			}
		}
		c.mu.Unlock()
		if d == nil {
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			}
			continue
		}
		select {
		case <-d.done:
		case <-ctx.Done():
			return ctx.Err()
		}
		if d.err == nil {
			return nil
		}
		c.mu.Lock()
		once, closed := c.once, c.closed
		c.mu.Unlock()
		if !once && !closed {
			return ErrBroken
		}
	}
}

type dialResult struct {
	done chan struct{}
	cn   *conn
	err  error
}

type conn struct {
	nc      net.Conn
	reader  *bufio.Reader
	timeout func() time.Duration
	hs      Handshake
	// cpid is the client PID the connection sent in its handshake.
	cpid uint32
	// drain closes the connection once its last exchange ends, after Close.
	drain   bool
	wmu     sync.Mutex
	mu      sync.Mutex
	nextID  uint32
	pending map[uint32]chan Reply
	// kept are the requests auth keeps after their OK for a master REQUEST, each with
	// the timer that forgets it when auth does.
	kept map[uint32]*time.Timer
	dead chan struct{}
	err  error
}

// SetTimeout changes the limit on each reply for every later wait, on an open
// connection too.
func (c *Client) SetTimeout(d time.Duration) { c.to.Store(int64(d)) }

// ReplyTimeout is the limit on each reply the client uses now.
func (c *Client) ReplyTimeout() time.Duration { return c.timeout() }

func (c *Client) timeout() time.Duration {
	if d := time.Duration(c.to.Load()); d > 0 {
		return d
	}
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 30 * time.Second
}

func (c *Client) Probe(ctx context.Context) (Handshake, error) {
	cn, err := dial(ctx, c.Path, c.timeout)
	if err != nil {
		return Handshake{}, err
	}
	cn.close(nil)
	return cn.hs, nil
}

func (c *Client) Mechs(ctx context.Context) ([]Mech, error) {
	cn, err := c.get(ctx)
	if err != nil {
		return nil, err
	}
	return cn.hs.Mechs, nil
}

func (c *Client) get(ctx context.Context) (*conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	if c.conn != nil {
		select {
		case <-c.conn.dead:
			c.conn = nil
		default:
			cn := c.conn
			c.mu.Unlock()
			return cn, nil
		}
	}
	d := c.dialing
	if d == nil {
		d = &dialResult{done: make(chan struct{})}
		c.dialing = d
		go c.dial(context.WithoutCancel(ctx), d)
	}
	c.mu.Unlock()
	select {
	case <-d.done:
		return d.cn, d.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Client) dial(ctx context.Context, d *dialResult) {
	c.mu.Lock()
	c.lastDial = time.Now()
	c.mu.Unlock()
	cn, err := dial(ctx, c.Path, c.timeout)
	c.mu.Lock()
	c.dialing = nil
	if err == nil {
		if c.closed {
			cn.close(ErrClosed)
			cn, err = nil, ErrClosed
		} else {
			go cn.readLoop()
			c.conn = cn
			c.once = true
		}
	}
	c.mu.Unlock()
	d.cn, d.err = cn, err
	close(d.done)
}

// Close stops new exchanges at once. An exchange in progress finishes on the
// connection, which closes after the last one, and after the last request auth keeps
// for a master REQUEST is done: auth drops those requests with the connection.
func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	cn := c.conn
	c.conn = nil
	c.mu.Unlock()
	if cn != nil {
		cn.mu.Lock()
		cn.drain = true
		cn.mu.Unlock()
		cn.drained()
	}
}

// newCPID gives each connection its own client PID. On a login socket auth closes a
// connection whose PID another connection holds, so the next connection, with another
// PID, is the retry.
var newCPID = func() uint32 {
	var b [4]byte
	for {
		_, _ = rand.Read(b[:])
		if n := binary.LittleEndian.Uint32(b[:]); n != 0 {
			return n
		}
	}
}

func dial(ctx context.Context, path string, timeout func() time.Duration) (*conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout())
	defer cancel()
	var d net.Dialer
	nc, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	cn := &conn{nc: nc, timeout: timeout, cpid: newCPID(), pending: map[uint32]chan Reply{}, kept: map[uint32]*time.Timer{},
		dead: make(chan struct{})}
	if dl, ok := ctx.Deadline(); ok {
		if err = nc.SetDeadline(dl); err != nil {
			_ = nc.Close()
			return nil, err
		}
	}
	fired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = nc.SetDeadline(time.Unix(1, 0))
		close(fired)
	})
	if _, err = fmt.Fprintf(nc, "VERSION\t%d\t%d\nCPID\t%d\n", majorVersion, minorVersion, cn.cpid); err != nil {
		stop()
		_ = nc.Close()
		return nil, err
	}
	hs, err := readHandshake(bufio.NewReaderSize(nc, 4096), cn)
	if err != nil {
		stop()
		_ = nc.Close()
		return nil, fmt.Errorf("auth handshake: %w", err)
	}
	cn.hs = hs
	if !stop() {
		<-fired
	}
	if err = nc.SetDeadline(time.Time{}); err != nil {
		_ = nc.Close()
		return nil, err
	}
	return cn, nil
}

func readHandshake(r *bufio.Reader, cn *conn) (Handshake, error) {
	var hs Handshake
	sawVersion := false
	for {
		line, err := readLine(r)
		if err != nil {
			return hs, err
		}
		f := strings.Split(line, "\t")
		switch f[0] {
		case "VERSION":
			if len(f) < 3 || f[1] != strconv.Itoa(majorVersion) {
				return hs, fmt.Errorf("unsupported server version %q", line)
			}
			hs.Minor, _ = strconv.Atoi(f[2])
			sawVersion = true
		case "MECH":
			if len(f) < 2 {
				return hs, fmt.Errorf("bad MECH line %q", line)
			}
			hs.Mechs = append(hs.Mechs, Mech{Name: f[1], Flags: f[2:]})
		case "SPID":
			if len(f) > 1 {
				hs.SPID = f[1]
			}
		case "CUID":
			if len(f) > 1 {
				hs.CUID = f[1]
			}
		case "COOKIE":
			if len(f) > 1 {
				hs.Cookie = f[1]
			}
		case "DONE":
			if !sawVersion {
				return hs, errors.New("DONE before VERSION")
			}
			cn.reader = r
			return hs, nil
		}
	}
}

func readLine(r *bufio.Reader) (string, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			if len(buf) > maxLine {
				return "", errors.New("auth line too long")
			}
			continue
		}
		return "", err
	}
	return strings.TrimRight(string(buf), "\r\n"), nil
}

func (cn *conn) readLoop() {
	r := cn.reader
	for {
		line, err := readLine(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = ErrClosed
			}
			cn.close(err)
			return
		}
		f := strings.Split(line, "\t")
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "OK", "FAIL", replyCont:
		default:
			continue
		}
		id64, err := strconv.ParseUint(f[1], 10, 32)
		if err != nil {
			continue
		}
		rep := Reply{Kind: f[0]}
		rest := f[2:]
		if f[0] == replyCont && len(rest) > 0 {
			rep.Data = rest[0]
			rest = rest[1:]
		}
		for _, kv := range rest {
			k, v, ok := strings.Cut(kv, "=")
			rep.Fields = append(rep.Fields, Param{Key: Unescape(k), Value: Unescape(v), Flag: !ok})
		}
		id := uint32(id64)
		cn.mu.Lock()
		ch := cn.pending[id]
		if ch != nil && f[0] != replyCont {
			delete(cn.pending, id)
		}
		// auth_request_handler_reply_success_finish keeps a request after its OK
		// unless the reply has nologin or proxy.
		if ch != nil && f[0] == "OK" && !rep.Has("nologin") && !rep.Has("proxy") {
			cn.kept[id] = time.AfterFunc(keptFor, func() { cn.release(id) })
		}
		cn.mu.Unlock()
		if ch != nil {
			select {
			case ch <- rep:
			default:
			}
		}
		cn.drained()
	}
}

func (cn *conn) close(err error) {
	cn.mu.Lock()
	defer cn.mu.Unlock()
	select {
	case <-cn.dead:
		return
	default:
	}
	cn.err = err
	close(cn.dead)
	_ = cn.nc.Close()
	cn.pending = map[uint32]chan Reply{}
	for _, t := range cn.kept {
		t.Stop()
	}
	cn.kept = map[uint32]*time.Timer{}
}

func (cn *conn) send(line string) error {
	cn.wmu.Lock()
	defer cn.wmu.Unlock()
	err := cn.nc.SetWriteDeadline(time.Now().Add(cn.timeout()))
	if err == nil {
		_, err = io.WriteString(cn.nc, line+"\n")
	}
	if err != nil {
		cn.close(err)
	}
	return err
}

type Request struct {
	cn   *conn
	id   uint32
	ch   chan Reply
	done bool
}

// A nil resp sends no initial response; an empty one sends resp=.
func (c *Client) Start(ctx context.Context, mech string, params []Param, resp *string) (*Request, Reply, error) {
	cn, err := c.get(ctx)
	if err != nil {
		return nil, Reply{}, err
	}
	cn.mu.Lock()
	select {
	case <-cn.dead:
		cn.mu.Unlock()
		return nil, Reply{}, ErrClosed
	default:
	}
	cn.nextID++
	if cn.nextID == 0 {
		cn.nextID = 1
	}
	req := &Request{cn: cn, id: cn.nextID, ch: make(chan Reply, 1)}
	cn.pending[req.id] = req.ch
	cn.mu.Unlock()
	var sb strings.Builder
	fmt.Fprintf(&sb, "AUTH\t%d\t%s", req.id, Escape(mech))
	for _, p := range params {
		sb.WriteByte('\t')
		sb.WriteString(p.enc())
	}
	if resp != nil {
		sb.WriteString("\tresp=")
		sb.WriteString(Escape(*resp))
	}
	if sb.Len()+1 > maxSendLine {
		req.forget()
		return nil, Reply{}, ErrTooLong
	}
	if err = cn.send(sb.String()); err != nil {
		req.forget()
		return nil, Reply{}, err
	}
	rep, err := req.wait(ctx)
	return req, rep, err
}

// Dovecot reads channel_binding only after the response field.
func (r *Request) Continue(ctx context.Context, resp string, extra ...Param) (Reply, error) {
	if r.done {
		return Reply{}, errors.New("request already finished")
	}
	line := fmt.Sprintf("CONT\t%d\t%s", r.id, Escape(resp))
	for _, p := range extra {
		line += "\t" + p.enc()
	}
	if len(line)+1 > maxSendLine {
		r.Cancel()
		return Reply{}, ErrTooLong
	}
	if err := r.cn.send(line); err != nil {
		r.forget()
		return Reply{}, err
	}
	return r.wait(ctx)
}

func (r *Request) Cancel() {
	if r.done {
		return
	}
	r.forget()
	_ = r.cn.send(fmt.Sprintf("CANCEL\t%d", r.id))
	r.cn.release(r.id)
}

// Login names the request for a master REQUEST: the client PID its connection sent,
// its ID, and the connection's COOKIE and SPID.
func (r *Request) Login() (cpid, id uint32, cookie, spid string) {
	return r.cn.cpid, r.id, r.cn.hs.Cookie, r.cn.hs.SPID
}

// Drop is auth_client_send_cancel after an OK: auth forgets a finished request it
// keeps for a master REQUEST.
func (r *Request) Drop() {
	_ = r.cn.send(fmt.Sprintf("CANCEL\t%d", r.id))
	r.cn.release(r.id)
}

// Done says that a master REQUEST for the request got its reply, after which auth
// keeps nothing for it.
func (r *Request) Done() { r.cn.release(r.id) }

// keptFor is MASTER_AUTH_SERVER_TIMEOUT_SECS, after which auth drops a request it kept
// for a master REQUEST that never came.
var keptFor = 150 * time.Second

// release forgets a request auth kept after its OK, and closes a connection that Close
// left for it.
func (cn *conn) release(id uint32) {
	cn.mu.Lock()
	if t := cn.kept[id]; t != nil {
		t.Stop()
		delete(cn.kept, id)
	}
	cn.mu.Unlock()
	cn.drained()
}

func (r *Request) forget() {
	r.done = true
	r.cn.mu.Lock()
	delete(r.cn.pending, r.id)
	r.cn.mu.Unlock()
	r.cn.drained()
}

// drained closes a connection that Close left for its last exchange and the requests
// auth keeps.
func (cn *conn) drained() {
	cn.mu.Lock()
	done := cn.drain && len(cn.pending) == 0 && len(cn.kept) == 0
	cn.mu.Unlock()
	if done {
		cn.close(ErrClosed)
	}
}

func (r *Request) wait(ctx context.Context) (Reply, error) {
	t := time.NewTimer(r.cn.timeout())
	defer t.Stop()
	select {
	case rep := <-r.ch:
		if rep.Kind != replyCont {
			r.done = true
		}
		return rep, nil
	case <-r.cn.dead:
		select {
		case rep := <-r.ch:
			if rep.Kind != replyCont {
				r.done = true
				return rep, nil
			}
		default:
		}
		r.done = true
		if r.cn.err != nil {
			return Reply{}, r.cn.err
		}
		return Reply{}, ErrClosed
	case <-t.C:
		r.Cancel()
		return Reply{}, errors.New("auth request timed out")
	case <-ctx.Done():
		r.Cancel()
		return Reply{}, ctx.Err()
	}
}

func Escape(s string) string {
	if !strings.ContainsAny(s, "\x00\x01\t\r\n") {
		return s
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case 0x00:
			sb.WriteString("\x010")
		case 0x01:
			sb.WriteString("\x011")
		case '\t':
			sb.WriteString("\x01t")
		case '\r':
			sb.WriteString("\x01r")
		case '\n':
			sb.WriteString("\x01n")
		default:
			sb.WriteByte(s[i])
		}
	}
	return sb.String()
}

func Unescape(s string) string {
	if !strings.Contains(s, "\x01") {
		return s
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != 0x01 {
			sb.WriteByte(s[i])
			continue
		}
		if i+1 == len(s) {
			break
		}
		i++
		switch s[i] {
		case '1':
			sb.WriteByte(0x01)
		case 't':
			sb.WriteByte('\t')
		case 'r':
			sb.WriteByte('\r')
		case 'n':
			sb.WriteByte('\n')
		case '0':
			sb.WriteByte(0)
		default:
			sb.WriteByte(s[i])
		}
	}
	return sb.String()
}

// ConnectID is auth_client_get_connect_id: the auth server's PID and the connection's
// CUID, from the handshake of the current connection.
func (c *Client) ConnectID(ctx context.Context) (spid, cuid string, err error) {
	cn, err := c.get(ctx)
	if err != nil {
		return "", "", err
	}
	return cn.hs.SPID, cn.hs.CUID, nil
}
