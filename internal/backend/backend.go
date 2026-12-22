package backend

import (
	"bufio"
	"context"
	"dovproxy/internal/doveconf"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const tcpUserTimeout = 0x12

type Keepalive struct {
	Idle        time.Duration
	Interval    time.Duration
	Count       int
	UserTimeout time.Duration
}

type Dialer struct {
	Connect   time.Duration
	Keepalive Keepalive
}

func (d *Dialer) Dial(ctx context.Context, addr string) (net.Conn, error) {
	ut := int(d.Keepalive.UserTimeout / time.Millisecond)
	nd := net.Dialer{
		Timeout: d.Connect,
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     d.Keepalive.Idle,
			Interval: d.Keepalive.Interval,
			Count:    d.Keepalive.Count,
		},
		Control: func(network, address string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeout, ut)
			})
			if err != nil {
				return err
			}
			return serr
		},
	}
	return nd.DialContext(ctx, "tcp", addr)
}

type ClientInfo struct {
	Client    netip.AddrPort
	Local     netip.AddrPort
	Session   string
	LocalName string
	TLS       bool
	// ClientID is imap-login's client_id, the client's ID pairs imap_id_retain keeps,
	// already quoted; proxy_write_id sends it first.
	ClientID string
	// ProxyTTL is the TTL the backend gets: the login process's proxy_ttl less one.
	ProxyTTL uint64
}

func (ci ClientInfo) transport() string {
	if ci.TLS {
		return "TLS"
	}
	return "insecure"
}

type Result struct {
	Conn    net.Conn
	Reader  *bufio.Reader
	Reply   string
	Trusted bool
}

type Error struct {
	Stage string
	Line  string
	Err   error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("backend %s: %v", e.Stage, e.Err)
	}
	return fmt.Sprintf("backend %s: %q", e.Stage, e.Line)
}

func (e *Error) Unwrap() error { return e.Err }

type Login struct {
	Proto      string
	User       string
	MasterUser string
	MasterPass string
	Info       ClientInfo
	Timeout    time.Duration
}

// Every read and write in Do runs under one deadline of l.Timeout.
func (l *Login) Do(ctx context.Context, c net.Conn) (*Result, error) {
	if err := c.SetDeadline(time.Now().Add(l.Timeout)); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	bc := &bconn{c: c, r: bufio.NewReaderSize(c, 16*1024)}
	var res *Result
	var err error
	switch l.Proto {
	case "imap":
		res, err = l.imap(bc)
	case "pop3":
		res, err = l.pop3(bc)
	case "sieve":
		res, err = l.sieve(bc)
	default:
		err = fmt.Errorf("unknown protocol %q", l.Proto)
	}
	if err != nil {
		return nil, err
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	res.Conn = c
	res.Reader = bc.r
	return res, nil
}

func (l *Login) plain() string {
	return base64.StdEncoding.EncodeToString([]byte(l.User + "\x00" + l.MasterUser + "\x00" + l.MasterPass))
}

type bconn struct {
	c net.Conn
	r *bufio.Reader
}

// maxLine is MAX_PROXY_INPUT_SIZE in Dovecot 2.4.5 login-proxy.c.
const maxLine = 4096

func (b *bconn) line(stage string) (string, error) {
	var buf []byte
	for {
		chunk, err := b.r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > maxLine {
			return "", &Error{Stage: stage, Err: errors.New("too long input line")}
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return "", &Error{Stage: stage, Err: err}
	}
	return strings.TrimRight(string(buf), "\r\n"), nil
}

func (b *bconn) send(stage, s string) error {
	if _, err := io.WriteString(b.c, s+"\r\n"); err != nil {
		return &Error{Stage: stage, Err: err}
	}
	return nil
}

func imapQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func (l *Login) imap(b *bconn) (*Result, error) {
	g, err := b.line("greeting")
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(g, "* OK") {
		return nil, &Error{Stage: "greeting", Line: g}
	}
	fields := []string{
		"x-originating-ip", doveconf.IPString(l.Info.Client.Addr()),
		"x-originating-port", strconv.Itoa(int(l.Info.Client.Port())),
		"x-connected-ip", doveconf.IPString(l.Info.Local.Addr()),
		"x-connected-port", strconv.Itoa(int(l.Info.Local.Port())),
		"x-session-ext-id", l.Info.Session,
		"x-proxy-ttl", strconv.FormatUint(l.Info.ProxyTTL, 10),
	}
	if l.Info.LocalName != "" {
		fields = append(fields, "x-connected-name", l.Info.LocalName)
	}
	fields = append(fields, "x-client-transport", l.Info.transport())
	q := make([]string, len(fields))
	for i, f := range fields {
		q[i] = imapQuote(f)
	}
	if l.Info.ClientID != "" {
		q = append([]string{l.Info.ClientID}, q...)
	}
	if err := b.send("ID", "P1 ID ("+strings.Join(q, " ")+")"); err != nil {
		return nil, err
	}
	res := &Result{}
	for {
		s, err := b.line("ID")
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(s, "P1 ") {
			if !strings.HasPrefix(s, "P1 OK") {
				return nil, &Error{Stage: "ID", Line: s}
			}
			res.Trusted = strings.Contains(s, "Trusted")
			break
		}
	}
	if err := b.send("login", "P2 AUTHENTICATE PLAIN "+l.plain()); err != nil {
		return nil, err
	}
	for {
		s, err := b.line("login")
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(s, "+") {
			b.send("login", "*")
			return nil, &Error{Stage: "login", Line: s}
		}
		if rest, ok := strings.CutPrefix(s, "P2 "); ok {
			if !strings.HasPrefix(rest, "OK") {
				return nil, &Error{Stage: "login", Line: s}
			}
			res.Reply = rest
			return res, nil
		}
	}
}

func (l *Login) xclient() string {
	parts := []string{
		"XCLIENT",
		"ADDR=" + doveconf.IPString(l.Info.Client.Addr()),
		"PORT=" + strconv.Itoa(int(l.Info.Client.Port())),
		"DESTADDR=" + doveconf.IPString(l.Info.Local.Addr()),
		"DESTPORT=" + strconv.Itoa(int(l.Info.Local.Port())),
		"SESSION=" + l.Info.Session,
		"TTL=" + strconv.FormatUint(l.Info.ProxyTTL, 10),
	}
	if l.Info.LocalName != "" {
		parts = append(parts, "DESTNAME="+l.Info.LocalName)
	}
	parts = append(parts, "CLIENT-TRANSPORT="+l.Info.transport())
	return strings.Join(parts, " ")
}

func (l *Login) pop3(b *bconn) (*Result, error) {
	g, err := b.line("greeting")
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(g, "+OK") {
		return nil, &Error{Stage: "greeting", Line: g}
	}
	res := &Result{}
	if strings.HasPrefix(g, "+OK [XCLIENT]") {
		if err := b.send("XCLIENT", l.xclient()); err != nil {
			return nil, err
		}
		s, err := b.line("XCLIENT")
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(s, "+OK") {
			return nil, &Error{Stage: "XCLIENT", Line: s}
		}
		res.Trusted = true
	}
	if err := b.send("login", "AUTH PLAIN "+l.plain()); err != nil {
		return nil, err
	}
	s, err := b.line("login")
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(s, "+OK") {
		if strings.HasPrefix(s, "+") {
			b.send("login", "*")
		}
		return nil, &Error{Stage: "login", Line: s}
	}
	res.Reply = s
	return res, nil
}

func sieveStatus(s string) string {
	for _, p := range []string{"OK", "NO", "BYE"} {
		if s == p || strings.HasPrefix(s, p+" ") {
			return p
		}
	}
	return ""
}

func (l *Login) sieve(b *bconn) (*Result, error) {
	res := &Result{}
	xclient := false
	for {
		s, err := b.line("greeting")
		if err != nil {
			return nil, err
		}
		switch sieveStatus(s) {
		case "OK":
		case "":
			if strings.EqualFold(s, `"XCLIENT"`) {
				xclient = true
			}
			continue
		default:
			return nil, &Error{Stage: "greeting", Line: s}
		}
		break
	}
	if xclient {
		if err := b.send("XCLIENT", l.xclient()); err != nil {
			return nil, err
		}
		s, err := b.line("XCLIENT")
		if err != nil {
			return nil, err
		}
		if sieveStatus(s) != "OK" {
			return nil, &Error{Stage: "XCLIENT", Line: s}
		}
		res.Trusted = true
	}
	if err := b.send("login", `AUTHENTICATE "PLAIN" "`+l.plain()+`"`); err != nil {
		return nil, err
	}
	for {
		s, err := b.line("login")
		if err != nil {
			return nil, err
		}
		switch sieveStatus(s) {
		case "OK":
			res.Reply = s
			return res, nil
		case "NO", "BYE":
			return nil, &Error{Stage: "login", Line: s}
		}
		if strings.HasPrefix(s, `"`) || strings.HasPrefix(s, "{") {
			b.send("login", `"*"`)
			return nil, &Error{Stage: "login", Line: s}
		}
	}
}
