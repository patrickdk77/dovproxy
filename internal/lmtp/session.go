// Package lmtp is the LMTP front end: it takes Dovecot's lmtp replies for the commands
// it answers itself, looks each recipient up in Dovecot's userdb, and passes MAIL, RCPT
// and the message to an LMTP session on each recipient's backend.
package lmtp

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"dovproxy/internal/doveconf"
	"dovproxy/internal/metrics"
	"dovproxy/internal/proxyproto"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
)

// idleTimeout is CLIENT_IDLE_TIMEOUT_MSECS in lmtp-client.c.
var idleTimeout = 5 * time.Minute

const (
	// SMTP_SERVER_DEFAULT_MAX_BAD_COMMANDS.
	maxBadCommands = 10
	// SMTP_SERVER_DEFAULT_MAX_SIZE_EXCESS_LIMIT.
	maxSizeExcess = 1024 * 1024
	// LMTP_PROXY_DEFAULT_TTL.
	proxyDefaultTTL = 5
	xclientFields   = "ADDR PORT PROTO HELO LOGIN SESSION CLIENT-TRANSPORT TTL TIMEOUT DESTNAME DESTADDR DESTPORT"
	// MASTER_SERVICE_SHUTTING_DOWN_MSG.
	shuttingDown = "Server shutting down"
)

// UserLookup is the userdb lookup the RCPT command runs; *userdb.Client is one.
type UserLookup interface {
	Lookup(ctx context.Context, r userdb.Request) (*userdb.Reply, error)
}

// Deps are what the sessions share; the server swaps them at a reload.
type Deps struct {
	Userdb    UserLookup
	Router    route.Router
	Dial      func(ctx context.Context, id, addr string) (net.Conn, error)
	Log       *slog.Logger
	Metrics   *metrics.Proxy
	OnBackend func(id string, ok bool)
	// Hostname is my_hostdomain for this host, which a context without the hostname
	// setting uses.
	Hostname string
	// InFlight counts each user's open transactions, from the RCPT that routes the user
	// to the end of the transaction.
	InFlight *route.InFlight
	// Cuts holds the backend connections, which outlive a reload's new Deps.
	Cuts *Cuts
	// Reuse keeps the backend sessions between transactions.
	Reuse *Reuse
}

// ClientConn is one accepted client connection, after its PROXY header.
type ClientConn interface {
	Conn() net.Conn
	Reader() *bufio.Reader
	// Client and Local are the addresses, from the PROXY header where there is one;
	// RealClient is the peer's.
	Client() netip.AddrPort
	Local() netip.AddrPort
	RealClient() netip.AddrPort
	// Settings are the lmtp settings for a local_name, or without one for "", with their
	// variables expanded as Dovecot's lmtp expands them for the connection; hostDomain is
	// my_hostdomain.
	Settings(name, hostDomain string) (*doveconf.Settings, error)
	// TLSSettings are the settings client_connection_tls_sni_callback reads after a TLS
	// handshake, for the TLS server name or, with "", for none.
	TLSSettings(name string) (*doveconf.Settings, error)
	// TLS is TLS on this connection; HAProxyTLS is TLS that ended at the load balancer.
	TLS() bool
	HAProxyTLS() bool
	HAProxyName() string
	// SNIName is the TLS server name the handshake took.
	SNIName() string
	StartTLSAvailable() bool
	// StartTLS runs the TLS handshake after STARTTLS. remote is the client address and
	// port, the ones XCLIENT gave where it gave them, and xclient tells that an XCLIENT
	// went through, which adds the local address to the event lmtp reads its TLS
	// settings with.
	StartTLS(ctx context.Context, remote netip.AddrPort, xclient bool) error
	// ImplicitTLS runs the TLS handshake of an ssl listener, and is true for any other.
	// False is a handshake that failed or could not start, which it has logged.
	ImplicitTLS(ctx context.Context) bool
	BackendPort() int
	SessionID() string
	Log() *slog.Logger
	SetBye(func())
	// Hold makes a drain wait for the session until the time it gives; the zero time
	// ends that.
	Hold(until time.Time)
}

type session struct {
	ctx context.Context
	d   *Deps
	c   ClientConn
	log *slog.Logger
	// st is what client_create reads; cur is what the TLS server name callback reads
	// again, which the greeting, recipient_delimiter and the trust check follow.
	st  *doveconf.Settings
	cur *doveconf.Settings
	r   *bufio.Reader

	id       string
	hostname string
	myDomain string
	greeting string

	helo       string
	heloValid  bool
	proxyHelo  string
	login      string
	loginSet   bool
	proto      string
	connName   string
	clientName string
	remote     netip.AddrPort
	local      netip.AddrPort
	ttlPlus1   uint
	transSeq   int
	bad        int
	// cmdSeq counts the command lines read.
	cmdSeq int
	// rcptForward is the XRCPTFORWARD capability, which client_create adds for a
	// trusted connection.
	rcptForward bool
	starttls    bool
	// proxied is an XCLIENT that went through.
	proxied bool

	trans *transaction
	// ended is a transaction whose replies go out before its backend sessions end.
	ended       *transaction
	endedResult string
	// chunks, dataFailed and dataSize are the connection's data state, which only
	// smtp_server_connection_reset_state clears.
	chunks     int
	dataFailed bool
	dataSize   uint64

	wmu    sync.Mutex
	closed bool
	// byeHeld is the time from the end of the client's data until its replies are
	// written, in which a drain only sets byePending.
	byeHeld    bool
	byePending bool
}

func newSessionID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawStdEncoding.EncodeToString(b)
}

// Serve runs one LMTP client connection to its end.
func Serve(ctx context.Context, d *Deps, c ClientConn) {
	s := &session{ctx: ctx, d: d, c: c, log: c.Log(), id: newSessionID(), remote: c.Client(), local: c.Local()}
	var err error
	if s.st, err = c.Settings("", d.Hostname); err != nil {
		// client_read_settings fails the process, which closes the connection before
		// the TLS handshake of an ssl listener.
		s.log.Error(err.Error())
		return
	}
	if s.st == nil || s.st.LMTP == nil {
		s.log.Error("no lmtp settings")
		return
	}
	if !c.ImplicitTLS(ctx) {
		return
	}
	s.r = c.Reader()
	s.cur = s.st
	s.myDomain = s.st.LMTP.Hostname
	if s.myDomain == "" {
		s.myDomain = d.Hostname
	}
	s.hostname = s.myDomain
	if c.HAProxyTLS() {
		s.clientName = c.HAProxyName()
	}
	// smtp_server_connection_sni_callback runs at each TLS handshake, with a server name
	// or without one. A server name replaces the host name.
	if c.TLS() {
		n := c.SNIName()
		if n != "" {
			s.connName, s.hostname = n, n
			s.sniLocalName(n)
		}
		if !s.sniSettings(n) {
			return
		}
	}
	s.greeting = s.cur.LoginGreeting
	s.rcptForward = s.trustedBy(s.st)
	s.starttls = c.StartTLSAvailable()
	c.SetBye(s.bye)
	defer s.endTransaction("aborted")
	if !s.write(newReply(220, "", "%s %s", s.hostname, s.greeting)) {
		return
	}
	for {
		if s.c.Conn().SetReadDeadline(time.Now().Add(idleTimeout)) != nil {
			return
		}
		line, cut, err := readLine(s.r)
		if err != nil {
			if isTimeout(err) {
				s.terminate("4.4.2", "Disconnected for inactivity")
			}
			return
		}
		s.cmdSeq++
		name, params, kind, msg := parseCommand(line, cut)
		var replies []reply
		switch kind {
		case errBadCommand:
			s.log.Debug("client sent invalid command", "err", msg)
			replies = []reply{newReply(500, "5.5.2", "Invalid command syntax")}
		case errTooLong:
			s.log.Debug("client sent invalid command", "err", msg)
			replies = []reply{newReply(500, "5.5.2", "Line too long")}
		default:
			var cont bool
			replies, cont = s.command(strings.ToUpper(name), params, trimEOL(line))
			if !cont {
				return
			}
		}
		ok := replies == nil || s.writeAll(replies)
		bye := s.releaseBye()
		if bye {
			s.terminate("4.3.2", shuttingDown)
		}
		if t := s.ended; t != nil {
			s.ended = nil
			t.finish(s, s.endedResult)
		}
		if !ok || bye {
			return
		}
		if s.isClosed() {
			return
		}
	}
}

func trimEOL(line []byte) string {
	s := string(line)
	s = strings.TrimSuffix(s, "\n")
	return strings.TrimSuffix(s, "\r")
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
}

func (s *session) isClosed() bool {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return s.closed
}

// write sends one reply and counts it for the bad command limit.
func (s *session) write(r reply) bool { return s.writeAll([]reply{r}) }

// writeAll sends the replies of one command and applies the bad command limit of
// smtp_server_command_replied.
func (s *session) writeAll(rs []reply) bool {
	var sb strings.Builder
	bad := false
	for _, r := range rs {
		sb.WriteString(r.String())
		switch r.code {
		case 500, 501, 503:
			bad = true
		}
	}
	s.wmu.Lock()
	if s.closed {
		s.wmu.Unlock()
		return false
	}
	err := s.c.Conn().SetWriteDeadline(time.Now().Add(idleTimeout))
	if err == nil {
		_, err = io.WriteString(s.c.Conn(), sb.String())
	}
	s.wmu.Unlock()
	if err != nil {
		s.close()
		return false
	}
	if bad {
		s.bad++
	} else {
		s.bad = 0
	}
	if s.bad > maxBadCommands {
		s.terminate("4.7.0", "Too many invalid commands.")
		return false
	}
	return true
}

// writeRaw sends a line that is no command reply, such as DATA's 354.
func (s *session) writeRaw(line string) bool {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed {
		return false
	}
	err := s.c.Conn().SetWriteDeadline(time.Now().Add(idleTimeout))
	if err == nil {
		_, err = io.WriteString(s.c.Conn(), line)
	}
	if err != nil {
		s.closed = true
		_ = s.c.Conn().Close()
		return false
	}
	return true
}

// terminate follows smtp_server_connection_terminate: 421 with the host name first.
func (s *session) terminate(enh, reason string) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.terminateLocked(enh, reason)
}

func (s *session) terminateLocked(enh, reason string) {
	if !s.closed {
		if s.c.Conn().SetWriteDeadline(time.Now().Add(5*time.Second)) == nil {
			_, _ = io.WriteString(s.c.Conn(), newReply(421, enh, "%s %s", s.hostname, reason).String())
		}
		s.closed = true
		_ = s.c.Conn().Close()
	}
}

func (s *session) close() {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if !s.closed {
		s.closed = true
		_ = s.c.Conn().Close()
	}
}

func (s *session) bye() {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.byeHeld {
		s.byePending = true
		return
	}
	s.terminateLocked("4.3.2", shuttingDown)
}

// holdBye starts byeHeld, unless the session is already closed, and makes a drain wait
// for the session until the time until.
func (s *session) holdBye(until time.Time) bool {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed {
		return false
	}
	s.byeHeld = true
	s.c.Hold(until)
	return true
}

// releaseBye ends byeHeld and reports a drain that came in it. A drain keeps waiting for
// a session it marked, which ends once it has sent its 421.
func (s *session) releaseBye() bool {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.byePending
	if s.byeHeld && !p {
		s.c.Hold(time.Time{})
	}
	s.byeHeld, s.byePending = false, false
	return p
}

// sniSettings follows client_connection_tls_sni_callback: the settings are read again
// with the TLS server name, or none, which the greeting, recipient_delimiter and the
// trust check follow from then on. A read that fails ends the session, as it fails the
// handshake.
func (s *session) sniSettings(n string) bool {
	st, err := s.c.TLSSettings(n)
	if err != nil {
		s.log.Error(err.Error())
		s.close()
		return false
	}
	if st != nil && st.LMTP != nil {
		s.cur = st
	}
	return true
}

// trusted follows client_connection_is_trusted, which reads login_trusted_networks at
// each call.
func (s *session) trusted() bool { return s.trustedBy(s.cur) }

// trustedBy is the trust check with the settings st. Dovecot logs an entry that is no
// network each time the check reaches it.
func (s *session) trustedBy(st *doveconf.Settings) bool {
	if doveconf.ContainsIP(st.LoginTrustedNetworks, s.c.RealClient().Addr()) {
		return true
	}
	if e := st.LMTP.TrustedNetworksError; e != "" {
		s.log.Error(e)
	}
	return false
}

// sniLocalName follows client_connection_state_changed: a session without a local
// name takes the TLS server name, which the backends get as DESTNAME.
func (s *session) sniLocalName(n string) {
	if s.clientName == "" {
		s.clientName = n
	}
}

// command runs one parsed command and returns its replies; false ends the session.
func (s *session) command(name, params, line string) ([]reply, bool) {
	one := func(r reply) ([]reply, bool) { return []reply{r}, true }
	switch name {
	case "LHLO":
		return one(s.lhlo(params))
	case "AUTH":
		return one(newReply(502, "5.5.1", "Unsupported command"))
	case "STARTTLS":
		return s.startTLS(params)
	case "MAIL":
		return one(s.mail(params, line))
	case "RCPT":
		return one(s.rcpt(params, line))
	case "DATA":
		return s.data(params)
	case "BDAT":
		return s.bdat(params, line)
	case "RSET":
		if params != "" {
			return one(newReply(501, "5.5.4", "Invalid parameters"))
		}
		s.endTransaction("aborted")
		return one(newReply(250, "2.0.0", "OK"))
	case "VRFY":
		switch n, err := stringParse(params); {
		case err != nil:
			return one(newReply(501, "5.5.4", "Invalid string parameter: %s", err))
		case n == 0:
			return one(newReply(501, "5.5.4", "Invalid parameters"))
		}
		return one(newReply(252, "2.3.3", "Try RCPT instead"))
	case "NOOP":
		if _, err := stringParse(params); err != nil {
			return one(newReply(501, "5.5.4", "Invalid string parameter: %s", err))
		}
		return one(newReply(250, "2.0.0", "OK"))
	case "QUIT":
		if params != "" {
			return one(newReply(501, "5.5.4", "Invalid parameters"))
		}
		s.write(newReply(221, "2.0.0", "Bye"))
		s.close()
		return nil, false
	case "XCLIENT":
		return one(s.xclient(params))
	}
	return one(newReply(500, "5.5.1", "Unknown command"))
}

// lhlo follows smtp_server_cmd_helo_run and smtp_server_cmd_ehlo_reply_create.
func (s *session) lhlo(params string) reply {
	if params == "" {
		return newReply(501, "", "Missing hostname")
	}
	s.helo, s.heloValid = heloDomainParse(params, true)
	s.endTransaction("aborted")
	lines := []string{s.hostname, "8BITMIME", "CHUNKING", "ENHANCEDSTATUSCODES", "PIPELINING"}
	if size := s.maxSize(); size > 0 {
		lines = append(lines, "SIZE "+strconv.FormatUint(size, 10))
	} else {
		lines = append(lines, "SIZE")
	}
	if s.st.LMTP.MailUTF8 {
		lines = append(lines, "SMTPUTF8")
	}
	if s.starttls {
		lines = append(lines, "STARTTLS")
	}
	if s.trusted() {
		lines = append(lines, "XCLIENT "+xclientFields)
	}
	if s.rcptForward {
		lines = append(lines, "XRCPTFORWARD")
	}
	return reply{code: 250, lines: lines}
}

// maxSize is lmtp_set.max_message_size: the raw mail user's maximum mail size, which
// only the quota plugin sets. 0 is no limit.
func (s *session) maxSize() uint64 {
	x := s.st.LMTP
	if !slices.Contains(x.MailPlugins, "quota") || x.QuotaMailSize == math.MaxUint64 {
		return 0
	}
	return x.QuotaMailSize
}

func (s *session) workaround(w string) bool { return slices.Contains(s.st.LMTP.Workarounds, w) }

func (s *session) startTLS(params string) ([]reply, bool) {
	switch {
	case s.c.TLS():
		return []reply{newReply(502, "5.5.1", "TLS is already active.")}, true
	case !s.starttls:
		return []reply{newReply(502, "5.5.1", "TLS support is not enabled.")}, true
	case params != "":
		return []reply{newReply(501, "5.5.4", "Invalid parameters")}, true
	}
	if !s.write(newReply(220, "2.0.0", "Begin TLS negotiation now.")) {
		return nil, false
	}
	if err := s.c.StartTLS(s.ctx, s.remote, s.proxied); err != nil {
		s.log.Info("TLS handshake failed", "err", err)
		s.close()
		return nil, false
	}
	s.r = s.c.Reader()
	s.starttls = false
	n := s.c.SNIName()
	if n != "" {
		s.wmu.Lock()
		s.connName = n
		s.hostname = n
		s.sniLocalName(n)
		s.wmu.Unlock()
	}
	if !s.sniSettings(n) {
		return nil, false
	}
	s.greeting = s.cur.LoginGreeting
	s.helo, s.heloValid = "", false
	s.endTransaction("aborted")
	return nil, true
}

// xclient follows smtp_server_cmd_xclient and client_connection_proxy_data_updated.
func (s *session) xclient(params string) reply {
	if s.trans != nil {
		return newReply(503, "5.5.0", "XCLIENT not permitted during a mail transaction")
	}
	if !s.trusted() {
		return newReply(550, "5.7.14", "You are not from trusted IP")
	}
	var (
		src                              netip.Addr
		srcPort                          uint16
		helo, login, proto, session, loc *string
		ttl                              uint
		ttlSet                           bool
	)
	for _, a := range splitParams(params) {
		pm, err := parseParam(a)
		if err != nil {
			return newReply(501, "5.5.4", "Invalid parameter: %s", err)
		}
		kw := strings.ToUpper(pm.keyword)
		v := ""
		if pm.value != nil {
			if v, err = xtextParse(*pm.value); err != nil {
				return newReply(501, "5.5.4", "Invalid %s parameter: %s", kw, err)
			}
		}
		unavailable := strings.EqualFold(v, "[UNAVAILABLE]")
		switch kw {
		case "ADDR", "DESTADDR":
			if unavailable {
				continue
			}
			ipv6 := false
			if len(v) >= 5 && strings.EqualFold(v[:5], "IPV6:") {
				v, ipv6 = v[5:], true
			}
			ip, ok := doveconf.NetAddr2IP(v)
			if !ok || ipv6 && !ip.Is6() {
				return newReply(501, "5.5.4", "Invalid %s parameter", kw)
			}
			// smtp_server_connection_set_proxy_data keeps the connection's local
			// address, and lmtp takes its local address from there: DESTADDR and
			// DESTPORT are checked and dropped.
			if kw == "ADDR" {
				src = ip
			}
		case "HELO":
			if unavailable {
				continue
			}
			d, ok := heloDomainParse(v, true)
			if !ok {
				return newReply(501, "5.5.4", "Invalid HELO parameter")
			}
			helo = &d
		case "LOGIN":
			if !unavailable {
				login = &v
			}
		case "PORT", "DESTPORT":
			if unavailable {
				continue
			}
			p, ok := str2port(v)
			if !ok {
				return newReply(501, "5.5.4", "Invalid %s parameter", kw)
			}
			if kw == "PORT" {
				srcPort = p
			}
		case "PROTO":
			switch u := strings.ToUpper(v); u {
			case "SMTP", "ESMTP", "LMTP":
				proto = &u
			default:
				return newReply(501, "5.5.4", "Invalid PROTO parameter")
			}
		case "SESSION":
			if !unavailable {
				session = &v
			}
		case "CLIENT-TRANSPORT":
			// client_connection_proxy_data_updated never sets
			// end_client_tls_secured_set, so the value goes nowhere.
		case "DESTNAME":
			if !proxyproto.ValidDNSName(v) {
				return newReply(501, "5.5.4", "Invalid DESTNAME parameter")
			}
			loc = &v
		case "TIMEOUT":
			if _, ok := strToUint(v); !ok {
				return newReply(501, "5.5.4", "Invalid TIMEOUT parameter")
			}
		case "TTL":
			n, ok := strToUint(v)
			if !ok {
				return newReply(501, "5.5.4", "Invalid TTL parameter")
			}
			ttl, ttlSet = uint(n+1), true
		}
	}
	s.endTransaction("aborted")
	if src.IsValid() {
		s.remote = netip.AddrPortFrom(src, s.remote.Port())
	}
	if srcPort != 0 {
		s.remote = netip.AddrPortFrom(s.remote.Addr(), srcPort)
	}
	if helo != nil {
		s.helo, s.heloValid, s.proxyHelo = *helo, true, *helo
	}
	if login != nil {
		s.login, s.loginSet = *login, true
	}
	if proto != nil {
		s.proto = *proto
	}
	if session != nil && *session != s.id {
		s.id = *session
	}
	if loc != nil {
		s.connName = *loc
	}
	if ttlSet && ttl > 0 {
		s.ttlPlus1 = ttl
	}
	s.clientName = s.connName
	s.proxied = true
	return newReply(220, "", "%s %s", s.hostname, s.greeting)
}

func str2port(v string) (uint16, bool) {
	n, ok := strToUoff(v)
	if !ok || n == 0 || n > 65535 {
		return 0, false
	}
	return uint16(n), true
}

func strToUint(v string) (uint32, bool) {
	n, ok := strToUoff(v)
	if !ok || n > math.MaxUint32 {
		return 0, false
	}
	return uint32(n), true
}

// endTransaction is smtp_server_connection_reset_state: it drops the transaction, its
// backend sessions and the data state.
func (s *session) endTransaction(result string) {
	s.resetData()
	if s.trans == nil {
		return
	}
	t := s.trans
	s.trans = nil
	t.finish(s, result)
}
