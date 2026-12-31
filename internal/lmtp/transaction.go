package lmtp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"dovproxy/internal/doveconf"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
	"dovproxy/internal/userfields"
)

// transaction is one mail transaction, from MAIL to the end of DATA or BDAT LAST.
type transaction struct {
	id       string
	mailLine string
	rcptSeq  int
	proxySeq int
	rcpts    []*recipient
	backends map[string]*backendSession
	order    []*backendSession
	holds    []func()
}

type recipient struct {
	path    string
	session string
	be      *backendSession
	reply   reply
	replied bool
}

// backendSession is the LMTP session to one backend for one transaction. ready is a
// handshake that finished before err. After err, lost is the first later recipient's
// reply after a ready session, and again a reconnect whose handshake finished, which
// stays open until the transaction ends. shared is the failure the recipients of the
// commands up to shareTo get.
type backendSession struct {
	id      string
	addr    string
	gen     uint64
	xc      xclientData
	c       *client
	rcpts   []*recipient
	err     error
	quit    bool
	ready   bool
	lost    bool
	again   *client
	shared  error
	shareTo int
}

func (b *backendSession) failed() bool { return b.err != nil }

// failBackend fails bs with an error of its connection or a reply that ended it, and
// logs it as smtp_client_connection_fail does.
func (s *session) failBackend(bs *backendSession, stage string, err error) {
	if bs.failed() {
		return
	}
	bs.fail(err)
	s.log.Warn("backend session failed", "backend", bs.id, "stage", stage, "err", err)
}

// fail ends the session with err, with QUIT as smtp_client_connection_disconnect sends
// it unless a message is half sent.
func (b *backendSession) fail(err error) {
	if b.err == nil {
		b.err = err
		if b.c != nil {
			b.c.end()
		}
	}
}

// proxyFailure is the reply lmtp-proxy.c gives a recipient whose backend session
// failed: the backend's own reply, or "Proxy failed" with the stage, or with
// lmtp_verbose_replies lib-smtp's text of the failure.
func (s *session) proxyFailure(err error, path, session string) reply {
	var re *replyError
	if errors.As(err, &re) {
		return re.r.withEnh("").withPath(path, true)
	}
	detail := failAborted
	var be *backendError
	if errors.As(err, &be) {
		if be.trans {
			// smtp_client_transaction_timeout's reply, which lmtp_proxy_data_cb forwards.
			return newReply(451, "4.4.0", "Remote server not answering (transaction timed out while waiting for reply to DATA)").withPath(path, true)
		}
		if s.cur.LMTP.VerboseReplies && be.text != "" {
			return newReply(451, "4.4.0", "Proxy failed: %s (session=%s)", be.text, session)
		}
		detail = be.detail
	}
	return newReply(451, "4.4.0", "Proxy failed (%ssession=%s)", detail, session)
}

// maxPipelined is max_pipelined_commands of Dovecot's lmtp.
const maxPipelined = 5

// share gives err to the recipients of the commands the client sent behind the current
// one before err came, as many as Dovecot's lmtp reads while the current command waits:
// they joined the connection attempt or the session that failed, and get its failure.
func (s *session) share(bs *backendSession, err error) {
	n := s.r.Buffered()
	if s.c.Conn().SetReadDeadline(time.Now().Add(time.Millisecond)) == nil {
		n = s.r.Size()
	}
	b, _ := s.r.Peek(n)
	bs.shared, bs.shareTo = err, s.cmdSeq+min(bytes.Count(b, []byte{'\n'}), maxPipelined-1)
}

// laterRecipient is the failure lib-smtp gives a recipient on a session that failed
// before it: smtp_client_connection_connect connects again for each one. Before the
// session was ready, a reconnect that fails gives its own failure, and one that
// finishes its handshake gives the first. After the session was ready, the first later
// recipient gets the connection loss of a reconnect lib-smtp drops at once.
func (s *session) laterRecipient(bs *backendSession) error {
	var re *replyError
	switch {
	case bs.again != nil, bs.ready && errors.As(bs.err, &re):
		// A refused MAIL leaves the connection up, and the transaction's failure
		// fails each recipient.
		return bs.err
	case bs.ready && !bs.lost:
		bs.lost = true
		if bs.addr != "" {
			go func() {
				if c, err := dialBackend(s.ctx, s.d.Dial, bs.id, bs.addr); err == nil {
					_ = c.Close()
				}
			}()
		}
		return &backendError{detail: failLost, err: errors.New("Disconnected"), text: "Disconnected"}
	}
	c, err := s.connect(bs)
	if err != nil {
		return err
	}
	bs.again = c
	return bs.err
}

const resultRefused = "refused"

// failResult is the recipient result for a backend session that failed: refused when a
// reply of the backend ended it.
func failResult(err error) string {
	var re *replyError
	if errors.As(err, &re) {
		return resultRefused
	}
	return "unreachable"
}

// rcptReply follows smtp_server_recipient_reply: a failure starts with the path.
func rcptReply(path string, code int, enh, format string, args ...any) reply {
	if code/100 == 2 {
		return newReply(code, enh, format, args...)
	}
	return newReply(code, enh, "<%s> %s", path, fmt.Sprintf(format, args...))
}

// mail follows smtp_server_cmd_mail with the settings of Dovecot's lmtp.
func (s *session) mail(params, line string) reply {
	if s.trans != nil {
		return newReply(503, "5.5.0", "MAIL already given")
	}
	rest, ok := cutPrefixFold(params, "FROM:")
	if !ok {
		return newReply(501, "5.5.4", "Invalid parameters")
	}
	if rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
		if !s.workaround("whitespace-before-path") {
			return newReply(501, "5.5.4", "Invalid FROM: Unexpected whitespace before path")
		}
		rest = strings.TrimLeft(rest, " \t")
	}
	flags := flagAllowEmpty | flagPreserveRaw | flagAllowBadLocal | flagIgnoreBroken
	if rest != "" && s.workaround("mailbox-for-path") {
		flags |= flagBracketsOptional
	}
	addr, after, errMsg := parsePathFull(rest, flags)
	if errMsg != "" && !addr.broken() {
		return newReply(501, "5.5.4", "Invalid FROM: %s", errMsg)
	}
	if strings.HasPrefix(after, " ") {
		after = after[1:]
	} else if after != "" {
		return newReply(501, "5.5.4", "Invalid FROM: Invalid character in path")
	}
	mp, err := parseMailParams(after, s.st.LMTP.MailUTF8)
	if err != nil {
		var pe *paramError
		if errors.As(err, &pe) && pe.unsupported {
			return newReply(555, "5.5.4", "%s", pe.msg)
		}
		return newReply(501, "5.5.4", "%s", err.Error())
	}
	if max := s.maxSize(); max > 0 && mp.size > max {
		return newReply(552, "5.2.3", "Message size exceeds administrative limit")
	}
	id := s.id
	if s.transSeq++; s.transSeq > 1 {
		id = fmt.Sprintf("%s:T%d", s.id, s.transSeq)
	}
	s.trans = &transaction{id: id, mailLine: line, backends: map[string]*backendSession{}}
	return newReply(250, "2.1.0", "OK")
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return s, false
	}
	return s[len(prefix):], true
}

// rcpt follows smtp_server_cmd_rcpt, lmtp's cmd_rcpt and lmtp_local_rcpt's lookup, then
// passes the command to the recipient's backend.
func (s *session) rcpt(params, line string) reply {
	t := s.trans
	if t == nil {
		return newReply(503, "5.5.0", "MAIL needed first")
	}
	rest, ok := cutPrefixFold(params, "TO:")
	if !ok {
		return newReply(501, "5.5.4", "Invalid parameters")
	}
	if rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
		if !s.workaround("whitespace-before-path") {
			return newReply(501, "5.5.4", "Invalid TO: Unexpected whitespace before path")
		}
		rest = strings.TrimLeft(rest, " \t")
	}
	flags := flagAllowLocalpart
	if s.workaround("mailbox-for-path") {
		flags |= flagBracketsOptional
	}
	addr, after, errMsg := parsePathFull(rest, flags)
	if errMsg != "" {
		return newReply(501, "5.5.4", "Invalid TO: %s", errMsg)
	}
	if strings.HasPrefix(after, " ") {
		after = after[1:]
	} else if after != "" {
		return newReply(501, "5.5.4", "Invalid TO: Invalid character in path")
	}
	rp, err := parseRcptParams(after)
	if err != nil {
		var pe *paramError
		if errors.As(err, &pe) && pe.unsupported {
			return newReply(555, "5.5.4", "%s", pe.msg)
		}
		return newReply(501, "5.5.4", "%s", err.Error())
	}
	path := addr.encode()
	if *addr.localpart == "" && addr.domain == "" {
		s.d.Metrics.LMTPRecipient(resultRefused)
		return rcptReply(path, 550, "5.1.1", "Unacceptable TO: Empty path not allowed")
	}
	username := addr.username(s.cur.LMTP.RecipientDelimiter)
	rc := &recipient{path: path, session: t.id}
	if t.rcptSeq++; t.rcptSeq > 1 {
		rc.session = fmt.Sprintf("%s:R%d", t.id, t.rcptSeq)
	}
	if rp.hasForward {
		v := ""
		if rp.forward != nil {
			v = *rp.forward
		}
		if _, xerr := xtextParse(v); xerr != nil {
			s.d.Metrics.LMTPRecipient(resultRefused)
			return newReply(501, "5.5.4", "Invalid XRCPTFORWARD= parameter: %s", xerr)
		}
		if !s.trusted() {
			s.d.Metrics.LMTPRecipient(resultRefused)
			return newReply(550, "5.7.14", "Unacceptable XRCPTFORWARD= parameter: You are not from trusted IP")
		}
	}
	if username == "" {
		s.d.Metrics.LMTPRecipient("notfound")
		return rcptReply(path, 550, "5.1.1", "User doesn't exist: %s", username)
	}
	rep, err := s.d.Userdb.Lookup(s.ctx, userdb.Request{User: username, Service: "lmtp",
		RemoteIP: s.remote.Addr(), LocalIP: s.local.Addr(), RemotePort: s.remote.Port(), LocalPort: s.local.Port()})
	switch {
	case errors.Is(err, userdb.ErrNotFound):
		s.d.Metrics.LMTPRecipient("notfound")
		return rcptReply(path, 550, "5.1.1", "User doesn't exist: %s", username)
	case err != nil:
		s.log.Error("Failed to lookup user", "user", username, "err", err)
		s.d.Metrics.LMTPRecipient("tempfail")
		return rcptReply(path, 451, "4.3.0", "Temporary internal error")
	}
	key := route.NormalizeUser(rep.User)
	b, err := s.route(key, userfields.WantOf(userfields.FromUserdb(rep.Fields)))
	var done func()
	if err == nil {
		var ok bool
		if done, ok = s.d.InFlight.HoldAt(s.d.Router, key, b); !ok {
			err = route.ErrMoving
		}
	}
	if err != nil {
		s.log.Warn("recipient refused: no usable route", "user", key, "err", err)
		s.d.Metrics.LMTPRecipient("tempfail")
		return rcptReply(path, 451, "4.3.0", "Temporary internal error")
	}
	t.holds = append(t.holds, done)
	if s.ttlPlus1 == 1 {
		s.log.Error(fmt.Sprintf("Proxying to <%s> appears to be looping (TTL=0)", path))
		s.d.Metrics.LMTPRecipient(resultRefused)
		return rcptReply(path, 554, "5.4.6", "Proxying appears to be looping (TTL=0)")
	}
	bs, first := s.backendSession(t, b)
	if bs.failed() {
		ferr := bs.err
		switch {
		case first:
			s.share(bs, ferr)
		case s.cmdSeq <= bs.shareTo:
			ferr = bs.shared
		default:
			ferr = s.laterRecipient(bs)
			s.share(bs, ferr)
		}
		s.d.Metrics.LMTPRecipient(failResult(ferr))
		return s.proxyFailure(ferr, path, rc.session)
	}
	r, err := bs.c.cmd(line)
	if err != nil {
		s.failBackend(bs, "RCPT", err)
		s.share(bs, err)
		s.backendDone(bs, err)
		s.d.Metrics.LMTPRecipient("unreachable")
		return s.proxyFailure(err, path, rc.session)
	}
	if !r.success() {
		s.d.Metrics.LMTPRecipient(resultRefused)
		return r.withEnh("").withPath(path, false)
	}
	rc.be = bs
	bs.rcpts = append(bs.rcpts, rc)
	t.rcpts = append(t.rcpts, rc)
	s.log.Info("recipient", "user", key, "backend", b.ID, "session", rc.session)
	return r.withEnh("2.1.0")
}

// route routes key by the router's RouteWant with w when it has one, or else by its
// Route.
func (s *session) route(key string, w route.Want) (route.Backend, error) {
	if wr, ok := s.d.Router.(route.WantRouter); ok {
		b, _, err := wr.RouteWant(s.ctx, key, w)
		return b, err
	}
	return s.d.Router.Route(key)
}

// backendSession gives the transaction's session to b, opening it at its first
// recipient, which first reports: connect, greeting, LHLO, XCLIENT, LHLO and the
// client's MAIL.
func (s *session) backendSession(t *transaction, b route.Backend) (bs *backendSession, first bool) {
	if cur, ok := t.backends[b.ID]; ok {
		return cur, false
	}
	t.proxySeq++
	bs = &backendSession{id: b.ID, gen: s.d.Reuse.generation(), xc: s.xclientData(t)}
	if port := s.c.BackendPort(); port != 0 {
		bs.addr = net.JoinHostPort(b.Address, strconv.Itoa(port))
	}
	t.backends[b.ID] = bs
	t.order = append(t.order, bs)
	var r reply
	var err error
	if c := s.d.Reuse.take(bs.id, bs.addr, func(c *client) bool { return c.fits(bs.xc) }); c != nil {
		if err = c.again(s.myDomain, bs.xc); err == nil {
			r, err = c.cmd(t.mailLine)
		}
		if err == nil {
			bs.c = c
		} else {
			// The first command shows whether a kept session still works. No recipient
			// has gone to it yet, so a new one takes its place.
			s.log.Info("idle backend session failed; connecting again", "backend", bs.id, "err", err)
			c.end()
		}
	}
	if bs.c == nil {
		c, cerr := s.connect(bs)
		if cerr != nil {
			bs.err = cerr
			s.backendDone(bs, cerr)
			return bs, true
		}
		bs.c = c
		r, err = bs.c.cmd(t.mailLine)
	}
	bs.ready = true
	if err == nil && !r.success() {
		err = &replyError{r}
	}
	if err != nil {
		bs.fail(err)
		s.log.Warn("backend session failed", "backend", b.ID, "stage", "MAIL", "err", err)
		s.backendDone(bs, err)
	}
	return bs, true
}

// connect opens a connection to bs's backend and runs the handshake: greeting, LHLO,
// XCLIENT and LHLO. A failure ends the connection and is logged.
func (s *session) connect(bs *backendSession) (*client, error) {
	if bs.addr == "" {
		err := dovproxyError(failConnect, "no plain lmtp listener to connect to")
		s.log.Error("backend session failed", "backend", bs.id, "err", err)
		return nil, err
	}
	start := time.Now()
	cut, done := s.d.Cuts.track(bs.id)
	dctx, dcancel := context.WithCancel(s.ctx)
	stopDial := context.AfterFunc(cut, dcancel)
	conn, err := dialBackend(dctx, s.d.Dial, bs.id, bs.addr)
	stopDial()
	dcancel()
	if err != nil {
		done()
		if s.d.OnBackend != nil {
			s.d.OnBackend(bs.id, false)
		}
		s.log.Warn("backend session failed", "backend", bs.id, "addr", bs.addr, "err", err)
		return nil, err
	}
	raw := conn
	stop := context.AfterFunc(cut, func() { shutdown(raw) })
	s.d.Metrics.BackendDial(bs.id, time.Since(start))
	conn = s.d.Metrics.BackendConn(conn, bs.id, "lmtp")
	if s.d.OnBackend != nil {
		s.d.OnBackend(bs.id, true)
	}
	c := newClient(conn, bs.addr)
	c.release = func() {
		stop()
		done()
	}
	if err := c.handshake(s.myDomain, bs.xc); err != nil {
		c.end()
		s.log.Warn("backend session failed", "backend", bs.id, "stage", "handshake", "err", err)
		return nil, err
	}
	return c, nil
}

// xclientData follows lmtp_proxy_init and lmtp_proxy_get_connection.
func (s *session) xclientData(t *transaction) xclientData {
	x := xclientData{
		login:    s.login,
		loginSet: s.loginSet,
		proto:    "LMTP",
		session:  fmt.Sprintf("%s:P%d", t.id, t.proxySeq),
		port:     s.remote.Port(),
		addr:     doveconf.IPString(s.remote.Addr()),
	}
	if s.proxyHelo != "" {
		x.helo = s.proxyHelo
	} else if s.heloValid {
		x.helo = s.helo
	}
	if s.proto != "" {
		x.proto = s.proto
	}
	x.transport = "insecure"
	if s.c.TLS() {
		x.transport = "TLS"
	}
	x.destName = s.clientName
	x.ttlPlus1 = proxyDefaultTTL + 1
	if s.ttlPlus1 != 0 {
		x.ttlPlus1 = s.ttlPlus1 - 1
	}
	x.destPort = s.local.Port()
	x.destAddr = doveconf.IPString(s.local.Addr())
	return x
}

// backendDone counts a backend session's end once.
func (s *session) backendDone(bs *backendSession, err error) {
	if bs.quit {
		return
	}
	bs.quit = true
	result := "ok"
	var be *backendError
	var re *replyError
	switch {
	case err == nil:
	case errors.As(err, &be):
		result = failLabel[be.detail]
	case errors.As(err, &re):
		result = resultRefused
	}
	s.d.Metrics.LMTPBackendSession(bs.id, result)
}

// finish ends the transaction, counts it and ends its hold on its users. A backend
// session with every reply read is kept for the next transaction with backend.reuse;
// every other one ends.
func (t *transaction) finish(s *session, result string) {
	if result == "aborted" {
		for range t.rcpts {
			s.d.Metrics.LMTPRecipient("aborted")
		}
	}
	var open []*backendSession
	for _, bs := range t.order {
		if !bs.failed() {
			open = append(open, bs)
		}
	}
	for _, bs := range t.order {
		if bs.again != nil {
			open = append(open, &backendSession{c: bs.again})
		}
	}
	for _, bs := range t.order {
		s.backendDone(bs, bs.err)
	}
	s.d.Metrics.LMTPTransaction(result)
	for _, done := range t.holds {
		done()
	}
	parallel(open, func(bs *backendSession) {
		if bs.id == "" || bs.c.payload || !s.d.Reuse.On() {
			bs.c.quit()
			return
		}
		if err := bs.c.rset(); err != nil {
			s.log.Debug("backend session not kept: RSET failed", "backend", bs.id, "err", err)
			bs.c.end()
			return
		}
		s.d.Reuse.put(bs.id, bs.addr, bs.c, bs.gen)
	})
}

// dataCheck follows smtp_server_connection_data_check_state as it runs when the command
// arrives with no MAIL or RCPT pending: smtp_server_connection_data_chunk_add checks before
// it sets the chunk's size, so BDAT LAST gets the 503 too.
func (s *session) dataCheck() (reply, bool) {
	t := s.trans
	if s.chunks > 0 && s.dataFailed {
		return newReply(503, "5.5.0", "Previous data chunk failed, issue RSET first"), false
	}
	if t == nil {
		return newReply(503, "5.5.0", "MAIL needed first"), false
	}
	if len(t.rcpts) == 0 {
		return newReply(503, "5.5.0", "No valid recipients"), false
	}
	return reply{}, true
}

// data follows smtp_server_cmd_data and cmd_data_start.
func (s *session) data(params string) ([]reply, bool) {
	if params != "" {
		return []reply{newReply(501, "5.5.4", "Invalid parameters")}, true
	}
	if r, ok := s.dataCheck(); !ok {
		return []reply{r}, true
	}
	t := s.trans
	if s.chunks > 0 {
		return []reply{newReply(503, "5.5.0", "Bad sequence of commands")}, true
	}
	live := t.live()
	parallel(live, func(bs *backendSession) {
		if err := bs.c.startData(); err != nil {
			s.failBackend(bs, "DATA", err)
		}
	})
	if !s.writeRaw("354 OK\r\n") {
		return nil, false
	}
	exceeded, err := s.streamData(t)
	if err != nil {
		t.abort()
		return nil, false
	}
	if exceeded {
		rs := make([]reply, len(t.rcpts))
		for i := range rs {
			rs[i] = newReply(552, "5.2.3", "Message size exceeds administrative limit")
			s.d.Metrics.LMTPRecipient(resultRefused)
		}
		for _, bs := range t.order {
			bs.fail(&backendError{detail: failAborted, err: errors.New("message size limit")})
		}
		s.trans = nil
		s.resetData()
		s.ended, s.endedResult = t, "failed"
		return rs, true
	}
	return s.finishData(t), true
}

// abort closes the backend sessions of a message the client stopped sending, which a
// QUIT would only add to.
func (t *transaction) abort() {
	for _, bs := range t.order {
		bs.fail(&backendError{detail: failAborted, err: errors.New("the client went away during the message")})
	}
}

func (t *transaction) live() []*backendSession {
	var out []*backendSession
	for _, bs := range t.order {
		if !bs.failed() && len(bs.rcpts) > 0 {
			out = append(out, bs)
		}
	}
	return out
}

func parallel(bss []*backendSession, fn func(*backendSession)) {
	if len(bss) == 1 {
		fn(bss[0])
		return
	}
	var wg sync.WaitGroup
	for _, bs := range bss {
		wg.Go(func() { fn(bs) })
	}
	wg.Wait()
}

// streamData copies the client's message, still dot-stuffed, to every live backend
// session as it arrives, through the end of data that Dovecot's ISTREAM_DOT_STRICT_EOT
// accepts: CR LF "." CR LF, or "." CR LF as the first line.
func (s *session) streamData(t *transaction) (exceeded bool, err error) {
	max := s.maxSize()
	limit := uint64(0)
	if max > 0 {
		limit = max + maxSizeExcess
	}
	var dec decodedSize
	m := 2
	for {
		if err := s.c.Conn().SetReadDeadline(time.Now().Add(idleTimeout)); err != nil {
			s.close()
			return false, err
		}
		if _, err := s.r.Peek(1); err != nil {
			if isTimeout(err) {
				s.terminate("4.4.2", "Disconnected for inactivity")
			} else {
				s.close()
			}
			return false, err
		}
		buf, _ := s.r.Peek(s.r.Buffered())
		n, done := len(buf), false
		for i, c := range buf {
			// After CR LF "." CR, a byte other than LF takes istream-dot back to
			// its CR state without being looked at.
			switch {
			case c == "\r\n.\r\n"[m]:
				m++
			case m == 4:
				m = 1
			case c == '\r':
				m = 1
			default:
				m = 0
			}
			if m == 5 {
				n, done = i+1, true
				break
			}
		}
		chunk := buf[:n]
		if done && !s.dataEnd(t) {
			return false, net.ErrClosed
		}
		dec.feed(chunk)
		if !exceeded && max > 0 && dec.n > max {
			exceeded = true
		}
		if !exceeded {
			live := t.live()
			parallel(live, func(bs *backendSession) {
				if err := bs.c.write(chunk); err != nil {
					s.failBackend(bs, "message", err)
				}
			})
		}
		if limit > 0 && dec.n > limit {
			_, _ = s.r.Discard(n)
			s.close()
			return true, errors.New("command data size exceeds absolute limit")
		}
		_, _ = s.r.Discard(n)
		if done {
			return exceeded, nil
		}
	}
}

// decodedSize counts the bytes istream-dot returns from the dot-stuffed data with
// ISTREAM_DOT_STRICT_EOT, the size Dovecot checks against the limit. state is how far
// into CR LF "." CR it is, noCR and noLF are state_no_cr and state_no_lf.
type decodedSize struct {
	n          uint64
	state      int
	noCR, noLF bool
	init       bool
}

func (d *decodedSize) feed(b []byte) {
	if !d.init {
		d.init, d.state, d.noCR, d.noLF = true, 2, true, true
	}
	for _, c := range b {
		switch {
		case d.state == 0:
		case c == "\r\n.\r\n"[d.state]:
			if d.state++; d.state == 5 {
				// i_stream_dot_eof returns the line end before the dot.
				d.state = 2
				d.flush()
			}
			continue
		case d.state == 4:
			// flush_dot_state goes back to the CR state, and c is skipped.
			d.flush()
			continue
		default:
			d.flush()
		}
		if c == '\r' {
			d.state, d.noCR = 1, false
		} else {
			d.n++
		}
	}
}

// flush counts what flush_dot_state returns.
func (d *decodedSize) flush() {
	if !d.noCR {
		d.n++
	}
	if d.noLF {
		d.noLF = false
	} else if d.state > 1 {
		d.n++
	}
	if d.state == 4 {
		d.state = 1
	} else {
		d.state = 0
	}
}

// dataEnd is the end of the client's data. The backends get the end of the message only
// while the client can still get their replies, and a drain waits for them from here.
// The replies share one deadline: Dovecot's transaction timer starts once the proxy has
// the whole message.
func (s *session) dataEnd(t *transaction) bool {
	end := time.Now().Add(transactionTimeout)
	if !s.holdBye(end) {
		return false
	}
	for _, bs := range t.live() {
		bs.c.endData(end)
	}
	return true
}

// finishData ends the message on every live backend and gives each recipient its reply,
// in RCPT order. A recipient keeps a reply that came before its backend failed.
func (s *session) finishData(t *transaction) []reply {
	live := t.live()
	parallel(live, func(bs *backendSession) {
		if err := bs.c.flush(); err != nil {
			s.failBackend(bs, "message", err)
			return
		}
		bs.c.payload = false
		for _, rc := range bs.rcpts {
			r, err := bs.c.readReply()
			if err != nil {
				s.failBackend(bs, "data reply", err)
				return
			}
			rc.reply, rc.replied = r, true
		}
	})
	rs := make([]reply, 0, len(t.rcpts))
	delivered := 0
	for _, rc := range t.rcpts {
		var r reply
		result := resultRefused
		switch {
		case !rc.replied:
			r = s.proxyFailure(rc.be.err, rc.path, rc.session)
			result = failResult(rc.be.err)
		default:
			r = rc.reply.withEnh("").withPath(rc.path, true)
		}
		if r.success() {
			delivered++
			result = "delivered"
		}
		s.d.Metrics.LMTPRecipient(result)
		rs = append(rs, r)
	}
	result := "delivered"
	switch {
	case delivered == 0:
		result = "failed"
	case delivered < len(t.rcpts):
		result = "partial"
	}
	s.trans = nil
	s.resetData()
	s.ended, s.endedResult = t, result
	return rs
}

// bdat follows smtp_server_cmd_bdat and smtp_server_connection_data_chunk_add, and
// passes each chunk to the backends as BDAT.
func (s *session) bdat(params, line string) ([]reply, bool) {
	one := func(r reply) ([]reply, bool) { return []reply{r}, true }
	s.chunks++
	argv := splitParams(params)
	var size uint64
	last, bad := false, reply{}
	if len(argv) == 0 {
		bad = newReply(501, "5.5.4", "Invalid chunk size parameter")
	} else if n, ok := strToUoff(argv[0]); !ok || n > 1<<63-1 {
		bad = newReply(501, "5.5.4", "Invalid chunk size parameter")
	} else {
		size = n
		switch {
		case len(argv) > 2:
			bad = newReply(501, "5.5.4", "Invalid parameters")
		case len(argv) == 2 && !strings.EqualFold(argv[1], "LAST"):
			bad = newReply(501, "5.5.4", "Invalid end marker parameter")
		case len(argv) == 2:
			last = true
		}
	}
	if bad.code != 0 {
		if !s.skip(size) {
			return nil, false
		}
		s.bdatFailed()
		return one(bad)
	}
	if r, ok := s.dataCheck(); !ok {
		if !s.skip(size) {
			return nil, false
		}
		s.bdatFailed()
		return one(r)
	}
	t := s.trans
	if max := s.maxSize(); max > 0 && (s.dataSize+size < s.dataSize || s.dataSize+size > max) {
		s.bdatFailed()
		if size > max+maxSizeExcess {
			s.write(newReply(552, "5.2.3", "Message size exceeds administrative limit"))
			s.close()
			return nil, false
		}
		if !s.skip(size) {
			return nil, false
		}
		return one(newReply(552, "5.2.3", "Message size exceeds administrative limit"))
	}
	s.dataSize += size
	live := t.live()
	parallel(live, func(bs *backendSession) {
		if !bs.c.has("CHUNKING") {
			bs.fail(dovproxyError(failAborted, "backend does not list CHUNKING"))
			return
		}
		bs.c.beginData()
	})
	if last && size == 0 && !s.dataEnd(t) {
		t.abort()
		return nil, false
	}
	parallel(t.live(), func(bs *backendSession) {
		bs.c.payload = true
		if err := bs.c.send(line); err != nil {
			s.failBackend(bs, "BDAT", err)
		}
	})
	if !s.copyChunk(t, size, last) {
		t.abort()
		return nil, false
	}
	if !last {
		live = t.live()
		parallel(live, func(bs *backendSession) {
			if err := bs.c.flush(); err != nil {
				s.failBackend(bs, "message", err)
				return
			}
			bs.c.payload = false
			r, err := bs.c.readReply()
			if err == nil && !r.success() {
				err = &replyError{r}
			}
			if err != nil {
				s.failBackend(bs, "BDAT", err)
			}
		})
		return one(newReply(250, "2.0.0", "Added %d octets", size))
	}
	return s.finishData(t), true
}

func (s *session) bdatFailed() { s.dataFailed = true }

// resetData is the data part of smtp_server_connection_reset_state.
func (s *session) resetData() { s.chunks, s.dataFailed, s.dataSize = 0, false, 0 }

// copyChunk copies size bytes of the client's BDAT chunk to every live backend session.
func (s *session) copyChunk(t *transaction, size uint64, last bool) bool {
	left := size
	for left > 0 {
		if s.c.Conn().SetReadDeadline(time.Now().Add(idleTimeout)) != nil {
			s.close()
			return false
		}
		if _, err := s.r.Peek(1); err != nil {
			if isTimeout(err) {
				s.terminate("4.4.2", "Disconnected for inactivity")
			} else {
				s.close()
			}
			return false
		}
		buf, _ := s.r.Peek(min(s.r.Buffered(), int(min(left, 1<<20))))
		if last && uint64(len(buf)) == left && !s.dataEnd(t) {
			return false
		}
		live := t.live()
		parallel(live, func(bs *backendSession) {
			if err := bs.c.write(buf); err != nil {
				s.failBackend(bs, "message", err)
			}
		})
		_, _ = s.r.Discard(len(buf))
		left -= uint64(len(buf))
	}
	return true
}

// skip reads and drops a chunk the command refused. The idle timeout restarts with each
// read.
func (s *session) skip(size uint64) bool {
	for left := size; left > 0; {
		if s.c.Conn().SetReadDeadline(time.Now().Add(idleTimeout)) != nil {
			s.close()
			return false
		}
		if _, err := s.r.Peek(1); err != nil {
			if isTimeout(err) {
				s.terminate("4.4.2", "Disconnected for inactivity")
			} else {
				s.close()
			}
			return false
		}
		buf, _ := s.r.Peek(min(s.r.Buffered(), int(min(left, 1<<20))))
		_, _ = s.r.Discard(len(buf))
		left -= uint64(len(buf))
	}
	return true
}
