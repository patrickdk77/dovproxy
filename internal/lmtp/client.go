package lmtp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The timeouts of Dovecot's lmtp proxy, which sets none of lib-smtp's client timeouts,
// so lib-smtp's defaults apply before the data.
var (
	// connectTimeout is SMTP_DEFAULT_CONNECT_TIMEOUT_MSECS: the dial and each step of
	// the handshake.
	connectTimeout = 30 * time.Second
	// commandTimeout is SMTP_DEFAULT_COMMAND_TIMEOUT_MSECS: each wait in MAIL and RCPT.
	commandTimeout = 5 * time.Minute
	// transactionTimeout is LMTP_PROXY_DEFAULT_TIMEOUT_MSECS: each wait in DATA or BDAT,
	// and all the replies after the end of the message.
	transactionTimeout = 125 * time.Second
)

// maxReplySize is LMTP_MAX_REPLY_SIZE, the text of one backend reply.
const maxReplySize = 4096

// quitWriteTimeout bounds the write of QUIT, which Dovecot queues without blocking and
// then closes the connection, and the RSET that ends a transaction on a kept session.
const quitWriteTimeout = time.Second

// Failure details of lmtp_proxy_handle_connection_error, by SMTP_CLIENT_COMMAND_ERROR_*.
const (
	failConnect = "connect, "
	failLost    = "connection lost, "
	failBadRply = "bad reply, "
	failTimeout = "timed out, "
	failAborted = ""
)

// failLabel is the result label of dovproxy_lmtp_backend_sessions_total for a detail.
var failLabel = map[string]string{failConnect: "connect", failLost: "connection_lost", failBadRply: "bad_reply",
	failTimeout: "timeout", failAborted: "aborted"}

// backendError is a backend session that failed without an SMTP reply, with the detail
// lmtp-proxy.c puts in its reply. trans is a timeout of the transaction timer. text is
// the text lib-smtp gives the failure with verbose_user_errors, which
// lmtp_verbose_replies turns on.
type backendError struct {
	detail string
	trans  bool
	err    error
	text   string
}

func (e *backendError) Error() string { return e.err.Error() }
func (e *backendError) Unwrap() error { return e.err }

// replyError is a backend session that a reply of the backend ended.
type replyError struct{ r reply }

func (e *replyError) Error() string { return "backend replied " + strings.TrimSpace(e.r.String()) }

// ioError classifies a socket error as lmtp-proxy.c's smtp client does. Only
// dovproxy's deadlines are timeouts, as only lib-smtp's timers are; in the data the
// timer is the transaction's. A socket error such as ETIMEDOUT is a lost connection.
func (c *client) ioError(err error, write bool) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return &backendError{detail: failTimeout, trans: c.inData, err: err, text: "Command timed out, disconnecting"}
	}
	// smtp_client_connection_input, smtp_client_connection_handle_output_error and
	// smtp_client_connection_lost.
	text := "Lost connection to remote server: Remote closed connection unexpectedly"
	switch {
	case write && (errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)):
		text = "Connection lost: Remote disconnected while writing output"
	case write:
		text = "Connection lost: write(" + c.name + ") failed: " + strerror(err)
	case !errors.Is(err, io.EOF):
		text = "Connection lost: read(" + c.name + ") failed: " + strerror(err)
	}
	return &backendError{detail: failLost, err: err, text: text}
}

// dovproxyError is a backend failure that Dovecot's lmtp proxy can't have. Its verbose
// text is dovproxy's error.
func dovproxyError(detail, msg string) error {
	return &backendError{detail: detail, err: errors.New(msg), text: msg}
}

// badReply is a reply lib-smtp refuses; msg is its error text.
func badReply(msg string) error {
	return &backendError{detail: failBadRply, err: errors.New(msg), text: msg}
}

// client is one LMTP session to a backend, from LHLO to QUIT. Every read and write runs
// under its own deadline of timeout, or under until once that is set.
type client struct {
	conn    net.Conn
	name    string
	greeted bool
	r       *bufio.Reader
	w       *bufio.Writer
	timeout time.Duration
	until   time.Time
	inData  bool
	// payload is a message or chunk the backend has started to read and not all of.
	payload bool
	caps    map[string][]string
	// xclient are the XCLIENT commands the session got last, and xclientSet the
	// fields of every XCLIENT it got.
	xclient    []string
	xclientSet map[string]bool
	// release takes the connection out of Cuts once it closes.
	release func()
}

// newClient starts a session on c; name is the address it dialed, which lib-smtp names
// the connection by.
func newClient(c net.Conn, name string) *client {
	return &client{conn: c, name: name, r: bufio.NewReaderSize(c, len("250-")+maxReplySize+len("\r\n")), w: bufio.NewWriter(c),
		timeout: connectTimeout}
}

func (c *client) deadline() time.Time {
	if !c.until.IsZero() {
		return c.until
	}
	return time.Now().Add(c.timeout)
}

// beginData starts the data, which runs under the transaction timer.
func (c *client) beginData() {
	c.inData = true
	c.timeout = transactionTimeout
}

// endData gives the rest of the session, the replies after the end of the message, the
// one deadline end.
func (c *client) endData(end time.Time) { c.until = end }

// readReply reads one reply as smtp_reply_parse_next does, and a 421 fails the session
// as smtp_client_connection_input_reply fails the connection.
func (c *client) readReply() (reply, error) {
	if err := c.conn.SetReadDeadline(c.deadline()); err != nil {
		return reply{}, c.ioError(err, false)
	}
	var r reply
	size := 0
	for {
		b, err := c.r.ReadSlice('\n')
		code, text, last, done, perr := parseReplyLine(b, len(r.lines) == 0, r.code, size)
		switch {
		case perr != "":
			return reply{}, badReply("Invalid command reply: " + perr)
		case errors.Is(err, bufio.ErrBufferFull):
			return reply{}, badReply("Invalid command reply: Reply exceeds size limit")
		case err != nil:
			return reply{}, c.ioError(err, false)
		case !done:
			return reply{}, badReply("Invalid command reply: Reply exceeds size limit")
		}
		r.code = code
		size += len(text)
		r.lines = append(r.lines, text)
		if last {
			break
		}
	}
	if r.code == 421 {
		return reply{}, &backendError{detail: failLost, err: errors.New("backend replied " + strings.TrimSpace(r.String())),
			text: replyLog(r, c.caps != nil && c.has("ENHANCEDSTATUSCODES"))}
	}
	return r, nil
}

// parseReplyLine runs smtp_reply_parse_more over one line: the code, the separator, the
// text and the line end, with the parser's error text. done is false when b ends first.
func parseReplyLine(b []byte, first bool, prev, size int) (code int, text string, last, done bool, perr string) {
	i := 0
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		i++
	}
	switch {
	case i > 3:
		return 0, "", false, false, "Invalid status code in reply"
	case i == len(b):
		return 0, "", false, false, ""
	case i != 3 || b[0] < '2' || b[0] > '5' || b[1] > '5':
		return 0, "", false, false, "Invalid status code in reply"
	}
	code = int(b[0]-'0')*100 + int(b[1]-'0')*10 + int(b[2]-'0')
	if !first && code != prev {
		return 0, "", false, false, "Inconsistent status codes in reply"
	}
	if i == len(b) {
		return code, "", false, false, ""
	}
	switch b[i] {
	case '-':
		i++
	case ' ':
		i++
		last = true
	case '\r', '\n':
		last = true
	default:
		return 0, "", false, false, fmt.Sprintf("Encountered unexpected %s after reply status code", replyChrSanitize(b[i]))
	}
	j := i
	for j < len(b) && charIs(b[j], maskTextstr) {
		j++
	}
	if j-i+size > maxReplySize {
		return 0, "", false, false, "Reply exceeds size limit"
	}
	text = string(b[i:j])
	if j == len(b) {
		return code, text, last, false, ""
	}
	cr := b[j] == '\r'
	if cr {
		j++
	}
	switch {
	case j == len(b):
		return code, text, last, false, ""
	case b[j] == '\n':
		return code, text, last, true, ""
	case cr:
		return 0, "", false, false, "Encountered stray CR in reply text"
	}
	return 0, "", false, false, fmt.Sprintf("Encountered stray %s in reply text", replyChrSanitize(b[j]))
}

// replyChrSanitize is _chr_sanitize of smtp-reply-parser.c.
func replyChrSanitize(c byte) string {
	if c >= 0x20 && c < 0x7f {
		return fmt.Sprintf("'%c'", c)
	}
	return fmt.Sprintf("0x%02x", c)
}

// replyLog is smtp_reply_log for a reply of the backend: the code, the enhanced code the
// parser takes from it when the backend lists ENHANCEDSTATUSCODES, and the text lines
// joined by spaces.
func replyLog(r reply, enhanced bool) string {
	var enh [3]int
	lines := slices.Clone(r.lines)
	if enhanced {
		for i, l := range lines {
			if len(l) <= 5 || enh[0] == 9 {
				continue
			}
			x, y, z, n, ok := parseEnhancedCode(l)
			if !ok {
				enh = [3]int{9, 0, 0}
				continue
			}
			if n >= len(l) || l[n] != ' ' {
				continue
			}
			lines[i] = l[n+1:]
			if x != r.code/100 || i > 0 && enh != [3]int{x, y, z} {
				continue
			}
			enh = [3]int{x, y, z}
		}
	}
	out := strconv.Itoa(r.code)
	if enh[0] >= 2 && enh[0] < 6 {
		out += fmt.Sprintf(" %d.%d.%d", enh[0], enh[1], enh[2])
	}
	for _, l := range lines {
		out += " " + l
	}
	return out
}

// parseEnhancedCode is smtp_reply_parse_enhanced_code with a position: the code and the
// length of text it takes.
func parseEnhancedCode(text string) (x, y, z, n int, ok bool) {
	if len(text) < 2 || text[1] != '.' || text[0] != '2' && text[0] != '4' && text[0] != '5' {
		return 0, 0, 0, 0, false
	}
	x, n = int(text[0]-'0'), 2
	part := func() (int, bool) {
		v, d := 0, 0
		for ; d < 3 && n < len(text) && text[n] >= '0' && text[n] <= '9'; d++ {
			v = v*10 + int(text[n]-'0')
			n++
		}
		return v, d > 0
	}
	if y, ok = part(); !ok || n >= len(text) || text[n] != '.' {
		return 0, 0, 0, 0, false
	}
	n++
	if z, ok = part(); !ok {
		return 0, 0, 0, 0, false
	}
	return x, y, z, n, true
}

func (c *client) send(line string) error {
	if err := c.conn.SetWriteDeadline(c.deadline()); err != nil {
		return c.ioError(err, true)
	}
	if _, err := c.w.WriteString(line + "\r\n"); err != nil {
		return c.ioError(err, true)
	}
	if err := c.w.Flush(); err != nil {
		return c.ioError(err, true)
	}
	return nil
}

func (c *client) cmd(line string) (reply, error) {
	if err := c.send(line); err != nil {
		return reply{}, err
	}
	return c.readReply()
}

// lhlo sends LHLO and reads the capabilities, as smtp_client_connection_handshake_cb
// does: a reply that is not 2xx ends the session with that reply.
func (c *client) lhlo(name string) error {
	r, err := c.cmd("LHLO " + name)
	if err != nil {
		return err
	}
	if !r.success() {
		return &replyError{r}
	}
	c.caps = map[string][]string{}
	for _, l := range r.lines[1:] {
		f := strings.Fields(l)
		if len(f) > 0 {
			c.caps[strings.ToUpper(f[0])] = f[1:]
		}
	}
	return nil
}

func (c *client) has(capName string) bool {
	_, ok := c.caps[capName]
	return ok
}

// handshake reads the greeting, sends LHLO, and XCLIENT and LHLO again when the
// backend lists XCLIENT. A timeout there is a connect failure, as in
// smtp_client_connection_connect_timeout. MAIL and RCPT follow under the command
// timeout.
func (c *client) handshake(name string, xc xclientData) error {
	err := c.doHandshake(name, xc)
	var be *backendError
	if errors.As(err, &be) && be.detail == failTimeout {
		be.detail = failConnect
		// smtp_client_connection_connect_timeout, by the connection's state.
		be.text = fmt.Sprintf("Connection timed out after %d seconds", connectTimeout/time.Second)
		if c.greeted {
			be.text = fmt.Sprintf("SMTP handshake timed out after %d seconds", connectTimeout/time.Second)
		}
	}
	c.timeout = commandTimeout
	return err
}

func (c *client) doHandshake(name string, xc xclientData) error {
	g, err := c.readReply()
	if err != nil {
		return err
	}
	if g.code != 220 {
		if g.success() {
			return badReply("Received inappropriate greeting")
		}
		return &replyError{g}
	}
	c.greeted = true
	if err := c.lhlo(name); err != nil {
		return err
	}
	args, ok := c.caps["XCLIENT"]
	if !ok {
		return nil
	}
	return c.sendXclient(name, xc.commands(args))
}

// sendXclient sends the XCLIENT commands, each answered with Dovecot's greeting, and
// LHLO after them, as smtp_client_connection_send_xclient does.
func (c *client) sendXclient(name string, cmds []string) error {
	if len(cmds) == 0 {
		return nil
	}
	for _, line := range cmds {
		r, err := c.cmd(line)
		if err != nil {
			return err
		}
		if r.code != 220 {
			return dovproxyError(failConnect, "backend refused XCLIENT: "+strings.TrimSpace(r.String()))
		}
	}
	c.xclient = cmds
	if c.xclientSet == nil {
		c.xclientSet = map[string]bool{}
	}
	for f := range xclientFieldNames(cmds) {
		c.xclientSet[f] = true
	}
	return c.lhlo(name)
}

// xclientFieldNames are the fields that XCLIENT commands set.
func xclientFieldNames(cmds []string) map[string]bool {
	out := map[string]bool{}
	for _, line := range cmds {
		for _, f := range strings.Fields(line)[1:] {
			name, _, _ := strings.Cut(f, "=")
			out[name] = true
		}
	}
	return out
}

// fits reports whether XCLIENT can give a session that ended a transaction the values
// xc has. Dovecot keeps a field that a later XCLIENT leaves out, and [UNAVAILABLE]
// keeps it too, so a session can't take a transaction that has no value for a field
// an earlier XCLIENT set, such as DESTNAME after a client without a TLS server name.
func (c *client) fits(xc xclientData) bool {
	args, ok := c.caps["XCLIENT"]
	if !ok {
		return true
	}
	now := xclientFieldNames(xc.commands(args))
	for f := range c.xclientSet {
		if !now[f] {
			return false
		}
	}
	return true
}

// again readies a session that ended a transaction for the next one: XCLIENT and LHLO
// when its XCLIENT values differ from the ones the session got last. Dovecot takes
// XCLIENT once a transaction has ended, with or without RSET, and answers it with its
// greeting. The steps run under the handshake's timeout, as on a new session.
func (c *client) again(name string, xc xclientData) error {
	c.timeout = connectTimeout
	defer func() { c.timeout = commandTimeout }()
	args, ok := c.caps["XCLIENT"]
	if !ok {
		return nil
	}
	cmds := xc.commands(args)
	if slices.Equal(cmds, c.xclient) {
		return nil
	}
	return c.sendXclient(name, cmds)
}

// rset ends a transaction whose replies were all read with RSET, and wants its 250
// within quitWriteTimeout.
func (c *client) rset() error {
	c.inData, c.until = false, time.Now().Add(quitWriteTimeout)
	defer func() { c.until, c.timeout = time.Time{}, commandTimeout }()
	r, err := c.cmd("RSET")
	if err != nil {
		return err
	}
	if r.code != 250 {
		return &replyError{r}
	}
	return nil
}

// xclientData are the proxy data lmtp_proxy_init gives the smtp client.
type xclientData struct {
	helo, login, proto, session, transport, destName string
	loginSet                                         bool
	ttlPlus1                                         uint
	port, destPort                                   uint16
	addr, destAddr                                   string
}

// commands follows smtp_client_connection_send_xclient: the fields the backend lists,
// in its order, xtext encoded, split so no command passes 510 characters.
func (x xclientData) commands(listed []string) []string {
	has := func(f string) bool {
		return slices.ContainsFunc(listed, func(l string) bool { return strings.EqualFold(l, f) })
	}
	var out []string
	const prefix = "XCLIENT"
	cur := prefix
	add := func(field, value string) {
		next := " " + field + "=" + xtextEncode(value)
		if cur != prefix && len(cur)+len(next) > 512-2 {
			out = append(out, cur)
			cur = prefix
		}
		cur += next
	}
	if x.helo != "" && has("HELO") {
		add("HELO", x.helo)
	}
	if has("PROTO") && x.proto != "" {
		add("PROTO", x.proto)
	}
	if x.loginSet && has("LOGIN") {
		add("LOGIN", x.login)
	}
	if x.session != "" && has("SESSION") {
		add("SESSION", x.session)
	}
	if x.transport != "" && has("CLIENT-TRANSPORT") {
		add("CLIENT-TRANSPORT", x.transport)
	}
	if x.destName != "" && has("DESTNAME") {
		add("DESTNAME", x.destName)
	}
	if x.ttlPlus1 > 0 && has("TTL") {
		add("TTL", strconv.FormatUint(uint64(x.ttlPlus1-1), 10))
	}
	if x.port != 0 && has("PORT") {
		add("PORT", strconv.Itoa(int(x.port)))
	}
	if x.addr != "" && has("ADDR") {
		add("ADDR", x.addr)
	}
	if x.destPort != 0 && has("DESTPORT") {
		add("DESTPORT", strconv.Itoa(int(x.destPort)))
	}
	if x.destAddr != "" && has("DESTADDR") {
		add("DESTADDR", x.destAddr)
	}
	if cur != prefix {
		out = append(out, cur)
	}
	return out
}

// startData sends DATA; the message follows still dot-stuffed, as the client sent it.
func (c *client) startData() error {
	c.beginData()
	r, err := c.cmd("DATA")
	if err != nil {
		return err
	}
	if r.code != 354 {
		return &replyError{r}
	}
	c.payload = true
	return nil
}

// write sends message bytes under a fresh deadline.
func (c *client) write(b []byte) error {
	if err := c.conn.SetWriteDeadline(c.deadline()); err != nil {
		return c.ioError(err, true)
	}
	if _, err := c.w.Write(b); err != nil {
		return c.ioError(err, true)
	}
	return nil
}

func (c *client) flush() error {
	if err := c.conn.SetWriteDeadline(c.deadline()); err != nil {
		return c.ioError(err, true)
	}
	if err := c.w.Flush(); err != nil {
		return c.ioError(err, true)
	}
	return nil
}

// quit ends the session as smtp_client_connection_disconnect does: it sends QUIT and
// closes the connection without waiting for the reply.
func (c *client) quit() {
	if c.conn.SetWriteDeadline(time.Now().Add(quitWriteTimeout)) == nil {
		_, _ = c.w.WriteString("QUIT\r\n")
		_ = c.w.Flush()
	}
	c.close()
}

func (c *client) close() {
	_ = c.conn.Close()
	if c.release != nil {
		c.release()
	}
}

// end closes a session that failed as smtp_client_connection_disconnect does: with QUIT,
// unless the backend is in the middle of a message.
func (c *client) end() {
	if c.payload {
		c.close()
		return
	}
	c.quit()
}

func dialBackend(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), id, addr string) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	c, err := dial(dctx, id, addr)
	if err != nil {
		// smtp_client_connection_connect_timeout, or the connect failure of
		// smtp_client_connection_destroy.
		text := "Failed to connect to remote server"
		if ctx.Err() == nil && dctx.Err() != nil {
			text = fmt.Sprintf("Connection timed out after %d seconds", connectTimeout/time.Second)
		}
		return nil, &backendError{detail: failConnect, err: err, text: text}
	}
	return c, nil
}
