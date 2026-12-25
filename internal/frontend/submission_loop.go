package frontend

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/doveconf"
)

// smtpByeWrite is how long the drain's own writes may take.
const smtpByeWrite = 5 * time.Second

// relaySess is a logged-in session in dovecot or own mode. It reads each command,
// answers the ones the submission service answers itself, enforces the size and
// recipient limits, and passes the rest to the relay in order.
type relaySess struct {
	ctx context.Context
	s   *Session
	st  *smtpState
	rl  *relay
	// trans is the mail transaction the relay accepted, nil outside one.
	trans *smtpTrans
	seq   int
	bad   int
	// What smtp-server keeps of BDAT until RSET, EHLO or the end of the message:
	// chunks counts the BDAT commands, chunkFailed is set once one failed, and
	// dataSize counts the bytes of the accepted ones. dataOut is set while the chunks
	// go to a relay without CHUNKING inside one DATA.
	chunks      int
	chunkFailed bool
	dataSize    uint64
	dataOut     *dotEncoder
}

type smtpTrans struct {
	id    string
	from  string
	rcpts []string
	when  time.Time
	// binary is MAIL with BODY=BINARYMIME.
	binary bool
}

// errSessionOver ends the loop after a reply that closes the connection.
var errSessionOver = errors.New("session over")

// clientGone is a read from the client that failed inside a command.
type clientGone struct{ err error }

func (e *clientGone) Error() string { return e.err.Error() }

func (e *clientGone) Unwrap() error { return e.err }

func (rs *relaySess) loop() {
	s := rs.s
	for {
		_ = s.conn.SetReadDeadline(time.Now().Add(s.smtpIdle()))
		// Bye sets the flag before it moves the deadline.
		if s.bye.Load() {
			s.writeBye()
			return
		}
		cmd, err := smtpParseCommand(s.r, smtpPostLoginMaxParams)
		if err != nil {
			s.clientFailed(err)
			return
		}
		reply, err := rs.command(cmd)
		if err != nil {
			if reply != "" {
				_ = rs.reply(reply)
			}
			var cg *clientGone
			switch {
			case errors.As(err, &cg):
				s.clientFailed(cg.err)
			case !errors.Is(err, errSessionOver):
				s.relayFailed(err)
			}
			return
		}
		code, _ := strconv.Atoi(reply[:min(3, len(reply))])
		if code == 500 || code == 501 || code == 503 {
			if rs.bad++; rs.bad > smtpMaxBadCommands {
				s.smtpNotice(s.smtpBye("4.7.0", "Too many invalid commands."))
				return
			}
		} else if reply != "" {
			rs.bad = 0
		}
		if reply != "" && rs.reply(reply) != nil {
			return
		}
	}
}

// clientFailed ends a session whose client read failed: the drain's 421 once a drain
// began, or smtp_server_connection_idle_timeout's for an idle client.
func (s *Session) clientFailed(err error) {
	switch {
	case s.bye.Load():
		s.writeBye()
	case errors.Is(err, os.ErrDeadlineExceeded):
		s.smtpNotice(s.smtpBye("4.4.2", "Disconnected for inactivity"))
	}
}

// reply writes a reply after login. A client that takes none of it for the idle limit
// fails the write, as smtp-server's idle timer ends a client that sends nothing while
// its output waits. Once a drain began, the reply to the command in progress still
// goes out before the drain's 421, within smtpByeWrite.
func (rs *relaySess) reply(str string) error {
	s := rs.s
	s.wmu.Lock()
	defer s.wmu.Unlock()
	var dl time.Time
	if s.bye.Load() {
		dl = time.Now().Add(smtpByeWrite)
	}
	if err := s.conn.SetWriteDeadline(dl); err != nil {
		return err
	}
	_, err := io.WriteString(s.conn, str)
	return err
}

// smtpNotice writes the 421 that ends a session after login.
func (s *Session) smtpNotice(str string) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(noticeWait))
	_, _ = io.WriteString(s.conn, str)
}

// forward formats a relay reply for the client as smtp_server_reply_forward does after
// backend_relay_handle_relay_reply: every line gets the reply's enhanced code, or the
// reply's class with .0.0.
func forward(rr relayReply) string {
	return forwardAs(rr, strconv.Itoa(rr.code/100)+".0.0")
}

// forwardAs is forward with enh for a reply without an enhanced code.
func forwardAs(rr relayReply, enh string) string {
	if rr.enh != "" {
		enh = rr.enh
	}
	if rr.code/100 < 2 || rr.code/100 > 5 || rr.code == 354 {
		return smtpMultiReply(rr.code, rr.lines)
	}
	lines := make([]string, len(rr.lines))
	for i, l := range rr.lines {
		lines[i] = enh + " " + l
	}
	return smtpMultiReply(rr.code, lines)
}

// relayed sends a command to the relay and forwards its reply. A 530 fails the
// session, as backend_relay_handle_relay_reply does.
func (rs *relaySess) relayed(line string) (relayReply, string, error) {
	if rs.dataOut != nil {
		rs.abortData()
	}
	if err := rs.ensure(); err != nil {
		return relayReply{}, "", err
	}
	rr, err := rs.rl.cmd(line)
	if err != nil {
		return rr, "", err
	}
	if rr.code == 530 {
		verb, _, _ := strings.Cut(line, " ")
		return rr, "", relayRefused(verb, rr)
	}
	return rr, forward(rr), nil
}

// ensure reconnects a relay connection a refused message dropped.
func (rs *relaySess) ensure() error {
	if rs.rl != nil {
		return nil
	}
	rl, err := rs.s.dialRelay(rs.ctx, rs.st)
	if err != nil {
		return err
	}
	rs.rl = rl
	return nil
}

// resetState is smtp_server_connection_reset_state.
func (rs *relaySess) resetState() {
	rs.trans = nil
	rs.chunks, rs.chunkFailed, rs.dataSize = 0, false, 0
}

// abortData drops a relay that is inside the DATA BDAT chunks go to, where a command or
// a refused chunk would land in the message. The chunks failed, and the next command
// for the relay connects again.
func (rs *relaySess) abortData() {
	rs.rl.close()
	rs.rl, rs.dataOut = nil, nil
	rs.chunkFailed = true
}

func (rs *relaySess) command(cmd smtpCmd) (string, error) {
	s := rs.s
	if cmd.bad != "" {
		return smtpReply(500, "5.5.2", cmd.bad), nil
	}
	switch cmd.name {
	case kwEHLO, kwHELO:
		if cmd.params == "" {
			return "501 Missing hostname\r\n", nil
		}
		// backend_relay_cmd_helo: not the first EHLO, so the relay gets RSET.
		rr, _, err := rs.relayed("RSET")
		if err != nil {
			return "", err
		}
		if !rr.ok() {
			return smtpMultiReply(rr.code, rr.lines), nil
		}
		st := rs.st
		st.helo, st.heloValid = smtpHelo(cmd.params, cmd.name == kwEHLO)
		st.oldSMTP, st.heloSeen, st.postHelo = cmd.name == kwHELO, true, true
		rs.resetState()
		if cmd.name == kwHELO {
			return "250 " + s.smtpHost() + "\r\n", nil
		}
		return rs.ehlo(), nil
	case kwAUTH:
		return smtpReply(503, "5.5.0", "Already authenticated"), nil
	case kwSTARTTLS:
		if s.tls != nil || s.proxyTLS {
			return smtpReply(502, "5.5.1", "TLS is already active."), nil
		}
		return smtpReply(502, "5.5.1", "TLS support is not enabled."), nil
	case kwXCLIENT:
		return smtpReply(502, "5.5.1", "Unsupported command"), nil
	case kwQUIT:
		if cmd.params != "" {
			return smtpReply(501, "5.5.4", "Invalid parameters"), nil
		}
		if rs.dataOut != nil {
			rs.abortData()
		}
		if rs.rl != nil {
			rs.rl.quit()
		}
		return smtpReply(221, "2.0.0", "Bye"), errSessionOver
	case kwMAIL:
		return rs.mail(cmd.params)
	case "RCPT":
		return rs.rcpt(cmd.params)
	case kwRSET:
		if cmd.params != "" {
			return smtpReply(501, "5.5.4", "Invalid parameters"), nil
		}
		rr, out, err := rs.relayed("RSET")
		if err == nil && rr.ok() {
			rs.resetState()
		}
		return out, err
	case kwNOOP:
		if _, _, bad := smtpString(cmd.params); bad != "" {
			return smtpReply(501, "5.5.4", "Invalid string parameter: "+bad), nil
		}
		rr, out, err := rs.relayed("NOOP")
		if err == nil && rr.ok() {
			return smtpReply(250, "2.0.0", "OK"), nil
		}
		return out, err
	case kwVRFY:
		v, ok, bad := smtpString(cmd.params)
		switch {
		case bad != "":
			return smtpReply(501, "5.5.4", "Invalid string parameter: "+bad), nil
		case !ok:
			return smtpReply(501, "5.5.4", "Invalid parameters"), nil
		}
		rr, out, err := rs.relayed("VRFY " + smtpStringWrite(v))
		if err == nil && (rr.code == 500 || rr.code == 502) {
			return smtpReply(252, "2.3.3", "Try RCPT instead"), nil
		}
		return out, err
	case kwDATA:
		return rs.data(cmd.params)
	case kwBDAT:
		return rs.bdat(cmd.params)
	}
	return smtpReply(500, "5.5.1", "Unknown command"), nil
}

// ehlo is submission_helo_reply_submit's list after login, without BURL.
func (rs *relaySess) ehlo() string {
	caps := rs.serverCaps()
	lines := []string{rs.s.smtpHost()}
	if caps&cap8BitMIME != 0 {
		lines = append(lines, "8BITMIME")
	}
	lines = append(lines, "AUTH")
	if caps&capBinaryMIME != 0 {
		lines = append(lines, "BINARYMIME")
	}
	lines = append(lines, "CHUNKING")
	if caps&capDSN != 0 {
		lines = append(lines, "DSN")
	}
	lines = append(lines, "ENHANCEDSTATUSCODES", "PIPELINING")
	if m := rs.maxMailSize(); m > 0 {
		lines = append(lines, "SIZE "+strconv.FormatUint(m, 10))
	} else {
		lines = append(lines, "SIZE")
	}
	if caps&capVRFY != 0 {
		lines = append(lines, "VRFY")
	}
	return smtpMultiReply(250, lines)
}

// serverCaps are client_apply_backend_capabilities' capabilities without BURL: the
// relay's, or submission_backend_capabilities when set, limited to what the
// submission service supports, with AUTH, PIPELINING, SIZE, ENHANCEDSTATUSCODES and
// CHUNKING always. BINARYMIME needs CHUNKING from the relay.
func (rs *relaySess) serverCaps() smtpCaps {
	sc := rs.s.cfg.Submission
	var caps smtpCaps
	switch {
	case sc.BackendCapsSet:
		caps = sc.BackendCaps
	case rs.rl != nil:
		caps = rs.rl.caps
	}
	if caps&capChunking == 0 {
		caps &^= capBinaryMIME
	}
	caps &= cap8BitMIME | capBinaryMIME | capDSN | capVRFY
	return caps | capAuth | capPipelining | capSize | capEnhanced | capChunking
}

// maxMailSize follows client_get_max_mail_size: the setting, and below it the relay's
// SIZE less the room dovecot mode keeps for the Received header.
func (rs *relaySess) maxMailSize() uint64 {
	sc := rs.s.cfg.Submission
	max := sc.MaxMailSize
	if rs.rl == nil || rs.rl.size == 0 {
		return max
	}
	limit := rs.rl.size
	if sc.Dovecot {
		if limit <= smtpAdditionalSize {
			return max
		}
		limit -= smtpAdditionalSize
	}
	if max == 0 || limit < max {
		return limit
	}
	return max
}

// smtpPath is the address between < and > after the FROM: or TO: keyword.
func smtpPath(params, kw string) string {
	p := params
	if len(p) >= len(kw) && strings.EqualFold(p[:len(kw)], kw) {
		p = p[len(kw):]
	}
	if i := strings.IndexByte(p, '<'); i >= 0 {
		if j := strings.IndexByte(p[i:], '>'); j >= 0 {
			addr := p[i+1 : i+j]
			// A source route goes, as smtp_address_parse_path drops it.
			if strings.HasPrefix(addr, "@") {
				if k := strings.IndexByte(addr, ':'); k >= 0 {
					addr = addr[k+1:]
				}
			}
			return addr
		}
	}
	f, _, _ := strings.Cut(p, " ")
	return f
}

// smtpSplitPath splits what follows FROM: or TO: into the path and the parameters, as
// smtp-server's MAIL and RCPT do: the path as smtp_address_parse_path_full reads it,
// then a space or the end. bad is the error text after "Invalid FROM: " or "Invalid
// TO: ".
func smtpSplitPath(v string, from bool) (path, params string, addr smtpPathAddr, bad string) {
	n, addr, bad := smtpParsePath(v, from, !from)
	if bad != "" {
		return "", "", addr, bad
	}
	path, params = v[:n], v[n:]
	if params != "" {
		if params[0] != ' ' {
			return "", "", addr, "Invalid character in path"
		}
		params = params[1:]
	}
	return path, params, addr, ""
}

// mailArgs follows smtp_params_mail_parse for the capabilities the EHLO after login
// lists, and returns the parameters that go on to the relay: a client's AUTH= goes, as
// relay_cmd_mail_parameter_auth replaces it. size is SIZE=, sizeAt its place in out.
func mailArgs(args string, caps smtpCaps) (out []string, size uint64, sizeAt int, binary bool, reply string) {
	sizeAt = -1
	if args == "" {
		return nil, 0, -1, false, ""
	}
	seen := map[string]bool{}
	for _, a := range strings.Split(args, " ") {
		k, v, hasValue, bad := smtpParam(a)
		if bad != "" {
			return nil, 0, -1, false, smtpReply(501, "5.5.4", "Invalid MAIL parameter: "+bad)
		}
		key := asciiUpper(k)
		switch {
		case key == mailAUTH:
			x, xbad := xtextDecode(v)
			switch {
			case seen[key]:
				return nil, 0, -1, false, smtpReply(501, "5.5.4", "Duplicate AUTH= parameter")
			case !hasValue:
				return nil, 0, -1, false, smtpReply(501, "5.5.4", "Missing AUTH= parameter value")
			case xbad != "":
				return nil, 0, -1, false, smtpReply(501, "5.5.4", "Invalid AUTH= parameter value: "+xbad)
			case x != "<>":
				if bad := smtpParseMailbox(x); bad != "" {
					return nil, 0, -1, false, smtpReply(501, "5.5.4", "Invalid AUTH= address value: "+bad)
				}
			}
			seen[key] = true
			continue
		case key == "BODY":
			if seen[key] {
				return nil, 0, -1, false, smtpReply(501, "5.5.4", "Duplicate BODY= parameter")
			}
			if !hasValue {
				return nil, 0, -1, false, smtpReply(501, "5.5.4", "Missing BODY= parameter value")
			}
			switch asciiUpper(v) {
			case "7BIT":
			case "8BITMIME":
				if caps&cap8BitMIME == 0 {
					return nil, 0, -1, false, smtpReply(555, "5.5.4", "Unsupported mail BODY type")
				}
			case "BINARYMIME":
				if caps&capBinaryMIME == 0 {
					return nil, 0, -1, false, smtpReply(555, "5.5.4", "Unsupported mail BODY type")
				}
				binary = true
			default:
				return nil, 0, -1, false, smtpReply(555, "5.5.4", "Unsupported mail BODY type")
			}
			seen[key] = true
		case key == "SIZE":
			if size != 0 {
				return nil, 0, -1, false, smtpReply(501, "5.5.4", "Duplicate SIZE= parameter")
			}
			if !hasValue {
				return nil, 0, -1, false, smtpReply(501, "5.5.4", "Missing SIZE= parameter value")
			}
			n, err := strconv.ParseUint(v, 10, 63)
			if err != nil {
				return nil, 0, -1, false, smtpReply(555, "5.5.4", "Unsupported SIZE parameter value")
			}
			size, sizeAt = n, len(out)
		case key == "ENVID" && caps&capDSN != 0:
			x, xbad := xtextDecode(v)
			switch {
			case seen[key]:
				return nil, 0, -1, false, smtpReply(501, "5.5.4", "Duplicate ENVID= parameter")
			case !hasValue:
				return nil, 0, -1, false, smtpReply(501, "5.5.4", "Missing ENVID= parameter value")
			case xbad != "":
				return nil, 0, -1, false, smtpReply(501, "5.5.4", "Invalid ENVID= parameter value: "+xbad)
			case !allTextstr(x):
				return nil, 0, -1, false, smtpReply(501, "5.5.4", "Invalid ENVID= parameter value: Contains non-printable characters")
			}
			seen[key] = true
		case key == "RET" && caps&capDSN != 0:
			switch {
			case seen[key]:
				return nil, 0, -1, false, smtpReply(501, "5.5.4", "Duplicate RET= parameter")
			case !hasValue:
				return nil, 0, -1, false, smtpReply(501, "5.5.4", "Missing RET= parameter value")
			case asciiUpper(v) != "FULL" && asciiUpper(v) != "HDRS":
				return nil, 0, -1, false, smtpReply(555, "5.5.4", "Unsupported RET= parameter keyword")
			}
			seen[key] = true
		default:
			return nil, 0, -1, false, smtpReply(555, "5.5.4", "Unsupported parameters")
		}
		out = append(out, a)
	}
	return out, size, sizeAt, binary, ""
}

// mail follows smtp-server's MAIL and the relay backend's: the checks of the path and
// the parameters, the SIZE limits, and the SIZE parameter raised by the Received
// header's room in dovecot mode. AUTH= names the user who logged in when the relay
// lists AUTH. A trusted relay gets its XCLIENT first.
func (rs *relaySess) mail(params string) (string, error) {
	s := rs.s
	sc := s.cfg.Submission
	if rs.trans != nil {
		return smtpReply(503, "5.5.0", "MAIL already given"), nil
	}
	rest, ok := cutPrefixFold(params, "FROM:")
	if !ok {
		return smtpReply(501, "5.5.4", "Invalid parameters"), nil
	}
	if strings.HasPrefix(rest, " ") || strings.HasPrefix(rest, "\t") {
		return smtpReply(501, "5.5.4", "Invalid FROM: Unexpected whitespace before path"), nil
	}
	path, args, _, bad := smtpSplitPath(rest, true)
	if bad != "" {
		return smtpReply(501, "5.5.4", "Invalid FROM: "+bad), nil
	}
	if err := rs.ensure(); err != nil {
		return "", err
	}
	fields, size, sizeAt, binary, reply := mailArgs(args, rs.serverCaps())
	if reply != "" {
		return reply, nil
	}
	if sizeAt >= 0 {
		if sc.MaxMailSize > 0 && size > sc.MaxMailSize {
			return smtpReply(552, "5.2.3", "Message size exceeds administrative limit"), nil
		}
		switch {
		case rs.rl.caps&capSize == 0 || size == 0:
			fields = append(fields[:sizeAt], fields[sizeAt+1:]...)
		default:
			if m := rs.maxMailSize(); m > 0 && size > m {
				return smtpReply(552, "5.3.4", "Message size exceeds fixed maximum message size"), nil
			}
			if sc.Dovecot {
				fields[sizeAt] = "SIZE=" + strconv.FormatUint(size+smtpAdditionalSize, 10)
			}
		}
	}
	if rs.rl.caps&capAuth != 0 {
		if addr, ok := smtpUserAddress(rs.st.user); ok {
			fields = append([]string{"AUTH=" + backend.XtextEncode(addr)}, fields...)
		} else {
			s.log.Warn("the user name is no SMTP address, so MAIL gets no AUTH=", "user", rs.st.user)
		}
	}
	if err := s.relayXclient(rs.rl, rs.st); err != nil {
		var rf *relayRefusal
		if errors.As(err, &rf) {
			return forward(rf.rr), errSessionOver
		}
		return "", err
	}
	line := "MAIL FROM:" + path
	if len(fields) > 0 {
		line += " " + strings.Join(fields, " ")
	}
	when := time.Now()
	rr, _, err := rs.relayed(line)
	if err != nil {
		return "", err
	}
	if !rr.ok() {
		return forward(rr), nil
	}
	rs.seq++
	id := rs.st.relayID
	if rs.seq > 1 {
		id += ":T" + strconv.Itoa(rs.seq)
	}
	rs.trans = &smtpTrans{id: id, from: smtpPath(params, "FROM:"), when: when, binary: binary}
	// relay_cmd_mail_callback: the default 2.0.0 code won't do.
	return forwardAs(rr, "2.1.0"), nil
}

// rcpt follows smtp-server's RCPT: MAIL first, the path, and the parameters the EHLO
// after login lists; then max_recipients, which dovproxy enforces.
func (rs *relaySess) rcpt(params string) (string, error) {
	sc := rs.s.cfg.Submission
	t := rs.trans
	if t == nil {
		return smtpReply(503, "5.5.0", "MAIL needed first"), nil
	}
	rest, ok := cutPrefixFold(params, "TO:")
	if !ok {
		return smtpReply(501, "5.5.4", "Invalid parameters"), nil
	}
	if strings.HasPrefix(rest, " ") || strings.HasPrefix(rest, "\t") {
		return smtpReply(501, "5.5.4", "Invalid TO: Unexpected whitespace before path"), nil
	}
	_, args, addr, bad := smtpSplitPath(rest, false)
	if bad != "" {
		return smtpReply(501, "5.5.4", "Invalid TO: "+bad), nil
	}
	if addr.domain == "" && asciiUpper(addr.localpart) != "POSTMASTER" {
		return smtpReply(501, "5.5.4", "Invalid TO: Missing domain"), nil
	}
	if r := rcptArgs(args, rs.serverCaps()); r != "" {
		return r, nil
	}
	if sc.MaxRecipients > 0 && uint64(len(t.rcpts)) >= sc.MaxRecipients {
		return smtpReply(451, "4.5.3", "Too many recipients"), nil
	}
	rr, out, err := rs.relayed("RCPT " + params)
	if err == nil && rr.ok() {
		t.rcpts = append(t.rcpts, smtpPath(params, "TO:"))
	}
	return out, err
}

// rcptArgs follows smtp_params_rcpt_parse for the capabilities the EHLO after login
// lists, and returns its refusal.
func rcptArgs(args string, caps smtpCaps) string {
	if args == "" {
		return ""
	}
	seen := map[string]bool{}
	for _, a := range strings.Split(args, " ") {
		k, v, hasValue, bad := smtpParam(a)
		if bad != "" {
			return smtpReply(501, "5.5.4", "Invalid RCPT parameter: "+bad)
		}
		key := asciiUpper(k)
		if caps&capDSN == 0 || key != rcptNOTIFY && key != "ORCPT" {
			return smtpReply(555, "5.5.4", "Unsupported parameters")
		}
		switch {
		case seen[key]:
			return smtpReply(501, "5.5.4", "Duplicate "+key+"= parameter")
		case !hasValue:
			return smtpReply(501, "5.5.4", "Missing "+key+"= parameter value")
		case key == rcptNOTIFY:
			if r := notifyParam(v); r != "" {
				return r
			}
		default:
			if bad := orcptParam(v); bad != "" {
				return smtpReply(501, "5.5.4", bad)
			}
		}
		seen[key] = true
	}
	return ""
}

// notifyParam is smtp_params_rcpt_parse_notify's check: NEVER alone, or any of
// SUCCESS, FAILURE and DELAY.
func notifyParam(v string) string {
	never, some, valid, unsupported := false, false, true, false
	for _, e := range strings.Split(v, ",") {
		switch {
		case e == "":
		case asciiUpper(e) == "NEVER":
			if never || some {
				valid = false
			}
			never = true
		case asciiUpper(e) == "SUCCESS", asciiUpper(e) == "FAILURE", asciiUpper(e) == "DELAY":
			if never {
				valid = false
			}
			some = true
		default:
			unsupported = true
		}
	}
	switch {
	case valid && unsupported:
		return smtpReply(555, "5.5.4", "Invalid NOTIFY= parameter value")
	case !valid || unsupported || !never && !some:
		return smtpReply(501, "5.5.4", "Invalid NOTIFY= parameter value")
	}
	return ""
}

// orcptParam is smtp_params_rcpt_parse_orcpt's check: an atom, ';' and xtext whose
// value is printable, and for rfc822 one address that message_address_parse takes,
// with a local part of printable ASCII.
func orcptParam(v string) string {
	n := 0
	for n < len(v) && isAtext(v[n]) {
		n++
	}
	if n == 0 || n >= len(v) || v[n] != ';' {
		return "Invalid addr-type for ORCPT= parameter"
	}
	typ, x := v[:n], v[n+1:]
	if x == "" {
		return "Invalid ORCPT= parameter: Empty address value"
	}
	var sb strings.Builder
	for i := 0; i < len(x); i++ {
		c := x[i]
		if c == '+' {
			h, ok1 := upperHex(byteAt(x, i+1))
			l, ok2 := upperHex(byteAt(x, i+2))
			if !ok1 || !ok2 {
				return "Invalid ORCPT= parameter: Invalid hexchar after '+' in xtext"
			}
			sb.WriteByte(h<<4 | l)
			i += 2
			continue
		}
		if c < '!' || c > '~' || c == '=' {
			return "Invalid ORCPT= parameter: Invalid character in xtext"
		}
		sb.WriteByte(c)
	}
	addr := sb.String()
	if !allTextstr(addr) {
		return "Invalid ORCPT= address value: Contains non-printable characters"
	}
	if asciiUpper(typ) == "RFC822" && !orcptRFC822(addr) {
		return "Invalid ORCPT= address value: Invalid RFC822 address"
	}
	return ""
}

func byteAt(s string, i int) byte {
	if i < len(s) {
		return s[i]
	}
	return 0
}

// allTextstr is smtp_char_is_textstr for every byte: tab and printable ASCII.
func allTextstr(v string) bool {
	for i := 0; i < len(v); i++ {
		if !isTextstr(v[i]) {
			return false
		}
	}
	return true
}

// received is smtp_server_transaction_write_trace_record with
// SMTP_SERVER_TRACE_RCPT_TO_ADDRESS_FINAL, for the submission service's connection.
func (rs *relaySess) received() string {
	s := rs.s
	t := rs.trans
	st := rs.st
	var sb strings.Builder
	sb.WriteString("Received: from ")
	switch {
	case st.heloValid:
		sb.WriteString(st.helo)
	case !st.postHelo && st.proxyHelo != "":
		sb.WriteString(st.proxyHelo)
	default:
		sb.WriteString("unknown")
	}
	if a := s.client.Addr(); a.IsValid() {
		sb.WriteString(" ([" + doveconf.IPString(a) + "])")
	}
	sb.WriteString("\r\n\tby " + s.smtpHost() + " with ")
	if st.postHelo && st.oldSMTP {
		sb.WriteString("SMTP")
	} else {
		sb.WriteString("ESMTP")
	}
	if s.endClientTLS() {
		sb.WriteString("S")
	}
	sb.WriteString("A\r\n\tid " + t.id + "\r\n\t(envelope-from <" + t.from + ">)")
	if len(t.rcpts) == 1 {
		sb.WriteString("\r\n\tfor <" + t.rcpts[0] + ">")
	}
	sb.WriteString("; " + t.when.Format("Mon, 02 Jan 2006 15:04:05 -0700") + "\r\n")
	return sb.String()
}

// dataState is smtp_server_connection_data_check_state; it returns the refusal.
func (rs *relaySess) dataState(chunking bool) string {
	t := rs.trans
	switch {
	case rs.chunks > 0 && rs.chunkFailed:
		return smtpReply(503, "5.5.0", "Previous data chunk failed, issue RSET first")
	case t == nil:
		return smtpReply(503, "5.5.0", "MAIL needed first")
	case t.binary && !chunking:
		return smtpReply(503, "5.5.0", "DATA cannot be used with BINARYMIME")
	case len(t.rcpts) == 0:
		return smtpReply(554, "5.5.0", "No valid recipients")
	}
	return ""
}

// data relays DATA. After the relay's 354 the client gets the submission service's
// own 354. The message is read as smtp-server reads it and goes to the relay through
// the dot encoding smtp-client writes DATA with, the Received header in front. A
// message past max_mail_size is cut off: the relay connection is dropped, so the relay
// keeps nothing of it, and the next command connects again.
func (rs *relaySess) data(params string) (string, error) {
	s := rs.s
	sc := s.cfg.Submission
	if params != "" {
		return smtpReply(501, "5.5.4", "Invalid parameters"), nil
	}
	if r := rs.dataState(false); r != "" {
		return r, nil
	}
	if rs.chunks > 0 {
		return smtpReply(503, "5.5.0", "Bad sequence of commands"), nil
	}
	rr, out, err := rs.relayed("DATA")
	if err != nil {
		return "", err
	}
	if rr.code != 354 {
		return out, nil
	}
	rs.rl.sending = true
	if err := rs.reply("354 OK\r\n"); err != nil {
		return "", errSessionOver
	}
	enc := &dotEncoder{}
	var buf []byte
	if sc.Dovecot && sc.AddReceived {
		buf = enc.encode(buf, []byte(rs.received()))
	}
	werr := rs.writeData(buf)
	scan := newDotScan()
	over := false
	for !scan.done {
		if err := s.clientPeek(); err != nil {
			return "", &clientGone{err}
		}
		b, _ := s.r.Peek(s.r.Buffered())
		k, msg := scan.decode(b)
		if !over && sc.MaxMailSize > 0 && scan.size > sc.MaxMailSize {
			over = true
		}
		if !over && werr == nil {
			buf = enc.encode(buf[:0], msg)
			werr = rs.writeData(buf)
		}
		_, _ = s.r.Discard(k)
	}
	rs.resetState()
	if over {
		s.d.Metrics.SubmissionMessage("too_large")
		rs.rl.close()
		rs.rl = nil
		return smtpReply(552, "5.2.3", "Message size exceeds administrative limit"), nil
	}
	if werr == nil {
		werr = rs.writeData(enc.end())
	}
	if werr != nil {
		s.d.Metrics.SubmissionMessage("relay_failed")
		return "", werr
	}
	return rs.final()
}

// final reads the relay's reply to the end of a message.
func (rs *relaySess) final() (string, error) {
	rr, err := rs.rl.read()
	if err != nil {
		rs.s.d.Metrics.SubmissionMessage("relay_failed")
		return "", err
	}
	if rr.code == 530 {
		rs.s.d.Metrics.SubmissionMessage("rejected")
		return "", relayRefused("DATA", rr)
	}
	rs.count(rr)
	return forward(rr), nil
}

func (rs *relaySess) count(rr relayReply) {
	if rr.ok() {
		rs.s.d.Metrics.SubmissionMessage("accepted")
	} else {
		rs.s.d.Metrics.SubmissionMessage("rejected")
	}
}

// bdat relays BDAT as smtp_server_cmd_bdat takes it: every BDAT counts as a chunk, and
// a refused one still has its bytes read and dropped. The chunk is read whole first.
// In dovecot mode the Received header goes before the first chunk as a chunk of its
// own, and a relay without CHUNKING gets the chunks as one DATA, through the dot
// encoding, with the replies smtp-server gives in between.
func (rs *relaySess) bdat(params string) (string, error) {
	s := rs.s
	sc := s.cfg.Submission
	rs.chunks++
	f := strings.Split(params, " ")
	n, err := strconv.ParseUint(f[0], 10, 63)
	refuse := func(reply string, skip uint64) (string, error) {
		rs.chunkFailed = true
		if rs.dataOut != nil {
			rs.abortData()
		}
		if serr := s.skipChunk(skip); serr != nil {
			return "", &clientGone{serr}
		}
		return reply, nil
	}
	switch {
	case err != nil:
		return refuse(smtpReply(501, "5.5.4", "Invalid chunk size parameter"), 0)
	case len(f) > 2:
		return refuse(smtpReply(501, "5.5.4", "Invalid parameters"), n)
	case len(f) == 2 && asciiUpper(f[1]) != "LAST":
		return refuse(smtpReply(501, "5.5.4", "Invalid end marker parameter"), n)
	}
	last := len(f) == 2
	if r := rs.dataState(true); r != "" {
		return refuse(r, n)
	}
	if n > math.MaxUint64-rs.dataSize || sc.MaxMailSize > 0 && rs.dataSize+n > sc.MaxMailSize {
		s.d.Metrics.SubmissionMessage("too_large")
		return refuse(smtpReply(552, "5.2.3", "Message size exceeds administrative limit"), n)
	}
	if err = rs.ensure(); err != nil {
		return "", err
	}
	rs.dataSize += n
	rl := rs.rl
	if rs.chunks == 1 {
		var head string
		if sc.Dovecot && sc.AddReceived {
			head = rs.received()
		}
		if rl.caps&capChunking == 0 {
			rr, out, rerr := rs.relayed("DATA")
			if rerr != nil {
				return "", rerr
			}
			if rr.code != 354 {
				s.d.Metrics.SubmissionMessage("rejected")
				return refuse(out, n)
			}
			rl.sending = true
			rs.dataOut = &dotEncoder{}
			if err = rs.writeData(rs.dataOut.encode(nil, []byte(head))); err != nil {
				s.d.Metrics.SubmissionMessage("relay_failed")
				return "", err
			}
		} else if head != "" {
			if err = rs.writeData([]byte("BDAT " + strconv.Itoa(len(head)) + "\r\n" + head)); err != nil {
				s.d.Metrics.SubmissionMessage("relay_failed")
				return "", err
			}
			rr, rerr := rl.read()
			if rerr != nil {
				s.d.Metrics.SubmissionMessage("relay_failed")
				return "", rerr
			}
			if !rr.ok() {
				s.d.Metrics.SubmissionMessage("rejected")
				return refuse(forward(rr), n)
			}
		}
	}
	if enc := rs.dataOut; enc != nil {
		if err = rs.copyChunk(n, enc); err != nil {
			if !errors.As(err, new(*clientGone)) {
				s.d.Metrics.SubmissionMessage("relay_failed")
			}
			return "", err
		}
		if !last {
			return smtpReply(250, "2.0.0", "Added "+strconv.FormatUint(n, 10)+" octets"), nil
		}
		rs.dataOut = nil
		rs.resetState()
		if err = rs.writeData(enc.end()); err != nil {
			s.d.Metrics.SubmissionMessage("relay_failed")
			return "", err
		}
		return rs.final()
	}
	line := "BDAT " + f[0]
	if last {
		line += " LAST"
	}
	err = rs.writeData([]byte(line + "\r\n"))
	if err == nil {
		err = rs.copyChunk(n, nil)
	}
	if err != nil {
		if !errors.As(err, new(*clientGone)) {
			s.d.Metrics.SubmissionMessage("relay_failed")
		}
		return "", err
	}
	if last {
		rs.resetState()
		return rs.final()
	}
	rr, err := rl.read()
	if err != nil {
		s.d.Metrics.SubmissionMessage("relay_failed")
		return "", err
	}
	if !rr.ok() {
		rs.chunkFailed = true
		s.d.Metrics.SubmissionMessage("rejected")
	}
	return forward(rr), nil
}

// copyChunk moves the client's n chunk bytes to the relay, through enc when the relay
// gets DATA.
func (rs *relaySess) copyChunk(n uint64, enc *dotEncoder) error {
	s := rs.s
	var buf []byte
	for n > 0 {
		if err := s.clientPeek(); err != nil {
			return &clientGone{err}
		}
		b, _ := s.r.Peek(min(s.r.Buffered(), int(min(n, 1<<30))))
		out := b
		if enc != nil {
			buf = enc.encode(buf[:0], b)
			out = buf
		}
		if err := rs.writeData(out); err != nil {
			return err
		}
		_, _ = s.r.Discard(len(b))
		n -= uint64(len(b))
	}
	return nil
}

// skipChunk reads and drops the chunk of a refused BDAT, as smtp-server does, with the
// idle deadline moved for each read.
func (s *Session) skipChunk(n uint64) error {
	for n > 0 {
		if err := s.clientPeek(); err != nil {
			return err
		}
		b, _ := s.r.Peek(min(s.r.Buffered(), int(min(n, 1<<30))))
		_, _ = s.r.Discard(len(b))
		n -= uint64(len(b))
	}
	return nil
}

func (rs *relaySess) writeData(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	rs.rl.sending = true
	if err := rs.rl.conn.SetWriteDeadline(time.Now().Add(rs.rl.cmdWait)); err != nil {
		return &relayError{text: relayLost, err: err}
	}
	if _, err := rs.rl.conn.Write(b); err != nil {
		return &relayError{text: relayLost, err: err}
	}
	return nil
}

// writeBye sends the drain notice, which write refuses once Bye ran.
func (s *Session) writeBye() {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(smtpByeWrite))
	_, _ = io.WriteString(s.conn, s.byeLine(true))
}

func (s *Session) smtpIdle() time.Duration {
	if d := s.cfg.Submission.idle; d > 0 {
		return d
	}
	return smtpClientIdle
}

// clientPeek waits for the client's next byte. A drain that moved the deadline
// meanwhile lets the command in progress go on; the loop sends the 421 after it.
func (s *Session) clientPeek() error {
	for try := 0; ; try++ {
		if err := s.conn.SetReadDeadline(time.Now().Add(s.smtpIdle())); err != nil {
			return err
		}
		_, err := s.r.Peek(1)
		if err == nil || try > 0 || !s.bye.Load() || !errors.Is(err, os.ErrDeadlineExceeded) {
			return err
		}
	}
}
