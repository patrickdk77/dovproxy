package frontend

import (
	"dovproxy/internal/doveconf"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"dovproxy/internal/proxyproto"
)

// forwarded holds what a trusted client's ID or XCLIENT may set, as imap_id_params does.
type forwarded struct {
	ip, local       netip.Addr
	port, localPort uint16
	session         string
	localName       string
	transportSet    bool
	transportTLS    bool
	fields          []string
	reload          bool
	multiplex       bool
	ttl             uint64
}

// set follows the handlers in imap-login-cmd-id.c: false for a bad value.
func (f *forwarded) set(key, value string) bool {
	switch key {
	case "x-originating-ip":
		ip, err := parseIP(value)
		f.ip, f.reload = ip, true
		return err == nil
	case "x-originating-port":
		p, ok := parsePort(value)
		f.port, f.reload = p, true
		return ok
	case "x-connected-ip":
		ip, err := parseIP(value)
		f.local, f.reload = ip, true
		return err == nil
	case "x-connected-port":
		p, ok := parsePort(value)
		f.localPort, f.reload = p, true
		return ok
	case "x-connected-name":
		if !proxyproto.ValidDNSName(value) {
			return false
		}
		f.localName, f.reload = value, true
	case "x-proxy-ttl":
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil || strings.Trim(value, "0123456789") != "" || n == 0 {
			return false
		}
		f.ttl = n
	case "x-session-id", "x-session-ext-id":
		if value == "" || len(value) > 64 {
			return false
		}
		f.session = value
	case "x-client-transport":
		f.transportSet, f.transportTLS = true, strings.HasPrefix(value, "TLS")
	}
	return true
}

// parseIP is net_addr2ip, which cmd_id_x_originating_ip and the XCLIENT commands use.
func parseIP(v string) (netip.Addr, error) {
	ip, ok := doveconf.NetAddr2IP(v)
	if !ok {
		return netip.Addr{}, errors.New("not an IP address")
	}
	return ip, nil
}

// parsePort follows net_str2port.
func parsePort(v string) (uint16, bool) {
	if v == "" || strings.Trim(v, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil || n == 0 || n > 65535 {
		return 0, false
	}
	return uint16(n), true
}

// apply follows cmd_id_copy_params and client_addresses_changed; false means the new
// settings would not load.
func (s *Session) applyForwarded(f *forwarded) bool {
	if f.ip.IsValid() {
		s.client = netip.AddrPortFrom(f.ip, s.client.Port())
	}
	if f.local.IsValid() {
		s.local = netip.AddrPortFrom(f.local, s.local.Port())
	}
	if f.port != 0 {
		s.client = netip.AddrPortFrom(s.client.Addr(), f.port)
	}
	if f.localPort != 0 {
		s.local = netip.AddrPortFrom(s.local.Addr(), f.localPort)
	}
	if f.session != "" {
		s.id = f.session
	}
	if f.localName != "" {
		s.localName = f.localName
	}
	if f.transportSet {
		s.endTLSSet, s.endTLS = true, f.transportTLS
	}
	if f.ttl != 0 {
		s.proxyTTL = f.ttl
	}
	// client_add_forward_field.
	s.forward = append(s.forward, f.fields...)
	if !f.reload {
		return true
	}
	return s.addressesChanged()
}

// addressesChanged follows client_addresses_changed; false means the new settings would not load.
func (s *Session) addressesChanged() bool {
	// client_addresses_changed adds local_name to the event before the reload.
	s.setEventLocalName(s.localName)
	st := s.cfg.Snap.Settings(s.ln.Proto, s.local.Addr(), s.client.Addr(), s.localName)
	if st == nil || checkSettings(st) != nil {
		if st != nil {
			s.log.Error("login settings: Invalid settings: " + checkSettings(st).Error())
		}
		return false
	}
	if err := s.expandSettings(st, s.localName, expandReload); err != nil {
		s.log.Error("login settings: " + err.Error())
		return false
	}
	if err := s.tlsCheck(st); err != nil {
		s.log.Error(err.Error())
		return false
	}
	s.st = st
	return true
}

// imapID follows cmd_id: one element at a time, each with a fresh '(' count.
func (s *Session) imapID(st *imapState) bool {
	in := input{s.r}
	p := newIMAPParser(in, s.st.IMAPLiteralMinus, func() error { return s.write("+ OK\r\n") })
	flags := flagStopAtList
	state := 0
	key := ""
	fwd := &forwarded{}
	// cmd_id empties client_id first, and only the first ID refills it.
	if s.clientID != nil {
		empty := ""
		s.clientID = &empty
	}
	accounted := 0
	for {
		args, err := p.read(1, flags)
		if err != nil {
			s.inputError(err)
			return true
		}
		if p.err != nil {
			st.skip = true
			if p.err.kind == parseLiteralTooBig {
				s.write("* BYE " + p.err.msg + "\r\n")
				return true
			}
			return s.write(st.tag+" BAD "+p.err.msg+"\r\n") != nil
		}
		if len(args) == 0 {
			break
		}
		a := args[0]
		bad := false
		done := false
		switch state {
		case 0:
			switch a.kind {
			case argNil:
				done = true
			case argList:
				state = 1
			default:
				bad = true
			}
		case 1:
			// imap_arg_get_string gives a C string, which ends at a NUL in a literal.
			k, _, _ := strings.Cut(a.s, "\x00")
			if a.kind != argString || len(k) > idKeyMaxLen {
				bad = true
				break
			}
			key, state = k, 2
		case 2:
			if a.kind != argString && a.kind != argNil {
				bad = true
				break
			}
			a.s, _, _ = strings.Cut(a.s, "\x00")
			state = 1
			if s.idLogged {
				break
			}
			lk := doveconf.ASCIILower(key)
			// cmd_id_handle_keyvalue: other keys count towards IMAP_ID_MAX_ACCOUNTED_PAIRS,
			// and imap_id_retain keeps them in client_id.
			if !isIDParam(lk) && accounted < 30 {
				accounted++
				if s.st.IMAPIDRetain {
					s.retainID(key, a)
				}
			}
			if a.kind == argNil {
				break
			}
			switch {
			case strings.HasPrefix(lk, "x-forward-"):
				if s.trusted {
					if len(key) == len("x-forward-") {
						bad = true
						break
					}
					fwd.fields = append(fwd.fields, key[len("x-forward-"):]+"="+a.s)
				}
			case lk == "x-multiplex":
				if s.trusted {
					if strings.Split(a.s, " ")[0] != "0" {
						bad = true
					} else {
						fwd.multiplex = true
					}
				}
			case lk == "x-originating-ip", lk == "x-originating-port", lk == "x-connected-ip", lk == "x-connected-port",
				lk == "x-connected-name", lk == "x-proxy-ttl", lk == "x-session-id", lk == "x-session-ext-id", lk == "x-client-transport":
				if s.trusted && !fwd.set(lk, a.s) {
					bad = true
				}
			}
		}
		if bad {
			st.skip = true
			return s.write(st.tag+" BAD Invalid ID parameters\r\n") != nil
		}
		if done {
			break
		}
		p = newIMAPParser(in, s.st.IMAPLiteralMinus, p.cont)
		flags = flagInsideList
	}
	st.skip = true
	s.idLogged = true
	if s.write("* ID "+idReply(s.idSend)+"\r\n") != nil {
		return true
	}
	msg := "ID completed."
	if s.trusted {
		// cmd_id_finish starts multiplexing the output after its MULTIPLEX line.
		if fwd.multiplex && !s.multiplex {
			if s.write("* MULTIPLEX 0\r\n") != nil {
				return true
			}
			s.wmu.Lock()
			s.multiplex = true
			s.conn = &muxConn{Conn: s.conn}
			s.wmu.Unlock()
		}
		msg = "Trusted ID completed."
		if !s.applyForwarded(fwd) {
			s.write(st.tag + " NO [SERVERBUG] Failed to reload configuration\r\n")
			return true
		}
	}
	return s.write(st.tag+" OK "+msg+"\r\n") != nil
}

// isIDParam is imap_id_param_handler_find: the keys imap-login handles itself.
func isIDParam(lk string) bool {
	switch lk {
	case "x-originating-ip", "x-originating-port", "x-connected-ip", "x-connected-port", "x-connected-name",
		"x-proxy-ttl", "x-session-id", "x-session-ext-id", "x-client-transport", "x-multiplex":
		return true
	}
	return strings.HasPrefix(lk, "x-forward-")
}

// retainID adds a pair to client_id while it stays under LOGIN_MAX_CLIENT_ID_LEN.
func (s *Session) retainID(key string, a arg) {
	kvlen := len(key) + 2 + 1 + 3 + 2
	val := "NIL"
	if a.kind != argNil {
		kvlen = len(key) + 2 + 1 + len(a.s) + 2
		val = imapQuoted(a.s)
	}
	if s.clientID != nil && len(*s.clientID)+kvlen >= 256 {
		return
	}
	id := ""
	if s.clientID != nil {
		id = *s.clientID + " "
	}
	id += imapQuoted(key) + " " + val
	s.clientID = &id
}

// idReply follows imap_id_reply_generate.
func idReply(kv [][2]string) string {
	if len(kv) == 0 {
		return "NIL"
	}
	var sb strings.Builder
	sb.WriteByte('(')
	for i, p := range kv {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(imapQuoted(p[0]) + " " + imapNString(p[1]))
	}
	sb.WriteByte(')')
	return sb.String()
}

// imapQuoted follows imap_append_quoted without UTF-8: CR, LF and 8-bit bytes are dropped.
func imapQuoted(s string) string {
	var sb strings.Builder
	sb.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\r' || c == '\n' || c >= 0x80:
		case c == '"' || c == '\\':
			sb.WriteByte('\\')
			sb.WriteByte(c)
		default:
			sb.WriteByte(c)
		}
	}
	sb.WriteByte('"')
	return sb.String()
}

// imapNString follows imap_append_nstring: a literal for CR, LF, 8-bit bytes or more
// than four characters to escape.
func imapNString(s string) string {
	escapes := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"' || c == '\\':
			escapes++
			if escapes <= 4 {
				continue
			}
			fallthrough
		case c == '\r' || c == '\n' || c >= 0x80:
			return "{" + strconv.Itoa(len(s)) + "}\r\n" + s
		}
	}
	return imapQuoted(s)
}

// xclientSet follows one argument of cmd_xclient in pop3-login and managesieve-login:
// a good value takes effect at once, and false means a bad one.
func (s *Session) xclientSet(arg string) bool {
	k, v, has := strings.Cut(arg, "=")
	if !has {
		return true
	}
	switch doveconf.ASCIILower(k) {
	case "addr":
		ip, err := parseIP(v)
		if err != nil {
			return false
		}
		s.client = netip.AddrPortFrom(ip, s.client.Port())
	case "port":
		p, ok := parsePort(v)
		if !ok {
			return false
		}
		s.client = netip.AddrPortFrom(s.client.Addr(), p)
	case "destaddr":
		ip, err := parseIP(v)
		if err != nil {
			return false
		}
		s.local = netip.AddrPortFrom(ip, s.local.Port())
	case "destport":
		p, ok := parsePort(v)
		if !ok {
			return false
		}
		s.local = netip.AddrPortFrom(s.local.Addr(), p)
	case "session":
		if len(v) <= 64 {
			s.id = v
		}
	case "ttl":
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil || strings.Trim(v, "0123456789") != "" {
			return false
		}
		s.proxyTTL = n
	case "client-transport":
		s.endTLSSet, s.endTLS = true, strings.HasPrefix(v, "TLS")
	case "destname":
		if !proxyproto.ValidDNSName(v) {
			return false
		}
		s.localName = v
	case "forward":
		fields, ok := decodeForward(v)
		if !ok {
			return false
		}
		s.forward = fields
	}
	return true
}
