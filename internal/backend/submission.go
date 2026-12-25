package backend

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"dovproxy/internal/doveconf"
)

// ErrBadReply is a reply line submission_proxy_parse_line takes as invalid, or one
// whose code differs from the line before.
var ErrBadReply = errors.New("invalid SMTP reply line")

// ErrInconsistent is a reply line whose code differs from the line before, which
// submission_proxy_parse_line takes as a protocol failure in every state.
var ErrInconsistent = fmt.Errorf("%w: inconsistent status codes", ErrBadReply)

// ErrNoAuth is a backend that lists no AUTH: submission-login sends no credentials.
var ErrNoAuth error = noAuthError{}

type noAuthError struct{}

func (noAuthError) Error() string { return "Authentication support not advertised (TLS required?)" }

// SMTPInfo is what a submission login sends for the client: dovproxy's host name for
// its EHLO, and the client's EHLO name and protocol for XCLIENT.
type SMTPInfo struct {
	Hostname string
	Helo     string
	Proto    string
	OldSMTP  bool
}

// SMTPLine is one reply line as submission_proxy_parse_line reads it: the code is the
// leading number, leading zeros and all, and its text follows a '-' or a space. A code
// without text is a whole line, as RFC 5321 allows.
func SMTPLine(s string) (code int, more bool, text string, ok bool) {
	n := replyStatus(s)
	i := len(s) - len(strings.TrimLeft(s, "0123456789"))
	if n < 200 || n >= 560 {
		return 0, false, "", false
	}
	switch {
	case i == len(s):
		return n, false, "", true
	case s[i] == '-':
		return n, true, s[i+1:], true
	case s[i] == ' ':
		return n, false, s[i+1:], true
	}
	return 0, false, "", false
}

// smtpReply reads a reply up to its last line, or up to the first line that decides
// it as submission_proxy_parse_line takes each line: a banner line other than 220, an
// EHLO or XCLIENT line outside 2xx, and in the reply to AUTH a 334 line with more after
// it, a protocol failure. lines are the raw lines. A code without text is invalid,
// and only the reply to AUTH is capped, at SUBMISSION_PROXY_MAX_REPLY_LINES.
func (b *bconn) smtpReply(stage string) (int, []string, error) {
	var lines []string
	code := 0
	for {
		s, err := b.line(stage)
		if err != nil {
			return 0, nil, err
		}
		if code != 0 && replyStatus(s) != code {
			return 0, nil, &Error{Stage: stage, Err: fmt.Errorf("%w: %q", ErrInconsistent, s)}
		}
		c, more, _, ok := SMTPLine(s)
		if !ok || strings.TrimLeft(s, "0123456789") == "" {
			return 0, nil, &Error{Stage: stage, Err: fmt.Errorf("%w: %q", ErrBadReply, s)}
		}
		code = c
		lines = append(lines, s)
		switch {
		case stage == stageLogin && c == 334 && more:
			return 0, nil, &Error{Stage: stage, Line: s}
		case stage == stageLogin && len(lines) > 128:
			return 0, nil, &Error{Stage: stage, Err: fmt.Errorf("%w: Backend sent too many AUTH reply lines (>128)", ErrBadReply)}
		case !more, stage == stageGreeting && c != 220, (stage == stageEHLO || stage == stageXCLIENT) && c/100 != 2:
			return code, lines, nil
		}
	}
}

// replyStatus is the number str_parse_uint reads at the start of a line: 0 without
// digits or past an unsigned int.
func replyStatus(s string) int {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	n, err := strconv.ParseUint(s[:i], 10, 32)
	if err != nil {
		return 0
	}
	return int(n)
}

// XtextEncode follows smtp_xtext_encode: '+', '=' and bytes outside '!'..'~' become
// "+XX".
func XtextEncode(v string) string {
	var sb strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < '!' || c > '~' || c == '+' || c == '=' {
			fmt.Fprintf(&sb, "+%02X", c)
			continue
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

func smtpIP(a string, v6 bool) string {
	if v6 {
		return "IPV6:" + a
	}
	return a
}

// submission follows submission-login's proxy: the banner, EHLO, XCLIENT with the
// fields the backend lists and EHLO again, then AUTH PLAIN as the master user for the
// user. The backend's reply to AUTH is the client's.
func (l *Login) submission(b *bconn) (*Result, error) {
	code, g, err := b.smtpReply(stageGreeting)
	if err != nil {
		return nil, err
	}
	if code != 220 {
		return nil, &Error{Stage: stageGreeting, Line: g[len(g)-1]}
	}
	ehlo := "EHLO " + l.SMTP.Hostname
	if err = b.send(stageEHLO, ehlo); err != nil {
		return nil, err
	}
	code, lines, err := b.smtpReply(stageEHLO)
	if err != nil {
		return nil, err
	}
	if code/100 != 2 {
		return nil, &Error{Stage: stageEHLO, Line: lines[len(lines)-1]}
	}
	enhanced, starttls := false, false
	caps := func(lines []string) (xclient []string, hasXclient, auth bool) {
		enhanced, starttls = false, false
		for _, s := range lines {
			_, _, text, _ := SMTPLine(s)
			if enhanced {
				text, _ = stripEnhanced(text)
			}
			if names, ok := cutFold(text, "XCLIENT "); ok {
				xclient = strings.FieldsFunc(names, func(r rune) bool { return r == ' ' })
				hasXclient = true
			} else if equalFold(text, "STARTTLS") {
				starttls = true
			} else if mechs, ok := cutFold(text, "AUTH "); ok && mechs != "" {
				auth = true
			} else if equalFold(text, "ENHANCEDSTATUSCODES") {
				enhanced = true
			}
		}
		return xclient, hasXclient, auth
	}
	xclient, hasXclient, auth := caps(lines)
	if l.StartTLS != nil {
		// proxy_send_starttls, then EHLO again over TLS.
		if !starttls {
			return nil, &Error{Stage: stageStartTLS, Err: ErrNoStartTLS}
		}
		if err = b.send(stageStartTLS, "STARTTLS"); err != nil {
			return nil, err
		}
		code, lines, err = b.smtpReply(stageStartTLS)
		if err != nil {
			return nil, err
		}
		if code != 220 {
			return nil, &Error{Stage: stageStartTLS, Line: lines[len(lines)-1]}
		}
		if err = l.startTLS(b); err != nil {
			return nil, err
		}
		if err = b.send(stageEHLO, ehlo); err != nil {
			return nil, err
		}
		if code, lines, err = b.smtpReply(stageEHLO); err != nil {
			return nil, err
		}
		if code/100 != 2 {
			return nil, &Error{Stage: stageEHLO, Line: lines[len(lines)-1]}
		}
		xclient, hasXclient, auth = caps(lines)
	}
	res := &Result{}
	if hasXclient && !l.NotTrusted {
		has := func(f string) bool {
			return slices.ContainsFunc(xclient, func(x string) bool { return equalFold(x, f) })
		}
		ci := l.Info
		var fields [][2]string
		if has("HELO") {
			fields = append(fields, [2]string{"HELO", cmp.Or(l.SMTP.Helo, "[UNAVAILABLE]")})
		}
		if has("PROTO") {
			proto := l.SMTP.Proto
			if proto == "" {
				proto = "ESMTP"
				if l.SMTP.OldSMTP {
					proto = "SMTP"
				}
			}
			fields = append(fields, [2]string{"PROTO", proto})
		}
		if has("TTL") {
			fields = append(fields, [2]string{"TTL", strconv.FormatUint(ci.ProxyTTL, 10)})
		}
		if has("PORT") {
			fields = append(fields, [2]string{"PORT", strconv.Itoa(int(ci.Client.Port()))})
		}
		if has("ADDR") {
			fields = append(fields, [2]string{"ADDR", smtpIP(doveconf.IPString(ci.Client.Addr()), ci.Client.Addr().Is6())})
		}
		if has("DESTPORT") {
			fields = append(fields, [2]string{"DESTPORT", strconv.Itoa(int(ci.Local.Port()))})
		}
		if has("DESTADDR") {
			fields = append(fields, [2]string{"DESTADDR", smtpIP(doveconf.IPString(ci.Local.Addr()), ci.Local.Addr().Is6())})
		}
		if has("SESSION") {
			fields = append(fields, [2]string{"SESSION", ci.Session})
		}
		if has("CLIENT-TRANSPORT") {
			fields = append(fields, [2]string{"CLIENT-TRANSPORT", ci.transport()})
		}
		if ci.LocalName != "" && has("DESTNAME") {
			fields = append(fields, [2]string{"DESTNAME", ci.LocalName})
		}
		// proxy_send_xclient_more_data: a command past 512 bytes goes out without
		// its last field, which starts the next one.
		var out []string
		buf := xclientVerb
		for _, f := range fields {
			prev := len(buf)
			buf += " " + f[0] + "=" + XtextEncode(f[1])
			if len(buf) > 512 {
				if prev <= len(xclientVerb) {
					prev = len(buf)
				}
				out = append(out, buf[:prev])
				buf = xclientVerb + buf[prev:]
			}
		}
		out = append(out, buf)
		for _, c := range out {
			if err = b.send(stageXCLIENT, c); err != nil {
				return nil, err
			}
		}
		if err = b.send(stageEHLO, ehlo); err != nil {
			return nil, err
		}
		for range out {
			code, lines, err = b.smtpReply(stageXCLIENT)
			if err != nil {
				return nil, err
			}
			if code/100 != 2 {
				return nil, &Error{Stage: stageXCLIENT, Line: lines[len(lines)-1]}
			}
		}
		code, lines, err = b.smtpReply(stageEHLO)
		if err != nil {
			return nil, err
		}
		if code/100 != 2 {
			return nil, &Error{Stage: stageEHLO, Line: lines[len(lines)-1]}
		}
		_, _, auth = caps(lines)
		res.Trusted = true
	}
	if !auth {
		return nil, &Error{Stage: "capability", Err: ErrNoAuth}
	}
	ir := l.plain()
	held := 5+len("PLAIN")+1+len(ir) > 512
	cmd := "AUTH PLAIN " + ir
	if held {
		cmd = "AUTH PLAIN"
	}
	if err = b.send(stageLogin, cmd); err != nil {
		return nil, err
	}
	code, lines, err = b.smtpReply(stageLogin)
	if err != nil {
		return nil, err
	}
	if held && code == 334 {
		if !emptyChallenge(lines, enhanced) {
			return nil, &Error{Stage: stageLogin, Line: lines[len(lines)-1]}
		}
		if err = b.send(stageLogin, ir); err != nil {
			return nil, err
		}
		if code, lines, err = b.smtpReply(stageLogin); err != nil {
			return nil, err
		}
	}
	if code == 334 {
		return nil, &Error{Stage: stageLogin, Line: lines[len(lines)-1]}
	}
	if code/100 != 2 {
		e := &Error{Stage: stageLogin, Line: lines[len(lines)-1]}
		e.Reply, e.LastEnh = authRefusal(code, lines, enhanced)
		return nil, e
	}
	if r, _ := authRefusal(code, lines, enhanced); r != "" {
		res.Reply = strings.TrimSuffix(r, "\r\n")
		return res, nil
	}
	for i, l := range lines {
		lines[i] = strconv.Itoa(code) + strings.TrimLeft(l, "0123456789")
	}
	res.Reply = strings.Join(lines, "\r\n")
	return res, nil
}

// emptyChallenge is the 334 submission_proxy_continue_sasl_auth answers with an initial
// response it held back: one line whose text, without an enhanced code, is empty.
func emptyChallenge(lines []string, enhanced bool) bool {
	_, _, text, _ := SMTPLine(lines[0])
	if enhanced {
		text, _ = stripEnhanced(text)
	}
	return text == ""
}

// authRefusal is the reply submission_proxy_parse_line builds from the backend's reply
// to AUTH, which it forwards for a refusal and sends for a login that worked: the code
// with the first line's enhanced code when the backend lists ENHANCEDSTATUSCODES, and
// each line's text with its own enhanced code cut. A reply without text is not
// forwarded. last is the last line's enhanced code.
func authRefusal(code int, lines []string, enhanced bool) (reply, last string) {
	var enh string
	var texts []string
	for i, l := range lines {
		_, _, text, _ := SMTPLine(l)
		if enhanced {
			text, last = stripEnhanced(text)
			if i == 0 {
				enh = last
			}
		}
		if text != "" {
			texts = append(texts, text)
		}
	}
	if len(texts) == 0 {
		return "", last
	}
	prefix := strconv.Itoa(code)
	var sb strings.Builder
	for i, t := range texts {
		sep := "-"
		if i == len(texts)-1 {
			sep = " "
		}
		sb.WriteString(prefix + sep)
		if enh != "" {
			sb.WriteString(enh + " ")
		}
		sb.WriteString(t + "\r\n")
	}
	return sb.String(), last
}

// stripEnhanced is submission-login's strip_enhanced_code.
func stripEnhanced(text string) (string, string) {
	p := 0
	at := func(i int) byte {
		if i < len(text) {
			return text[i]
		}
		return 0
	}
	if c := at(p); c != '2' && c != '4' && c != '5' {
		return text, ""
	}
	p++
	for part := 0; part < 2; part++ {
		if at(p) != '.' {
			return text, ""
		}
		p++
		for digits := 0; digits < 3 && at(p) >= '0' && at(p) <= '9'; digits++ {
			p++
		}
	}
	if at(p) != ' ' {
		return text, ""
	}
	return text[p+1:], text[:p]
}
