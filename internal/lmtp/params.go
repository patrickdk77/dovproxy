package lmtp

import (
	"math"
	"strconv"
	"strings"
)

// errUnsupported marks SMTP_PARAM_PARSE_ERROR_NOT_SUPPORTED, which gets 555.
type paramError struct {
	msg         string
	unsupported bool
}

func (e *paramError) Error() string { return e.msg }

type param struct {
	keyword string
	value   *string
}

// parseParam follows smtp_param_parse.
func parseParam(text string) (param, error) {
	if text == "" {
		return param{}, &paramError{msg: "Parameter is empty"}
	}
	p := &parser{s: text}
	if p.end() || !isAlnum(p.peek()) {
		return param{}, &paramError{msg: "Unexpected character in parameter keyword"}
	}
	p.cur++
	for !p.end() && (isAlnum(p.peek()) || p.peek() == '-') {
		p.cur++
	}
	out := param{keyword: text[:p.cur]}
	if p.end() {
		return out, nil
	}
	if p.peek() != '=' {
		return param{}, &paramError{msg: "Unexpected character in parameter keyword"}
	}
	p.cur++
	begin := p.cur
	for !p.end() && charIs(p.peek(), maskEsmtpValue) {
		p.cur++
	}
	if !p.end() {
		return param{}, &paramError{msg: "Unexpected character in parameter value"}
	}
	v := text[begin:]
	out.value = &v
	return out, nil
}

// splitParams is t_strsplit(args, " "): an empty string has no parameters.
func splitParams(args string) []string {
	if args == "" {
		return nil
	}
	return strings.Split(args, " ")
}

// mailParams is the part of struct smtp_params_mail dovproxy needs.
type mailParams struct {
	size uint64
}

// parseMailParams follows smtp_params_mail_parse for the capabilities of Dovecot's
// lmtp: 8BITMIME, SIZE and SMTPUTF8 with mail_utf8_extensions, no AUTH, DSN, BINARYMIME
// or MAIL parameter extensions.
func parseMailParams(args string, utf8 bool) (mailParams, error) {
	var out mailParams
	bodySet := false
	for _, a := range splitParams(args) {
		pm, err := parseParam(a)
		if err != nil {
			return out, &paramError{msg: "Invalid MAIL parameter: " + err.Error()}
		}
		switch strings.ToUpper(pm.keyword) {
		case "BODY":
			if bodySet {
				return out, &paramError{msg: "Duplicate BODY= parameter"}
			}
			if pm.value == nil {
				return out, &paramError{msg: "Missing BODY= parameter value"}
			}
			switch strings.ToUpper(*pm.value) {
			case "7BIT", "8BITMIME":
				bodySet = true
			default:
				return out, &paramError{msg: "Unsupported mail BODY type", unsupported: true}
			}
		case "SMTPUTF8":
			if !utf8 {
				return out, &paramError{msg: "Message requires SMTPUTF8, but next-hop server does not support that", unsupported: true}
			}
		case "SIZE":
			if out.size != 0 {
				return out, &paramError{msg: "Duplicate SIZE= parameter"}
			}
			if pm.value == nil {
				return out, &paramError{msg: "Missing SIZE= parameter value"}
			}
			n, ok := strToUoff(*pm.value)
			if !ok || n > math.MaxInt64 {
				return out, &paramError{msg: "Unsupported SIZE parameter value", unsupported: true}
			}
			out.size = n
		default:
			return out, &paramError{msg: "Unsupported parameters", unsupported: true}
		}
	}
	return out, nil
}

// strToUoff follows str_to_uoff: decimal digits only, no overflow.
func strToUoff(s string) (uint64, bool) {
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}

// rcptParams is the part of struct smtp_params_rcpt dovproxy needs.
type rcptParams struct {
	forward    *string
	hasForward bool
}

// parseRcptParams follows smtp_params_rcpt_parse for Dovecot's lmtp: ORCPT through
// SMTP_CAPABILITY__ORCPT, no DSN, and XRCPTFORWARD as the one extension. The rfc822
// address inside ORCPT is checked by the backend, which gets the RCPT unchanged.
func parseRcptParams(args string) (rcptParams, error) {
	var out rcptParams
	orcpt := false
	for _, a := range splitParams(args) {
		pm, err := parseParam(a)
		if err != nil {
			return out, &paramError{msg: "Invalid RCPT parameter: " + err.Error()}
		}
		switch kw := strings.ToUpper(pm.keyword); kw {
		case "ORCPT":
			if orcpt {
				return out, &paramError{msg: "Duplicate ORCPT= parameter"}
			}
			if pm.value == nil {
				return out, &paramError{msg: "Missing ORCPT= parameter value"}
			}
			if err := checkOrcpt(*pm.value); err != nil {
				return out, err
			}
			orcpt = true
		case "XRCPTFORWARD":
			if !out.hasForward {
				out.hasForward, out.forward = true, pm.value
			}
		default:
			return out, &paramError{msg: "Unsupported parameters", unsupported: true}
		}
	}
	return out, nil
}

// checkOrcpt follows smtp_params_rcpt_parse_orcpt up to the rfc822 address parse.
func checkOrcpt(value string) error {
	p := &parser{s: value}
	if p.atom(nil) <= 0 || p.end() || p.peek() != ';' {
		return &paramError{msg: "Invalid addr-type for ORCPT= parameter"}
	}
	p.cur++
	var addr strings.Builder
	r := p.xtext(&addr)
	if r <= 0 || !p.end() {
		switch {
		case r < 0:
			return &paramError{msg: "Invalid ORCPT= parameter: " + p.err}
		case !p.end():
			return &paramError{msg: "Invalid ORCPT= parameter: Invalid character in xtext"}
		default:
			return &paramError{msg: "Invalid ORCPT= parameter: Empty address value"}
		}
	}
	a := addr.String()
	for i := 0; i < len(a); i++ {
		if !charIs(a[i], maskTextstr) {
			return &paramError{msg: "Invalid ORCPT= address value: Contains non-printable characters"}
		}
	}
	return nil
}
