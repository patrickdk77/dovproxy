package frontend

import (
	"crypto/sha1" //nolint:gosec // Dovecot's guid128 takes SHA-1 of the hostname
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	"dovproxy/internal/doveconf"
)

// A port of the part of Dovecot 2.4.5's lib-var-expand that login process settings
// use: the var-expand-lexer.l tokens, the var-expand-parser.y grammar, and the
// expansion of a program against the login process's variable table. Filters
// and arithmetic dovproxy does not port fail VarExpandCheck, so the load
// fails instead of sending something Dovecot would not.

type vxArg struct {
	key  string
	kind int // vxString, vxVar or vxInt
	s    string
	n    int64
}

const (
	vxString = iota
	vxVar
	vxInt
)

type vxStmt struct {
	fn   string
	args []vxArg
}

// vxProgram is one expression: a literal, or a filter list.
type vxProgram struct {
	literal bool
	text    string
	stmts   []vxStmt
}

type vxLexer struct {
	s   string
	i   int
	err error
}

type vxTok struct {
	kind byte // 'V' value, 'N' name, '0' number, or the punctuation itself; 'O' for "%{", 0 at the end
	s    string
}

// appendValidUTF8 is append_valid_utf8: invalid UTF-8 is an error.
func vxValidUTF8(s string) error {
	if !utf8.ValidString(s) {
		return textError("Invalid UTF-8 string")
	}
	return nil
}

// top reads the text outside an expression.
func (l *vxLexer) top() vxTok {
	if l.i >= len(l.s) {
		return vxTok{}
	}
	switch {
	case strings.HasPrefix(l.s[l.i:], "%{"):
		l.i += 2
		return vxTok{kind: 'O'}
	case strings.HasPrefix(l.s[l.i:], "%%{"):
		l.i += 3
		return vxTok{kind: 'V', s: "%{"}
	case l.s[l.i] == '%':
		l.i++
		return vxTok{kind: '%'}
	}
	j := strings.IndexByte(l.s[l.i:], '%')
	if j < 0 {
		j = len(l.s) - l.i
	}
	t := vxTok{kind: 'V', s: l.s[l.i : l.i+j]}
	l.i += j
	return t
}

func vxNameStart(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80 }

func vxNameChar(c byte) bool {
	return vxNameStart(c) || c >= '0' && c <= '9' || strings.IndexByte("_/;:.-", c) >= 0
}

// expr reads one token inside "%{ }".
func (l *vxLexer) expr() vxTok {
	for l.i < len(l.s) && (l.s[l.i] == ' ' || l.s[l.i] == '\t') {
		l.i++
	}
	if l.i >= len(l.s) {
		return vxTok{}
	}
	c := l.s[l.i]
	switch {
	case vxNameStart(c):
		j := l.i + 1
		for j < len(l.s) && vxNameChar(l.s[j]) {
			j++
		}
		t := vxTok{kind: 'N', s: l.s[l.i:j]}
		l.i = j
		if err := vxValidUTF8(t.s); err != nil {
			l.err = err
		}
		return t
	case c >= '0' && c <= '9':
		j := l.i + 1
		for j < len(l.s) && l.s[j] >= '0' && l.s[j] <= '9' {
			j++
		}
		t := vxTok{kind: '0', s: l.s[l.i:j]}
		l.i = j
		return t
	case c == '\'' || c == '"':
		return l.quoted(c)
	case strings.IndexByte("}%|(),=+-*/", c) >= 0:
		l.i++
		return vxTok{kind: c}
	}
	l.err = fmt.Errorf("syntax error, unexpected character '%c'", c)
	l.i++
	return vxTok{kind: '?'}
}

// quoted reads a quoted value with the lexer's escapes.
func (l *vxLexer) quoted(q byte) vxTok {
	l.i++
	var sb strings.Builder
	// append_valid_utf8 checks each run between escapes; escaped bytes go in unchecked.
	run := l.i
	for l.i < len(l.s) {
		c := l.s[l.i]
		if c == q || c == '\\' {
			if err := vxValidUTF8(l.s[run:l.i]); err != nil {
				l.err = err
				return vxTok{kind: '?'}
			}
		}
		switch c {
		case q:
			l.i++
			return vxTok{kind: 'V', s: sb.String()}
		case '\\':
			l.i++
			if l.i >= len(l.s) {
				l.err = textError("Invalid character escape")
				return vxTok{kind: '?'}
			}
			e := l.s[l.i]
			switch {
			case e == '\\' || e == '"' || e == '\'':
				sb.WriteByte(e)
				l.i++
			case e == 't':
				sb.WriteByte('\t')
				l.i++
			case e == 'r':
				sb.WriteByte('\r')
				l.i++
			case e == 'n':
				sb.WriteByte('\n')
				l.i++
			case e == 'x' && l.i+2 < len(l.s) && isHex(l.s[l.i+1]) && isHex(l.s[l.i+2]):
				v, _ := strconv.ParseUint(l.s[l.i+1:l.i+3], 16, 8)
				sb.WriteByte(byte(v))
				l.i += 3
			case e >= '0' && e <= '9':
				j := l.i
				for j < len(l.s) && j < l.i+3 && l.s[j] >= '0' && l.s[j] <= '9' {
					j++
				}
				v, err := strconv.ParseUint(l.s[l.i:j], 8, 16)
				if err != nil || v > 255 {
					l.err = textError("Invalid character escape")
					return vxTok{kind: '?'}
				}
				sb.WriteByte(byte(v))
				l.i = j
			default:
				l.err = textError("Invalid character escape")
				return vxTok{kind: '?'}
			}
		default:
			sb.WriteByte(c)
			l.i++
			continue
		}
		run = l.i
	}
	l.err = errors.New("syntax error, unexpected end of file")
	return vxTok{kind: '?'}
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

// parseVarExpand follows var_expand_program_create.
func parseVarExpand(s string) ([]vxProgram, error) {
	l := &vxLexer{s: s}
	var progs []vxProgram
	addLiteral := func(t string) {
		if n := len(progs); n > 0 && progs[n-1].literal {
			progs[n-1].text += t
			return
		}
		progs = append(progs, vxProgram{literal: true, text: t})
	}
	for {
		t := l.top()
		switch t.kind {
		case 0:
			return progs, nil
		case 'V':
			addLiteral(t.s)
		case '%':
			addLiteral("%")
		case 'O':
			stmts, err := l.filterList()
			if err != nil {
				return nil, err
			}
			progs = append(progs, vxProgram{stmts: stmts})
		}
	}
}

func (l *vxLexer) next() vxTok {
	t := l.expr()
	if l.err != nil {
		return vxTok{kind: '?'}
	}
	return t
}

// filterList reads filter ("|" filter)* "}".
func (l *vxLexer) filterList() ([]vxStmt, error) {
	var stmts []vxStmt
	t := l.next()
	for {
		// filter: func math_list, or empty
		if t.kind == 'N' {
			st := vxStmt{fn: t.s}
			t = l.next()
			if t.kind == '(' {
				args, err := l.arguments()
				if err != nil {
					return nil, err
				}
				st.args = args
				t = l.next()
			}
			stmts = append(stmts, st)
			if strings.IndexByte("+-*/%", t.kind) >= 0 && t.kind != 0 {
				return nil, errors.New("arithmetic is not supported by dovproxy")
			}
		} else if t.kind == '0' || strings.IndexByte("+-*/%", t.kind) >= 0 && t.kind != 0 {
			return nil, errors.New("arithmetic is not supported by dovproxy")
		}
		switch t.kind {
		case '|':
			t = l.next()
		case '}':
			return stmts, nil
		default:
			if l.err != nil {
				return nil, l.err
			}
			return nil, errors.New("syntax error")
		}
	}
}

// arguments reads argument ("," argument)* ")".
func (l *vxLexer) arguments() ([]vxArg, error) {
	var args []vxArg
	for {
		t := l.next()
		var a vxArg
		switch t.kind {
		case 'V':
			a = vxArg{kind: vxString, s: t.s}
		case 'N':
			nt := l.next()
			if nt.kind == '=' {
				v := l.next()
				switch v.kind {
				case 'V':
					a = vxArg{key: t.s, kind: vxString, s: v.s}
				case 'N':
					a = vxArg{key: t.s, kind: vxVar, s: v.s}
				case '0', '-':
					n, err := l.number(v)
					if err != nil {
						return nil, err
					}
					a = vxArg{key: t.s, kind: vxInt, n: n}
				default:
					return nil, errors.New("syntax error")
				}
				t = l.next()
			} else {
				a = vxArg{kind: vxVar, s: t.s}
				t = nt
			}
			args = append(args, a)
			goto sep
		case '0', '-':
			n, err := l.number(t)
			if err != nil {
				return nil, err
			}
			a = vxArg{kind: vxInt, n: n}
		default:
			return nil, errors.New("syntax error")
		}
		args = append(args, a)
		t = l.next()
	sep:
		switch t.kind {
		case ',':
			continue
		case ')':
			return args, nil
		}
		return nil, errors.New("syntax error")
	}
}

func (l *vxLexer) number(t vxTok) (int64, error) {
	neg := false
	if t.kind == '-' {
		neg = true
		t = l.next()
		if t.kind != '0' {
			return 0, errors.New("syntax error")
		}
	}
	s := t.s
	if neg {
		s = "-" + s
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, textError("Not a number")
	}
	return n, nil
}

// vxFilters are the filters dovproxy ports.
var vxFilters = map[string]bool{filterLookup: true, "literal": true, filterLower: true, filterUpper: true, "default": true,
	filterUsername: true, filterDomain: true}

// vxVariables is login_var_expand_empty_tab in login-common/client-common.c.
var vxVariables = map[string]bool{varUser: true, varProtocol: true, varLocalIP: true, varRemoteIP: true,
	"mechanism": true, varLocalPort: true, varRemotePort: true, varSecured: true, "ssl_security": true, "mail_pid": true,
	varSession: true, "real_local_ip": true, "real_remote_ip": true, "real_local_port": true, "real_remote_port": true,
	varOriginalUser: true, varAuthUser: true, "listener": true, varLocalName: true, "ssl_ja3": true, "ssl_ja3_hash": true,
	"ssl_client_cert_fp": true, "ssl_client_cert_pubkey_fp": true}

// vxProviders are the providers dovproxy ports, with the keys it knows; nil knows any key.
var vxProviders = map[string]map[string]bool{
	"event":     nil,
	"generate":  {"guid": true, "guid128": true, "uuid": true, "uuid:record": true, "uuid:compact": true, "uuid:microsoft": true},
	provSystem:  {sysHostname: true, "os": true, "os-version": true, "cpu_count": true},
	provDovecot: {"name": true, "version": true, "support-url": true, "support-email": true, "revision": true},
	"date":      {"year": true, "month": true, "day": true},
	"time":      {"hour": true, "min": true, "minute": true, "sec": true, "second": true, "us": true, "usec": true, "unix": true},
	"passdb":    nil,
}

// vxDovecotFilters are the filters of Dovecot 2.4.5's lib-var-expand, in
// expansion-filter.c.
var vxDovecotFilters = func() map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(`lookup literal calculate concat upper lower hash md5 sha1 sha256 sha384 sha512
		base64 unbase64 hex unhex hexlify unhexlify default reverse truncate substr ldap_dn if regexp lenumber
		benumber index username domain list lfill rfill text encrypt decrypt switch escape safe epoch from_epoch
		date iso8601`) {
		m[f] = true
	}
	return m
}()

// vxRefused is a variable dovproxy does not have: the env and process providers and
// home, which come from a login process's environment and ids.
func vxRefused(name string) bool {
	prov, _, _ := strings.Cut(name, ":")
	return name == varHome || prov == "env" && name != prov || prov == "process" && name != prov
}

// vxNotPorted is dovproxy's text for the first variable dovproxy does not have or the
// first of Dovecot's filters in progs that dovproxy does not port, or "". A first name
// that is a variable is looked up and runs no filter. With ownHome, home is a variable
// like any other.
func vxNotPorted(progs []vxProgram, ownHome bool) string {
	names, _ := vxProgNames(progs)
	for _, n := range names {
		if vxRefused(n) && (n != varHome || !ownHome) {
			return fmt.Sprintf("%%{%s} is not supported by dovproxy", n)
		}
	}
	for _, p := range progs {
		for i, st := range p.stmts {
			if i == 0 && st.args == nil && vxKnownName(st.fn) {
				continue
			}
			if vxDovecotFilters[st.fn] && !vxFilters[st.fn] {
				return fmt.Sprintf("filter '%s' is not supported by dovproxy", st.fn)
			}
		}
	}
	return ""
}

// VarExpandCheck parses a setting's value and fails for a filter or arithmetic
// dovproxy does not port. An unknown variable or function fails in the expansion, as in
// Dovecot.
func VarExpandCheck(setting, value string) error { return varExpandCheck(setting, value, false) }

// LMTPVarExpandCheck is VarExpandCheck for a setting Dovecot's lmtp reads, whose tables
// decide on home themselves.
func LMTPVarExpandCheck(setting, value string) error { return varExpandCheck(setting, value, true) }

// LMTPAnyVarExpandCheck is LMTPVarExpandCheck for a string Dovecot's lmtp reads that
// dovproxy has no use for: a filter dovproxy does not port passes after the first
// statement, and so does a process or env variable lib-var-expand never fails for, with
// no filter after it. A first statement with arguments runs as a function in Dovecot.
func LMTPAnyVarExpandCheck(setting, value string) error {
	progs, err := parseVarExpand(value)
	if err != nil {
		return fmt.Errorf("%s: %w", setting, err)
	}
	for _, p := range progs {
		if len(p.stmts) > 0 {
			if st := p.stmts[0]; st.args != nil && vxDovecotFilters[st.fn] && !vxFilters[st.fn] {
				return fmt.Errorf("%s: filter '%s' is not supported by dovproxy", setting, st.fn)
			}
		}
		names, _ := vxProgNames([]vxProgram{p})
		bare := len(p.stmts) == 1 && p.stmts[0].args == nil && vxAnyValue(p.stmts[0].fn)
		for _, n := range names {
			if vxRefused(n) && n != varHome && !bare {
				return fmt.Errorf("%s: %%{%s} is not supported by dovproxy", setting, n)
			}
		}
	}
	return nil
}

func varExpandCheck(setting, value string, ownHome bool) error {
	progs, err := parseVarExpand(value)
	if err != nil {
		return fmt.Errorf("%s: %w", setting, err)
	}
	if msg := vxNotPorted(progs, ownHome); msg != "" {
		return fmt.Errorf("%s: %s", setting, msg)
	}
	return nil
}

// vxUnported is a doveconf.NotPorted error for a filter or arithmetic dovproxy does
// not port. Anything else passes: the expansion fails as lib-var-expand does.
func vxUnported(setting, value string) error {
	progs, err := parseVarExpand(value)
	if err != nil {
		if strings.Contains(err.Error(), "by dovproxy") {
			return &doveconf.NotPorted{Msg: fmt.Sprintf("%s: %v", setting, err)}
		}
		return nil
	}
	if msg := vxNotPorted(progs, false); msg != "" {
		return &doveconf.NotPorted{Msg: fmt.Sprintf("%s: %s", setting, msg)}
	}
	return nil
}

func vxKnownName(n string) bool {
	if prov, key, ok := strings.Cut(n, ":"); ok {
		keys, known := vxProviders[prov]
		return known && (keys == nil || keys[key])
	}
	return vxVariables[n]
}

// vxNames are the variables value reads. dynamic is a lookup() whose name is itself a
// variable, so any variable may be read.
func vxNames(value string) (names []string, dynamic bool) {
	progs, _ := parseVarExpand(value)
	return vxProgNames(progs)
}

func vxProgNames(progs []vxProgram) (names []string, dynamic bool) {
	for _, p := range progs {
		for i, st := range p.stmts {
			if i == 0 && !vxFilters[st.fn] {
				names = append(names, st.fn)
				continue
			}
			for j, a := range st.args {
				switch {
				case a.kind == vxVar:
					names = append(names, a.s)
					if st.fn == filterLookup && j == 0 {
						dynamic = true
					}
				case st.fn == filterLookup && j == 0 && a.kind == vxString:
					names = append(names, a.s)
				}
			}
		}
	}
	return names, dynamic
}

// vxLoadTime is a variable with one value for the life of the config in a login
// process: the system and dovecot providers.
func vxLoadTime(name string) bool {
	prov, _, _ := strings.Cut(name, ":")
	return (prov == provSystem || prov == provDovecot) && strings.Contains(name, ":")
}

// varExpand expands value with the variables vars gives, as var_expand_program_execute does.
func varExpand(value string, vars map[string]string) (string, error) {
	progs, err := parseVarExpand(value)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	for _, p := range progs {
		if p.literal {
			out.WriteString(p.text)
			continue
		}
		if len(p.stmts) == 0 {
			continue
		}
		res, err := vxRun(p.stmts, vars)
		if err != nil {
			return "", err
		}
		out.WriteString(res)
	}
	return out.String(), nil
}

// vxPassdb in a variable table is login-common's passdb provider, which only a
// client's expansion has.
const vxPassdb = "\x00passdb"

// vxUserdb in a variable table is mail-storage-service's userdb provider, which gives
// an empty value for any field when there are no userdb fields.
const vxUserdb = "\x00userdb"

// vxOwnHome in a variable table makes home one of its variables, there or not, as in
// the tables of Dovecot's lmtp.
const vxOwnHome = "\x00home"

// vxRefusedError ends an expansion at once: a default() does not clear it.
type vxRefusedError struct{ name string }

func (e vxRefusedError) Error() string {
	return fmt.Sprintf("%%{%s} is not supported by dovproxy", e.name)
}

// vxAny in a variable table lets a value dovproxy has no use for read the process and
// env variables lib-var-expand never fails for, and pass a filter dovproxy does not port
// its input.
const vxAny = "\x00any"

// vxAnyValue is a process or env variable lib-var-expand never fails for.
func vxAnyValue(name string) bool {
	prov, key, ok := strings.Cut(name, ":")
	return ok && (prov == "env" && key != "" || prov == "process" && (key == "pid" || key == "uid" || key == "gid"))
}

func vxLookup(name string, vars map[string]string) (string, error) {
	if _, any := vars[vxAny]; any && vxAnyValue(name) {
		return "", nil
	}
	if _, own := vars[vxOwnHome]; vxRefused(name) && (name != varHome || !own) {
		return "", vxRefusedError{name}
	}
	if prov, key, ok := strings.Cut(name, ":"); ok {
		var v string
		var err error
		switch prov {
		case "passdb":
			if _, ok := vars[vxPassdb]; !ok {
				return "", textError(fmt.Sprintf("Unsupported prefix '%s'", prov))
			}
			// client_var_expand_func_passdb: the first auth_passdb_args entry "key=".
			return vars[name], nil
		case "userdb":
			if _, ok := vars[vxUserdb]; !ok {
				return "", textError(fmt.Sprintf("Unsupported prefix '%s'", prov))
			}
			return "", nil
		case "event":
			var ok bool
			if v, ok = vars[name]; !ok {
				err = textError(fmt.Sprintf("No such field '%s' in event", key))
			}
		case provSystem, provDovecot, "date", "time", "generate":
			v, err = vxProvide(prov, key, vars)
		default:
			return "", textError(fmt.Sprintf("Unsupported prefix '%s'", prov))
		}
		if err != nil {
			// call_value_provider prefixes a provider's error with its name.
			return "", fmt.Errorf("%s: %w", prov, err)
		}
		return v, nil
	}
	if e, ok := vars["!"+name]; ok {
		return "", errors.New(e)
	}
	if v, ok := vars[name]; ok {
		return v, nil
	}
	return "", textError(fmt.Sprintf("Unknown variable '%s'", name))
}

func vxProvide(prov, key string, vars map[string]string) (string, error) {
	now := time.Now()
	switch prov + ":" + key {
	case "generate:guid":
		return guidGenerate(), nil
	case "generate:guid128":
		g := guid128Generate()
		return hex.EncodeToString(g[:]), nil
	case "generate:uuid", "generate:uuid:record", "generate:uuid:compact", "generate:uuid:microsoft":
		u, err := uuid.NewRandom()
		if err != nil {
			return "", err
		}
		switch key {
		case "uuid:compact":
			return hex.EncodeToString(u[:]), nil
		case "uuid:microsoft":
			return "{" + u.String() + "}", nil
		}
		return u.String(), nil
	case "system:hostname":
		return hostname, nil
	case "system:os", "system:os-version":
		var u unix.Utsname
		if err := unix.Uname(&u); err != nil {
			return "", err
		}
		f := u.Sysname[:]
		if key == "os-version" {
			f = u.Release[:]
		}
		return unix.ByteSliceToString(f), nil
	case "system:cpu_count":
		return strconv.Itoa(runtime.NumCPU()), nil
	case "dovecot:name":
		return "Dovecot", nil
	case "dovecot:version":
		return "2.4.5", nil
	case "dovecot:support-url":
		return "https://www.dovecot.org/", nil
	case "dovecot:support-email":
		return "dovecot@dovecot.org", nil
	case "dovecot:revision":
		return "0cbb641e3e", nil
	case "date:year":
		return now.Format("2006"), nil
	case "date:month":
		return now.Format("01"), nil
	case "date:day":
		return now.Format("02"), nil
	case "time:hour":
		return now.Format("15"), nil
	case "time:min", "time:minute":
		return now.Format("04"), nil
	case "time:sec", "time:second":
		return now.Format("05"), nil
	case "time:us", "time:usec":
		return strconv.Itoa(now.Nanosecond() / 1000), nil
	case "time:unix":
		ns := now.UnixNano()
		return fmt.Sprintf("%d.%09d", ns/1e9, ns%1e9), nil
	}
	return "", textError(fmt.Sprintf("Unsupported field '%s'", key))
}

// vxRun follows var_expand_execute_stmt for one filter list, with the parameter
// checks of each filter in expansion-filter.c.
func vxRun(stmts []vxStmt, vars map[string]string) (string, error) {
	transfer, set := "", false
	var stateDelayed error
	for i, st := range stmts {
		var delayed error
		if i == 0 {
			v, err := vxLookup(st.fn, vars)
			if err == nil {
				transfer, set = v, true
				continue
			}
			if errors.As(err, new(vxRefusedError)) {
				return "", err
			}
			set = false
			delayed = err
		}
		if !vxFilters[st.fn] {
			if _, any := vars[vxAny]; i != 0 && any && vxDovecotFilters[st.fn] {
				for _, a := range st.args {
					if a.kind != vxVar {
						continue
					}
					if _, err := vxLookup(a.s, vars); err != nil {
						set = false
						if stateDelayed != nil {
							return "", stateDelayed
						}
						stateDelayed = fmt.Errorf("%s: %w", st.fn, err)
						break
					}
				}
				continue
			}
			if i != 0 {
				return "", textError(fmt.Sprintf("No such function '%s'", st.fn))
			}
			stateDelayed = delayed
			continue
		}
		err := vxFilter(st, vars, &transfer, &set)
		delayed = nil
		if errors.As(err, new(vxRefusedError)) {
			return "", fmt.Errorf("%s: %w", st.fn, err)
		}
		if err != nil {
			set = false
			if stateDelayed != nil {
				return "", stateDelayed
			}
			delayed = fmt.Errorf("%s: %w", st.fn, err)
		}
		stateDelayed = delayed
	}
	if !set {
		if stateDelayed == nil {
			stateDelayed = textError("No value")
		}
		return "", stateDelayed
	}
	return transfer, nil
}

// vxFilter runs one of the filters dovproxy ports.
func vxFilter(st vxStmt, vars map[string]string, transfer *string, set *bool) error {
	anyOrVar := func(a vxArg) (string, error) {
		switch a.kind {
		case vxVar:
			return vxLookup(a.s, vars)
		case vxInt:
			return strconv.FormatInt(a.n, 10), nil
		}
		return a.s, nil
	}
	switch st.fn {
	case filterLookup:
		if st.args == nil {
			return textError("Missing name to lookup")
		}
		if st.args[0].key != "" {
			return textError(fmt.Sprintf("Unsupported key '%s'", st.args[0].key))
		}
		*set = false
		var name string
		switch a := st.args[0]; a.kind {
		case vxVar:
			v, err := vxLookup(a.s, vars)
			if err != nil {
				return err
			}
			name = v
		case vxInt:
			return fmt.Errorf("%d is not a string", a.n)
		default:
			name = a.s
		}
		v, err := vxLookup(name, vars)
		if err != nil {
			return err
		}
		*transfer, *set = v, true
	case "literal":
		if st.args == nil {
			return textError("Missing parameters")
		}
		if st.args[0].key != "" {
			return textError(fmt.Sprintf("Unsupported key '%s'", st.args[0].key))
		}
		v, err := anyOrVar(st.args[0])
		if err != nil {
			return err
		}
		*transfer, *set = v, true
	case "default":
		if *set && *transfer != "" {
			return nil
		}
		v := ""
		if st.args != nil {
			if st.args[0].key != "" {
				return textError(fmt.Sprintf("Unsupported key '%s'", st.args[0].key))
			}
			var err error
			if v, err = anyOrVar(st.args[0]); err != nil {
				return err
			}
			if len(st.args) > 1 {
				return textError("Too many positional parameters")
			}
		}
		*transfer, *set = v, true
	case filterLower, filterUpper, filterUsername, filterDomain:
		if st.args != nil {
			if st.args[0].key != "" {
				return textError(fmt.Sprintf("Unsupported key '%s'", st.args[0].key))
			}
			return textError("Too many positional parameters")
		}
		if !*set {
			return errors.New("No value to " + map[string]string{filterLower: "lower", filterUpper: "upper",
				filterUsername: "get username from", filterDomain: "get domain from"}[st.fn])
		}
		switch st.fn {
		case filterLower:
			*transfer = doveconf.ASCIILower(*transfer)
		case filterUpper:
			b := []byte(*transfer)
			for i, c := range b {
				if c >= 'a' && c <= 'z' {
					b[i] = c - ('a' - 'A')
				}
			}
			*transfer = string(b)
		case filterUsername:
			*transfer, _, _ = strings.Cut(*transfer, "@")
		case filterDomain:
			_, *transfer, _ = strings.Cut(*transfer, "@")
		}
	}
	return nil
}

// utf8CharN is uni_utf8_get_char_n on a C string: the length of the UTF-8 character
// at the start of b, 0 when it runs past size bytes, -1 when it is invalid. The string
// ends with a NUL after b.
func utf8CharN(b string, size int) int {
	c := b[0]
	if c < 0x80 {
		return 1
	}
	var n int
	switch {
	case c < 0xc2:
		return -1
	case c < 0xe0:
		n = 2
	case c < 0xf0:
		n = 3
	case c < 0xf8:
		n = 4
	case c < 0xfc:
		n = 5
	case c < 0xfe:
		n = 6
	default:
		return -1
	}
	chr := uint32(c) & (0xff >> (n + 1))
	l, ret := n, n
	if n > size {
		l, ret = size, 0
	}
	for i := 1; i < l; i++ {
		if i >= len(b) || b[i]&0xc0 != 0x80 {
			return -1
		}
		chr = chr<<6 | uint32(b[i]&0x3f)
	}
	if chr >= 0xd800 && chr <= 0xdfff || chr > 0x10ffff {
		return -1
	}
	if ret > 0 && chr < [...]uint32{0, 0, 0x80, 0x800, 0x10000, 0x200000, 0x4000000}[n] {
		return -1
	}
	return ret
}

// strSanitize is str_sanitize: control characters and invalid UTF-8 become '?', and a
// value longer than max bytes is cut to max-3 bytes on a character boundary and "...".
func strSanitize(src string, max int) string {
	if i := strings.IndexByte(src, 0); i >= 0 {
		src = src[:i]
	}
	var sb strings.Builder
	i := 0
	for i < max && i < len(src) {
		n := utf8CharN(src[i:], max-i)
		if n == 0 {
			break
		}
		if n < 0 {
			sb.WriteByte('?')
			i++
			continue
		}
		if src[i] < 32 || src[i] == 127 {
			sb.WriteByte('?')
		} else {
			sb.WriteString(src[i : i+n])
		}
		i += n
	}
	if i < len(src) {
		out := sb.String()
		if max < 3 {
			return "..."
		}
		for len(out) > max-3 {
			out = out[:utf8Truncate(out, len(out)-1)]
		}
		return out + "..."
	}
	return sb.String()
}

// utf8Truncate is uni_utf8_data_truncate.
func utf8Truncate(data string, max int) int {
	if max >= len(data) {
		return len(data)
	}
	if max == 0 {
		return 0
	}
	if data[max]&0x80 == 0 {
		return max
	}
	for max > 0 && data[max-1]&0xc0 == 0x80 {
		max--
	}
	if max > 0 && data[max-1]&0xc0 == 0xc0 {
		max--
	}
	return max
}

var guidMu sync.Mutex
var guidTS, guid128TS time.Time

// guidGenerate is guid_generate: the time of the first call, one nanosecond more for
// each later one, the pid and the host name.
func guidGenerate() string {
	guidMu.Lock()
	defer guidMu.Unlock()
	if guidTS.IsZero() {
		guidTS = time.Now()
	} else {
		guidTS = guidTS.Add(time.Nanosecond)
	}
	return fmt.Sprintf("%08x%08x.%x.%s", guidTS.Nanosecond(), guidTS.Unix(), os.Getpid(), hostname)
}

// guid128Generate is guid_128_generate: the time, the pid and the last four bytes of
// the SHA-1 of the host name.
func guid128Generate() [16]byte {
	guidMu.Lock()
	defer guidMu.Unlock()
	now := time.Now().Truncate(time.Microsecond)
	if guid128TS.IsZero() || now.After(guid128TS) {
		guid128TS = now
	} else {
		guid128TS = guid128TS.Add(time.Nanosecond)
	}
	var g [16]byte
	binary.LittleEndian.PutUint32(g[0:], uint32(int64(guid128TS.Nanosecond())&0xffffffff))
	binary.LittleEndian.PutUint32(g[4:], uint32(guid128TS.Unix()&0xffffffff))
	binary.LittleEndian.PutUint32(g[8:], uint32(int64(os.Getpid())&0xffffffff))
	h := sha1.Sum([]byte(hostname)) //nolint:gosec // Dovecot's guid128 takes SHA-1 of the hostname
	copy(g[12:], h[len(h)-4:])
	return g
}

// MasterExpand is settings_get's expansion of a setting the master reads: only the
// providers lib-var-expand has built in and an event with protocol "master". An expansion
// dovproxy does not port is a doveconf.NotPorted error.
func MasterExpand(setting, value string) (string, error) {
	if err := vxUnported(setting, value); err != nil {
		return "", err
	}
	return varExpand(value, map[string]string{varEventProtocol: "master"})
}

// StartupExpand expands a master_service setting as master_service_settings_read does in
// each login process at startup: lib-var-expand's own providers and an event with only
// the protocol field. The error is Dovecot's, or dovproxy's own for an expansion it does
// not port.
func StartupExpand(setting, value, proto string) (string, error) {
	if err := vxUnported(setting, value); err != nil {
		return "", err
	}
	v, err := varExpand(value, map[string]string{varEventProtocol: proto})
	if err != nil {
		return "", fmt.Errorf("master_service settings: Failed to parse configuration: Failed to expand %s setting variables: %w", setting, err)
	}
	return v, nil
}

// HAProxyExpand expands haproxy_trusted_networks with StartupExpand.
func HAProxyExpand(value, proto string) (string, error) {
	return StartupExpand("haproxy_trusted_networks", value, proto)
}
