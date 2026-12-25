package doveadm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"dovproxy/internal/fanout"
	"dovproxy/internal/route"
)

// maxBody bounds a request body and a backend's response.
var maxBody int64 = 64 << 20

type connKey struct{}

// connListener hands the connections Serve accepted to the HTTP server.
type connListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *connListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *connListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *connListener) Addr() net.Addr { return &net.TCPAddr{} }

func (p *Proxy) serveHTTP(c *peekedConn) {
	p.hmu.Lock()
	if p.closed {
		p.hmu.Unlock()
		_ = c.Close()
		return
	}
	if p.http == nil {
		p.ln = &connListener{ch: make(chan net.Conn), done: make(chan struct{})}
		p.http = &http.Server{Handler: p, ReadHeaderTimeout: writeTimeout, ReadTimeout: commandTimeout,
			ErrorLog:    slog.NewLogLogger(p.Log.Handler(), slog.LevelWarn),
			ConnContext: func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) }}
		go func(srv *http.Server, ln net.Listener) { _ = srv.Serve(ln) }(p.http, p.ln)
	}
	ln := p.ln
	p.hmu.Unlock()
	select {
	case ln.ch <- c:
	case <-ln.done:
		_ = c.Close()
	}
}

// mounts is what GET / lists, doveadm_http_server_mounts.
const mounts = `[{"method":"OPTIONS","path":"*"},{"method":"GET","path":"/"},{"method":"GET","path":"/doveadm/v1"},{"method":"POST","path":"/doveadm/v1"}]`

// ServeHTTP serves the doveadm HTTP API as client-connection-http.c does: every
// response closes the connection.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cfg := p.config()
	var local, remote netip.Addr
	var pr peer
	if pc, ok := r.Context().Value(connKey{}).(*peekedConn); ok {
		local, remote = pc.local, pc.remote
		pr = peer{sockAddrPort(pc.LocalAddr()), sockAddrPort(pc.RemoteAddr())}
	}
	w.Header().Set("Connection", "close")
	if cfg == nil {
		failText(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	rw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	defer func() {
		p.Log.Info("doveadm http", "rip", ipString(remote), "method", r.Method, "path", r.URL.Path, "status", rw.status)
	}()
	switch {
	case r.Method == http.MethodOptions:
		rw.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && r.URL.Path == "/":
		if p.authorize(rw, r, cfg, local, remote) {
			writeJSON(rw, []byte(mounts))
		}
	case r.Method == http.MethodGet && r.URL.Path == "/doveadm/v1":
		if p.authorize(rw, r, cfg, local, remote) {
			p.commandList(r.Context(), rw, cfg)
		}
	case r.Method == http.MethodPost && r.URL.Path == "/doveadm/v1":
		if p.authorize(rw, r, cfg, local, remote) {
			p.post(context.WithoutCancel(r.Context()), rw, r, cfg, cfg.Secrets(local, remote), pr)
		}
	default:
		failText(rw, http.StatusNotFound, "Path Not Found")
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the connection, so write deadlines apply.
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// failText is http_server_request_fail_text: a text/plain body of the text and CRLF.
func failText(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text+"\r\n")
}

func writeJSON(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if http.NewResponseController(w).SetWriteDeadline(time.Now().Add(writeTimeout)) != nil {
		return
	}
	_, _ = w.Write(body)
}

// authorize is doveadm_http_server_authorize_request. Whether any authentication is
// set up, and whether the challenge offers X-Dovecot-API, follow the settings outside
// every filter, as the doveadm server reads doveadm_settings at startup; the secrets
// checked are the connection's.
func (p *Proxy) authorize(w http.ResponseWriter, r *http.Request, cfg *Config, local, remote netip.Addr) bool {
	sec := cfg.Secrets(local, remote)
	global := cfg.Secrets(netip.Addr{}, netip.Addr{})
	if global.APIKey == "" && sec.Password == "" {
		p.Log.Error("doveadm http: No authentication defined in configuration. Add API key or password", "rip", ipString(remote))
		failText(w, http.StatusInternalServerError, "Internal Server Error")
		return false
	}
	ok := false
	if h := r.Header.Get("Authorization"); h != "" {
		scheme, data, parsed := credentials(h)
		switch {
		case !parsed:
		case asciiEqualFold(scheme, "Basic"):
			if sec.Password == "" {
				p.Log.Error("doveadm http: Invalid authentication attempt to HTTP API: Basic authentication scheme not enabled", "rip", ipString(remote))
				break
			}
			if ok = secretEqual(base64.StdEncoding.EncodeToString([]byte("doveadm:"+sec.Password)), data); !ok {
				p.Log.Error("doveadm http: Invalid authentication attempt to HTTP API (using Basic authentication scheme)", "rip", ipString(remote))
			}
		case asciiEqualFold(scheme, "X-Dovecot-API"):
			if sec.APIKey == "" {
				p.Log.Error("doveadm http: Invalid authentication attempt to HTTP API: X-Dovecot-API authentication scheme not enabled", "rip", ipString(remote))
				break
			}
			if ok = secretEqual(data, base64.StdEncoding.EncodeToString([]byte(sec.APIKey))); !ok {
				p.Log.Error("doveadm http: Invalid authentication attempt to HTTP API (using X-Dovecot-API authentication scheme)", "rip", ipString(remote))
			}
		default:
			p.Log.Error("doveadm http: Unsupported authentication scheme to HTTP API", "rip", ipString(remote), "scheme", sanitize(scheme, 128))
		}
	}
	if !ok {
		if global.APIKey != "" {
			w.Header().Add("WWW-Authenticate", "X-Dovecot-API")
		}
		if sec.Password != "" {
			w.Header().Add("WWW-Authenticate", `Basic Realm="doveadm"`)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}
	return ok
}

// commandList answers GET /doveadm/v1 with the first backend's list that answers, since
// the commands are the backends'.
func (p *Proxy) commandList(ctx context.Context, w http.ResponseWriter, cfg *Config) {
	for _, b := range cfg.backends() {
		status, body, err := backendHTTP(ctx, cfg, b, http.MethodGet, nil)
		if err == nil && status == http.StatusOK {
			writeJSON(w, body)
			return
		}
		p.Log.Warn("doveadm http: backend did not list its commands", "backend", b.ID, "status", status, "err", err)
	}
	failText(w, http.StatusInternalServerError, "Internal server error")
}

// backendHTTP sends one request to b's doveadm HTTP API, authenticated with the secret
// the backend evaluates for this connection's addresses.
func backendHTTP(ctx context.Context, cfg *Config, b route.Backend, method string, body []byte) (int, []byte, error) {
	status, _, out, err := backendHTTPType(ctx, cfg, b, method, body)
	return status, out, err
}

// errTooLarge is a backend answer over maxBody. It is no temporary failure: the same
// command gets the same answer again.
var errTooLarge = errors.New("the backend's answer is larger than the proxy takes")

// exFailure is the exit code of a user whose answer the proxy could not take.
const exFailure = 1

func backendHTTPType(ctx context.Context, cfg *Config, b route.Backend, method string, body []byte) (int, string, []byte, error) {
	if cfg.HTTPPort == 0 {
		return 0, "", nil, errNoListener
	}
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	addr := net.JoinHostPort(b.Address, strconv.Itoa(cfg.HTTPPort))
	c, err := (&net.Dialer{Timeout: cfg.Connect}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, "", nil, err
	}
	sec := cfg.Secrets(sockAddr(c.RemoteAddr()), sockAddr(c.LocalAddr()))
	var auth string
	switch {
	case sec.Password != "":
		auth = "Basic " + base64.StdEncoding.EncodeToString([]byte("doveadm:"+sec.Password))
	case sec.APIKey != "":
		auth = "X-Dovecot-API " + base64.StdEncoding.EncodeToString([]byte(sec.APIKey))
	default:
		_ = c.Close()
		return 0, "", nil, errors.New("neither doveadm_password nor doveadm_api_key is set for the backend")
	}
	used := false
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(context.Context, string, string) (net.Conn, error) {
		if used {
			return nil, errors.New("one connection per request")
		}
		used = true
		return c, nil
	}}
	defer tr.CloseIdleConnections()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+addr+"/doveadm/v1", rd)
	if err != nil {
		_ = c.Close()
		return 0, "", nil, err
	}
	req.Header.Set("Authorization", auth)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		_ = c.Close()
		return 0, "", nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err == nil && int64(len(out)) > maxBody {
		err = errTooLarge
	}
	return resp.StatusCode, resp.Header.Get("Content-Type"), out, err
}

// httpCmd is one command of a request: [name, {params}, id].
type httpCmd struct {
	raw    json.RawMessage
	name   string
	params []httpParam
	id     string
	// known is false for a command that is neither a mail command nor who or kick.
	known bool
	// mail is the mail command's name, "" for any other command.
	mail string
	// invalid is a parameter the doveadm server answers with an invalidRequest result.
	invalid bool
	// crash is where the server's process stops on the command's values, which get an
	// invalidRequest result there.
	crash crashStage
	// none is an unknown command with nothing after its name at the end of the request,
	// which gets no result.
	none bool
}

type httpParam struct {
	key string
	val json.RawMessage
}

type badRequest string

func (e badRequest) Error() string { return string(e) }

// jsonSpace is the white space JSON allows between tokens.
const jsonSpace = " \t\r\n"

// requestReader reads a request's commands one at a time, as
// doveadm_http_server_json_parse_v1 reads them, with the texts it fails with. The
// doveadm server runs each command as soon as it has read it, so an error in a later
// command, or after the last one, ends the request after the commands before it ran.
// encoding/json reads the request, and scan finds the first error the doveadm server's
// JSON parser reports, so that a token that ends past it fails with its text.
type requestReader struct {
	body []byte
	dec  *json.Decoder
	cmds *Commands
	scan *jsonScan
	// remote is the client's address, which the error for a stream parameter over the
	// string limit names.
	remote string
}

// errRequestEnd is a body that ends right after a number, which the doveadm server's
// JSON parser takes as the end of the request.
var errRequestEnd = errors.New("the request ends after a number")

// errAbort is a request the doveadm server's process stops on: an unknown command with
// nothing after its name, followed by more than the end of the request.
var errAbort = errors.New("the doveadm server stops its process on this request")

func newRequestReader(body []byte, cmds *Commands, remote string) (*requestReader, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	r := &requestReader{body: body, dec: dec, cmds: cmds, scan: scanJSON(body), remote: remote}
	t, err := r.token()
	if err != nil {
		return nil, err
	}
	if t != json.Delim('[') {
		return nil, badRequest("JSON parse error: Root is not an array")
	}
	return r, nil
}

// jsonErr is the error for a read that failed or went past the first error the doveadm
// server's parser reports.
func (r *requestReader) jsonErr(err error) error {
	switch {
	case r.scan.msg != "":
		return badRequest("JSON parse error: " + r.scan.msg)
	case r.scan.numberEnd:
		return errRequestEnd
	case err == nil:
		return nil
	}
	return badRequest("JSON parse error: " + err.Error())
}

// past is whether a token or value that ends at end reaches the first error the doveadm
// server's parser reports. The parser ends a number only once it has read the
// character after it, so a number that ends where that read fails reaches the error.
func (r *requestReader) past(end int64, number bool) bool {
	return end > int64(r.scan.pos) || (number && r.scan.readErr && end == int64(r.scan.pos))
}

// token reads the next token.
func (r *requestReader) token() (json.Token, error) {
	t, err := r.dec.Token()
	if _, number := t.(json.Number); err != nil || r.past(r.dec.InputOffset(), number) {
		return nil, r.jsonErr(err)
	}
	return t, nil
}

// value reads the next value whole.
func (r *requestReader) value() (json.RawMessage, error) {
	var v json.RawMessage
	err := r.dec.Decode(&v)
	first := bytes.TrimLeft(v, jsonSpace)
	number := len(first) > 0 && (first[0] == '-' || (first[0] >= '0' && first[0] <= '9'))
	if err != nil || r.past(r.dec.InputOffset(), number) {
		return nil, r.jsonErr(err)
	}
	return v, nil
}

// next reads the next command. ok is false at the end of the request's array, with
// nothing but white space after it.
func (r *requestReader) next() (c httpCmd, ok bool, err error) {
	if !r.dec.More() {
		if _, err = r.token(); err != nil {
			return c, false, err
		}
		if err = r.jsonErr(nil); err != nil {
			return c, false, err
		}
		return c, false, nil
	}
	c, err = r.command()
	return c, true, err
}

func (r *requestReader) command() (httpCmd, error) {
	dec := r.dec
	from := dec.InputOffset()
	var c httpCmd
	t, err := r.token()
	if err != nil {
		return c, err
	}
	if t != json.Delim('[') {
		return c, badRequest("Command must be a JSON array")
	}
	if t, err = r.token(); err != nil {
		return c, err
	}
	name, ok := t.(string)
	if !ok {
		return c, badRequest("Command name must be a string")
	}
	c.name = name
	c.mail, _ = r.cmds.HTTP(name)
	c.known = c.mail != "" || ccdasEqual(cmdWho, name) || ccdasEqual(cmdKick, name)
	listed, isListed := listedCommand(name)
	if !c.known && !isListed {
		// Dovecot skips an unknown command's parameters and answers unknownMethod.
		// With nothing after the name it skips the command's "]" instead, which ends
		// the request when the request's own "]" follows, and stops its process
		// otherwise.
		if !dec.More() {
			if _, err = r.token(); err != nil {
				return c, err
			}
			if !dec.More() {
				c.none = true
				return c, nil
			}
			if _, err = r.token(); err != nil {
				return c, err
			}
			return c, errAbort
		}
		if _, err = r.value(); err != nil {
			return c, r.skipped(err)
		}
		return c, r.skipped(r.end(&c, from))
	}
	if t, err = r.token(); err != nil {
		return c, err
	}
	if t != json.Delim('{') {
		return c, badRequest("Parameters must be contained in a JSON object")
	}
	var ck *jsonCheck
	if def, ok := mailCommandParams[c.mail]; ok {
		ck = def.newJSONCheck()
	} else if def, ok := pluginCommand(c.mail); ok {
		ck = def.newJSONCheck()
	} else if c.mail != "" && !isListed {
		ck = pluginJSONCheck()
	}
	mail := ck != nil
	if !mail {
		ck = listed.newJSONCheck()
	}
	for dec.More() {
		t, err := r.token()
		if err != nil {
			return c, r.ascended(ck, err)
		}
		key, _ := t.(string)
		if ck != nil {
			if err = ck.key(key); err != nil {
				return c, err
			}
		}
		start := dec.InputOffset()
		var v json.RawMessage
		p, checked := ck.current()
		if checked && (p.typ == pIstream || p.typ == pArray) {
			err = r.listValue(p)
			v = bytes.TrimLeft(r.body[start:dec.InputOffset()], ":"+jsonSpace)
		} else {
			// The doveadm server's process stops on an object or an array here, so a
			// command that goes to a backend answers it as an unknown parameter and
			// never reaches one.
			if checked && c.known && r.container() {
				ck.refuse()
			}
			v, err = r.value()
			if err == nil && ck != nil {
				err = ck.value(v)
			}
		}
		if err != nil {
			return c, r.ascended(ck, err)
		}
		if checked {
			ck.record(p, v)
		}
		c.params = append(c.params, httpParam{key, v})
	}
	if _, err := r.token(); err != nil {
		return c, err
	}
	c.invalid = ck != nil && ck.invalid
	if c.mail != "" && !c.invalid {
		c.crash = crashAt(c.mail, ck.vals)
	}
	return c, r.end(&c, from)
}

// container is whether the value after a parameter's name is an object or an array.
func (r *requestReader) container() bool {
	t := bytes.TrimLeft(r.body[r.dec.InputOffset():], ":"+jsonSpace)
	return len(t) > 0 && (t[0] == '{' || t[0] == '[')
}

// skipped is the error of a read in what the doveadm server skips: an unknown command's
// parameters or the rest of its array, which it skips with json_istream_ignore, and the
// parameters it skips with json_istream_ascend. Both read to the end of what they skip,
// so a body that ends after a number there ends inside the innermost array or object.
func (r *requestReader) skipped(err error) error {
	if errors.Is(err, errRequestEnd) {
		return badRequest("JSON parse error: Encountered end of input inside " + r.scan.endInside)
	}
	return err
}

// ascended is the error of a read in a command's parameters, which is skipped's once the
// doveadm server skips the rest of them.
func (r *requestReader) ascended(ck *jsonCheck, err error) error {
	if ck.skipping() {
		return r.skipped(err)
	}
	return err
}

// listValue reads the value of a stream or array parameter one token at a time and
// checks its type at the first one, and each array item as it comes, as
// request_json_parse_param_value and request_json_parse_param_array do. A stream
// parameter's string is read as a stream once its first character is, so an error
// after that is the stream's.
func (r *requestReader) listValue(p param) error {
	start := r.dec.InputOffset()
	t, err := r.token()
	if err != nil {
		if p.typ == pIstream && r.scan.stream && int64(r.scan.pos) >= start {
			return badRequest("JSON parse error: read((seekable JSON string)) failed: read((JSON string parsed from " +
				r.remote + ")) failed: " + r.scan.msg)
		}
		return err
	}
	if _, ok := t.(string); ok {
		return nil
	}
	if p.typ == pIstream {
		return paramError(fmt.Sprintf("Parameter `%s' must be a string", p.name))
	}
	if t != json.Delim('[') {
		return paramError(fmt.Sprintf("Parameter `%s' must be string or array", p.name))
	}
	for {
		t, err := r.token()
		if err != nil {
			return err
		}
		if t == json.Delim(']') {
			return nil
		}
		if _, ok := t.(string); !ok {
			return paramError("Command parameter array can only containstring values")
		}
	}
}

// end reads a command's ID and the end of its array, and keeps the command's bytes,
// which began at from.
func (r *requestReader) end(c *httpCmd, from int64) error {
	t, err := r.token()
	if err != nil {
		return err
	}
	var ok bool
	if c.id, ok = t.(string); !ok {
		return badRequest("Command ID must be a string")
	}
	if t, err = r.token(); err != nil {
		return err
	}
	if t != json.Delim(']') {
		return badRequest("Unexpected JSON element at end of command")
	}
	c.raw = bytes.TrimLeft(r.body[from:r.dec.InputOffset()], ","+jsonSpace)
	return nil
}

// routing is how a command reaches the backends.
type routing struct {
	unknown  bool
	every    bool
	user     string
	mask     string
	all      bool
	fromFile bool
	list     []string
	fanout   bool
	consumed map[int]bool
	// userSet is a user parameter, which the server takes as the user's name even when
	// it is empty.
	userSet bool
}

// route reads the parameters doveadm_cmdv2_wrapper_parse_common_options reads, in its
// order: all-users, then user-file, then user, where a user with '*' or '?' is a mask.
func (c *httpCmd) route() (routing, error) {
	var rt routing
	if !c.known {
		rt.unknown = true
		return rt, nil
	}
	if ccdasEqual(c.name, cmdWho) || ccdasEqual(c.name, cmdKick) {
		rt.every = true
		return rt, nil
	}
	rt.consumed = map[int]bool{}
	found := map[string]int{}
	for i, p := range c.params {
		for _, name := range []string{"all-users", "user-file", paramUser} {
			if !ccdasEqual(name, p.key) {
				continue
			}
			if _, dup := found[name]; dup {
				return rt, badRequest(fmt.Sprintf("Parameter `%s' is duplicated", name))
			}
			found[name] = i
			rt.consumed[i] = true
		}
	}
	if i, ok := found["all-users"]; ok && jsonTrue(c.params[i].val) {
		rt.all, rt.fanout = true, true
		return rt, nil
	}
	if i, ok := found["user-file"]; ok {
		var s string
		if json.Unmarshal(c.params[i].val, &s) == nil {
			for _, l := range strings.Split(s, "\n") {
				if l = strings.TrimSuffix(l, "\r"); l != "" {
					rt.list = append(rt.list, l)
				}
			}
			rt.fanout, rt.fromFile = true, true
			return rt, nil
		}
	}
	if i, ok := found[paramUser]; ok {
		rt.userSet = true
		if s, _ := jsonText(c.params[i].val); s != "" {
			if strings.ContainsAny(s, "*?") {
				rt.mask, rt.fanout = s, true
			} else {
				rt.user = s
			}
		}
	}
	return rt, nil
}

func jsonTrue(v json.RawMessage) bool {
	var b bool
	if json.Unmarshal(v, &b) == nil {
		return b
	}
	var s string
	return json.Unmarshal(v, &s) == nil && s == boolTrue
}

// jsonString encodes s as json_ostream does, without HTML escapes.
func jsonString(s string) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

func errorResult(typ string, code int, id string) json.RawMessage {
	return json.RawMessage(`["error",{"type":` + string(jsonString(typ)) + `,"exitCode":` + strconv.Itoa(code) + `},` + string(jsonString(id)) + `]`)
}

func responseResult(rows []json.RawMessage, id string) json.RawMessage {
	var b bytes.Buffer
	b.WriteString(`["doveadmResponse",[`)
	for i, r := range rows {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(r)
	}
	b.WriteString(`],`)
	b.Write(jsonString(id))
	b.WriteByte(']')
	return b.Bytes()
}

// result is one command's result from a backend.
type result struct {
	raw  json.RawMessage
	ok   bool
	rows []json.RawMessage
	// list is false for a response whose value is not a list of rows, which passes
	// through for one user but cannot merge.
	list bool
	typ  string
	exit int
}

func parseResult(raw json.RawMessage) (result, error) {
	r := result{raw: raw}
	var parts []json.RawMessage
	if err := json.Unmarshal(raw, &parts); err != nil || len(parts) < 2 {
		return r, errors.New("the backend sent a result that is not [kind, value, id]")
	}
	var kind string
	_ = json.Unmarshal(parts[0], &kind)
	switch kind {
	case "doveadmResponse":
		r.ok = true
		r.list = json.Unmarshal(parts[1], &r.rows) == nil
	case "error":
		var e struct {
			Type     string `json:"type"`
			ExitCode int    `json:"exitCode"`
		}
		if err := json.Unmarshal(parts[1], &e); err != nil {
			return r, errors.New("the backend sent an error that does not parse")
		}
		r.typ, r.exit = e.Type, e.ExitCode
	default:
		return r, fmt.Errorf("the backend sent a result of kind %q", kind)
	}
	return r, nil
}

// backendRefused is a backend's 400 with a text body: a parameter value the doveadm
// server refuses for the whole request. The client gets that 400.
type backendRefused struct{ text string }

func (e *backendRefused) Error() string { return "the backend refused the request: " + e.text }

// runOne sends one command to b and returns its result.
func runOne(ctx context.Context, cfg *Config, b route.Backend, cmd []byte) (result, error) {
	status, ctype, body, err := backendHTTPType(ctx, cfg, b, http.MethodPost, append(append([]byte{'['}, cmd...), ']'))
	if err != nil {
		return result{}, err
	}
	if status == http.StatusBadRequest && strings.HasPrefix(ctype, "text/plain") {
		return result{}, &backendRefused{strings.TrimSuffix(string(body), "\r\n")}
	}
	if status != http.StatusOK {
		return result{}, fmt.Errorf("the backend answered HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(body, &elems); err != nil || len(elems) != 1 {
		return result{}, errors.New("the backend did not send one result")
	}
	return parseResult(elems[0])
}

// peer is a connection's socket addresses, which the userdb lookups get.
type peer struct{ local, remote netip.AddrPort }

func (p *Proxy) post(ctx context.Context, w http.ResponseWriter, r *http.Request, cfg *Config, sec Secrets, pr peer) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			failText(w, http.StatusRequestEntityTooLarge, "Request Entity Too Large")
			return
		}
		failText(w, http.StatusBadRequest, "Client disconnected")
		return
	}
	rd, err := newRequestReader(body, cfg.Commands, ipString(pr.remote.Addr()))
	if err != nil {
		failText(w, http.StatusBadRequest, err.Error())
		return
	}
	f := &spool{log: p.Log}
	defer func() { _ = f.Close() }()
	out := bufio.NewWriter(f)
	writeFailed := func(err error) {
		p.Log.Error("doveadm http: writing the response failed", "err", err)
		failText(w, http.StatusInternalServerError, "Internal Server Error")
	}
	if err = out.WriteByte('['); err != nil {
		writeFailed(err)
		return
	}
	lastExit := 0
	for i := 0; ; {
		c, more, err := rd.next()
		var pe paramError
		if errors.As(err, &pe) {
			p.Metrics.Command(cfg.Commands.HTTPLabel(c.name), "usage")
		}
		if errors.Is(err, errAbort) {
			p.Log.Warn("doveadm http: a request the doveadm server stops its process on", "command", sanitize(c.name, 128))
			if sw, ok := w.(*statusWriter); ok {
				sw.status = 0
			}
			panic(http.ErrAbortHandler)
		}
		if errors.Is(err, errRequestEnd) {
			break
		}
		if err != nil {
			failText(w, http.StatusBadRequest, err.Error())
			return
		}
		if !more {
			break
		}
		if c.none {
			continue
		}
		if i > 0 {
			if err = out.WriteByte(','); err != nil {
				writeFailed(err)
				return
			}
		}
		i++
		if c.invalid {
			label := cfg.Commands.HTTPLabel(c.name)
			p.Log.Warn("doveadm http: a parameter the doveadm server refuses", "command", label)
			p.Metrics.Command(label, "usage")
			if _, err = out.Write(errorResult("invalidRequest", lastExit, c.id)); err != nil {
				writeFailed(err)
				return
			}
			continue
		}
		rt, err := c.route()
		if err != nil {
			failText(w, http.StatusBadRequest, err.Error())
			return
		}
		exit, executed, err := p.execute(ctx, cfg, c, rt, lastExit, sec, pr, out)
		var refused *backendRefused
		if errors.As(err, &refused) {
			failText(w, http.StatusBadRequest, refused.text)
			return
		}
		if err != nil {
			writeFailed(err)
			return
		}
		if executed {
			lastExit = exit
		}
	}
	if err := out.WriteByte(']'); err != nil {
		writeFailed(err)
		return
	}
	if err := out.Flush(); err != nil {
		writeFailed(err)
		return
	}
	size := f.Size()
	answer := io.NewSectionReader(f, 0, size)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	buf := make([]byte, 64<<10)
	for {
		n, err := answer.Read(buf)
		if n > 0 {
			if rc.SetWriteDeadline(time.Now().Add(writeTimeout)) != nil {
				return
			}
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// execute runs one command and writes its result to out. It returns the exit code;
// executed is false for a command that never ran, which leaves the exit code the next
// error reports as is. A backendRefused error ends the request.
func (p *Proxy) execute(ctx context.Context, cfg *Config, c httpCmd, rt routing, lastExit int, sec Secrets, pr peer, out *bufio.Writer) (int, bool, error) {
	label := cfg.Commands.HTTPLabel(c.name)
	put := func(res json.RawMessage, exit int, executed bool) (int, bool, error) {
		_, err := out.Write(res)
		return exit, executed, err
	}
	switch {
	case !rt.unknown && !sec.allowed(label):
		p.Log.Warn("doveadm http: the command is not in doveadm_allowed_commands", "command", label)
		p.Metrics.Command(label, "refused")
		return put(errorResult("unAuthorized", lastExit, c.id), lastExit, false)
	case rt.unknown:
		p.Log.Warn("doveadm http: a command that is not a mail command needs a named backend", "command", sanitize(c.name, 128))
		p.Metrics.Command(label, "refused")
		return put(errorResult("unknownMethod", lastExit, c.id), lastExit, false)
	case c.crash == crashPreinit, c.crash == crashInit && (rt.fanout || rt.userSet):
		p.Log.Warn("doveadm http: a parameter the doveadm server refuses", "command", label)
		p.Metrics.Command(label, "usage")
		return put(errorResult("invalidRequest", lastExit, c.id), lastExit, false)
	case rt.every:
		res, exit, executed, err := p.everyBackendHTTP(ctx, cfg, c, label)
		if err != nil {
			return 0, false, err
		}
		return put(res, exit, executed)
	case rt.fanout:
		return p.fanoutHTTP(ctx, cfg, c, rt, label, pr, out)
	case rt.user == "":
		p.Log.Warn("doveadm http: a mail command that names no user", "command", c.name)
		p.Metrics.Command(label, "refused")
		return put(errorResult("unknownMethod", lastExit, c.id), lastExit, false)
	}
	canon, err := cfg.lookupUser(ctx, rt.user, pr.local, pr.remote, nil)
	if errors.Is(err, ErrNoUser) {
		p.Log.Warn("doveadm http: "+err.Error(), "user", rt.user)
		p.Metrics.Command(label, "nouser")
		return put(errorResult(errorTypeExitCode, exNoUser, c.id), exNoUser, true)
	} else if err != nil {
		p.Log.Warn("doveadm http: "+err.Error(), "user", rt.user)
		p.Metrics.Command(label, "tempfail")
		return put(errorResult(errorTypeExitCode, exTempFail, c.id), exTempFail, true)
	}
	b, err := RouteCanon(ctx, cfg.Router, canon)
	var done func()
	if err == nil {
		var ok bool
		if done, ok = cfg.InFlight.HoldAt(cfg.Router, canon.User, b); !ok {
			err = route.ErrMoving
		}
	}
	if err != nil {
		p.Log.Warn("doveadm http: no route", "user", rt.user, "err", err)
		p.Metrics.Command(label, "tempfail")
		return put(errorResult(errorTypeExitCode, exTempFail, c.id), exTempFail, true)
	}
	res, err := runOne(ctx, cfg, b, c.raw)
	done()
	var refused *backendRefused
	switch {
	case errors.As(err, &refused):
		p.Metrics.Command(label, labelFailed)
		return 0, false, err
	case errors.Is(err, errTooLarge):
		p.Log.Warn("doveadm http: backend failed", "user", rt.user, "backend", b.ID, "err", err)
		p.Metrics.Command(label, labelFailed)
		return put(errorResult(errorTypeExitCode, exFailure, c.id), exFailure, true)
	case err != nil:
		p.Log.Warn("doveadm http: backend failed", "user", rt.user, "backend", b.ID, "err", err)
		p.Metrics.Command(label, "tempfail")
		return put(errorResult(errorTypeExitCode, exTempFail, c.id), exTempFail, true)
	}
	p.Metrics.Command(label, httpLabel(res))
	return put(res.raw, res.exit, res.ok || res.typ == errorTypeExitCode)
}

func httpLabel(r result) string {
	switch {
	case r.ok:
		return "ok"
	case r.typ == errorTypeExitCode:
		return exitLabel(r.exit)
	}
	return labelFailed
}

// userCommand is c for one user of a fan-out: the user-selecting parameters replaced
// by user.
func userCommand(c httpCmd, rt routing, user string) []byte {
	var b bytes.Buffer
	b.WriteByte('[')
	b.Write(jsonString(c.name))
	b.WriteString(",{")
	n := 0
	for i, p := range c.params {
		if rt.consumed[i] {
			continue
		}
		if n > 0 {
			b.WriteByte(',')
		}
		b.Write(jsonString(p.key))
		b.WriteByte(':')
		b.Write(p.val)
		n++
	}
	if n > 0 {
		b.WriteByte(',')
	}
	b.WriteString(`"user":`)
	b.Write(jsonString(user))
	b.WriteString("},")
	b.Write(jsonString(c.id))
	b.WriteByte(']')
	return b.Bytes()
}

// withUsername puts the username field first in a row, as doveadm prints the sticky
// username header of a run over several users.
func withUsername(row json.RawMessage, user string) (json.RawMessage, error) {
	t := bytes.TrimSpace(row)
	if len(t) < 2 || t[0] != '{' || t[len(t)-1] != '}' {
		return nil, errors.New("the backend sent a row that is not an object")
	}
	inner := bytes.TrimSpace(t[1 : len(t)-1])
	out := append([]byte(`{"username":`), jsonString(user)...)
	if len(inner) > 0 {
		out = append(append(out, ','), inner...)
	}
	return append(out, '}'), nil
}

const exNoUser = 67

// canonRouter routes each user of a fan-out by the user its userdb reply names and the
// route its fields ask for.
type canonRouter struct {
	ctx   context.Context
	r     route.Router
	users map[string]Canon
}

func (c canonRouter) Route(user string) (route.Backend, error) {
	return RouteCanon(c.ctx, c.r, c.users[user])
}

// fanoutHTTP runs c for every user the routing selects and writes one result to out:
// every user's rows with the username first, in the order of the users, or an error
// when a user failed. The rows wait in a spool until the run ends. A user that no
// longer exists is skipped, as doveadm_mail_all_users does. The users are looked up
// first, in order, so one the userdb does not know never reaches the router, and each
// routes by the user its reply names. A user whose name is a mask is skipped before its
// lookup. As in doveadm_mail_all_users, a lookup that fails stops the run there: the
// users after it are not looked up and do not run. The error's exit code is EX_TEMPFAIL
// when a user could not be reached, otherwise the first failed user's. A backend's
// refusal of the request ends the run.
func (p *Proxy) fanoutHTTP(ctx context.Context, cfg *Config, c httpCmd, rt routing, label string, pr peer, out *bufio.Writer) (int, bool, error) {
	put := func(res json.RawMessage, exit int) (int, bool, error) {
		_, err := out.Write(res)
		return exit, true, err
	}
	users := rt.list
	if !rt.fromFile {
		var known []string
		if cfg.Known != nil {
			known = cfg.Known()
		}
		var err error
		if users, err = fanout.Users(ctx, cfg.Users, known, rt.mask); err != nil {
			p.Log.Warn("doveadm http: listing the users failed", "err", err)
			p.Metrics.FanoutRun("error")
			p.Metrics.Command(label, "tempfail")
			return put(errorResult(errorTypeExitCode, exTempFail, c.id), exTempFail)
		}
	}
	rows := &spool{log: p.Log}
	defer func() { _ = rows.Close() }()
	// Each user's rows go to the file as the user finishes, at off, n bytes long.
	type userRes struct {
		err      error
		ok, list bool
		typ      string
		exit     int
		done     bool
		off, n   int64
		rowErr   error
		// notRun is a user after a failed lookup, which doveadm_mail_all_users
		// never reaches.
		notRun bool
	}
	results := make([]userRes, len(users))
	index := map[string][]int{}
	var run []string
	router := canonRouter{ctx: ctx, r: cfg.Router, users: map[string]Canon{}}
	failed := false
	for i, u := range users {
		if failed {
			results[i] = userRes{done: true, notRun: true}
			continue
		}
		if MaskName(u) {
			p.Log.Warn("doveadm http: user skipped: "+MaskNameReason, "user", u)
			results[i] = userRes{done: true, notRun: true}
			continue
		}
		c, err := cfg.lookupUser(ctx, u, pr.local, pr.remote, nil)
		switch {
		case errors.Is(err, ErrNoUser):
			results[i] = userRes{typ: errorTypeExitCode, exit: exNoUser, done: true}
		case err != nil:
			results[i] = userRes{err: err, done: true}
			failed = true
		default:
			run = append(run, u)
			router.users[u] = c
		}
	}
	for i, u := range users {
		index[u] = append(index[u], i)
	}
	var pos int64
	var werr error
	fctx, cancel := context.WithCancel(ctx)
	defer cancel()
	fanout.Run(fctx, fanout.Options[result]{Router: router, PerBackend: FanoutPerBackend,
		Hold: func(user string, b route.Backend) (func(), bool) {
			return cfg.InFlight.HoldAt(cfg.Router, router.users[user].User, b)
		},
		Do: func(ctx context.Context, user string, b route.Backend) (result, error) {
			res, err := runOne(ctx, cfg, b, userCommand(c, rt, user))
			var refused *backendRefused
			if errors.As(err, &refused) {
				cancel()
			}
			return res, err
		}}, run, func(r fanout.Result[result]) {
		k := -1
		for _, i := range index[r.User] {
			if !results[i].done {
				k = i
				break
			}
		}
		if k < 0 {
			return
		}
		ur := userRes{err: r.Err, ok: r.Value.ok, list: r.Value.list, typ: r.Value.typ, exit: r.Value.exit, done: true, off: pos}
		if r.Err == nil && r.Value.ok && r.Value.list {
			var b bytes.Buffer
			for _, row := range r.Value.rows {
				nr, err := withUsername(row, r.User)
				if err != nil {
					ur.rowErr = err
					break
				}
				if b.Len() > 0 {
					b.WriteByte(',')
				}
				b.Write(nr)
			}
			if ur.rowErr == nil && werr == nil {
				var n int
				n, werr = rows.Write(b.Bytes())
				ur.n = int64(n)
				pos += int64(n)
			}
		}
		results[k] = ur
	})
	if werr != nil {
		return 0, false, werr
	}
	failed, temp, firstExit := false, false, 0
	var refused *backendRefused
	for i, u := range users {
		r := results[i]
		if r.notRun {
			continue
		}
		lbl := "tempfail"
		switch {
		case errors.As(r.err, &refused):
			p.Metrics.FanoutRun(labelFailed)
			p.Metrics.Command(label, labelFailed)
			return 0, false, r.err
		case errors.Is(r.err, errTooLarge):
			p.Log.Warn("doveadm http: fan-out user failed", "user", u, "err", r.err)
			failed, lbl = true, labelFailed
			if firstExit == 0 {
				firstExit = exFailure
			}
		case r.err != nil:
			p.Log.Warn("doveadm http: fan-out user failed", "user", u, "err", r.err)
			failed, temp = true, true
		case r.ok && !r.list:
			p.Log.Warn("doveadm http: fan-out user failed", "user", u, "err", "the backend sent a response that is not a list")
			failed, temp, lbl = true, true, labelFailed
		case r.ok && r.rowErr != nil:
			p.Log.Warn("doveadm http: fan-out user failed", "user", u, "err", r.rowErr)
			failed, temp, lbl = true, true, labelFailed
		case r.ok:
			lbl = "ok"
		case r.typ == errorTypeExitCode && r.exit == exNoUser:
			lbl = "nouser"
			p.Log.Info("doveadm http: user no longer exists, skipping", "user", u)
		default:
			lbl = exitLabel(r.exit)
			p.Log.Warn("doveadm http: fan-out user failed", "user", u, "type", r.typ, "exit_code", r.exit)
			if firstExit == 0 {
				firstExit = r.exit
			}
			if r.exit == exTempFail {
				temp = true
			}
			failed = true
		}
		p.Metrics.FanoutUser(lbl)
	}
	if failed {
		p.Metrics.FanoutRun(labelFailed)
		code := firstExit
		if temp || code == 0 {
			code = exTempFail
		}
		p.Metrics.Command(label, exitLabel(code))
		return put(errorResult(errorTypeExitCode, code, c.id), code)
	}
	p.Metrics.FanoutRun("ok")
	p.Metrics.Command(label, "ok")
	if _, err := out.WriteString(`["doveadmResponse",[`); err != nil {
		return 0, false, err
	}
	first := true
	for _, r := range results {
		if r.n == 0 {
			continue
		}
		if !first {
			if err := out.WriteByte(','); err != nil {
				return 0, false, err
			}
		}
		first = false
		if _, err := io.Copy(out, io.NewSectionReader(rows, r.off, r.n)); err != nil {
			return 0, false, err
		}
	}
	if _, err := out.WriteString(`],`); err != nil {
		return 0, false, err
	}
	if _, err := out.Write(jsonString(c.id)); err != nil {
		return 0, false, err
	}
	_, err := out.Write([]byte{']'})
	return 0, true, err
}

// everyBackendHTTP runs who or kick on every backend and merges the results: who's
// rows one backend after another and kick's counts summed. A backend's refusal of the
// request is the error, which ends the request with its 400. Otherwise the first
// backend in Backends' order that failed gives the result instead, or EX_TEMPFAIL when it
// could not be reached.
func (p *Proxy) everyBackendHTTP(ctx context.Context, cfg *Config, c httpCmd, label string) (json.RawMessage, int, bool, error) {
	bs := cfg.backends()
	type res struct {
		r   result
		err error
	}
	results := make([]res, len(bs))
	var wg sync.WaitGroup
	for i, b := range bs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i].r, results[i].err = runOne(ctx, cfg, b, c.raw)
		}()
	}
	wg.Wait()
	for _, r := range results {
		var refused *backendRefused
		if errors.As(r.err, &refused) {
			p.Metrics.Command(label, labelFailed)
			return nil, 0, false, r.err
		}
	}
	kick := ccdasEqual(c.name, cmdKick)
	var rows []json.RawMessage
	var sum uint64
	for i, r := range results {
		if r.err != nil {
			p.Log.Warn("doveadm http: backend failed", "backend", bs[i].ID, "err", r.err)
			p.Metrics.Command(label, "tempfail")
			return errorResult(errorTypeExitCode, exTempFail, c.id), exTempFail, true, nil
		}
		if !r.r.ok {
			p.Metrics.Command(label, httpLabel(r.r))
			return r.r.raw, r.r.exit, r.r.typ == errorTypeExitCode, nil
		}
		if !r.r.list {
			p.Log.Warn("doveadm http: backend sent a response that is not a list", "backend", bs[i].ID)
			p.Metrics.Command(label, "tempfail")
			return errorResult(errorTypeExitCode, exTempFail, c.id), exTempFail, true, nil
		}
		if !kick {
			rows = append(rows, r.r.rows...)
			continue
		}
		for _, row := range r.r.rows {
			var v struct {
				Count json.RawMessage `json:"count"`
			}
			var n uint64
			err := json.Unmarshal(row, &v)
			if err == nil {
				s := string(v.Count)
				_ = json.Unmarshal(v.Count, &s)
				n, err = strconv.ParseUint(s, 10, 64)
			}
			if err != nil {
				p.Log.Warn("doveadm http: kick sent a row without a count", "backend", bs[i].ID, "row", string(row))
				p.Metrics.Command(label, "tempfail")
				return errorResult(errorTypeExitCode, exTempFail, c.id), exTempFail, true, nil
			}
			sum += n
		}
	}
	if kick {
		rows = []json.RawMessage{json.RawMessage(`{"count":` + string(jsonString(strconv.FormatUint(sum, 10))) + `}`)}
	}
	p.Metrics.Command(label, "ok")
	return responseResult(rows, c.id), 0, true, nil
}
