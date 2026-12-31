package doveadm

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"dovproxy/internal/backend"
	"dovproxy/internal/route"
)

// maxLine is the doveadm server's MAX_INBUF_SIZE.
const maxLine = 1 << 20

// tcpSession is one client of the doveadm TCP protocol, served as
// client-connection-tcp.c serves it.
type tcpSession struct {
	p             *Proxy
	cfg           *Config
	c             net.Conn
	r             *bufio.Reader
	local, remote netip.Addr
	minor         int
	w             *muxWriter
	logs          bool
}

type deadlineWriter struct{ c net.Conn }

func (d deadlineWriter) Write(b []byte) (int, error) {
	if err := d.c.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return 0, err
	}
	return d.c.Write(b)
}

func (s *tcpSession) send(str string) error {
	_, err := io.WriteString(deadlineWriter{s.c}, str)
	return err
}

func (s *tcpSession) rip() string { return ipString(s.remote) }

// logError logs msg as the doveadm server logs a connection's error, and passes it to
// the client on the log channel when log passthrough is on.
func (s *tcpSession) logError(msg string) error {
	s.p.Log.Warn("doveadm client: "+msg, "rip", s.rip())
	if s.logs {
		return s.w.write(logChanID, []byte("\x04doveadm("+s.rip()+"): doveadm: "+msg+"\n"))
	}
	return nil
}

func (s *tcpSession) userError(user, msg string) error {
	s.p.Log.Warn("doveadm: "+msg, "rip", s.rip(), "user", user)
	if s.logs {
		return s.w.write(logChanID, []byte("\x04doveadm("+s.rip()+","+user+"): dovproxy: "+msg+"\n"))
	}
	return nil
}

func (s *tcpSession) backendError(id, msg string) error {
	s.p.Log.Warn("doveadm: backend failed", "rip", s.rip(), "backend", id, "err", msg)
	if s.logs {
		return s.w.write(logChanID, []byte("\x04doveadm("+s.rip()+"): dovproxy: backend "+id+": "+msg+"\n"))
	}
	return nil
}

func (s *tcpSession) run(ctx context.Context) {
	if s.c.SetReadDeadline(time.Now().Add(s.cfg.preLogin())) != nil {
		return
	}
	line, err := readLine(s.r, maxLine)
	if err != nil {
		return
	}
	minor, ok := parseVersion(line, "doveadm-server")
	if !ok {
		s.p.Log.Warn("doveadm client not compatible with this server (mixed old and new binaries?)", "rip", s.rip())
		return
	}
	s.minor = minor
	if minor >= minMultiplex {
		if s.send("VERSION\tdoveadm-client\t1\t"+strconv.Itoa(protocolMinor)+"\n") != nil {
			return
		}
	}
	if s.send("-\n") != nil || !s.authenticate() {
		return
	}
	if s.send("+\n") != nil {
		return
	}
	if s.c.SetReadDeadline(time.Time{}) != nil {
		return
	}
	s.w = &muxWriter{w: deadlineWriter{s.c}, format: outputFormat(minor)}
	s.logs = minor >= minMultiplex && minor < minLogPassthrough
	for {
		line, err := readLine(s.r, maxLine)
		if err != nil {
			return
		}
		if !s.command(ctx, line, time.Now()) {
			return
		}
	}
}

// authenticate reads the client's PLAIN line and answers "-" for any failure, as
// client_connection_tcp_authenticate does; the caller sends "+".
func (s *tcpSession) authenticate() bool {
	line, err := readLine(s.r, maxLine)
	if err != nil {
		return false
	}
	fail := func(msg string) bool {
		s.p.Log.Warn("doveadm client: "+msg, "rip", s.rip())
		_ = s.send("-\n")
		return false
	}
	pass := s.cfg.Secrets(s.local, s.remote).Password
	if pass == "" {
		return fail("doveadm_password not set, remote authentication disabled")
	}
	if line == "STARTTLS" {
		return fail("STARTTLS: the doveadm proxy does not support TLS")
	}
	arg, ok := strings.CutPrefix(line, "PLAIN\t")
	if !ok {
		return fail("doveadm client attempted non-PLAIN authentication")
	}
	data, err := base64.StdEncoding.DecodeString(strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, arg))
	if err != nil {
		return fail("doveadm client sent invalid base64 auth PLAIN data")
	}
	if len(data) < 10 || data[0] != 0 || string(data[1:8]) != "doveadm" || data[8] != 0 {
		return fail("doveadm client didn't authenticate as 'doveadm'")
	}
	got := string(data[9:])
	if i := strings.IndexByte(got, 0); i >= 0 {
		got = got[:i]
	}
	if !secretEqual(got, pass) {
		return fail("doveadm client authenticated with wrong password")
	}
	return true
}

// command handles one command line, which arrived at arrival; false ends the connection.
func (s *tcpSession) command(ctx context.Context, line string, arrival time.Time) bool {
	args := splitTabEscaped(line)
	if len(args) < 3 {
		_ = s.logError("doveadm client: No command given")
		return false
	}
	flags, args := args[0], args[1:]
	xf := extraFields{ttl: proxyTTL}
	for i := 0; i < len(flags); i++ {
		switch flags[i] {
		case 'D', 'v':
		case 'x':
			if len(args) > 0 {
				xf = parseExtraFields(args[0])
				args = args[1:]
			}
		default:
			_ = s.logError("doveadm client: Unknown flag: " + flags[i:i+1])
			return false
		}
	}
	if len(args) < 2 {
		_ = s.logError("doveadm client: No command given")
		return false
	}
	user, name := args[0], args[1]
	if name == "OPTION" {
		for _, o := range args[2:] {
			if o == "log-passthrough" && s.minor >= minMultiplex {
				s.logs = true
			}
		}
		return true
	}
	if !s.cfg.Secrets(s.local, s.remote).allowed(name) {
		_ = s.logError("doveadm client isn't allowed to use command: " + name)
		return false
	}
	if name == cmdWho || name == cmdKick {
		return s.everyBackend(ctx, line, name)
	}
	mail, rest, ok := s.cfg.Commands.Split(args[1:])
	if user == "" || !ok {
		lerr := s.logError("doveadm: Client sent unknown command: " + name)
		s.p.Metrics.Command(s.cfg.Commands.TCPLabel(args[1:]), "refused")
		return lerr == nil && s.w.write(0, []byte("\n-\n")) == nil
	}
	cmd, set, many, err := checkUserArgs(args[1:], mail, rest)
	if err != nil {
		lerr := s.logError(err.Error())
		s.p.Metrics.Command(cmd, "usage")
		return lerr == nil && s.w.write(0, []byte("\n-USAGE\n")) == nil
	}
	input := readsInput(cmd, set)
	if many {
		if input {
			switch s.skipDot(true, arrival.Add(inputTimeout)) {
			case dotGone:
				return false
			case dotTimeout:
				s.p.Log.Warn("doveadm: "+cmd+"'s input timed out", "rip", s.rip(), "user", user)
				s.p.Metrics.Command(cmd, "tempfail")
				return s.w.write(0, []byte("\n-TEMPFAIL\n")) == nil
			}
		}
		lerr := s.userError(user, "a command for one user may not select users with -A or -F")
		s.p.Metrics.Command(cmd, "refused")
		return lerr == nil && s.w.write(0, []byte("\n-USAGE\n")) == nil
	}
	return s.perUser(ctx, line, user, cmd, input, xf, arrival)
}

// proxyTTL is DOVEADM_PROXY_TTL, the proxy-ttl of a command line without one.
const proxyTTL = 5

// extraFields are what doveadm_mail_cmd_extra_fields_parse reads from the x field of a
// command line: the values of its forward= entries, its proxy-ttl, and each proxy-ttl
// value it logs as invalid.
type extraFields struct {
	forward []string
	ttl     int
	invalid []string
}

func parseExtraFields(x string) extraFields {
	xf := extraFields{ttl: proxyTTL}
	for _, f := range splitTabEscaped(x) {
		key, value, _ := strings.Cut(f, "=")
		switch key {
		case "proxy-ttl":
			n, ok := strToInt64(value)
			ok = ok && n >= math.MinInt32 && n <= math.MaxInt32
			if ok {
				xf.ttl = int(n)
			}
			if !ok || xf.ttl <= 0 {
				xf.invalid = append(xf.invalid, value)
			}
		case "forward":
			xf.forward = append(xf.forward, value)
		}
	}
	return xf
}

// checkUserArgs checks a per-user mail command's arguments after its name before the
// user lookup, as the doveadm server parses them first: a parameter it refuses is the
// usageError it logs, and so is a value crashCheck refuses. fields, name and args are
// lineTable's, and cmd is the name lineTable gives, which names the command in the log
// lines and the metrics. set are the parameters the arguments set, and many is whether
// they ask the doveadm server to pick its own users with all-users or user-file. A
// plugin command whose parameters the proxy does not know picks users when
// selectsUsers says so.
func checkUserArgs(fields []string, name string, args []string) (cmd string, set map[string]bool, many bool, err error) {
	cmd, args, def, ok := lineTable(fields, name, args)
	if !ok {
		return cmd, nil, selectsUsers(args), nil
	}
	a, err := def.parseValues(args)
	if err == nil {
		err = crashCheck(cmd, a)
	}
	if err != nil {
		return cmd, nil, false, err
	}
	set = a.names()
	return cmd, set, set["all-users"] || set["user-file"], nil
}

// perUser looks the user up, runs the mail command name on the backend of the user
// the userdb reply names, and passes its reply through. A user the userdb does not know
// gets the doveadm server's answer and never reaches the router, and so does a line
// whose proxy-ttl is at its limit. Each command gets a backend connection of its own.
// With input the command reads the client's input after its line, a dot stream, which
// goes to the backend. The doveadm server reads it whole before it looks the user up,
// within its timer of the line's arrival, so an answer that never reaches a backend
// drops it first, and so does a backend that fails before the stream ends. At
// inputTimeout from the line's arrival, with no reply yet, the proxy resets the backend
// connection when it is still copying the input, or when bytes of it still wait in its
// send queue, so only bytes that reached the backend before then arrive, with 10 s left
// before the backend's own timer runs out. Any other line the client sends meanwhile
// waits for the reply, as the doveadm server reads nothing while a command runs.
func (s *tcpSession) perUser(ctx context.Context, line, user, name string, input bool, xf extraFields, arrival time.Time) bool {
	label := name
	deadline := arrival.Add(inputTimeout)
	timedOut := func() bool {
		s.p.Log.Warn("doveadm: "+name+"'s input timed out", "rip", s.rip(), "user", user)
		s.p.Metrics.Command(label, "tempfail")
		return s.w.write(0, []byte("\n-TEMPFAIL\n")) == nil
	}
	// logTTL logs the errors the doveadm server logs for the invalid proxy-ttl values
	// when it reads the extra fields, once the command's input is read, at most once.
	logged := false
	logTTL := func() {
		if logged {
			return
		}
		logged = true
		for _, v := range xf.invalid {
			s.p.Log.Warn("doveadm: Invalid proxy-ttl value: "+v, "rip", s.rip(), "user", user)
		}
	}
	// ttlLogs logs them and passes them to the client before the proxy's own answer.
	ttlLogs := func() bool {
		logTTL()
		for _, v := range xf.invalid {
			if s.logs && s.w.write(logChanID, cmdLog(s.rip(), user, name, "Invalid proxy-ttl value: "+v)) != nil {
				return false
			}
		}
		return true
	}
	// cmdError is an error the doveadm server logs for the command.
	cmdError := func(msg string) bool {
		s.p.Log.Warn("doveadm: "+msg, "rip", s.rip(), "user", user)
		return ttlLogs() && (!s.logs || s.w.write(logChanID, cmdLog(s.rip(), user, name, msg)) == nil)
	}
	tempfail := func(msg string) bool {
		lerr := s.userError(user, msg)
		s.p.Metrics.Command(label, "tempfail")
		return lerr == nil && s.w.write(0, []byte("\n-TEMPFAIL\n")) == nil
	}
	// skip drops the rest of the input. false ends the session, and a timeout is the
	// doveadm server's temp failure without a log line.
	skip := func(start bool, answer func() bool) bool {
		if input {
			switch s.skipDot(start, deadline) {
			case dotGone:
				return false
			case dotTimeout:
				return timedOut()
			}
		}
		return answer()
	}
	early := func(msg string) bool {
		return skip(true, func() bool { return ttlLogs() && tempfail(msg) })
	}
	canon, err := s.cfg.lookupUser(ctx, user, sockAddrPort(s.c.LocalAddr()), sockAddrPort(s.c.RemoteAddr()), xf.forward)
	switch {
	case errors.Is(err, ErrNoUser):
		return skip(true, func() bool {
			s.p.Metrics.Command(label, "nouser")
			return cmdError(err.Error()) && s.w.write(0, []byte("\n-NOUSER\n")) == nil
		})
	case err != nil:
		return early(err.Error())
	case xf.ttl <= 1:
		// doveadm_mail_server_user refuses to proxy a command any further.
		return skip(true, func() bool {
			s.p.Metrics.Command(label, "tempfail")
			return cmdError(errTTL) && s.w.write(0, []byte("\n-TEMPFAIL\n")) == nil
		})
	}
	b, err := RouteCanon(ctx, s.cfg.Router, canon)
	var done func()
	if err == nil {
		var ok bool
		if done, ok = s.cfg.InFlight.HoldAt(s.cfg.Router, canon.User, b); !ok {
			err = route.ErrMoving
		}
	}
	if err != nil {
		return early("no route: " + err.Error())
	}
	bc, err := dialTCP(ctx, s.cfg, b)
	if err == nil {
		err = bc.send(line)
		if err != nil {
			bc.close()
		}
	}
	if err != nil {
		done()
		return early("backend " + b.ID + ": " + err.Error())
	}
	stop := func() dotState { return dotState{} }
	if input {
		stop = s.forwardDot(bc, deadline)
	}
	var clientErr error
	rep, err := bc.read(func(b []byte) error {
		if clientErr == nil {
			clientErr = s.w.write(0, b)
		}
		return nil
	}, func(b []byte) error {
		if s.logs && clientErr == nil {
			clientErr = s.w.write(logChanID, b)
		}
		return nil
	})
	st := stop()
	if !input || st.end {
		logTTL()
	}
	var rest []byte
	var tr *trailingError
	if errors.As(err, &tr) {
		rep = tr.rep
		rep.status = tr.status
		rest, err = bc.drain(tr.rest, time.Now().Add(trailingLimit))
	}
	done()
	if err != nil {
		bc.close()
		if clientErr != nil {
			return false
		}
		if st.timeout {
			return timedOut()
		}
		msg := "backend " + b.ID + ": " + err.Error()
		if st.gone || st.end {
			return tempfail(msg) && !st.gone
		}
		return skip(st.start, func() bool { logTTL(); return tempfail(msg) })
	}
	bc.close()
	s.p.Metrics.Command(label, resultLabel(rep.status))
	if clientErr != nil || s.w.write(0, []byte("\n"+rep.status+"\n")) != nil || s.w.write(0, rest) != nil {
		return false
	}
	return !st.gone
}

// errTTL is what doveadm_mail_server_user answers a command it would proxy with a
// proxy-ttl of 1 or less.
const errTTL = "TTL reached zero - proxies appear to be looping?"

// inputTimeout is the proxy's deadline for a command's input, from the arrival of its
// line: 10 s less than DOVEADM_MAIL_CMD_INPUT_TIMEOUT_MSECS, the time the doveadm server
// gives a command to read its input.
var inputTimeout = 5*time.Minute - 10*time.Second

// What skipDot found.
const (
	dotEnd = iota
	dotGone
	dotTimeout
)

// skipDot reads the rest of a command's input, a dot stream ending with a "." line, and
// drops it, until that line, the client's end of its side or deadline. start is whether
// the next byte starts a line.
func (s *tcpSession) skipDot(start bool, deadline time.Time) int {
	if s.c.SetReadDeadline(deadline) != nil {
		return dotGone
	}
	defer func() { _ = s.c.SetReadDeadline(time.Time{}) }()
	for {
		frag, err := s.r.ReadSlice('\n')
		if err == nil && start && (string(frag) == ".\n" || string(frag) == ".\r\n") {
			return dotEnd
		}
		start = err == nil
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			return dotTimeout
		case err != nil && !errors.Is(err, bufio.ErrBufferFull):
			return dotGone
		}
	}
}

// dotState is where forwardDot stopped: end is whether it read the "." line, gone
// whether the client ended its side, timeout whether the deadline came first, and start
// whether the next byte starts a line.
type dotState struct {
	end, gone, timeout, start bool
}

// forwardDot copies a command's input, a dot stream ending with a "." line, from the
// client to bc until that line, a failed write to bc, deadline or the returned stop. A
// client that ends its side has that passed on to the backend. No write to bc outlasts
// the deadline. At the deadline it resets bc at once when the copy is still running, and
// when the copy has ended but bc's send queue still holds bytes of the input and stop has
// not come, so that no line it holds, no write in progress and no byte left in the send
// queue reaches the backend after it. It leaves the rest of the input to be read as
// commands. stop reports where the copy stopped.
func (s *tcpSession) forwardDot(bc *backendConn, deadline time.Time) func() dotState {
	var mu sync.Mutex
	stopped := false
	st := dotState{start: true}
	done, quit := make(chan struct{}), make(chan struct{})
	derr := s.c.SetReadDeadline(deadline)
	go func() {
		defer close(done)
		start := true
		set := func(end, gone bool) {
			mu.Lock()
			st = dotState{end: end, gone: gone, start: start}
			mu.Unlock()
		}
		// expire ends the copy at the deadline, with the fragment whose write it stopped
		// dropped.
		expire := func() {
			mu.Lock()
			defer mu.Unlock()
			bc.reset()
			st = dotState{timeout: !stopped, start: start}
		}
		for {
			var frag []byte
			err := derr
			if err == nil {
				frag, err = s.r.ReadSlice('\n')
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				mu.Lock()
				timeout := !stopped
				if timeout {
					bc.reset()
				}
				st = dotState{timeout: timeout, start: start && len(frag) == 0}
				mu.Unlock()
				return
			}
			if len(frag) > 0 {
				last := start && err == nil && (string(frag) == ".\n" || string(frag) == ".\r\n")
				start = err == nil
				werr := bc.c.SetWriteDeadline(earlier(time.Now().Add(writeTimeout), deadline))
				if werr == nil {
					_, werr = bc.c.Write(frag)
				}
				if werr != nil || last {
					if werr != nil && !time.Now().Before(deadline) {
						expire()
						return
					}
					set(last, false)
					if werr != nil {
						_ = bc.c.Close()
						return
					}
					// The input's bytes may still wait in the send queue. At the
					// deadline, with no reply yet, what has not reached the backend
					// is dropped with the connection.
					t := time.NewTimer(time.Until(deadline))
					defer t.Stop()
					select {
					case <-quit:
					case <-t.C:
						mu.Lock()
						if !stopped && bc.unsent() {
							bc.reset()
							st = dotState{timeout: true, start: true}
						}
						mu.Unlock()
					}
					return
				}
			}
			if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
				mu.Lock()
				gone := !stopped
				if gone {
					if cw, ok := backend.Raw(bc.c).(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}
				st = dotState{gone: gone, start: start}
				mu.Unlock()
				return
			}
			set(false, false)
		}
	}()
	return func() dotState {
		mu.Lock()
		stopped = true
		mu.Unlock()
		close(quit)
		select {
		case <-done:
		default:
			_ = s.c.SetReadDeadline(time.Now())
			<-done
		}
		_ = s.c.SetReadDeadline(time.Time{})
		mu.Lock()
		defer mu.Unlock()
		return st
	}
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// everyBackend runs who or kick on every backend and merges the replies: who's rows
// one backend after another, and kick's counts summed. The status is the first
// backend's failure in Backends' order, or "+".
func (s *tcpSession) everyBackend(ctx context.Context, line, name string) bool {
	type res struct {
		rep   *reply
		count []byte
		err   error
	}
	bs := s.cfg.backends()
	results := make([]res, len(bs))
	var wg sync.WaitGroup
	for i, b := range bs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i].rep, results[i].count, results[i].err = s.runOn(ctx, b, line, name == cmdKick)
		}()
	}
	wg.Wait()
	status := "+"
	fail := func(st string) {
		if status == "+" {
			status = st
		}
	}
	var out []byte
	var sum uint64
	counted := false
	var lerr error
	for i, r := range results {
		if r.err != nil {
			lerr = errors.Join(lerr, s.backendError(bs[i].ID, r.err.Error()))
			fail("-TEMPFAIL")
			continue
		}
		if s.logs && len(r.rep.logs) > 0 && s.w.write(logChanID, r.rep.logs) != nil {
			return false
		}
		if r.rep.status != "+" {
			fail(r.rep.status)
			continue
		}
		if name == cmdWho {
			out = append(out, r.rep.out...)
			continue
		}
		n, err := strconv.ParseUint(string(r.count), 10, 64)
		if err != nil {
			lerr = errors.Join(lerr, s.backendError(bs[i].ID, "kick sent "+strconv.Quote(string(r.count))+", not a count"))
			fail("-TEMPFAIL")
			continue
		}
		sum += n
		counted = true
	}
	s.p.Metrics.Command(name, resultLabel(status))
	end := []byte("\n" + status + "\n")
	if name == cmdKick && counted {
		// The doveadm server sends kick's count after the reply.
		end = append(end, strconv.FormatUint(sum, 10)+"\t"...)
	}
	return lerr == nil && s.w.write(0, append(out, end...)) == nil
}

// runOn runs line on b, on a connection of its own, and keeps the reply. With count it
// also reads kick's count, which the doveadm server prints after the reply, or before it
// as the print stream allows.
func (s *tcpSession) runOn(ctx context.Context, b route.Backend, line string, count bool) (*reply, []byte, error) {
	bc, err := dialTCP(ctx, s.cfg, b)
	if err != nil {
		return nil, nil, err
	}
	defer bc.close()
	return bc.runCount(line, count, !count)
}
