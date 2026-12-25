// Package userdbtest is a fake Dovecot auth-userdb socket for tests.
package userdbtest

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"dovproxy/internal/authclient"
	"dovproxy/internal/userdb"
)

// auth-master-connection.c's MAX_INBUF_SIZE: a longer request line closes the
// connection.
const maxRequestLine = 1024

// Server answers USER and LIST on a unix socket in t.TempDir(), and REQUEST once
// Logins names the users of logins.
type Server struct {
	Path string

	users map[string]userdb.Reply
	names []string

	mu         sync.Mutex
	fail       bool
	failReason string
	logins     func(clientPID, authID, cookie string) (string, bool)
	reqs       []string
	conns      map[net.Conn]bool
	closed     bool
	ln         net.Listener
	wg         sync.WaitGroup
}

// NewServer starts a fake auth-userdb. users maps each name a lookup may send,
// as Dovecot would match it, to the reply. A name not in users gets NOTFOUND.
// LIST sends the User of each reply once, sorted, that the mask matches.
func NewServer(t testing.TB, users map[string]userdb.Reply) *Server {
	t.Helper()
	s := &Server{
		Path:  filepath.Join(t.TempDir(), "auth-userdb"),
		users: map[string]userdb.Reply{},
		conns: map[net.Conn]bool{},
	}
	for name, r := range users {
		s.users[name] = userdb.Reply{User: r.User, Fields: slices.Clone(r.Fields)}
		if !slices.Contains(s.names, r.User) {
			s.names = append(s.names, r.User)
		}
	}
	slices.Sort(s.names)
	ln, err := new(net.ListenConfig).Listen(t.Context(), "unix", s.Path)
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		s.closed = true
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
	return s
}

// Fail makes every later request get FAIL, or a working reply again with false.
func (s *Server) Fail(on bool) {
	s.mu.Lock()
	s.fail = on
	s.mu.Unlock()
}

// FailReason makes every later USER and REQUEST get FAIL with reason, as auth sends
// for a userdb lookup that failed with one, or a working reply again with "".
func (s *Server) FailReason(reason string) {
	s.mu.Lock()
	s.fail, s.failReason = reason != "", reason
	s.mu.Unlock()
}

// Logins makes REQUEST answer as a master socket does: user gives the user of the login
// a REQUEST names by its client PID, auth ID and cookie, and the server answers as for
// a USER lookup of that user. A login user does not know gets FAIL, as auth answers a
// REQUEST for a client or request it does not have.
func (s *Server) Logins(user func(clientPID, authID, cookie string) (string, bool)) {
	s.mu.Lock()
	s.logins = user
	s.mu.Unlock()
}

// Requests returns every request line the server read, in order.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.reqs)
}

func (s *Server) serve() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.conns[c] = true
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(c)
			_ = c.Close()
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
		}()
	}
}

func (s *Server) handle(c net.Conn) {
	w := bufio.NewWriter(c)
	if _, err := fmt.Fprintf(w, "VERSION\t1\t4\nSPID\t%d\n", os.Getpid()); err != nil || w.Flush() != nil {
		return
	}
	r := bufio.NewReaderSize(c, maxRequestLine)
	version := false
	for {
		b, err := r.ReadSlice('\n')
		if err != nil {
			return
		}
		line := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
		if !version {
			f := strings.Split(line, "\t")
			if len(f) != 3 || f[0] != "VERSION" || f[1] != "1" {
				return
			}
			if _, err = strconv.ParseUint(f[2], 10, 32); err != nil {
				return
			}
			version = true
			continue
		}
		s.mu.Lock()
		s.reqs = append(s.reqs, line)
		fail, logins := s.fail, s.logins
		if fail && s.failReason != "" {
			logins = nil
		}
		reason := s.failReason
		s.mu.Unlock()
		out, err := s.answer(line, fail, logins)
		if err == nil && reason != "" && strings.HasPrefix(out, "FAIL\t") {
			out = strings.TrimSuffix(out, "\n") + "\treason=" + authclient.Escape(reason) + "\n"
		}
		if err != nil {
			return
		}
		if _, err = w.WriteString(out); err != nil || w.Flush() != nil {
			return
		}
	}
}

var errBroken = errors.New("broken request")

// answer replies as auth-master-connection.c does, and returns errBroken where
// Dovecot closes the connection.
func (s *Server) answer(line string, fail bool, logins func(string, string, string) (string, bool)) (string, error) {
	if line == "" {
		return "", errBroken
	}
	f := strings.Split(line, "\t")
	for i := range f {
		f[i] = authclient.Unescape(f[i])
	}
	if len(f) < 2 {
		return "", errBroken
	}
	id, err := strconv.ParseUint(f[1], 10, 32)
	if err != nil {
		return "", errBroken
	}
	params := map[string]string{}
	switch f[0] {
	case "USER":
		if len(f) < 3 {
			return "", errBroken
		}
		for _, p := range f[3:] {
			k, v, _ := strings.Cut(p, "=")
			params[k] = v
		}
		_, proto := params["protocol"]
		_, service := params["service"]
		if !proto && !service {
			return "", errBroken
		}
		if fail {
			return fmt.Sprintf("FAIL\t%d\n", id), nil
		}
		return s.userReply(id, f[2]), nil
	case "REQUEST":
		// master_input_request: <id> <client-pid> <client-id> <cookie>, the cookie
		// LOGIN_REQUEST_COOKIE_SIZE bytes in hex.
		if len(f) < 5 {
			return "", errBroken
		}
		if b, err := hex.DecodeString(f[4]); err != nil || len(b) != 16 {
			return "", errBroken
		}
		if _, err := strconv.ParseUint(f[2], 10, 32); err != nil {
			return "", errBroken
		}
		if _, err := strconv.ParseUint(f[3], 10, 32); err != nil {
			return "", errBroken
		}
		if fail || logins == nil {
			return fmt.Sprintf("FAIL\t%d\n", id), nil
		}
		user, ok := logins(f[2], f[3], f[4])
		if !ok {
			return fmt.Sprintf("FAIL\t%d\n", id), nil
		}
		return s.userReply(id, user), nil
	case "LIST":
		for _, p := range f[2:] {
			k, v, _ := strings.Cut(p, "=")
			params[k] = v
		}
		if fail {
			return fmt.Sprintf("DONE\t%d\tfail\n", id), nil
		}
		match := wildcard(params["user"])
		var sb strings.Builder
		for _, name := range s.names {
			if match.MatchString(name) {
				fmt.Fprintf(&sb, "LIST\t%d\t%s\n", id, authclient.Escape(name))
			}
		}
		fmt.Fprintf(&sb, "DONE\t%d\t\n", id)
		return sb.String(), nil
	}
	return "", errBroken
}

// userReply is user_callback's reply for name: USER with its fields, or NOTFOUND.
func (s *Server) userReply(id uint64, name string) string {
	rep, ok := s.users[name]
	if !ok {
		return fmt.Sprintf("NOTFOUND\t%d\n", id)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "USER\t%d\t%s", id, authclient.Escape(rep.User))
	for _, fl := range rep.Fields {
		sb.WriteString("\t" + authclient.Escape(fl.Key) + "=" + authclient.Escape(fl.Value))
	}
	sb.WriteString("\n")
	return sb.String()
}

// wildcard is wildcard_match_icase: * and ? only, no escapes, and an empty mask
// matches only an empty name.
func wildcard(mask string) *regexp.Regexp {
	var sb strings.Builder
	sb.WriteString("(?is)^")
	for _, r := range mask {
		switch r {
		case '*':
			sb.WriteString(".*")
		case '?':
			sb.WriteString(".")
		default:
			sb.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	sb.WriteString("$")
	return regexp.MustCompile(sb.String())
}
