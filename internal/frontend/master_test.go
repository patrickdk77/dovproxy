package frontend

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"dovproxy/internal/authclient"
)

// loginCookie is the COOKIE of the fake auth servers that answer master REQUESTs.
const loginCookie = "320f05513c7a46317f6d2576a9e1b1ef"

// logins records which user each OK on a fake auth-client socket of type login named,
// by the connection's client PID and the request's ID, as auth keeps a finished
// request for a master REQUEST.
type logins struct {
	mu    sync.Mutex
	users map[string]string
}

func (l *logins) add(cpid, id, user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.users == nil {
		l.users = map[string]string{}
	}
	l.users[cpid+"."+id] = user
}

// forget drops the logins of a client PID, as auth drops the requests of an auth
// connection that closed.
func (l *logins) forget(cpid string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k := range l.users {
		if strings.HasPrefix(k, cpid+".") {
			delete(l.users, k)
		}
	}
}

// user is the user of the request a REQUEST names, which a REQUEST takes only once.
func (l *logins) user(cpid, id, cookie string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	u, ok := l.users[cpid+"."+id]
	delete(l.users, cpid+"."+id)
	return u, ok && cookie == loginCookie
}

// loginAuth is a fake auth-client socket of type login whose OK reply to a PLAIN login
// carries the user's passdb fields, tab-separated, and accepts any password. It
// records every line it reads, and "closed" when a connection ends, which drops the
// connection's logins.
type loginAuth struct {
	path string
	rec  *recorder
	logins
}

func newLoginAuth(t *testing.T, fields map[string]string) *loginAuth {
	a := &loginAuth{path: filepath.Join(t.TempDir(), "auth-client"), rec: &recorder{}}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", a.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	hs := fmt.Sprintf("VERSION\t1\t4\nMECH\tPLAIN\tplaintext\nSPID\t%d\nCUID\t1\nCOOKIE\t%s\nDONE\n", os.Getpid(), loginCookie)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				var cpid string
				defer func() {
					a.forget(cpid)
					a.rec.add("closed")
				}()
				if _, err := c.Write([]byte(hs)); err != nil {
					return
				}
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					l = strings.TrimSuffix(l, "\n")
					a.rec.add(l)
					f := strings.Split(l, "\t")
					if f[0] == "CPID" && len(f) > 1 {
						cpid = f[1]
					}
					if f[0] != "AUTH" {
						continue
					}
					for _, kv := range f[3:] {
						if v, ok := strings.CutPrefix(kv, "resp="); ok {
							parts := strings.Split(unb64(authclient.Unescape(v)), "\x00")
							rep := "OK\t" + f[1] + "\tuser=" + parts[1]
							if x := fields[parts[1]]; x != "" {
								rep += "\t" + x
							}
							a.add(cpid, f[1], parts[1])
							if _, err := c.Write([]byte(rep + "\n")); err != nil {
								return
							}
						}
					}
				}
			}()
		}
	}()
	return a
}

// fakeMaster is a master socket that answers each REQUEST for the user l names with
// reply(user): the name the USER reply gives and its fields after the name. A login l
// does not have gets FAIL. It records every REQUEST.
func fakeMaster(t *testing.T, l *logins, spid string, reply func(user string) (name, fields string)) (string, *recorder) {
	path := filepath.Join(t.TempDir(), "auth-master")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	rec := &recorder{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				if _, err := io.WriteString(c, "VERSION\t1\t4\nSPID\t"+spid+"\n"); err != nil {
					return
				}
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					f := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
					if f[0] != "REQUEST" || len(f) < 5 {
						continue
					}
					rec.add(strings.Join(f, "\t"))
					u, ok := l.user(f[2], f[3], f[4])
					if !ok {
						if _, err := io.WriteString(c, "FAIL\t"+f[1]+"\n"); err != nil {
							return
						}
						continue
					}
					name, x := reply(u)
					out := "USER\t" + f[1] + "\t" + name
					if x != "" {
						out += "\t" + x
					}
					if _, err := io.WriteString(c, out+"\n"); err != nil {
						return
					}
				}
			}()
		}
	}()
	return path, rec
}
