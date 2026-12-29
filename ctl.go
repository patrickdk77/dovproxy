package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"dovproxy/internal/admin"
	"dovproxy/internal/config"
	"dovproxy/internal/route"
)

const ctlUsage = `usage: dovproxyctl [flags] <command>

commands:
  status                         this proxy, the leader, the storage pools, the peers and the leases
  peer list                      the Raft members and the peers the config names
  peer remove <id>               remove a peer from the cluster
  user show <user>               a user's backend, epoch and state
  user assign <user> <backend>   pin a user to a backend
  user import -backend <id> (-file <routing file> | -stdin | -userdb)
                                 assign users that have no assignment yet to a backend
  user move <user> <backend>     move a user to another backend
  user kick <user>               disconnect a user, close their parked connections and drop
                                 their auth cache entries
  users <backend>                the users assigned to a backend
  backend list                   the backends with their health, admin and lease states
  backend add <id> <address> [-group <group>] [-weight <weight>]
                                 add a backend to the table
  backend remove <id>            remove a backend that has no users
  backend drain <id> [-flush]    give the backend no new users; -flush moves its users too
  backend maintenance <id>       refuse every session of the backend's users
  backend activate <id>          give the backend new users again
  backend weight <id> <weight>   set the backend's rendezvous weight
  backend confirm-dead <id>      confirm that a down backend is dead, so its users move; on
                                 a stalled pool with a mirror, move its users to the mirror
  backend flush-cache <id>       close every parked connection to the backend
  flush <backend>                move the backend's users where rendezvous hashing puts them
  rebalance [-dry-run]           move every user where rendezvous hashing puts them
  reload                         reload the proxy's configuration, as SIGHUP does, unless
                                 a reload that ran meanwhile read the same files after the request
  proxy drain                    drain the proxy, as SIGTERM does, without stopping it
  job list                       the jobs, their next start and their last run
  job run <name>                 start a run of a job now
  job status <name>              a job's run in progress and its last run
  job history [<name>]           the ended runs, newest first
  ban list                       the bans that hold now
  ban add ip|user <target> <duration>
                                 ban an address, a network or a user, such as ban add ip
                                 192.0.2.1 1h; an address takes the bans.prefix bits
  ban remove ip|user <target>    end the bans of an address, a network or a user
  doveadm [--backend <id>] [-u <user or mask> | -A] <command> [<args>]
                                 run a doveadm command through the proxy; flags for
                                 dovproxyctl go before the word doveadm

flags, before or after the command:
`

const defaultAdminAuthFile = "/etc/dovproxy/admin-token"

type ctl struct {
	server    string
	tokenFile string
	tokenSet  bool
	json      bool
	backend   string
	file      string
	stdin     bool
	userdb    bool
	flush     bool
	dryRun    bool
	group     string
	weight    float64

	in       io.Reader
	out, err io.Writer
	client   *http.Client
	// streamer reads an answer that streams for as long as its command runs, so only
	// its header has a deadline.
	streamer *http.Client
}

var errUsage = errors.New("usage")

// An admin API call has ctlTimeout. dovproxyctl doveadm's answer streams one line per
// user or backend for as long as the command runs. The proxy sends the answer's header
// once it accepts the request, before the command runs, so doveadmFirstLine bounds only
// the wait for the proxy to start the command.
var (
	ctlTimeout       = 10 * time.Minute
	doveadmFirstLine = time.Hour
)

// runCtl is "dovproxy ctl" and the binary run as dovproxyctl.
func runCtl(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	st := http.DefaultTransport.(*http.Transport).Clone()
	st.ResponseHeaderTimeout = doveadmFirstLine
	c := &ctl{in: stdin, out: stdout, err: stderr, client: &http.Client{Timeout: ctlTimeout}, streamer: &http.Client{Transport: st}}
	fs := flag.NewFlagSet("dovproxyctl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&c.server, "server", "http://127.0.0.1:8080", "the proxy's admin URL")
	fs.StringVar(&c.tokenFile, "token-file", defaultAdminAuthFile, "file with the admin API's bearer token")
	fs.BoolVar(&c.json, "json", false, "print the API's JSON answer")
	fs.StringVar(&c.backend, "backend", "", "user import: the backend to assign the users to")
	fs.StringVar(&c.file, "file", "", "user import: a routing file whose users to import")
	fs.BoolVar(&c.stdin, "stdin", false, "user import: read one user per line from standard input")
	fs.BoolVar(&c.userdb, "userdb", false, "user import: every user the auth-userdb iterate lists")
	fs.BoolVar(&c.flush, "flush", false, "backend drain: move the backend's users too")
	fs.BoolVar(&c.dryRun, "dry-run", false, "rebalance: list the moves without making them")
	fs.StringVar(&c.group, "group", "", "backend add: the backend's group")
	fs.Float64Var(&c.weight, "weight", 0, "backend add: the backend's rendezvous weight (default 1)")
	fs.Usage = func() {
		_, _ = fmt.Fprint(stderr, ctlUsage)
		fs.PrintDefaults()
	}
	var pos, doveadmArgs []string
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
		if len(pos) == 1 && pos[0] == "doveadm" {
			doveadmArgs = rest
			break
		}
	}
	fs.Visit(func(f *flag.Flag) { c.tokenSet = c.tokenSet || f.Name == "token-file" })
	var err error
	if len(pos) == 1 && pos[0] == "doveadm" {
		if c.backend != "" || c.file != "" || c.stdin || c.userdb {
			err = fmt.Errorf("-backend, -file, -stdin and -userdb before the word doveadm go with user import only")
		} else {
			err = c.runDoveadm(doveadmArgs)
		}
	} else {
		err = c.run(pos)
	}
	if errors.Is(err, errDoveadmUsage) {
		return 2
	}
	if errors.Is(err, errUsage) {
		fs.Usage()
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "dovproxyctl:", err)
		return 1
	}
	return 0
}

func (c *ctl) run(pos []string) error {
	if len(pos) == 0 {
		return errUsage
	}
	if (c.backend != "" || c.file != "" || c.stdin || c.userdb) && (len(pos) < 2 || pos[0] != "user" || pos[1] != "import") {
		return fmt.Errorf("-backend, -file, -stdin and -userdb go with user import only")
	}
	if err := c.checkBackendFlags(pos); err != nil {
		return err
	}
	esc := url.PathEscape
	switch cmd := strings.Join(pos[:min(2, len(pos))], " "); {
	case pos[0] == "status" && len(pos) == 1:
		var st admin.Status
		return c.call(http.MethodGet, "/api/v1/status", nil, &st, func(p *printer) { c.printStatus(p, st) })
	case cmd == "peer list" && len(pos) == 2:
		var peers []admin.Peer
		return c.call(http.MethodGet, "/api/v1/peers", nil, &peers, func(p *printer) { c.printPeers(p, peers) })
	case cmd == "peer remove" && len(pos) == 3:
		return c.call(http.MethodDelete, "/api/v1/peers/"+esc(pos[2]), nil, nil, func(p *printer) { p.printf("removed peer %s\n", pos[2]) })
	case cmd == "user show" && len(pos) == 3:
		var u admin.User
		return c.call(http.MethodGet, "/api/v1/users/"+esc(pos[2]), nil, &u, func(p *printer) { c.printUser(p, u) })
	case cmd == "user assign" && len(pos) == 4:
		var u admin.User
		return c.call(http.MethodPut, "/api/v1/users/"+esc(pos[2]), admin.AssignRequest{Backend: pos[3]}, &u, func(p *printer) { c.printUser(p, u) })
	case cmd == "user import" && len(pos) == 2:
		req, err := c.importRequest()
		if err != nil {
			return err
		}
		var res admin.ImportResult
		return c.call(http.MethodPost, "/api/v1/import", req, &res, func(p *printer) {
			p.printf("assigned %d users to %s; %d already had an assignment, %d of them on another backend\n",
				res.Assigned, req.Backend, res.Already, res.Elsewhere)
		})
	case pos[0] == "users" && len(pos) == 2:
		var l admin.UserList
		return c.call(http.MethodGet, "/api/v1/backends/"+esc(pos[1])+"/users", nil, &l, func(p *printer) {
			for _, u := range l.Users {
				p.println(u)
			}
		})
	case pos[0] == "reload" && len(pos) == 1:
		return c.call(http.MethodPost, "/api/v1/reload", nil, nil, func(p *printer) { p.println("reloaded") })
	case cmd == "proxy drain" && len(pos) == 2:
		return c.call(http.MethodPost, "/api/v1/proxy/drain", nil, nil, func(p *printer) { p.println("draining") })
	case pos[0] == "job":
		return c.runJob(pos)
	case pos[0] == "ban":
		return c.runBan(pos)
	}
	return c.runBackends(pos)
}

func (c *ctl) importRequest() (admin.ImportRequest, error) {
	req := admin.ImportRequest{Backend: c.backend}
	n := 0
	for _, b := range []bool{c.file != "", c.stdin, c.userdb} {
		if b {
			n++
		}
	}
	if c.backend == "" || n != 1 {
		return req, errors.New("user import needs -backend and one of -file, -stdin and -userdb")
	}
	switch {
	case c.userdb:
		req.Userdb = true
	case c.stdin:
		sc := bufio.NewScanner(c.in)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			if u := strings.TrimSpace(sc.Text()); u != "" {
				req.Users = append(req.Users, u)
			}
		}
		if err := sc.Err(); err != nil {
			return req, fmt.Errorf("standard input: %w", err)
		}
	default:
		routes, err := route.LoadFile(c.file)
		if err != nil {
			return req, fmt.Errorf("%s: %w", c.file, err)
		}
		var other []string
		for u, b := range routes {
			switch {
			case u == route.DefaultKey:
			case b != c.backend:
				other = append(other, u+": "+b)
			default:
				req.Users = append(req.Users, u)
			}
		}
		if len(other) > 0 {
			slices.Sort(other)
			return req, fmt.Errorf("%s routes %d users to another backend than %s, so nothing was imported: %s",
				c.file, len(other), c.backend, strings.Join(other[:min(5, len(other))], ", "))
		}
		slices.Sort(req.Users)
	}
	return req, nil
}

func (c *ctl) token() (string, error) {
	t, err := config.ReadSecret(c.tokenFile)
	if err != nil && !c.tokenSet && errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("-token-file: %w", err)
	}
	return t, nil
}

// call sends one API request. With -json it prints the answer as it came; otherwise it
// decodes it into resp and runs show.
func (c *ctl) call(method, path string, body, resp any, show func(p *printer)) error {
	tok, err := c.token()
	if err != nil {
		return err
	}
	var rd io.Reader
	if body != nil {
		var b []byte
		if b, err = json.Marshal(body); err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, strings.TrimRight(c.server, "/")+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	res, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode/100 != 2 {
		var e admin.Error
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s (%s)", e.Error, res.Status)
		}
		return fmt.Errorf("%s %s: %s", method, path, res.Status)
	}
	if c.json {
		if _, err := c.out.Write(data); err != nil {
			return err
		}
	}
	if resp != nil {
		if err := json.Unmarshal(data, resp); err != nil {
			return fmt.Errorf("%s %s: %w", method, path, err)
		}
	}
	if c.json {
		return nil
	}
	p := &printer{w: c.out}
	show(p)
	return p.err
}

func when(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format(time.RFC3339)
}

type printer struct {
	w   io.Writer
	err error
}

func (p *printer) printf(format string, a ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, a...)
	}
}

func (p *printer) println(a ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintln(p.w, a...)
	}
}

type table struct {
	printer
	tw *tabwriter.Writer
}

func (p *printer) table() *table {
	tw := tabwriter.NewWriter(p.w, 0, 4, 2, ' ', 0)
	return &table{printer: printer{w: tw, err: p.err}, tw: tw}
}

func (p *printer) flush(t *table) {
	if t.err == nil {
		t.err = t.tw.Flush()
	}
	p.err = t.err
}

func (c *ctl) printStatus(p *printer, st admin.Status) {
	tw := p.table()
	tw.printf("id\t%s\n", st.ID)
	tw.printf("state\t%s\n", st.State)
	leader := "none"
	if st.Leader != "" {
		leader = st.Leader + " " + st.LeaderAddress
	}
	tw.printf("leader\t%s\n", leader)
	tw.printf("term\t%d\n", st.Term)
	tw.printf("commit index\t%d\n", st.CommitIndex)
	tw.printf("applied index\t%d\n", st.AppliedIndex)
	if st.Lease.Valid {
		tw.printf("lease\tvalid until %s\n", when(st.Lease.Until))
	} else {
		tw.printf("lease\tnot valid: %s\n", st.Lease.Reason)
	}
	tw.printf("table\t%d users, generation %d\n", st.Users, st.Generation)
	p.flush(tw)
	c.printPools(p, st.StoragePools)
	p.println("\npeers:")
	c.printPeers(p, st.Peers)
	p.println("\nleases:")
	if st.LeasesError != "" {
		p.printf("  the leader's leases are not available: %s\n", st.LeasesError)
		return
	}
	tw = p.table()
	tw.println("  ID\tVALID\tRENEWED\tUNTIL\tINDEX")
	for _, l := range st.Leases {
		tw.printf("  %s\t%v\t%s\t%s\t%d\n", l.ID, l.Valid, when(l.Renewed), when(l.Until), l.Index)
	}
	p.flush(tw)
}

func (c *ctl) printPeers(p *printer, peers []admin.Peer) {
	tw := p.table()
	tw.println("  ID\tADDRESS\tSUFFRAGE\tMEMBER\tLEADER")
	for _, pe := range peers {
		s := pe.Suffrage
		if s == "" {
			s = "-"
		}
		tw.printf("  %s\t%s\t%s\t%v\t%v\n", pe.ID, pe.Address, s, pe.Member, pe.Leader)
	}
	p.flush(tw)
}

func (c *ctl) printUser(p *printer, u admin.User) {
	p.printf("%s backend=%s epoch=%d state=%s\n", u.User, u.Backend, u.Epoch, u.State)
}
