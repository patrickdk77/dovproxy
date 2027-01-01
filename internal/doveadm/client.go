package doveadm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"dovproxy/internal/route"
)

// ErrNoConfig is a call made while no load has read the backends' doveadm settings.
var ErrNoConfig = errors.New("doveadm: the backends' doveadm settings are not loaded")

// Client runs doveadm commands on the backends' doveadm servers over the TCP protocol,
// with the secrets, port and timeouts the proxy's config has at the time of each call.
// Each command gets a connection of its own. The doveadm server keeps its print
// formatter's header count for the life of its process
// (src/doveadm/doveadm-print-server.c), so on a process that served a command before,
// on this connection or an earlier one, the rows of a command that does not flush them
// itself can come after the reply's status line. A command that names no user is read
// on past its status line; see runCount.
type Client struct {
	config func() *Config
	log    *slog.Logger
}

// NewClient returns a client that uses cfg.
func NewClient(cfg *Config) *Client {
	return &Client{config: func() *Config { return cfg }, log: slog.New(slog.DiscardHandler)}
}

// Client returns the proxy's client, which follows each reload of its config.
func (p *Proxy) Client() *Client {
	p.cmu.Lock()
	defer p.cmu.Unlock()
	if p.client == nil {
		p.client = &Client{config: p.config, log: p.Log}
	}
	return p.client
}

// Reply is one command's reply.
type Reply struct {
	// Values are the values the command printed, unescaped, in order. The TCP protocol
	// carries no headers, so rows are not marked.
	Values []string
	// Status is "+", or "-" and the exit code's name, such as "-TEMPFAIL".
	Status string
	// Log is what the server sent on the log channel; each line starts with its log
	// level byte.
	Log []byte
}

// OK is whether the command succeeded.
func (r *Reply) OK() bool { return r.Status == "+" }

// StatusError is a command that ran and failed.
type StatusError struct {
	Command string
	Status  string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("doveadm %s failed: %s", e.Command, e.Status)
}

// Line is a command line of the TCP protocol: no flags, then the user, then the
// command's words and arguments, each tab-escaped. The doveadm server finds a command
// of several words, such as "mailbox list", the way the doveadm CLI does.
func Line(user string, args []string) string {
	var b strings.Builder
	b.WriteString("\t")
	b.WriteString(tabEscape(user))
	for _, a := range args {
		b.WriteByte('\t')
		b.WriteString(tabEscape(a))
	}
	return b.String()
}

// do runs line on b. With count it also reads the value kick prints after its reply,
// and with after the output that follows the status line.
func (c *Client) do(ctx context.Context, b route.Backend, line string, count, after bool) (*reply, []byte, error) {
	cfg := c.config()
	if cfg == nil {
		return nil, nil, ErrNoConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	bc, err := dialTCP(ctx, cfg, b)
	if err != nil {
		return nil, nil, fmt.Errorf("backend %s: %w", b.ID, err)
	}
	defer bc.close()
	stop := context.AfterFunc(ctx, bc.abort)
	rep, val, err := bc.runCount(line, count, after)
	if !stop() {
		err = ctx.Err()
	}
	if err != nil {
		return nil, nil, fmt.Errorf("backend %s: %w", b.ID, err)
	}
	return rep, val, nil
}

// values splits a command's output into its values.
func values(out []byte) []string {
	if len(out) == 0 {
		return nil
	}
	s := strings.TrimSuffix(string(out), "\t")
	parts := strings.Split(s, "\t")
	for i, p := range parts {
		parts[i] = tabUnescape([]byte(p))
	}
	return parts
}

// Run runs a command for user on b, or a command that names no user when user is "".
// A command that ran and failed is a reply with a failed status, not an error.
//
// A command for a user has to be a mail command; its name goes as one field, as the
// doveadm client sends it.
func (c *Client) Run(ctx context.Context, b route.Backend, user string, args []string) (*Reply, error) {
	cfg := c.config()
	if cfg == nil {
		return nil, ErrNoConfig
	}
	return c.RunWith(ctx, cfg.Commands, b, user, args)
}

// RunWith is Run with the mail commands cmds, which a caller that checked args with
// cmds passes, so that a reload in between does not split args another way.
func (c *Client) RunWith(ctx context.Context, cmds *Commands, b route.Backend, user string, args []string) (*Reply, error) {
	if user != "" {
		name, rest, err := cmds.UserCommand(args)
		if err != nil {
			return nil, err
		}
		args = append([]string{name}, rest...)
	}
	rep, _, err := c.do(ctx, b, Line(user, args), false, user == "")
	if err != nil {
		return nil, err
	}
	return &Reply{Values: values(rep.out), Status: rep.status, Log: rep.logs}, nil
}

func (c *Client) mustRun(ctx context.Context, b route.Backend, args ...string) ([]string, error) {
	r, err := c.Run(ctx, b, "", args)
	if err != nil {
		return nil, err
	}
	if !r.OK() {
		return nil, &StatusError{Command: strings.Join(args, " "), Status: r.Status}
	}
	return r.Values, nil
}

// ErrMaskName is a user that Kick and Who refuse, since doveadm takes a name with '*' or
// '?' as a mask that matches other users too, a name it reads as an address or a
// network as the connections from there, and a name with a NUL as the name before it.
var ErrMaskName = errors.New("doveadm would read its name as a mask, an address or a network")

// kickWhoName refuses a user name that doveadm kick and who would read as something
// other than that one user.
func kickWhoName(user string) error {
	if MaskName(user) || strings.IndexByte(user, 0) >= 0 || netMask(user) {
		return fmt.Errorf("user %s: %w", user, ErrMaskName)
	}
	return nil
}

// RefusedName is the error Kick and Who give user before they connect, or nil.
func (c *Client) RefusedName(user string) error { return kickWhoName(user) }

// Kick kicks user's sessions on b with "doveadm kick" and returns how many it kicked.
// The name goes after "--", so it is never read as an option. A user whose name has '*',
// '?' or a NUL, or that doveadm reads as an address or a network, gets ErrMaskName;
// KickAll kicks every user. "doveadm who" matches a name in any case, but kick finds
// only the name as anvil has it (src/anvil/connect-limit.c), so Kick also kicks each
// other name who lists for user. When who fails, Kick still kicks user, and returns the
// count with who's error.
func (c *Client) Kick(ctx context.Context, b route.Backend, user string) (int, error) {
	if err := kickWhoName(user); err != nil {
		return 0, err
	}
	names := []string{user}
	rows, werr := c.who(ctx, b, user)
	for _, r := range rows {
		if !slices.Contains(names, r.name) && kickWhoName(r.name) == nil {
			names = append(names, r.name)
		}
	}
	total := 0
	for _, name := range names {
		n, err := c.kick(ctx, b, "--", name)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, werr
}

// KickAll kicks every user's sessions on b with "doveadm kick *" and returns how many it
// kicked.
func (c *Client) KickAll(ctx context.Context, b route.Backend) (int, error) {
	return c.kick(ctx, b, "*")
}

func (c *Client) kick(ctx context.Context, b route.Backend, args ...string) (int, error) {
	rep, val, err := c.do(ctx, b, Line("", append([]string{cmdKick}, args...)), true, false)
	if err != nil {
		return 0, err
	}
	if rep.status != "+" {
		return 0, &StatusError{Command: cmdKick, Status: rep.status}
	}
	n, err := strconv.Atoi(string(val))
	if err != nil || n < 0 {
		return 0, fmt.Errorf("backend %s: kick sent %q, not a count", b.ID, val)
	}
	return n, nil
}

// whoColumns are the columns of "doveadm who": username, connections, service, pids
// and ips.
const whoColumns = 5

// Who returns how many connections user has on b, from "doveadm who", with the name
// after "--". A user that Kick refuses gets ErrMaskName.
func (c *Client) Who(ctx context.Context, b route.Backend, user string) (int, error) {
	if err := kickWhoName(user); err != nil {
		return 0, err
	}
	rows, err := c.who(ctx, b, user)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, r := range rows {
		total += r.conns
	}
	return total, nil
}

// whoRow is one row of "doveadm who" for a user: the name as anvil has it and its
// connections.
type whoRow struct {
	name  string
	conns int
}

// who returns the rows "doveadm who" lists for user: those whose name has user's
// routing key, route.NormalizeUser. Dovecot's match folds only ASCII letters
// (src/lib/wildcard-match.c), so who goes out with whoMask and the key picks the rows.
func (c *Client) who(ctx context.Context, b route.Backend, user string) ([]whoRow, error) {
	v, err := c.mustRun(ctx, b, cmdWho, "--", whoMask(user))
	if err != nil {
		return nil, err
	}
	if len(v)%whoColumns != 0 {
		return nil, fmt.Errorf("backend %s: who sent %d values, not rows of %d", b.ID, len(v), whoColumns)
	}
	key := route.NormalizeUser(user)
	var rows []whoRow
	for i := 0; i < len(v); i += whoColumns {
		if route.NormalizeUser(v[i]) != key {
			continue
		}
		n, err := strconv.Atoi(v[i+1])
		if err != nil || n < 0 {
			return nil, fmt.Errorf("backend %s: who sent %q as a connection count", b.ID, v[i+1])
		}
		rows = append(rows, whoRow{v[i], n})
	}
	return rows, nil
}

// whoMask is user with a '*' for each run of bytes that may stand for a letter Dovecot
// does not fold to the key's: every non-ASCII byte, and 'i' and 'k', which
// strings.ToLower also makes of U+0130 and U+212A.
func whoMask(user string) string {
	var m strings.Builder
	star := false
	for i := 0; i < len(user); i++ {
		if c := user[i]; c < utf8.RuneSelf && c|0x20 != 'i' && c|0x20 != 'k' {
			m.WriteByte(c)
			star = false
		} else if !star {
			m.WriteByte('*')
			star = true
		}
	}
	return m.String()
}

// syncLockTimeout is the -l of Sync, the lock timeout the replicator's sync passes,
// so that dsync's user lock keeps the two syncs of one user apart.
const syncLockTimeout = "30"

// Sync has from run "doveadm sync" of user with the doveadm server of to at listener,
// the host:port of its ssl doveadm listener, over tcps.
func (c *Client) Sync(ctx context.Context, from, to route.Backend, listener, user string) error {
	if listener == "" {
		return fmt.Errorf("backend %s: %w", to.ID, errNoListener)
	}
	r, err := c.Run(ctx, from, user, []string{cmdSync, "-l", syncLockTimeout, "tcps:" + listener})
	if err != nil {
		return err
	}
	if !r.OK() {
		return &StatusError{Command: cmdSync, Status: r.Status}
	}
	return nil
}

// Process is one row of "doveadm who -1": a connection of User to Service, served by
// the process PID.
type Process struct {
	User    string
	Service string
	PID     int
}

// Processes returns the rows of "doveadm who -1" on b.
func (c *Client) Processes(ctx context.Context, b route.Backend) ([]Process, error) {
	v, err := c.mustRun(ctx, b, cmdWho, "-1")
	if err != nil {
		return nil, err
	}
	k, ok := whoOneColumns(v)
	if !ok {
		return nil, fmt.Errorf("backend %s: who -1 sent %d values that do not form rows", b.ID, len(v))
	}
	var out []Process
	for i := 0; i < len(v); i += k {
		pid, _ := strconv.Atoi(v[i+2])
		out = append(out, Process{User: v[i], Service: v[i+1], PID: pid})
	}
	return out, nil
}

// whoOneColumns finds the row width of "doveadm who -1" output. A row is username,
// service, pid, ip and dest_ip, then one value for each alternative username field
// anvil knows, a number the TCP protocol does not carry. It is the smallest width of at
// least five that splits the values into rows whose pid is a number and whose ip and
// dest_ip are addresses or empty.
func whoOneColumns(v []string) (int, bool) {
	if len(v) == 0 {
		return whoColumns, true
	}
	ipOK := func(s string) bool {
		if s == "" {
			return true
		}
		_, err := netip.ParseAddr(s)
		return err == nil
	}
next:
	for k := whoColumns; k <= len(v); k++ {
		if len(v)%k != 0 {
			continue
		}
		for i := 0; i < len(v); i += k {
			if n, err := strconv.Atoi(v[i+2]); err != nil || n <= 0 || !ipOK(v[i+3]) || !ipOK(v[i+4]) {
				continue next
			}
		}
		return k, true
	}
	return 0, false
}

// WhoOneRows splits the values of "doveadm who -1" into its rows, in the width
// whoOneColumns finds.
func WhoOneRows(v []string) ([][]string, bool) {
	k, ok := whoOneColumns(v)
	if !ok {
		return nil, false
	}
	return slices.Collect(slices.Chunk(v, k)), true
}

// processStatusColumns are the columns of "doveadm process status": name, pid,
// available_count, total_count, idle_start, last_status_update and last_kill_sent.
const processStatusColumns = 7

// AnvilPID returns the PID of b's anvil process, from "doveadm process status anvil".
func (c *Client) AnvilPID(ctx context.Context, b route.Backend) (int, error) {
	v, err := c.mustRun(ctx, b, "process", "status", "anvil")
	if err != nil {
		return 0, err
	}
	if len(v)%processStatusColumns != 0 {
		return 0, fmt.Errorf("backend %s: process status sent %d values, not rows of %d", b.ID, len(v), processStatusColumns)
	}
	for i := 0; i < len(v); i += processStatusColumns {
		if v[i] != "anvil" {
			continue
		}
		pid, err := strconv.Atoi(v[i+1])
		if err != nil || pid <= 0 {
			return 0, fmt.Errorf("backend %s: process status sent %q as anvil's pid", b.ID, v[i+1])
		}
		return pid, nil
	}
	return 0, fmt.Errorf("backend %s: process status lists no anvil process", b.ID)
}
