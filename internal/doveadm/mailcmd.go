package doveadm

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// builtinMailCommands are the doveadm commands that act on the user the protocol
// names, as Dovecot 2.4.5 registers them: the mail command table of
// src/doveadm/doveadm-mail.c:790-840 (each name from its doveadm_cmd_ver2 definition)
// and the sieve commands of Pigeonhole's doveadm plugin. Every other command reads its
// own parameters and ignores the protocol's user.
var builtinMailCommands = []string{
	cmdBackup, cmdSync, cmdDsyncServer,
	cmdMailboxMetadataSet, cmdMailboxMetadataUnset, cmdMailboxMetadataGet, cmdMailboxMetadataList,
	cmdMailboxStatus, cmdMailboxList, cmdMailboxCreate, cmdMailboxDelete, cmdMailboxRename,
	cmdMailboxSubscribe, cmdMailboxUnsubscribe, cmdMailboxUpdate, cmdMailboxPath,
	cmdFetch, cmdSave, cmdIndex, cmdAltmove, cmdDeduplicate, cmdExpunge,
	cmdFlagsAdd, cmdFlagsRemove, cmdFlagsReplace, cmdImport, cmdForceResync, "purge", cmdSearch, cmdCopy, cmdMove,
	cmdMailboxCacheDecision, cmdMailboxCacheRemove, cmdMailboxCachePurge, cmdRebuildAttachments,
	cmdMailFsGet, cmdMailFsPut, cmdMailFsCopy, cmdMailFsStat, cmdMailFsMetadata, cmdMailFsDelete,
	cmdMailFsIter, cmdMailFsIterDirs,
	cmdMailDictGet, cmdMailDictSet, cmdMailDictUnset, cmdMailDictInc, cmdMailDictIter,
	cmdSievePut, cmdSieveGet, cmdSieveDelete, "sieve list", cmdSieveActivate, "sieve deactivate", cmdSieveRename,
}

// Commands is the set of mail commands: the built-in ones and the plugin commands
// doveadm.extra_mail_commands names.
type Commands struct {
	names []string
	// spaced is each extra name with its dashes as spaces, "" for a built-in name and
	// for an extra name with no dash, or with a dash that isn't between two words.
	spaced []string
}

// NewCommands returns the built-in mail commands plus extra.
func NewCommands(extra []string) *Commands {
	c := &Commands{names: append([]string(nil), builtinMailCommands...)}
	c.spaced = make([]string, len(c.names))
	for _, e := range extra {
		if e != "" && !slices.Contains(c.names, e) {
			c.names = append(c.names, e)
			c.spaced = append(c.spaced, spacedName(e))
		}
	}
	return c
}

// spacedName is name with each dash a space, or "" when name has no dash or a dash next
// to a space, another dash or an end.
func spacedName(name string) string {
	s := strings.ReplaceAll(name, "-", " ")
	if s == name || strings.Contains(s, "  ") || strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") {
		return ""
	}
	return s
}

var defaultCommands = NewCommands(nil)

func (c *Commands) orDefault() *Commands {
	if c == nil {
		return defaultCommands
	}
	return c
}

// Split finds the mail command at the start of fields as doveadm_cmdline_find_with_args
// does (src/doveadm/doveadm-cmd.c:61-105): each field takes one or more whole words of
// the name, and the name has to be used up. An extra name with dashes also takes the
// fields of its words, so "dict-set" takes "dict" and "set" as dict set. It returns the
// name as the fields spell it, with spaces between its words, and the fields after it.
func (c *Commands) Split(fields []string) (string, []string, bool) {
	c = c.orDefault()
	for i, name := range c.names {
		if k := nameFields(name, fields); k > 0 {
			return name, fields[k:], true
		}
		if s := c.spaced[i]; s != "" {
			if k := nameFields(s, fields); k > 0 {
				return s, fields[k:], true
			}
		}
	}
	return "", nil, false
}

// nameFields is how many of fields the words of name take up, each field one or more
// whole words, or 0 when the fields do not use the name up.
func nameFields(name string, fields []string) int {
	rest := name
	k := 0
	for ; rest != "" && k < len(fields); k++ {
		f := fields[k]
		if !strings.HasPrefix(rest, f) || f == "" || (len(rest) > len(f) && rest[len(f)] != ' ') {
			break
		}
		rest = strings.TrimPrefix(rest[len(f):], " ")
	}
	if rest != "" {
		return 0
	}
	return k
}

// HTTP finds the mail command an HTTP API name means, matched as i_strccdascmp matches,
// so "mailboxList" and "mailbox-list" are "mailbox list". An extra name gives the name
// of the command of lineCommands it matches the same way, so "quota-get" is quota get,
// and otherwise the name as it is configured.
func (c *Commands) HTTP(name string) (string, bool) {
	n, ok := c.orDefault().ccdas(name)
	if !ok {
		return "", false
	}
	if own, ok := lineCommands.ccdas(n); ok {
		return own, true
	}
	return n, true
}

func (c *Commands) ccdas(name string) (string, bool) {
	for _, n := range c.names {
		if ccdasEqual(n, name) {
			return n, true
		}
	}
	return "", false
}

// TCPLabel is the metric label of a TCP command line's fields from the command name
// on: who, kick or the name of the mail command lineTable finds, otherwise "other".
func (c *Commands) TCPLabel(fields []string) string {
	if len(fields) > 0 && (fields[0] == cmdWho || fields[0] == cmdKick) {
		return fields[0]
	}
	if n, rest, ok := c.Split(fields); ok {
		n, _, _, _ = lineTable(fields, n, rest)
		return n
	}
	return "other"
}

// HTTPLabel is the metric label of an HTTP API command name, as TCPLabel.
func (c *Commands) HTTPLabel(name string) string {
	for _, n := range []string{cmdWho, cmdKick} {
		if ccdasEqual(n, name) {
			return n
		}
	}
	if n, ok := c.HTTP(name); ok {
		return n
	}
	return "other"
}

// UserCommand checks args as a command for one user: a mail command whose arguments do
// not ask the doveadm server to pick users. It returns the name and the arguments.
// Arguments the doveadm server refuses pass, since the server answers them.
func (c *Commands) UserCommand(args []string) (string, []string, error) {
	name, rest, ok := c.Split(args)
	if !ok {
		return "", nil, RequestError(fmt.Sprintf("%q is not a mail command, so it names no user", strings.Join(args, " ")))
	}
	if _, _, many, _ := checkUserArgs(append([]string{name}, rest...), name, rest); many {
		return "", nil, RequestError("a command for one user may not select users with -A or -F")
	}
	return name, rest, nil
}

// CheckUserCommand is UserCommand for a command the proxy runs itself, which has no
// client to pass the doveadm server's answer to: arguments of a command whose
// parameters the proxy knows that the server refuses, as it parses them or in the
// command's init or its run, are the error it prints for them, and so is a command that
// would read input, which the proxy does not send.
func (c *Commands) CheckUserCommand(args []string) error {
	name, rest, err := c.UserCommand(args)
	if err != nil {
		return err
	}
	name, rest, def, ok := lineTable(append([]string{name}, rest...), name, rest)
	if !ok {
		return nil
	}
	a, err := def.parseValues(rest)
	if err != nil {
		return err
	}
	return initCheck(name, a)
}

// lineCommands are the commands whose parameters the proxy knows on a command line,
// whether or not doveadm.extra_mail_commands names them: the mail commands, the
// plugins' mail commands, and dict set, dict unset and dict inc.
var lineCommands = NewCommands(append(slices.Sorted(maps.Keys(pluginMailParams)),
	slices.Sorted(maps.Keys(dictCommandParams))...))

// noUserCrashCheck is crashCheck for a command line that names no user, which goes as
// it is to the backend the request names: a command of lineCommands whose arguments
// parse. The doveadm server takes the empty user field as a mail command's user and
// runs the command's init before it looks the user up, and runs a dict command that is
// no mail command with the user its own parameter names.
func noUserCrashCheck(args []string) error {
	name, rest, ok := lineCommands.Split(args)
	if !ok {
		return nil
	}
	def, _ := lineParams(name)
	a, err := def.parseValues(rest)
	if err != nil {
		return nil
	}
	return crashCheck(name, a)
}

// lineParams is the parameter table of the command name on a command line: a built-in
// mail command, one of the plugins' mail commands, or a dict command of
// dictCommandParams.
func lineParams(name string) (cmdParams, bool) {
	if def, ok := mailCommandParams[name]; ok {
		return def, true
	}
	if def, ok := dictCommandParams[name]; ok {
		return def, true
	}
	def, ok := pluginMailParams[name]
	return def, ok
}

// lineTable is the command a user's command line is read by, with its table and the
// arguments after its name. fields are the line from the command's name on, as the
// backend gets it, and Split found the mail command name in it with the arguments args.
// When name has no table, as "dict" of doveadm.extra_mail_commands has none, the
// command is the one of lineCommands that the doveadm server finds in fields, as
// doveadm_cmdline_find_with_args does.
func lineTable(fields []string, name string, args []string) (string, []string, cmdParams, bool) {
	if def, ok := lineParams(name); ok {
		return name, args, def, true
	}
	if n, rest, ok := lineCommands.Split(fields); ok {
		def, _ := lineParams(n)
		return n, rest, def, true
	}
	return name, args, cmdParams{}, false
}

// selectsUsers is whether the arguments of a plugin's mail command, whose parameters
// the proxy does not know, ask the doveadm server to pick its own users, up to the
// first "--": -A or -F, alone or bundled with other short options, or getopt_long's
// --all-users and --user-file and their abbreviations. The TCP server ignores only -u
// (src/doveadm/doveadm-mail.c:884-895); these two would run the command for users of
// other backends.
func selectsUsers(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		switch {
		case strings.HasPrefix(a, "--"):
			opt, _, _ := strings.Cut(a[2:], "=")
			if opt != "" && (abbreviates(opt, "all-users") || (strings.HasPrefix(opt, "user-") && abbreviates(opt, "user-file"))) {
				return true
			}
		case len(a) > 1 && a[0] == '-':
			if strings.ContainsAny(a[1:], "AF") {
				return true
			}
		}
	}
	return false
}

func abbreviates(opt, long string) bool { return strings.HasPrefix(long, opt) }

// MaskName is whether user has '*' or '?', so that doveadm takes it as a user mask
// wherever it names a user: such a name never goes to a backend as the user of a
// command the proxy builds itself.
func MaskName(user string) bool { return strings.ContainsAny(user, "*?") }

// MaskNameReason is why a user is skipped when MaskName is true.
const MaskNameReason = "its name has '*' or '?', which doveadm takes as a user mask"

// sanitize is str_sanitize (src/lib/str-sanitize.c): control characters and bytes
// that are not UTF-8 become '?', and a string longer than max is cut to max-3 bytes
// on a character boundary with "..." after it.
func sanitize(s string, max int) string {
	var b strings.Builder
	i := 0
	for i < len(s) && i < max {
		r, n := utf8.DecodeRuneInString(s[i:])
		if i+n > max && r != utf8.RuneError {
			break
		}
		switch {
		case r == utf8.RuneError && n <= 1:
			b.WriteByte('?')
			i++
			continue
		case s[i] < 0x20 || s[i] == 0x7f:
			b.WriteByte('?')
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	if i >= len(s) {
		return b.String()
	}
	out := b.String()
	if max < 3 {
		return "..."
	}
	for len(out) > max-3 {
		_, n := utf8.DecodeLastRuneInString(out)
		out = out[:len(out)-n]
	}
	return out + "..."
}
