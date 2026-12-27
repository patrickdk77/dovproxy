package doveadm

import (
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

// The checks the doveadm server makes on a built-in mail command's parameters before it
// runs the command for a user, or in its run, in its order: the common parameters
// (doveadm_cmdv2_wrapper_parse_common_options), then the command's preinit and init
// functions in Dovecot 2.4.5 and Pigeonhole 2.4.5, then its run where the run stops the
// server's process. A refusal is the text the server prints: a usage line, a fatal
// error, or a crashError for a value that stops its process.

// mailUsagePrefix is DOVEADM_CMD_MAIL_USAGE_PREFIX.
const mailUsagePrefix = "[-u <user>|-A] [-S <socket_path>] "

// dsyncUsage is DSYNC_COMMON_USAGE.
const dsyncUsage = "[-l <secs>] [-r <rawlog path>] [-m <mailbox>] [-g <mailbox guid>] [-n <namespace> | -N] " +
	"[-x <exclude>] [-a <all mailbox>] [-s <state>] [-T <secs>] [-t <start date>] [-e <end date>] " +
	"[-O <sync flag>] [-I <max size>] [-p <dest option> [...]] <destination>"

// mailCommandUsage is the usage of each mail command whose init prints it, from its
// doveadm_cmd_ver2 struct.
var mailCommandUsage = map[string]string{
	cmdSync:                 "[-1fPRU] " + dsyncUsage,
	cmdBackup:               "[-fPRU] " + dsyncUsage,
	cmdAltmove:              mailUsagePrefix + "[-r] <search query>",
	cmdCopy:                 mailUsagePrefix + "<destination> [user <source user>] <search query>",
	cmdMove:                 mailUsagePrefix + "<destination> [user <source user>] <search query>",
	cmdDeduplicate:          mailUsagePrefix + "[-m] <search query>",
	cmdMailDictGet:          "<config-filter-name> <key>",
	cmdMailDictSet:          "[-t <timestamp-nsecs>] [-e <expire-secs>] <config-filter-name> <key> <value>",
	cmdMailDictUnset:        "[-t <timestamp-nsecs>] <config-filter-name> <key>",
	cmdMailDictInc:          "[-t <timestamp-nsecs>] <config-filter-name> <key> <diff>",
	cmdMailDictIter:         "[-1RV] <config-filter-name> <prefix>",
	cmdExpunge:              mailUsagePrefix + "[-d] <search query>",
	cmdFetch:                mailUsagePrefix + "<fields> <search query>",
	cmdFlagsAdd:             mailUsagePrefix + "<flags> <search query>",
	cmdFlagsRemove:          mailUsagePrefix + "<flags> <search query>",
	cmdFlagsReplace:         mailUsagePrefix + "<flags> <search query>",
	cmdMailFsGet:            fsPathUsage,
	cmdMailFsPut:            "[-h <hash>] <config-filter-name> <input path> <path>",
	cmdMailFsCopy:           "<config-filter-name> <source path> <dest path>",
	cmdMailFsStat:           fsPathUsage,
	cmdMailFsMetadata:       fsPathUsage,
	cmdMailFsDelete:         "[-R] [-n <count>] <config-filter-name> <path> [<path> ...]",
	cmdMailFsIter:           "[--no-cache] [--object-ids] <config-filter-name> <path>",
	cmdMailFsIterDirs:       fsPathUsage,
	cmdImport:               mailUsagePrefix + "[-U source-user] [-s] [-p <source option> [...]] <source mail driver>:<source mail path> <dest parent mailbox> <search query>",
	cmdIndex:                mailUsagePrefix + "[-q] [-n <max recent>] <mailbox mask>",
	cmdMailboxCreate:        mailUsagePrefix + "[-s] [-g <guid>] <mailbox> [...]",
	cmdMailboxDelete:        mailUsagePrefix + "[-e] [-r] [-s] [-Z] <mailbox> [...]",
	cmdMailboxRename:        mailUsagePrefix + "[-s] <old name> <new name>",
	cmdMailboxSubscribe:     mailUsagePrefix + "<mailbox> [...]",
	cmdMailboxUnsubscribe:   mailUsagePrefix + "<mailbox> [...]",
	cmdMailboxUpdate:        mailUsagePrefix + "[--mailbox-guid guid] [--uid-validity uid] [--min-next-uid uid] [--min-first-recent-uid uid] [--min-highest-modseq seq] [--min-highest-pvt-modseq seq] <mailbox>",
	cmdMailboxPath:          mailUsagePrefix + "[-t <type>] <mailbox>",
	cmdMailboxCacheRemove:   mailUsagePrefix + "<search string>",
	cmdMailboxMetadataSet:   mailUsagePrefix + "[-s] <mailbox> <key> <value>",
	cmdMailboxMetadataUnset: mailUsagePrefix + "[-s] <mailbox> <key>",
	cmdMailboxMetadataGet:   mailUsagePrefix + "[-s] <mailbox> <key>",
	cmdMailboxMetadataList:  mailUsagePrefix + "[-s] [-p] <mailbox> [<key prefix>]",
	cmdMailboxStatus:        mailUsagePrefix + "<fields> <mailbox> [...]",
	cmdSearch:               mailUsagePrefix + "<search query>",
	cmdForceResync:          mailUsagePrefix + "[-f] <mailbox mask>",
	cmdSieveActivate:        mailUsagePrefix + "<scriptname>",
	cmdSieveDelete:          mailUsagePrefix + "[-a] <scriptname> [...]",
	cmdSieveGet:             mailUsagePrefix + "<scriptname>",
	cmdSievePut:             mailUsagePrefix + "[-a] <scriptname>",
	cmdSieveRename:          mailUsagePrefix + "<oldname> <newname>",
}

// helpError is doveadm_mail_help_name: the usage line of the command name.
func helpError(name string) error {
	return usageError("doveadm " + name + " " + mailCommandUsage[name])
}

// initStep is one check of an init on the command's parameter values.
type initStep func(a argValues) error

// need refuses with the usage line of help when any of params has no value.
func need(help string, params ...string) initStep {
	return func(a argValues) error {
		for _, p := range params {
			if !a.has(p) {
				return helpError(help)
			}
		}
		return nil
	}
}

// needOne refuses with the usage line of help when none of params has a value.
func needOne(help string, params ...string) initStep {
	return func(a argValues) error {
		for _, p := range params {
			if a.has(p) {
				return nil
			}
		}
		return helpError(help)
	}
}

// needText refuses with text when param has no value.
func needText(param, text string) initStep {
	return func(a argValues) error {
		if !a.has(param) {
			return usageError(text)
		}
		return nil
	}
}

// search is doveadm_mail_build_search_args on param, then expunge_search_args_check
// for expunge when it is set.
func search(param, expunge string) initStep {
	return func(a argValues) error {
		args, err := buildSearch(a.v[param])
		if err == nil && expunge != "" {
			err = expungeCheck(args, expunge)
		}
		return err
	}
}

// mailboxNames is doveadm_mailbox_arg_check on every value of params.
func mailboxNames(params ...string) initStep {
	return func(a argValues) error {
		for _, p := range params {
			for _, v := range a.v[p] {
				if !utf8Valid(v) {
					return usageError("Mailbox name not valid UTF-8: " + v)
				}
			}
		}
		return nil
	}
}

func guidValid(s string) bool {
	_, err := hex.DecodeString(s)
	return len(s) == 32 && err == nil
}

// guidHelp refuses a value of param that guid_128_from_string does not take with the
// usage line of help.
func guidHelp(param, help string) initStep {
	return func(a argValues) error {
		if v, ok := a.str(param); ok && !guidValid(v) {
			return helpError(help)
		}
		return nil
	}
}

// splitSpaces is t_strsplit_spaces(s, " ").
func splitSpaces(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ' ' })
}

// listParam is a value an init reads from an array parameter, or failing that split
// from a string one, as fetch's fields and flags' flags.
func listParam(a argValues, array, str string) ([]string, bool) {
	if a.has(array) {
		return a.v[array], true
	}
	if v, ok := a.str(str); ok {
		return splitSpaces(v), true
	}
	return nil, false
}

// fetchFields are the fetch_fields names of doveadm-mail-fetch.c.
var fetchFields = []string{"user", "mailbox", "mailbox-guid", "seq", "uid", "guid", "flags", "modseq", "hdr",
	"body", "body.preview", "body.snippet", "text", "text.utf8", "size.physical", "size.virtual",
	"date.received", "date.sent", "date.saved", "date.received.unixtime", "date.sent.unixtime",
	"date.saved.unixtime", "imap.envelope", "imap.body", "imap.bodystructure", "mime.parts",
	"pop3.uidl", "pop3.order", "refcount", "storageid"}

// fetchCheck is parse_fetch_fields.
func fetchCheck(a argValues) error {
	fields, _ := listParam(a, "field", paramFieldstr)
	for _, f := range fields {
		name := asciiLower(f)
		if slices.Contains(fetchFields, name) || strings.HasPrefix(name, "hdr.") {
			continue
		}
		section, ok := strings.CutPrefix(name, "body.")
		if !ok {
			section, ok = strings.CutPrefix(name, "binary.")
		}
		if !ok {
			return usageError("Unknown fetch field: " + name)
		}
		if !msgpartValid(section) {
			return usageError("Unknown fetch section: " + section)
		}
	}
	return nil
}

// flagsCheck is cmd_flags_init after its parameters are found.
func flagsCheck(a argValues) error {
	flags, _ := listParam(a, paramFlag, paramFlagstr)
	for _, f := range flags {
		if strings.HasPrefix(f, `\`) {
			if ok, _ := systemFlag(f); !ok {
				return usageError("Invalid system flag: " + f)
			}
		}
	}
	return nil
}

// flagsNeed is cmd_flags_init's test for its flags and query.
func flagsNeed(name string) initStep {
	return func(a argValues) error {
		if _, ok := listParam(a, paramFlag, paramFlagstr); !ok || !a.has(paramQuery) {
			return helpError(name)
		}
		return nil
	}
}

// statusFields are the status fields of status_parse_fields, and whether each can be
// summed with -t.
var statusFields = map[string]bool{"messages": true, "recent": true, "deleted": false, "uidnext": false,
	"uidvalidity": false, "unseen": true, "highestmodseq": false, "vsize": true, "guid": false,
	"firstsaved": false}

// statusCheck is status_parse_fields.
func statusCheck(a argValues) error {
	fields, _ := listParam(a, "field", paramFieldstr)
	if len(fields) == 0 {
		return usageError("No status fields")
	}
	sum := a.has("total-sum")
	for _, f := range fields {
		summable, ok := statusFields[f]
		if f == "all" {
			summable, ok = true, true
		}
		if !ok {
			return usageError("Unknown status field: " + f)
		}
		if sum && !summable {
			return usageError("Status field " + f + " can't be used with -t")
		}
	}
	return nil
}

// metadataKey is cmd_mailbox_metadata_parse_key on param, when it is set; found is
// whether it is.
func metadataKey(a argValues, param string) (found bool, err error) {
	v, ok := a.str(param)
	if !ok {
		return false, nil
	}
	k := asciiLower(v)
	if strings.HasPrefix(k, "/private/") || strings.HasPrefix(k, "/shared/") || k == "/private" || k == "/shared" {
		return true, nil
	}
	return true, usageError("Invalid metadata key '" + k + "': Must begin with /private or /shared")
}

// metadataNeed is the test of the metadata inits for the mailbox, the key and, for set,
// the value, with the key checked as soon as it is found.
func metadataNeed(name string, value bool) initStep {
	return func(a argValues) error {
		if !a.has(paramMailbox) {
			return helpError(name)
		}
		found, err := metadataKey(a, paramKey)
		if err != nil {
			return err
		}
		if !found || (value && !a.has(paramValue)) {
			return helpError(name)
		}
		return nil
	}
}

// sieveNames is doveadm_sieve_cmd_scriptname_check on every value of params.
func sieveNames(params ...string) initStep {
	return func(a argValues) error {
		for _, p := range params {
			for _, v := range a.v[p] {
				if err := sieveName(v); err != nil {
					return err
				}
			}
		}
		return nil
	}
}

// sieveName is doveadm_sieve_cmd_scriptname_check, with sieve_script_name_is_valid of
// Pigeonhole's src/lib-sieve/sieve-script.c.
func sieveName(s string) error {
	if !utf8Valid(s) {
		return usageError("Sieve script name not valid UTF-8: " + s)
	}
	valid := s != "" && len(s) <= 256*4 && utf8.RuneCountInString(s) <= 256
	for _, r := range s {
		if r <= 0x1f || r == '/' || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0xff || r == 0x2028 || r == 0x2029 {
			valid = false
		}
	}
	if !valid {
		return usageError("Sieve script name not valid: " + s)
	}
	return nil
}

// errInputMissing is the input stream doveadm_mail_get_input gives a command that reads
// its input when the protocol carries none, as for a job.
const errInputMissing = "Input stream missing (provide with file parameter)"

// input refuses a command that would read the input a job never sends.
func input(a argValues) error {
	if !a.has("file") {
		return usageError(errInputMissing)
	}
	return nil
}

// humanTime refuses a value of param that mail_parse_human_timestamp does not take, with
// format's text for it.
func humanTime(param, format string) initStep {
	return func(a argValues) error {
		if v, ok := a.str(param); ok {
			if _, ok := humanTimestamp(v); !ok {
				return usageError(fmt.Sprintf(format, v))
			}
		}
		return nil
	}
}

// dsyncPreinit is cmd_dsync_preinit's checks for the command cmd.
func dsyncPreinit(cmd string) initStep {
	return func(a argValues) error {
		if v, ok := a.str("sync-flags"); ok {
			s := strings.TrimPrefix(v, "-")
			if strings.HasPrefix(s, `\`) {
				if ok, _ := systemFlag(s); !ok {
					return usageError("Invalid system flag given for -O parameter: '" + s + "'")
				}
			}
			if strings.Contains(s, " ") {
				return usageError("-O parameter doesn't support multiple flags currently")
			}
		}
		if v, ok := a.str(paramMailboxGUID); ok && v != "" && (!guidValid(v) || v == strings.Repeat("0", 32)) {
			return usageError("Invalid -g parameter: " + v)
		}
		steps := []initStep{
			getter(cmd, paramLockTimeout),
			humanTime("sync-since-time", "Invalid -t parameter: %s"),
			humanTime("sync-until-time", "Invalid -e parameter: %s"),
			func(a argValues) error {
				if v, ok := a.str("sync-max-size"); ok {
					if _, err := parseSize(v); err != "" {
						return usageError("Invalid -I parameter '" + v + "': " + err)
					}
				}
				return nil
			},
			getter(cmd, paramTimeout),
		}
		return runSteps(steps, a)
	}
}

func runSteps(steps []initStep, a argValues) error {
	for _, s := range steps {
		if err := s(a); err != nil {
			return err
		}
	}
	return nil
}

// mailboxPathTypes are mailbox_list_path_type_names.
var mailboxPathTypes = []string{"dir", "alt-dir", "mailbox", "alt-mailbox", "control", "index", "index-private",
	"index-cache", "list-index"}

// mailPreinits are the checks of each built-in mail command's preinit.
var mailPreinits = map[string][]initStep{
	cmdSync:   {dsyncPreinit(cmdSync)},
	cmdBackup: {dsyncPreinit(cmdBackup)},
}

// mailInits are the checks of each built-in mail command's init, in order, and of its
// run where the run stops the server's process.
var mailInits = map[string][]initStep{
	cmdSync:        {need(cmdSync, "destination")},
	cmdBackup:      {need(cmdBackup, "destination")},
	cmdDsyncServer: {getter(cmdDsyncServer, paramTimeout)},
	cmdAltmove:     {need(cmdAltmove, paramQuery), search(paramQuery, "")},
	cmdCopy:        {need(cmdCopy, "destination-mailbox", paramQuery), search(paramQuery, "")},
	cmdMove:        {need(cmdMove, "destination-mailbox", paramQuery), search(paramQuery, cmdMove)},
	cmdDeduplicate: {need(cmdDeduplicate, paramQuery), search(paramQuery, "")},

	cmdMailDictGet:   {need(cmdMailDictGet, paramKey)},
	cmdMailDictSet:   {need(cmdMailDictSet, paramKey, paramValue), dictTimestamp},
	cmdMailDictUnset: {need(cmdMailDictUnset, paramKey), dictTimestamp},
	cmdMailDictInc:   {need(cmdMailDictInc, paramKey, "difference"), dictTimestamp},
	cmdMailDictIter:  {need(cmdMailDictIter, "prefix")},

	cmdExpunge: {need(cmdExpunge, paramQuery), search(paramQuery, cmdExpunge)},
	cmdFetch:   {needOne(cmdFetch, "field", paramFieldstr), need(cmdFetch, paramQuery), fetchCheck, search(paramQuery, "")},

	cmdFlagsAdd:     {flagsNeed(cmdFlagsAdd), flagsCheck, search(paramQuery, "")},
	cmdFlagsRemove:  {flagsNeed(cmdFlagsRemove), flagsCheck, search(paramQuery, "")},
	cmdFlagsReplace: {flagsNeed(cmdFlagsReplace), flagsCheck, search(paramQuery, "")},

	cmdMailFsGet: {need(cmdMailFsGet, paramPath)},
	cmdMailFsPut: {need(cmdMailFsPut, "input-path", paramPath), func(a argValues) error {
		// cmd_mail_fs_put_init checks getopt's optarg, not the hash parameter, and a NULL
		// optarg crashes its process.
		switch {
		case !a.has("hash"):
		case a.optarg == nil:
			return crashError(errCrash)
		case !hexValid(*a.optarg):
			return usageError("Invalid -h parameter: Hash not in hex")
		}
		return nil
	}},
	cmdMailFsCopy:     {need(cmdMailFsCopy, "source-path", "destination-path")},
	cmdMailFsStat:     {need(cmdMailFsStat, paramPath)},
	cmdMailFsMetadata: {need(cmdMailFsMetadata, paramPath)},
	cmdMailFsDelete:   {need(cmdMailFsDelete, paramPath)},
	cmdMailFsIter:     {need(cmdMailFsIter, paramPath)},
	cmdMailFsIterDirs: {need(cmdMailFsIterDirs, paramPath)},

	cmdImport: {need(cmdImport, "source-location", "dest-parent-mailbox", paramQuery), func(a argValues) error {
		loc, _ := a.str("source-location")
		if i := strings.IndexByte(loc, ':'); i < 0 || strings.IndexByte(loc[i+1:], ':') >= 0 {
			return usageError("Source (" + loc + ") should be in mail_driver:mail_path syntax")
		}
		return nil
	}, search(paramQuery, "")},
	cmdIndex: {getter(cmdIndex, "max-recent"), need(cmdIndex, paramMailboxMask)},

	cmdMailboxList:        {mailboxNames(paramMailboxMask)},
	cmdMailboxCreate:      {guidHelp(paramGUID, cmdMailboxCreate), need(cmdMailboxCreate, paramMailbox), mailboxNames(paramMailbox)},
	cmdMailboxDelete:      {need(cmdMailboxDelete, paramMailbox), mailboxNames(paramMailbox)},
	cmdMailboxRename:      {need(cmdMailboxRename, paramMailbox, "new-name"), mailboxNames(paramMailbox, "new-name")},
	cmdMailboxSubscribe:   {need(cmdMailboxSubscribe, paramMailbox), mailboxNames(paramMailbox)},
	cmdMailboxUnsubscribe: {need(cmdMailboxUnsubscribe, paramMailbox), mailboxNames(paramMailbox)},
	cmdMailboxUpdate: {guidHelp(paramMailboxGUID, cmdMailboxUpdate),
		getter(cmdMailboxUpdate, "uid-validity"), getter(cmdMailboxUpdate, "min-next-uid"),
		getter(cmdMailboxUpdate, "min-first-recent-uid"), getter(cmdMailboxUpdate, "min-highest-modseq"),
		getter(cmdMailboxUpdate, "min-highest-pvt-modseq"),
		func(a argValues) error {
			u := func(p string) uint32 {
				v, _ := a.str(p)
				n, _ := strToInt64(v)
				if n < 0 || n > math.MaxUint32 {
					return 0
				}
				return uint32(n)
			}
			first, next := u("min-first-recent-uid"), u("min-next-uid")
			if first > next && first+next > 0 {
				return usageError("min_first_recent_uid > min_next_uid")
			}
			// A uint32 sum that wraps to 0 passes the check above and fails mailbox_update's assertion.
			if first > 0 && next > 0 && first > next && first+next == 0 {
				return crashError(errUpdateAssert)
			}
			return nil
		},
		need(cmdMailboxUpdate, paramMailbox), mailboxNames(paramMailbox)},
	cmdMailboxPath: {func(a argValues) error {
		if v, ok := a.str("type"); ok && !slices.Contains(mailboxPathTypes, v) {
			return helpError(cmdMailboxPath)
		}
		if len(a.v[paramMailbox]) != 1 {
			return helpError(cmdMailboxPath)
		}
		return nil
	}, mailboxNames(paramMailbox)},

	cmdMailboxCacheDecision: {getter(cmdMailboxCacheDecision, "last-used"), func(a argValues) error {
		if v, ok := a.str("decision"); ok && v != "no" && v != "temp" && v != "yes" {
			return usageError("Invalid decision '" + v + "': must be one of yes, temp, no")
		}
		if !a.has("all") && !a.has(paramFieldstr) {
			return usageError("Missing fields parameter")
		}
		return nil
	}, needText(paramMailbox, "Missing mailbox")},
	cmdMailboxCacheRemove: {need(cmdMailboxCacheRemove, paramQuery), search(paramQuery, "")},
	cmdMailboxCachePurge:  {needText(paramMailbox, "Missing mailbox")},

	cmdMailboxMetadataSet:   {metadataNeed(cmdMailboxMetadataSet, true)},
	cmdMailboxMetadataUnset: {metadataNeed(cmdMailboxMetadataUnset, false)},
	cmdMailboxMetadataGet:   {metadataNeed(cmdMailboxMetadataGet, false)},
	cmdMailboxMetadataList: {need(cmdMailboxMetadataList, paramMailbox), func(a argValues) error {
		_, err := metadataKey(a, "key-prefix")
		return err
	}},

	cmdMailboxStatus: {needOne(cmdMailboxStatus, "field", paramFieldstr), need(cmdMailboxStatus, paramMailboxMask),
		statusCheck, mailboxNames(paramMailboxMask)},
	// cmd_rebuild_attachment_init prints search's usage.
	cmdRebuildAttachments: {need(cmdSearch, paramQuery), search(paramQuery, "")},
	cmdSave:               {getter(cmdSave, paramUID), humanTime("received-date", "Invalid received-date '%s'"), input},
	cmdSearch:             {need(cmdSearch, paramQuery), search(paramQuery, "")},
	cmdForceResync:        {need(cmdForceResync, paramMailboxMask)},

	cmdSieveActivate: {need(cmdSieveActivate, paramScriptname), sieveNames(paramScriptname)},
	cmdSieveDelete:   {need(cmdSieveDelete, paramScriptname), sieveNames(paramScriptname)},
	cmdSieveGet:      {need(cmdSieveGet, paramScriptname), sieveNames(paramScriptname)},
	cmdSievePut:      {need(cmdSievePut, paramScriptname), sieveNames(paramScriptname), input},
	cmdSieveRename:   {need(cmdSieveRename, "oldname", "newname"), sieveNames("oldname", "newname")},
}

// errCrash is what the master process logs for a doveadm server process that crashes,
// without the process's pid.
const errCrash = "service(doveadm): child killed with signal 11 (core dumped)"

// errUpdateAssert is the panic of mailbox_update's assertion, which the command line
// prints.
const errUpdateAssert = "Panic: file mail-storage.c: line 2355 (mailbox_update): assertion failed: " +
	"(update->min_next_uid == 0 || update->min_first_recent_uid == 0 || update->min_first_recent_uid <= update->min_next_uid)"

// hexValid is whether hex_to_binary takes s: pairs of hex digits.
func hexValid(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

// initCheck runs the checks of the command name on its values.
func initCheck(name string, a argValues) error {
	if err := preinitCheck(name, a); err != nil {
		return err
	}
	return runSteps(mailInits[name], a)
}

// preinitCheck runs the checks of the common parameters and of the preinit, and the
// checks of the run of a dict command that is no mail command, which the server runs
// with no user lookup.
func preinitCheck(name string, a argValues) error {
	if err := commonGetters(a); err != nil {
		return err
	}
	if err := runSteps(mailPreinits[name], a); err != nil {
		return err
	}
	return runSteps(dictRuns[name], a)
}
