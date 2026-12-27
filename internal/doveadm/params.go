package doveadm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// paramType is enum doveadm_cmd_param_type, without CMD_PARAM_IP, which no mail command
// has.
type paramType uint8

const (
	pBool paramType = iota
	pInt64
	pStr
	pArray
	pIstream
)

// The CMD_PARAM_FLAG_* bits a command line's parse reads.
const (
	fPositional = 1 << iota
	fUnsigned
	fKeyValue
)

// param is one struct doveadm_cmd_param. key is the word before a CMD_PARAM_FLAG_KEY_VALUE
// positional value.
type param struct {
	short byte
	name  string
	key   string
	typ   paramType
	flags uint8
}

// cmdParams is a command's parameter table. noUnordered is CMD_FLAG_NO_UNORDERED_OPTIONS.
type cmdParams struct {
	noUnordered bool
	params      []param
}

// mailCommon is DOVEADM_CMD_MAIL_COMMON (src/doveadm/doveadm-mail.h).
var mailCommon = []param{
	{short: 'A', name: "all-users", typ: pBool},
	{short: 'S', name: "socket-path", typ: pStr},
	{short: 'u', name: paramUser, typ: pStr},
	{name: "trans-flags", typ: pInt64},
	{name: "no-userdb-lookup", typ: pBool},
	{short: 'F', name: "user-file", typ: pIstream},
}

func mailParams(ps ...param) []param { return append(slices.Clone(mailCommon), ps...) }

// mailCommandParams are the parameter tables of the built-in mail commands, as Dovecot
// 2.4.5 and Pigeonhole 2.4.5 define them in their doveadm_cmd_ver2 structs.
var mailCommandParams = map[string]cmdParams{
	cmdSync: {noUnordered: true, params: mailParams(
		param{short: 'f', name: "full-sync", typ: pBool},
		param{short: 'P', name: "purge-remote", typ: pBool},
		param{short: 'R', name: "reverse-sync", typ: pBool},
		param{short: 'l', name: paramLockTimeout, typ: pInt64, flags: fUnsigned},
		param{short: 'r', name: paramRawlog, typ: pStr},
		param{short: 'm', name: paramMailbox, typ: pStr},
		param{short: 'g', name: paramMailboxGUID, typ: pStr},
		param{short: 'n', name: paramNamespace, typ: pArray},
		param{short: 'N', name: "all-namespaces", typ: pBool},
		param{short: 'x', name: "exclude-mailbox", typ: pArray},
		param{short: 'a', name: "all-mailbox", typ: pStr},
		param{short: 's', name: "state", typ: pStr},
		param{short: 't', name: "sync-since-time", typ: pStr},
		param{short: 'e', name: "sync-until-time", typ: pStr},
		param{short: 'O', name: "sync-flags", typ: pStr},
		param{short: 'I', name: "sync-max-size", typ: pStr},
		param{short: 'T', name: paramTimeout, typ: pInt64, flags: fUnsigned},
		param{short: 'p', name: "destination-option", typ: pArray},
		param{name: "destination", typ: pArray, flags: fPositional},
		param{short: '1', name: "oneway-sync", typ: pBool},
	)},
	cmdBackup: {noUnordered: true, params: mailParams(
		param{short: 'f', name: "full-sync", typ: pBool},
		param{short: 'P', name: "purge-remote", typ: pBool},
		param{short: 'R', name: "reverse-sync", typ: pBool},
		param{short: 'l', name: paramLockTimeout, typ: pInt64, flags: fUnsigned},
		param{short: 'r', name: paramRawlog, typ: pStr},
		param{short: 'm', name: paramMailbox, typ: pStr},
		param{short: 'g', name: paramMailboxGUID, typ: pStr},
		param{short: 'n', name: paramNamespace, typ: pArray},
		param{short: 'N', name: "all-namespaces", typ: pBool},
		param{short: 'x', name: "exclude-mailbox", typ: pArray},
		param{short: 'a', name: "all-mailbox", typ: pStr},
		param{short: 's', name: "state", typ: pStr},
		param{short: 't', name: "sync-since-time", typ: pStr},
		param{short: 'e', name: "sync-until-time", typ: pStr},
		param{short: 'O', name: "sync-flags", typ: pStr},
		param{short: 'I', name: "sync-max-size", typ: pStr},
		param{short: 'T', name: paramTimeout, typ: pInt64, flags: fUnsigned},
		param{short: 'p', name: "destination-option", typ: pArray},
		param{name: "destination", typ: pArray, flags: fPositional},
	)},
	cmdDsyncServer: {params: mailParams(
		param{short: 'r', name: paramRawlog, typ: pStr},
		param{short: 'T', name: paramTimeout, typ: pInt64, flags: fUnsigned},
		param{name: "ignore-arg", typ: pStr, flags: fPositional},
	)},
	cmdAltmove: {params: mailParams(
		param{short: 'r', name: "reverse", typ: pBool},
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	cmdCopy: {params: mailParams(
		param{name: "destination-mailbox", typ: pStr, flags: fPositional},
		param{name: paramSourceUser, typ: pStr, flags: fPositional | fKeyValue, key: copyUserKey},
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	cmdMove: {params: mailParams(
		param{name: "destination-mailbox", typ: pStr, flags: fPositional},
		param{name: paramSourceUser, typ: pStr, flags: fPositional | fKeyValue, key: copyUserKey},
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	cmdDeduplicate: {params: mailParams(
		param{short: 'm', name: "by-msgid", typ: pBool},
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	cmdMailDictGet: {params: mailParams(
		param{name: paramFilterName, typ: pStr, flags: fPositional},
		param{name: paramKey, typ: pStr, flags: fPositional},
	)},
	cmdMailDictSet: {params: mailParams(
		param{short: 't', name: paramTimestamp, typ: pInt64, flags: fUnsigned},
		param{short: 'e', name: "expire-secs", typ: pInt64, flags: fUnsigned},
		param{name: paramFilterName, typ: pStr, flags: fPositional},
		param{name: paramKey, typ: pStr, flags: fPositional},
		param{name: paramValue, typ: pStr, flags: fPositional},
	)},
	cmdMailDictUnset: {params: mailParams(
		param{short: 't', name: paramTimestamp, typ: pInt64, flags: fUnsigned},
		param{name: paramFilterName, typ: pStr, flags: fPositional},
		param{name: paramKey, typ: pStr, flags: fPositional},
	)},
	cmdMailDictInc: {params: mailParams(
		param{short: 't', name: paramTimestamp, typ: pInt64, flags: fUnsigned},
		param{name: paramFilterName, typ: pStr, flags: fPositional},
		param{name: paramKey, typ: pStr, flags: fPositional},
		param{name: "difference", typ: pInt64, flags: fPositional},
	)},
	cmdMailDictIter: {params: mailParams(
		param{short: '1', name: "exact", typ: pBool},
		param{short: 'R', name: "recurse", typ: pBool},
		param{short: 'V', name: "no-value", typ: pBool},
		param{name: paramFilterName, typ: pStr, flags: fPositional},
		param{name: "prefix", typ: pStr, flags: fPositional},
	)},
	cmdExpunge: {params: mailParams(
		param{short: 'd', name: "delete-empty-mailbox", typ: pBool},
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	cmdFetch: {params: mailParams(
		param{name: "field", typ: pArray},
		param{name: paramFieldstr, typ: pStr, flags: fPositional},
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	cmdFlagsAdd: {params: mailParams(
		param{name: paramFlag, typ: pArray},
		param{name: paramFlagstr, typ: pStr, flags: fPositional},
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	cmdFlagsRemove: {params: mailParams(
		param{name: paramFlag, typ: pArray},
		param{name: paramFlagstr, typ: pStr, flags: fPositional},
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	cmdFlagsReplace: {params: mailParams(
		param{name: paramFlag, typ: pArray},
		param{name: paramFlagstr, typ: pStr, flags: fPositional},
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	cmdMailFsGet: {params: mailParams(
		param{name: paramFilterName, typ: pStr, flags: fPositional},
		param{name: paramPath, typ: pStr, flags: fPositional},
	)},
	cmdMailFsPut: {params: mailParams(
		param{short: 'h', name: "hash", typ: pStr},
		param{name: paramFilterName, typ: pStr, flags: fPositional},
		param{name: "input-path", typ: pStr, flags: fPositional},
		param{name: paramPath, typ: pStr, flags: fPositional},
	)},
	cmdMailFsCopy: {params: mailParams(
		param{name: paramFilterName, typ: pStr, flags: fPositional},
		param{name: "source-path", typ: pStr, flags: fPositional},
		param{name: "destination-path", typ: pStr, flags: fPositional},
	)},
	cmdMailFsStat: {params: mailParams(
		param{name: paramFilterName, typ: pStr, flags: fPositional},
		param{name: paramPath, typ: pStr, flags: fPositional},
	)},
	cmdMailFsMetadata: {params: mailParams(
		param{name: paramFilterName, typ: pStr, flags: fPositional},
		param{name: paramPath, typ: pStr, flags: fPositional},
	)},
	cmdMailFsDelete: {params: mailParams(
		param{short: 'R', name: "recursive", typ: pBool},
		param{short: 'n', name: "max-parallel", typ: pInt64, flags: fUnsigned},
		param{name: paramFilterName, typ: pStr, flags: fPositional},
		param{name: paramPath, typ: pArray, flags: fPositional},
	)},
	cmdMailFsIter: {params: mailParams(
		param{short: 'C', name: "no-cache", typ: pBool},
		param{short: 'O', name: "object-ids", typ: pBool},
		param{name: paramFilterName, typ: pStr, flags: fPositional},
		param{name: paramPath, typ: pStr, flags: fPositional},
	)},
	cmdMailFsIterDirs: {params: mailParams(
		param{name: paramFilterName, typ: pStr, flags: fPositional},
		param{name: paramPath, typ: pStr, flags: fPositional},
	)},
	cmdImport: {params: mailParams(
		param{short: 'U', name: paramSourceUser, typ: pStr},
		param{short: 's', name: "subscribe", typ: pBool},
		param{short: 'p', name: "source-option", typ: pArray},
		param{name: "source-location", typ: pStr, flags: fPositional},
		param{name: "dest-parent-mailbox", typ: pStr, flags: fPositional},
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	cmdIndex: {params: mailParams(
		param{short: 'q', name: "queue", typ: pBool},
		param{short: 'n', name: "max-recent", typ: pInt64, flags: fUnsigned},
		param{name: paramMailboxMask, typ: pArray, flags: fPositional},
	)},
	cmdMailboxCacheDecision: {params: mailParams(
		param{short: 'a', name: "all", typ: pBool},
		param{short: 'f', name: paramFieldstr, typ: pStr},
		param{short: 'l', name: "last-used", typ: pInt64, flags: fUnsigned},
		param{short: 'd', name: "decision", typ: pStr},
		param{name: paramMailbox, typ: pArray, flags: fPositional},
	)},
	cmdMailboxCacheRemove: {params: mailParams(
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	cmdMailboxCachePurge: {params: mailParams(
		param{name: paramMailbox, typ: pArray, flags: fPositional},
	)},
	cmdMailboxMetadataSet: {params: mailParams(
		param{short: 's', name: paramAllowEmptyMailboxName, typ: pBool},
		param{name: paramMailbox, typ: pStr, flags: fPositional},
		param{name: paramKey, typ: pStr, flags: fPositional},
		param{name: paramValue, typ: pStr, flags: fPositional},
	)},
	cmdMailboxMetadataUnset: {params: mailParams(
		param{short: 's', name: paramAllowEmptyMailboxName, typ: pBool},
		param{name: paramMailbox, typ: pStr, flags: fPositional},
		param{name: paramKey, typ: pStr, flags: fPositional},
	)},
	cmdMailboxMetadataGet: {params: mailParams(
		param{short: 's', name: paramAllowEmptyMailboxName, typ: pBool},
		param{name: paramMailbox, typ: pStr, flags: fPositional},
		param{name: paramKey, typ: pStr, flags: fPositional},
	)},
	cmdMailboxMetadataList: {params: mailParams(
		param{short: 's', name: paramAllowEmptyMailboxName, typ: pBool},
		param{short: 'p', name: "prepend-prefix", typ: pBool},
		param{name: paramMailbox, typ: pStr, flags: fPositional},
		param{name: "key-prefix", typ: pStr, flags: fPositional},
	)},
	cmdMailboxStatus: {params: mailParams(
		param{short: 't', name: "total-sum", typ: pBool},
		param{short: 'f', name: "field", typ: pArray},
		param{name: paramFieldstr, typ: pStr, flags: fPositional},
		param{name: paramMailboxMask, typ: pArray, flags: fPositional},
	)},
	cmdMailboxList: {params: mailParams(
		param{short: '7', name: "mutf7", typ: pBool},
		param{short: '8', name: "utf8", typ: pBool},
		param{short: 's', name: paramSubscriptions, typ: pBool},
		param{name: paramMailboxMask, typ: pArray, flags: fPositional},
	)},
	cmdMailboxCreate: {params: mailParams(
		param{short: 's', name: paramSubscriptions, typ: pBool},
		param{short: 'g', name: paramGUID, typ: pStr},
		param{name: paramMailbox, typ: pArray, flags: fPositional},
	)},
	cmdMailboxDelete: {params: mailParams(
		param{short: 'e', name: "require-empty", typ: pBool},
		param{short: 's', name: paramSubscriptions, typ: pBool},
		param{short: 'r', name: "recursive", typ: pBool},
		param{short: 'Z', name: "unsafe", typ: pBool},
		param{name: paramMailbox, typ: pArray, flags: fPositional},
	)},
	cmdMailboxRename: {params: mailParams(
		param{short: 's', name: paramSubscriptions, typ: pBool},
		param{name: paramMailbox, typ: pStr, flags: fPositional},
		param{name: "new-name", typ: pStr, flags: fPositional},
	)},
	cmdMailboxSubscribe: {params: mailParams(
		param{name: paramMailbox, typ: pArray, flags: fPositional},
	)},
	cmdMailboxUnsubscribe: {params: mailParams(
		param{name: paramMailbox, typ: pArray, flags: fPositional},
	)},
	cmdMailboxUpdate: {params: mailParams(
		param{short: 'g', name: paramMailboxGUID, typ: pStr},
		param{short: 'V', name: "uid-validity", typ: pInt64, flags: fUnsigned},
		param{short: 'N', name: "min-next-uid", typ: pInt64, flags: fUnsigned},
		param{short: 'R', name: "min-first-recent-uid", typ: pInt64, flags: fUnsigned},
		param{short: 'H', name: "min-highest-modseq", typ: pInt64, flags: fUnsigned},
		param{short: 'P', name: "min-highest-pvt-modseq", typ: pInt64, flags: fUnsigned},
		param{name: paramMailbox, typ: pStr, flags: fPositional},
	)},
	cmdMailboxPath: {params: mailParams(
		param{name: paramMailbox, typ: pArray, flags: fPositional},
		param{short: 't', name: "type", typ: pStr},
	)},
	cmdRebuildAttachments: {params: mailParams(
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	cmdSave: {params: mailParams(
		param{short: 'm', name: paramMailbox, typ: pStr},
		param{short: 'U', name: paramUID, typ: pInt64, flags: fUnsigned},
		param{short: 'g', name: paramGUID, typ: pStr},
		param{short: 'r', name: "received-date", typ: pStr},
		param{name: "file", typ: pIstream, flags: fPositional},
	)},
	cmdSearch: {params: mailParams(
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	cmdForceResync: {params: mailParams(
		param{short: 'f', name: "fsck", typ: pBool},
		param{name: paramMailboxMask, typ: pStr, flags: fPositional},
	)},
	"purge": {params: mailParams()},
	cmdSieveActivate: {params: mailParams(
		param{name: paramScriptname, typ: pStr, flags: fPositional},
	)},
	"sieve deactivate": {params: mailParams()},
	cmdSieveDelete: {params: mailParams(
		param{short: 'a', name: "ignore-active", typ: pBool},
		param{name: paramScriptname, typ: pArray, flags: fPositional},
	)},
	cmdSieveGet: {params: mailParams(
		param{name: paramScriptname, typ: pStr, flags: fPositional},
	)},
	"sieve list": {params: mailParams()},
	cmdSievePut: {params: mailParams(
		param{short: 'a', name: "activate", typ: pBool},
		param{name: paramScriptname, typ: pStr, flags: fPositional},
		param{name: "file", typ: pIstream, flags: fPositional},
	)},
	cmdSieveRename: {params: mailParams(
		param{name: "oldname", typ: pStr, flags: fPositional},
		param{name: "newname", typ: pStr, flags: fPositional},
	)},
}

// usageError is a parameter the doveadm server refuses with EX_USAGE, with the error it
// logs.
type usageError string

func (e usageError) Error() string { return string(e) }

// usagef formats as e_error does: a NUL byte from %c ends the message.
func usagef(format string, a ...any) usageError {
	s, _, _ := strings.Cut(fmt.Sprintf(format, a...), "\x00")
	return usageError(s)
}

// strToInt64 is str_to_int64: an optional '-', then decimal digits only.
func strToInt64(s string) (int64, bool) {
	if strings.HasPrefix(s, "+") {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// fill is doveadm_fill_param's check of a value; only numbers can fail.
func (p param) fill(v string) error {
	if p.typ != pInt64 {
		return nil
	}
	n, ok := strToInt64(v)
	if !ok {
		return fillError("Invalid number: " + v)
	}
	if p.flags&fUnsigned != 0 && n < 0 {
		return fillError("Cannot be negative: " + v)
	}
	return nil
}

type fillError string

func (e fillError) Error() string { return string(e) }

// argValues are what a command line's arguments give a command's parameters: by name, a
// bool's "true", a number's or a string's text, and an array's values in order. optarg
// is getopt's optarg as the parse left it, nil for NULL.
type argValues struct {
	v      map[string][]string
	optarg *string
}

func (a argValues) has(name string) bool { return len(a.v[name]) > 0 }

// names are the parameters the arguments set.
func (a argValues) names() map[string]bool {
	set := map[string]bool{}
	for name := range a.v {
		set[name] = true
	}
	return set
}

// str is the value of a parameter that is not an array.
func (a argValues) str(name string) (string, bool) {
	v := a.v[name]
	if len(v) == 0 {
		return "", false
	}
	return v[len(v)-1], true
}

// parseValues checks a command line's arguments after the command's name as
// doveadm_cmdline_run does before it runs the command: the options through the C
// library's getopt_long, as doveadm_cmd_process_options calls it, then the positional
// arguments. It returns what the arguments give the command's parameters, or the
// usageError the doveadm server logs.
func (c cmdParams) parseValues(args []string) (argValues, error) {
	var optstring strings.Builder
	if c.noUnordered {
		optstring.WriteByte('+')
	}
	longs := make([]longOption, len(c.params))
	for i, p := range c.params {
		if p.short != 0 {
			optstring.WriteByte(p.short)
			if p.typ != pBool {
				optstring.WriteByte(':')
			}
		}
		longs[i] = longOption{name: p.name, hasArg: p.typ != pBool, val: p.short}
	}
	opts, rest, optarg := getoptLong(append([]string{"doveadm"}, args...), optstring.String(), longs)
	a := argValues{v: map[string][]string{}, optarg: optarg}
	add := func(p param, v string) {
		switch p.typ {
		case pBool:
			v = boolTrue
		case pArray:
			a.v[p.name] = append(a.v[p.name], v)
			return
		}
		a.v[p.name] = []string{v}
	}
	set := a.has
	for _, o := range opts {
		switch o.c {
		case 0:
			p := c.params[o.index]
			if err := p.fill(o.arg); err != nil {
				return argValues{}, usagef("Invalid parameter: %s", err)
			}
			add(p, o.arg)
		case '?':
			return argValues{}, usagef("Unexpected or incomplete option: -%s", []byte{byte(o.optopt & 0xff)})
		case ':':
			return argValues{}, usagef("Option not followed by argument: -%s", []byte{byte(o.optopt & 0xff)})
		default:
			for _, p := range c.params {
				if p.short == 0 || int(p.short) != o.c {
					continue
				}
				if err := p.fill(o.arg); err != nil {
					return argValues{}, usagef("Invalid parameter: %s", err)
				}
				add(p, o.arg)
			}
		}
	}
	ptr, lastNonKV := 0, 0
	for i := 0; i < len(rest); i++ {
		found, keyValue := false, false
		for ; ptr < len(c.params); ptr++ {
			p := c.params[ptr]
			if p.flags&fPositional == 0 {
				continue
			}
			if p.flags&fKeyValue == 0 {
				lastNonKV = ptr
			}
			if set(p.name) && p.typ != pArray {
				continue
			}
			if p.flags&fKeyValue != 0 {
				if i+1 >= len(rest) || p.key != rest[i] {
					continue
				}
				i++
				keyValue = true
			}
			if p.fill(rest[i]) != nil {
				return argValues{}, usagef("Invalid parameter: %s", strings.Join(rest[i:], " "))
			}
			add(p, rest[i])
			found = true
			break
		}
		if !found {
			return argValues{}, usagef("Extraneous arguments found: %s", strings.Join(rest[i:], " "))
		}
		if keyValue {
			ptr = lastNonKV
		}
	}
	return a, nil
}

// readsInput is whether a mail command reads the client's input after its line, as
// save and sieve put do through doveadm_mail_get_input when no file parameter names
// their input.
func readsInput(name string, set map[string]bool) bool {
	return (name == cmdSave || name == cmdSievePut) && !set["file"]
}

// jsonText is json_node_get_str for a parameter value: a string's text, a number as
// written, and true, false or null as the word. ok is false for an object or an array,
// on which the doveadm server's parser stops the process.
func jsonText(v json.RawMessage) (string, bool) {
	t := bytes.TrimSpace(v)
	if len(t) == 0 {
		return "", false
	}
	switch t[0] {
	case '"':
		var s string
		if json.Unmarshal(t, &s) != nil {
			return "", false
		}
		return s, true
	case '{', '[':
		return "", false
	}
	return string(t), true
}

// jsonCheck checks an HTTP API command's parameters as the doveadm server's request
// parser does while it reads them (src/doveadm/client-connection-http.c,
// request_json_parse_param_key and request_json_parse_param_value): each name before
// its value. A refusal the server answers with HTTP 400 is a paramError. invalid is a
// parameter it answers with an invalidRequest result: an unknown one, or a number that
// does not parse. It skips the rest of the parameters from the unknown one's value, or
// from the value of the one after the number.
type jsonCheck struct {
	c       cmdParams
	set     []bool
	cur     int
	invalid bool
	// done is set once the server reads no more parameters, or once a value would
	// stop its process.
	done bool
	// plugin is the check of a plugin's command whose own parameters the server's
	// command lists do not give: a key outside the common ones is left unchecked,
	// unless it comes after a number that does not parse.
	plugin bool
	// vals are the values of the parameters it checked, as a command line would give
	// them.
	vals argValues
}

// pluginJSONCheck checks the parameters every mail command has, DOVEADM_CMD_MAIL_COMMON,
// for a plugin's command that pluginCommand does not find.
func pluginJSONCheck() *jsonCheck {
	k := cmdParams{params: mailCommon}.newJSONCheck()
	k.plugin = true
	return k
}

// current is the parameter whose value comes next, when it is checked.
func (k *jsonCheck) current() (param, bool) {
	if k == nil || k.done || k.cur < 0 {
		return param{}, false
	}
	return k.c.params[k.cur], true
}

// paramError is a parameter the doveadm server refuses with HTTP 400.
type paramError string

func (e paramError) Error() string { return string(e) }

func (c cmdParams) newJSONCheck() *jsonCheck {
	return &jsonCheck{c: c, set: make([]bool, len(c.params)), vals: argValues{v: map[string][]string{}}}
}

// key checks the name of the next parameter.
func (k *jsonCheck) key(name string) error {
	if k.done {
		return nil
	}
	i := slices.IndexFunc(k.c.params, func(p param) bool { return ccdasEqual(p.name, name) })
	if i >= 0 && k.set[i] {
		return paramError(fmt.Sprintf("Parameter `%s' is duplicated", k.c.params[i].name))
	}
	if k.invalid || (i < 0 && !k.plugin) {
		k.invalid, k.done = true, true
		return nil
	}
	if i < 0 {
		k.cur = -1
		return nil
	}
	k.cur = i
	k.set[i] = true
	return nil
}

// refuse gives the command an invalidRequest result and skips the rest of its
// parameters, as an unknown parameter does.
func (k *jsonCheck) refuse() { k.invalid, k.done = true, true }

// skipping is whether the server skips the rest of the parameters, from the value of
// the key last checked on, as it does after an unknown parameter or a refused number.
func (k *jsonCheck) skipping() bool {
	return k != nil && k.done && k.invalid
}

// value checks the value of the parameter key last checked, when that is not a stream
// or an array, which the request reader checks as it reads them.
func (k *jsonCheck) value(v json.RawMessage) error {
	if k.done || k.cur < 0 {
		return nil
	}
	p := k.c.params[k.cur]
	val, ok := jsonText(v)
	if !ok {
		k.done = true
		return nil
	}
	switch p.typ {
	case pBool:
		if val != boolTrue && val != "false" {
			return paramError(fmt.Sprintf("Parameter `%s' must be `true' or `false', not `%s'", p.name, val))
		}
	case pInt64:
		if _, ok := strToInt64(val); !ok {
			k.invalid = true
		}
	}
	return nil
}

// record keeps the value v of p, a parameter the check found: a bool when it is true, a
// number's or a string's text, and an array's strings, or its one string.
func (k *jsonCheck) record(p param, v json.RawMessage) {
	switch p.typ {
	case pArray, pIstream:
		var list []string
		if json.Unmarshal(v, &list) == nil {
			k.vals.v[p.name] = list
		} else if s, ok := jsonText(v); ok {
			k.vals.v[p.name] = []string{s}
		}
	case pBool:
		if val, _ := jsonText(v); val == boolTrue {
			k.vals.v[p.name] = []string{val}
		}
	default:
		if val, ok := jsonText(v); ok {
			k.vals.v[p.name] = []string{val}
		}
	}
}
