package doveadm

import "strings"

// dictCommandParams are the parameter tables of dict set, dict unset and dict inc, as
// src/doveadm/doveadm-dict.c defines them. They are no mail commands: each takes its
// user from its own user parameter, and the doveadm server runs it with no user lookup.
var dictCommandParams = map[string]cmdParams{
	"dict set": {params: []param{
		{short: 'u', name: paramUser, typ: pStr},
		{short: 't', name: paramTimestamp, typ: pInt64, flags: fUnsigned},
		{short: 'e', name: "expire-secs", typ: pInt64, flags: fUnsigned},
		{name: paramFilterName, typ: pStr, flags: fPositional},
		{name: paramKey, typ: pStr, flags: fPositional},
		{name: paramValue, typ: pStr, flags: fPositional},
	}},
	"dict unset": {params: []param{
		{short: 'u', name: paramUser, typ: pStr},
		{short: 't', name: paramTimestamp, typ: pInt64, flags: fUnsigned},
		{name: paramFilterName, typ: pStr, flags: fPositional},
		{name: paramKey, typ: pStr, flags: fPositional},
	}},
	"dict inc": {params: []param{
		{short: 'u', name: paramUser, typ: pStr},
		{short: 't', name: paramTimestamp, typ: pInt64, flags: fUnsigned},
		{name: paramFilterName, typ: pStr, flags: fPositional},
		{name: paramKey, typ: pStr, flags: fPositional},
		{name: "difference", typ: pInt64, flags: fPositional},
	}},
}

// dictRuns are the checks of the runs of dictCommandParams' commands, in order: the
// command's test for its parameters, cmd_dict_init's checks, and the timestamp.
// dict_init_auto comes before the timestamp, and the proxy does not run it.
var dictRuns = map[string][]initStep{
	"dict set": {needText(paramKey, "dict set: Missing parameters"), needText(paramValue, "dict set: Missing parameters"),
		dictInit, dictTimestampParam.check},
	"dict unset": {needText(paramKey, "dict unset: Missing key"), dictInit, dictTimestampParam.check},
	"dict inc": {needText(paramKey, "dict-inc: Missing parameters"), needText("difference", "dict-inc: Missing parameters"),
		dictInit, dictTimestampParam.check},
}

// dictInit is cmd_dict_init's checks for a dict command that is no mail command, whose
// user is its user parameter.
func dictInit(a argValues) error {
	if !a.has(paramFilterName) {
		return usageError("filter-name must be specified")
	}
	key, _ := a.str(paramKey)
	if !strings.HasPrefix(key, "priv/") && !strings.HasPrefix(key, "shared/") {
		return usagef("Key must begin with 'priv/' or 'shared/': %s", key)
	}
	if user, _ := a.str(paramUser); user == "" && strings.HasPrefix(key, "priv/") {
		return usageError("-u must be specified for priv/ keys")
	}
	return nil
}
