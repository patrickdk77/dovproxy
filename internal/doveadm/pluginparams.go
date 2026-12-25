package doveadm

// pluginMailParams are the parameter tables of the mail commands the doveadm plugins of
// Dovecot 2.4.5 register (src/plugins/acl, fts, fts-flatcurve, mail-crypt and quota), as
// their doveadm_cmd_ver2 structs define them, so that a command line of one of them is
// parsed as the doveadm server parses it. None of them sets a command flag.
var pluginMailParams = map[string]cmdParams{
	"acl add": {params: mailParams(
		param{name: paramMailbox, typ: pStr, flags: fPositional},
		param{name: "id", typ: pStr, flags: fPositional},
		param{name: paramRight, typ: pArray, flags: fPositional},
	)},
	"acl debug": {params: mailParams(
		param{name: paramMailbox, typ: pStr, flags: fPositional},
	)},
	"acl delete": {params: mailParams(
		param{name: paramMailbox, typ: pStr, flags: fPositional},
		param{name: "id", typ: pStr, flags: fPositional},
	)},
	"acl get": {params: mailParams(
		param{short: 'm', name: "match-me", typ: pBool},
		param{name: paramMailbox, typ: pStr, flags: fPositional},
	)},
	"acl recalc": {params: mailParams()},
	"acl remove": {params: mailParams(
		param{name: paramMailbox, typ: pStr, flags: fPositional},
		param{name: "id", typ: pStr, flags: fPositional},
		param{name: paramRight, typ: pArray, flags: fPositional},
	)},
	"acl rights": {params: mailParams(
		param{name: paramMailbox, typ: pStr, flags: fPositional},
	)},
	"acl set": {params: mailParams(
		param{name: paramMailbox, typ: pStr, flags: fPositional},
		param{name: "id", typ: pStr, flags: fPositional},
		param{name: paramRight, typ: pArray, flags: fPositional},
	)},
	"fts expand": {params: mailParams(
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	"fts flatcurve check": {params: mailParams(
		param{name: paramMailboxMask, typ: pArray, flags: fPositional},
	)},
	"fts flatcurve remove": {params: mailParams(
		param{name: paramMailboxMask, typ: pArray, flags: fPositional},
	)},
	"fts flatcurve rotate": {params: mailParams(
		param{name: paramMailboxMask, typ: pArray, flags: fPositional},
	)},
	"fts flatcurve stats": {params: mailParams(
		param{name: paramMailboxMask, typ: pArray, flags: fPositional},
	)},
	"fts lookup": {params: mailParams(
		param{name: paramQuery, typ: pArray, flags: fPositional},
	)},
	"fts optimize": {params: mailParams(
		param{name: paramNamespace, typ: pStr, flags: fPositional},
	)},
	"fts rescan": {params: mailParams(
		param{name: paramNamespace, typ: pStr, flags: fPositional},
	)},
	"fts tokenize": {params: mailParams(
		param{short: 'l', name: "language", typ: pStr},
		param{name: "text", typ: pArray, flags: fPositional},
	)},
	"mailbox cryptokey export": {params: mailParams(
		param{short: 'U', name: "user-key", typ: pBool},
		param{name: paramMailbox, typ: pStr, flags: fPositional},
	)},
	"mailbox cryptokey generate": {params: mailParams(
		param{short: 'U', name: "user-key-only", typ: pBool},
		param{short: 'R', name: "re-encrypt-box-keys", typ: pBool},
		param{short: 'f', name: "force", typ: pBool},
		param{name: paramMailbox, typ: pStr, flags: fPositional},
	)},
	"mailbox cryptokey list": {params: mailParams(
		param{short: 'U', name: "user-key", typ: pBool},
		param{name: paramMailbox, typ: pStr, flags: fPositional},
	)},
	"mailbox cryptokey password": {params: mailParams(
		param{short: 'C', name: "clear-password", typ: pBool},
		param{short: 'N', name: "ask-new-password", typ: pBool},
		param{short: 'n', name: "new-password", typ: pStr},
		param{short: 'O', name: "ask-old-password", typ: pBool},
		param{short: 'o', name: "old-password", typ: pStr},
	)},
	"quota get":    {params: mailParams()},
	"quota recalc": {params: mailParams()},
}
