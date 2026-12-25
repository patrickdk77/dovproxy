package doveadm

import (
	"slices"
	"testing"
)

// Dovecot 2.4.5's command list has every built-in mail command, who and kick, found by
// their names as i_strccdascmp finds them. Each mail command's parameters are its
// table's but the ones the list does not expose, with a stream parameter as a string,
// and who's and kick's are the ones doveadm-who.c and doveadm-kick.c define.
func TestServerCommandList(t *testing.T) {
	hidden := map[string]string{"fetch": "fieldstr", "mailbox status": "fieldstr",
		"flags add": "flagstr", "flags remove": "flagstr", "flags replace": "flagstr"}
	for _, name := range builtinMailCommands {
		listed, ok := listedCommand(name)
		if !ok {
			t.Errorf("%s is not listed", name)
			continue
		}
		var want []param
		for _, p := range mailCommandParams[name].params {
			if p.name == hidden[name] {
				continue
			}
			typ := p.typ
			if typ == pIstream {
				typ = pStr
			}
			want = append(want, param{name: p.name, typ: typ})
		}
		if !slices.Equal(listed.params, want) {
			t.Errorf("%s: listed %+v\nwant %+v", name, listed.params, want)
		}
	}
	for name, want := range map[string][]param{
		"who":  {{name: "socket-path", typ: pStr}, {name: "separate-connections", typ: pBool}, {name: "passdb-field", typ: pStr}, {name: "mask", typ: pArray}},
		"kick": {{name: "socket-path", typ: pStr}, {name: "passdb-field", typ: pStr}, {name: "dest-host", typ: pStr}, {name: "mask", typ: pArray}},
	} {
		if listed, ok := listedCommand(name); !ok || !slices.Equal(listed.params, want) {
			t.Errorf("%s: listed %t, %+v", name, ok, listed.params)
		}
	}
	for _, name := range []string{"stats-dump", "stats dump", "statsDump", "log errors", "mail-fs-iter-dirs", "mail fs iterDirs"} {
		if _, ok := listedCommand(name); !ok {
			t.Errorf("%q is not listed", name)
		}
	}
	for _, name := range []string{"pw", "stats Dump", "statsdump", "StatsDump", "auth test", "stats", "dump"} {
		if _, ok := listedCommand(name); ok {
			t.Errorf("%q is listed", name)
		}
	}
}

// Dovecot 2.4.5's command list with every plugin loaded lists the commands of the list
// without plugins first, as they are, then 23 plugin commands, each with
// DOVEADM_CMD_MAIL_COMMON's parameters first. pluginCommand finds only those 23, with
// user-file as a stream.
func TestPluginCommandList(t *testing.T) {
	same := func(a, b serverCommand) bool {
		return a.name == b.name && slices.Equal(a.params.params, b.params.params)
	}
	all := parseServerCommands(pluginCommandsJSON)
	if len(all) != len(serverCommands)+23 || !slices.EqualFunc(all[:len(serverCommands)], serverCommands, same) {
		t.Fatalf("%d commands, and the list without plugins does not start it", len(all))
	}
	if !slices.EqualFunc(all[len(serverCommands):], pluginCommands, func(a, b serverCommand) bool { return a.name == b.name }) {
		t.Errorf("plugin commands %v", pluginCommands)
	}
	common := make([]param, 0, len(mailCommon))
	for _, m := range mailCommon {
		common = append(common, param{name: m.name, typ: m.typ})
	}
	for _, c := range pluginCommands {
		if len(c.params.params) < len(common) || !slices.Equal(c.params.params[:len(common)], common) {
			t.Errorf("%s: %+v", c.name, c.params.params)
		}
	}
	for name, want := range map[string][]param{
		"quota get":           common,
		"fts lookup":          append(slices.Clone(common), param{name: "query", typ: pArray}),
		"aclGet":              append(slices.Clone(common), param{name: "match-me", typ: pBool}, param{name: "mailbox", typ: pStr}),
		"fts-flatcurve stats": append(slices.Clone(common), param{name: "mailbox-mask", typ: pArray}),
	} {
		if got, ok := pluginCommand(name); !ok || !slices.Equal(got.params, want) {
			t.Errorf("%s: found %t, %+v", name, ok, got.params)
		}
	}
	for _, name := range []string{"stats dump", "mailbox list", "who", "quota", "quota Get", ""} {
		if _, ok := pluginCommand(name); ok {
			t.Errorf("%q is a plugin command", name)
		}
	}
}
