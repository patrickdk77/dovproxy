package doveadm

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strings"
)

// serverCommandsJSON is what Dovecot 2.4.5's doveadm server, with no mail plugins,
// answers GET /doveadm/v1 with: the commands its HTTP API reads, in the order it looks
// them up, with each command's parameters. The list leaves out the parameters a command
// does not expose, which only mail commands have, and calls a stream parameter, which
// also only mail commands have, a string, so mail commands keep mailCommandParams.
//
//go:embed servercommands.json
var serverCommandsJSON []byte

// serverCommand is a command of serverCommandsJSON, with its name and its parameters'
// names as Dovecot defines them.
type serverCommand struct {
	name   string
	params cmdParams
}

var serverCommands = parseServerCommands(serverCommandsJSON)

func parseServerCommands(b []byte) []serverCommand {
	var list []struct {
		Command    string `json:"command"`
		Parameters []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"parameters"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		panic("doveadm: the doveadm server's command list: " + err.Error())
	}
	types := map[string]paramType{"boolean": pBool, "integer": pInt64, "array": pArray, "string": pStr}
	cmds := make([]serverCommand, len(list))
	for i, c := range list {
		cmds[i].name = uncamel(c.Command)
		for _, p := range c.Parameters {
			t, ok := types[p.Type]
			if !ok {
				panic("doveadm: the doveadm server's command list: parameter type " + p.Type)
			}
			cmds[i].params.params = append(cmds[i].params.params, param{name: uncamel(p.Name), typ: t})
		}
	}
	return cmds
}

// uncamel undoes doveadm_http_server_camelcase_value for Dovecot's names, which are in
// lower case with a dash or a space before each word after the first: each capital
// letter becomes a dash and the letter in lower case. A parameter's name has dashes
// only, and i_strccdascmp takes a dash and a space in a command's name alike.
func uncamel(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b.WriteByte('-')
			b.WriteByte(c - 'A' + 'a')
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// pluginCommandsJSON is the same answer with every mail plugin loaded whose Dovecot 2.4.5
// doveadm plugin registers commands: acl, quota, fts, fts_flatcurve and mail_crypt. It
// lists serverCommandsJSON's commands first.
//
//go:embed plugincommands.json
var pluginCommandsJSON []byte

// pluginCommands are the commands of pluginCommandsJSON that serverCommandsJSON does not
// list. Each has DOVEADM_CMD_MAIL_COMMON's parameters, which take mailCommon's types,
// since the list calls the stream parameter user-file a string.
var pluginCommands = parsePluginCommands(pluginCommandsJSON)

func parsePluginCommands(b []byte) []serverCommand {
	var cmds []serverCommand
	for _, c := range parseServerCommands(b) {
		if _, ok := listedCommand(c.name); ok {
			continue
		}
		for i, p := range c.params.params {
			if j := slices.IndexFunc(mailCommon, func(m param) bool { return m.name == p.name }); j >= 0 {
				c.params.params[i].typ = mailCommon[j].typ
			}
		}
		cmds = append(cmds, c)
	}
	return cmds
}

// listedCommand is the parameter table of the command the doveadm server takes name
// for, as request_json_parse_cmd_name finds it with i_strccdascmp.
func listedCommand(name string) (cmdParams, bool) { return findCommand(serverCommands, name) }

// pluginCommand is the parameter table of the plugin command name, found as
// listedCommand finds a command.
func pluginCommand(name string) (cmdParams, bool) { return findCommand(pluginCommands, name) }

func findCommand(cmds []serverCommand, name string) (cmdParams, bool) {
	for _, c := range cmds {
		if ccdasEqual(c.name, name) {
			return c.params, true
		}
	}
	return cmdParams{}, false
}
