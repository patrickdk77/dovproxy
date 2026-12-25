package doveadm

import (
	"errors"
	"math"
	"strings"
)

// crashError is a refusal of a value that stops the doveadm server's process: a failed
// assertion or a crash. Its text is the refusal a command line gets. No such value
// reaches a doveadm server through the proxy.
type crashError string

func (e crashError) Error() string { return string(e) }

func isCrash(err error) bool {
	var c crashError
	return errors.As(err, &c)
}

// crashCheck is initCheck for a command line that a doveadm server answers itself: it
// refuses a value that stops the server's process, and only when none of the checks
// the server runs before it refuses the line first, since the server answers those.
func crashCheck(name string, a argValues) error {
	if err := initCheck(name, a); isCrash(err) {
		return err
	}
	return nil
}

// crashStage is where a command's values stop the doveadm server's process.
type crashStage uint8

const (
	crashNone crashStage = iota
	// crashPreinit is in the common parameters or the preinit, which the server runs
	// before it stops a command that names no user, or in the run of a dict command
	// that is no mail command, which no such stop precedes.
	crashPreinit
	// crashInit is in the init or the run, which come after that.
	crashInit
)

// crashAt is where the values a of the command name stop the doveadm server's process,
// crashNone when they do not or when the server refuses them first.
func crashAt(name string, a argValues) crashStage {
	stage := crashPreinit
	err := preinitCheck(name, a)
	if err == nil {
		stage, err = crashInit, runSteps(mailInits[name], a)
	}
	if isCrash(err) {
		return stage
	}
	return crashNone
}

// commonGetters are the getters of doveadm_cmdv2_wrapper_parse_common_options.
func commonGetters(a argValues) error {
	for _, p := range mailCommonUint {
		if err := p.check(a); err != nil {
			return err
		}
	}
	return nil
}

// getter is doveadm_cmd_param_uint32 or doveadm_cmd_param_uint64 on the parameter name of
// the command cmd, with its row of commandUint.
func getter(cmd, name string) initStep {
	return func(a argValues) error {
		for _, p := range commandUint[cmd] {
			if p.name == name {
				return p.check(a)
			}
		}
		return nil
	}
}

// dictTimestampParam is the timestamp of mail dict set, unset and inc, and of dict set,
// unset and inc. cmd_dict_init_transaction (src/doveadm/doveadm-dict.c) divides it by
// 1000000000 for the seconds that dict_transaction_set_timestamp asserts are above 0
// (src/lib-dict/dict.c).
var dictTimestampParam = uintParam{short: 't', name: paramTimestamp, min: 1000000000, max: math.MaxInt64}

// dictTimestamp is the timestamp's check, after the checks of cmd_dict_init that come
// before it: a filter name, and a key that begins with priv/ or shared/. The user's
// lookup and the dict's init come between those and it, and the proxy runs neither.
func dictTimestamp(a argValues) error {
	key, _ := a.str(paramKey)
	if !a.has(paramFilterName) || (!strings.HasPrefix(key, "priv/") && !strings.HasPrefix(key, "shared/")) {
		return nil
	}
	return dictTimestampParam.check(a)
}
