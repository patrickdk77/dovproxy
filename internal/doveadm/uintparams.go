package doveadm

import "math"

// uintParam is an integer parameter, with the range the doveadm server's process
// asserts it is in. A command reads most of them with doveadm_cmd_param_uint32 or
// doveadm_cmd_param_uint64 (src/doveadm/doveadm-cmd-parse.c). Both assert that the
// value fits, and the process stops when it does not: max is UINT32_MAX for the first
// and INT64_MAX for the second, and neither takes a negative value. min is above 0 for
// a value the command asserts against later.
type uintParam struct {
	short byte
	name  string
	min   int64
	max   int64
}

// mailCommonUint are the parameters doveadm_cmdv2_wrapper_parse_common_options reads that
// way for every mail command (src/doveadm/doveadm-mail.c).
var mailCommonUint = []uintParam{
	{name: "trans-flags", max: math.MaxUint32},
}

// commandUint are the parameters each command's preinit and init read that way in
// Dovecot 2.4.5 and Pigeonhole 2.4.5, in their order, for the commands the doveadm
// server runs.
var commandUint = map[string][]uintParam{
	cmdBackup: {
		{short: 'l', name: paramLockTimeout, max: math.MaxUint32},
		{short: 'T', name: paramTimeout, max: math.MaxUint32},
	},
	cmdDsyncServer: {
		{short: 'T', name: paramTimeout, max: math.MaxUint32},
	},
	cmdIndex: {
		{short: 'n', name: "max-recent", max: math.MaxUint32},
	},
	cmdMailboxCacheDecision: {
		{short: 'l', name: "last-used", max: math.MaxInt64},
	},
	cmdMailboxUpdate: {
		{short: 'V', name: "uid-validity", max: math.MaxUint32},
		{short: 'N', name: "min-next-uid", max: math.MaxUint32},
		{short: 'R', name: "min-first-recent-uid", max: math.MaxUint32},
		{short: 'H', name: "min-highest-modseq", max: math.MaxInt64},
		{short: 'P', name: "min-highest-pvt-modseq", max: math.MaxInt64},
	},
	cmdSave: {
		{short: 'U', name: paramUID, max: math.MaxUint32},
	},
	cmdSync: {
		{short: 'l', name: paramLockTimeout, max: math.MaxUint32},
		{short: 'T', name: paramTimeout, max: math.MaxUint32},
	},
}

// fits is whether n is a value p takes.
func (p uintParam) fits(n int64) bool { return n >= p.min && n <= p.max }

// check refuses a value of p that does not fit with the usage error the command line
// gives a number it does not take. Only the last value counts, since doveadm_fill_param
// keeps the last one.
func (p uintParam) check(a argValues) error {
	if v, ok := a.str(p.name); ok {
		if n, ok := strToInt64(v); ok && !p.fits(n) {
			return crashError(usagef("Invalid parameter: Invalid number: %s", v))
		}
	}
	return nil
}
