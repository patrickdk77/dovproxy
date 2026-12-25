package replicate

import (
	"fmt"
	"strings"
)

// refusedName reports whether doveadm would take user for a pattern. Dovecot
// 2.4.5 matches a user name with * or ? against every user, in each doveadm
// command over HTTP as on the command line, and has no literal form, so the
// replicator runs no doveadm command for such a name.
func refusedName(user string) bool { return strings.ContainsAny(user, "*?") }

// refusedNameError is a doveadm command for a user whose name doveadm would take
// for a pattern. It was not sent.
type refusedNameError struct{ user string }

func (e *refusedNameError) Error() string {
	return fmt.Sprintf("doveadm takes the user name %q for a pattern; no command was sent", e.user)
}

// refuseLocked reports whether user's name holds * or ?. The first time a name
// comes from one place, from, the log names it.
func (r *Replicator) refuseLocked(user, from string) bool {
	if !refusedName(user) {
		return false
	}
	seen := r.refused[user]
	if seen == nil {
		seen = map[string]bool{}
		r.refused[user] = seen
	}
	if !seen[from] {
		seen[from] = true
		r.log.Error("refusing a user whose name holds * or ?; doveadm takes such a name for a pattern, so the user's mail and Sieve scripts are not replicated", "user", user, "from", from)
	}
	return true
}

func (r *Replicator) refuse(user, from string) bool {
	if !refusedName(user) {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.refuseLocked(user, from)
}
