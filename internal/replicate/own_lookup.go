package replicate

import (
	"context"
	"fmt"
)

// ownFieldError fails a Sieve replay before its first command: with
// replicate.doveadm.own_field set, the userdb lookup of its user through
// doveadm.url lacks the field, so the events of the replay's commands would
// count as changes on this side.
type ownFieldError struct {
	user, field, url string
}

func (e *ownFieldError) Error() string {
	col := "event_" + e.field
	return fmt.Sprintf("the userdb lookup of %s through %s has no %s=yes, so the Sieve replay fails: the userdb query needs the %s column, set to yes for the doveadm HTTP listener that replicate.doveadm.url names", e.user, e.url, col, col)
}

const (
	ownGoField  = "the userdb lookup has the field; the sieve replay goes ahead"
	ownGoNoUser = "the userdb does not know the user; the sieve replay goes ahead"
	ownGoSynced = "a sync of the user got through; the user leaves sieve_replays_waiting"
)

// ownLeaveLocked takes user out of ownMissing, logging why, when it is there.
func (r *Replicator) ownLeaveLocked(user, why string) {
	if r.ownMissing[user] {
		delete(r.ownMissing, user)
		r.log.Info(why, "user", user)
	}
}

// ownFieldShown runs the userdb lookup of user through doveadm.url and reports
// whether it has event_<own_field> with the value yes, with why, the info line
// that takes the user out of ownMissing. A user the userdb does not know counts
// as shown, so the replay runs as it does with the key unset.
func (r *Replicator) ownFieldShown(ctx context.Context, user string) (ok bool, why string, err error) {
	f, err := r.dv.userFields(ctx, user)
	if exitCode(err) == exitNoUser {
		return true, ownGoNoUser, nil
	}
	if err != nil {
		return false, "", err
	}
	return f["event_"+r.cfg.Doveadm.OwnField] == boolYes, ownGoField, nil
}

// ownFieldReady is the check before a Sieve replay for user. With own_field set
// it runs the userdb lookup, and when that lacks the field the replay fails
// before any command, as a failed doveadm call does. The log says so once while
// the user stays in ownMissing.
func (r *Replicator) ownFieldReady(ctx context.Context, user string) error {
	if r.cfg.Doveadm.OwnField == "" {
		return nil
	}
	ok, why, err := r.ownFieldShown(ctx, user)
	if err != nil {
		return fmt.Errorf("userdb lookup before the sieve replay: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ok {
		r.ownLeaveLocked(user, why)
		return nil
	}
	e := &ownFieldError{user: user, field: r.cfg.Doveadm.OwnField, url: r.cfg.Doveadm.URL}
	if !r.ownMissing[user] {
		r.ownMissing[user] = true
		r.log.Warn("sieve replay fails", "user", user, "err", e)
	}
	return e
}
