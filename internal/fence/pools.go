package fence

import (
	"slices"
	"strconv"
	"time"

	"dovproxy/internal/cluster"

	"golang.org/x/sys/unix"
)

// doveadmProtocol is the protocol Dovecot's userdb lookups carry for doveadm commands,
// doveadm sync on both of its sides included.
const doveadmProtocol = "doveadm"

// poolGrants is what the agent keeps to answer doveadm checks for users its backend
// does not own: the backends of its pool's mirror pool with the users assigned to
// them, and the moves whose copy or final sync writes to its pool.
type poolGrants struct {
	mirror   []string
	mirrored map[string]uint64
	copies   map[string]cluster.AgentCopy
	// reset asks the leader for the full list on the next watch, after the mirror
	// pool changed in a delta.
	reset  bool
	logged map[string]string
}

// applyPoolsLocked brings the doveadm grants up to resp; the caller holds a.mu.
func (a *Agent) applyPoolsLocked(resp cluster.WatchResponse) {
	g := &a.pg
	if g.mirrored == nil {
		g.mirrored, g.copies, g.logged = map[string]uint64{}, map[string]cluster.AgentCopy{}, map[string]string{}
	}
	mirror := slices.Sorted(slices.Values(resp.Mirror))
	if !slices.Equal(mirror, g.mirror) {
		g.mirror = mirror
		clear(g.mirrored)
		g.reset = !resp.Reset
	}
	if resp.Reset {
		clear(g.mirrored)
		g.reset = false
	}
	for _, u := range resp.Users {
		if slices.Contains(g.mirror, u.Backend) {
			g.mirrored[u.User] = u.Epoch
		} else {
			delete(g.mirrored, u.User)
		}
	}
	clear(g.copies)
	for _, c := range resp.Copies {
		g.copies[c.User] = c
	}
	for u := range g.logged {
		_, m := g.mirrored[u]
		_, c := g.copies[u]
		if !m && !c {
			delete(g.logged, u)
		}
	}
}

// doveadmGrantLocked answers a doveadm check for a user this backend does not own: yes
// when the user is assigned to a backend of the mirror pool, or when a move copies the
// user's mail to this backend's pool. The caller holds a.mu.
func (a *Agent) doveadmGrantLocked(user string) (uint64, bool) {
	g := &a.pg
	why, epoch, to, step := "", uint64(0), "", ""
	if e, ok := g.mirrored[user]; ok {
		why, epoch = "mirror", e
	} else if c, ok := g.copies[user]; ok {
		why, epoch, to, step = "copy", c.Epoch, c.To, c.Step
	} else {
		return 0, false
	}
	if key := why + " " + strconv.FormatUint(epoch, 10) + " " + step; g.logged[user] != key {
		g.logged[user] = key
		attrs := []any{"user", user, "backend", a.id, "epoch", epoch, "why", why}
		if why == "copy" {
			attrs = append(attrs, "move_to", to, "move_step", step)
		}
		a.log.Info("fence answers yes to doveadm for a user of another backend", attrs...)
	}
	return epoch, true
}

// statx is unix.Statx; tests wrap it to see the flags.
var statx = unix.Statx

// freshCheckFile reports whether another backend's check file was written within
// three storage intervals of own, the modification time of this backend's file from
// the same probe, so an old file left on the volume joins no pool. Both times come
// from the clock of the server that holds the volume. It dates the file with statx
// and AT_STATX_FORCE_SYNC, which an NFS client answers with a GETATTR to the server
// rather than from its attribute cache, and which opens nothing, so the agent holds no
// delegation the file's own backend would have to wait for.
func (s *storageCheck) freshCheckFile(path string, own time.Time) bool {
	var st unix.Statx_t
	if err := statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW|unix.AT_STATX_FORCE_SYNC, unix.STATX_TYPE|unix.STATX_MTIME, &st); err != nil {
		return false
	}
	if st.Mask&(unix.STATX_TYPE|unix.STATX_MTIME) != unix.STATX_TYPE|unix.STATX_MTIME || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return false
	}
	return own.Sub(time.Unix(st.Mtime.Sec, int64(st.Mtime.Nsec))) <= 3*s.interval
}
