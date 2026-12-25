package replicate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
)

var (
	pollEvery      = 250 * time.Millisecond
	retireEvery    = 2 * time.Second
	maxRetireEvery = time.Minute
)

// readLoop reads the event files, rotates the newest one once it reaches
// replicate.events.rotate_bytes, and deletes a rotated one once no process holds
// it open and its last lines are committed.
func (r *Replicator) readLoop(ctx context.Context) {
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	var lastRetire time.Time
	warned := map[string]bool{}
	for {
		r.pollEvents(warned)
		r.maybeRotate(ctx, warned)
		if time.Since(lastRetire) >= retireEvery {
			r.retireRotated(ctx, warned)
			lastRetire = time.Now()
		}
		select {
		case <-ctx.Done():
			r.pollEvents(warned)
			return
		case <-tick.C:
		}
	}
}

func (r *Replicator) pollEvents(warned map[string]bool) {
	r.mu.Lock()
	files := slices.Clone(r.files)
	r.mu.Unlock()
	for _, ef := range files {
		if ef.f == nil && !r.openCurrent(ef, warned) {
			continue
		}
		r.drain(ef, warned)
	}
	r.checkReplaced(warned)
}

// drain applies every complete line of ef. It reports false when a read failed.
func (r *Replicator) drain(ef *evFile, warned map[string]bool) bool {
	if fi, err := ef.f.Stat(); err == nil {
		r.mu.Lock()
		if fi.Size() < ef.rec.Offset {
			r.log.Warn("the event file is shorter than its offset; reading it from the start", "file", ef.rec.Name, "offset", ef.rec.Offset, "size", fi.Size())
			ef.rec.Offset = 0
			r.dFiles = true
		}
		r.mu.Unlock()
	}
	for {
		r.mu.Lock()
		off := ef.rec.Offset
		r.mu.Unlock()
		c, err := readLines(ef.f, off, r.cfg.Doveadm.OwnField)
		if err != nil {
			if !warned["read "+ef.rec.Name] {
				r.log.Error("reading the event file failed", "file", ef.rec.Name, "err", err)
				warned["read "+ef.rec.Name] = true
			}
			return false
		}
		delete(warned, "read "+ef.rec.Name)
		if c.end == off {
			return true
		}
		r.mu.Lock()
		now := time.Now()
		for _, e := range c.events {
			for _, f := range e.missing {
				if !r.missingWarned[f] {
					r.missingWarned[f] = true
					r.log.Warn("a ManageSieve event has no "+f+" field; add cmd_name, script_name, old_script_name and new_script_name to the metric's fields. Such an event allows no Sieve delete, rename or activation change", "file", ef.rec.Name, "user", e.user)
				}
			}
			if e.start.After(r.lastEvent) {
				r.lastEvent = e.start
			}
			if r.refuseLocked(e.user, "event") {
				continue
			}
			taken := false
			if e.doveadm {
				if e.start.IsZero() && !r.noTimeWarned {
					r.noTimeWarned = true
					cost := "Such an event is never taken for this side's own Sieve command"
					if r.cfg.Doveadm.OwnField != "" {
						cost = "Until then an expected event is pruned an hour after its window by the clock, and this side's own Sieve event read after that counts as a change"
					}
					r.log.Warn("a doveadm Sieve event has no start_time; add timestamps to the metric's exporter_include, with the exporter's time_format = rfc3339. "+cost, "file", ef.rec.Name, "user", e.user)
				}
				if e.own {
					taken = r.takeExpectedLocked(e.user, e.sieve.Kind, e.start, true)
				} else if r.cfg.Doveadm.OwnField == "" && !e.start.IsZero() {
					taken = r.takeExpectedLocked(e.user, e.sieve.Kind, e.start, false)
				}
			}
			if taken || e.ignore {
				continue
			}
			r.eventLocked(e.user, now, e.sieve)
		}
		ef.rec.Offset = c.end
		r.dFiles = true
		r.mu.Unlock()
		r.m.events.Add(float64(len(c.events)))
		r.m.skipped.Add(float64(c.skipped))
	}
}

// openCurrent opens the newest file once it exists. The stats process creates it
// with its first event after a reopen.
func (r *Replicator) openCurrent(ef *evFile, warned map[string]bool) bool {
	f, err := os.Open(ef.rec.Name)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && !warned["open "+ef.rec.Name] {
			r.log.Error("opening the event file failed", "file", ef.rec.Name, "err", err)
			warned["open "+ef.rec.Name] = true
		}
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return false
	}
	dev, ino := fileID(fi)
	birth := openBirth(f)
	r.mu.Lock()
	ef.f = f
	ef.rec.Dev, ef.rec.Ino, ef.rec.Birth = dev, ino, birth
	r.dFiles = true
	r.mu.Unlock()
	delete(warned, "open "+ef.rec.Name)
	return true
}

// openName is where an open file is now, by its /proc/self/fd link, or def.
func openName(f *os.File, def string) string {
	if p, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd())); err == nil {
		return p
	}
	return def
}

// checkReplaced notices a new file at the configured path that this replicator
// did not rotate to, and reads the old one as a rotated file.
func (r *Replicator) checkReplaced(warned map[string]bool) {
	r.mu.Lock()
	cur := r.files[len(r.files)-1]
	r.mu.Unlock()
	if cur.f == nil {
		return
	}
	fi, err := os.Stat(cur.rec.Name)
	if err != nil {
		return
	}
	if dev, ino := fileID(fi); dev == cur.rec.Dev && ino == cur.rec.Ino {
		return
	}
	name := openName(cur.f, cur.rec.Name)
	r.log.Warn("the event file was replaced outside the replicator; reading the old one to its end", "file", cur.rec.Name, "old_file_now", name)
	r.mu.Lock()
	cur.rec.Name = name
	cur.rotated, cur.reopened = true, false
	r.files = append(r.files, &evFile{rec: fileRec{Name: r.cfg.Events.File}})
	r.dFiles = true
	r.mu.Unlock()
}

func (r *Replicator) maybeRotate(ctx context.Context, warned map[string]bool) {
	r.mu.Lock()
	cur := r.files[len(r.files)-1]
	r.mu.Unlock()
	if cur.f == nil {
		return
	}
	fi, err := cur.f.Stat()
	if err != nil || fi.Size() < r.cfg.Events.RotateBytes {
		return
	}
	r.mu.Lock()
	// A name another tool gave a file, logrotate for one, is not taken over.
	name := fmt.Sprintf("%s.%d", r.cfg.Events.File, r.seq)
	for _, err = os.Lstat(name); err == nil; _, err = os.Lstat(name) {
		r.seq++
		name = fmt.Sprintf("%s.%d", r.cfg.Events.File, r.seq)
	}
	r.mu.Unlock()
	if err = os.Rename(r.cfg.Events.File, name); err != nil {
		if !warned["rotate"] {
			r.log.Error("rotating the event file failed; retrying", "file", r.cfg.Events.File, "to", name, "err", err)
			warned["rotate"] = true
		}
		return
	}
	delete(warned, "rotate")
	nfi, err := os.Stat(name)
	r.mu.Lock()
	r.seq++
	if err != nil || !os.SameFile(fi, nfi) {
		// The file renamed was not the one being read. It gets a record of its own,
		// read from the start; the one being read is now under another name.
		old := openName(cur.f, cur.rec.Name)
		r.log.Error("the event file changed during its rotation", "file", name, "old_file_now", old)
		cur.rec.Name = old
		cur.rotated, cur.reopened = true, false
		moved := &evFile{rec: fileRec{Name: name}, rotated: true}
		if f, err := os.Open(name); err == nil { // #nosec G304 -- the operator's path, opened as written, as Dovecot does; filepath.Clean would open another file after a symlink
			if mfi, err := f.Stat(); err == nil {
				moved.f = f
				moved.rec.Dev, moved.rec.Ino = fileID(mfi)
				moved.rec.Birth = openBirth(f)
			} else {
				_ = f.Close()
			}
		}
		if moved.f != nil {
			r.files = append(r.files[:len(r.files)-1:len(r.files)-1], cur, moved)
		}
	} else {
		cur.rec.Name = name
		cur.rotated, cur.reopened = true, false
	}
	r.files = append(r.files, &evFile{rec: fileRec{Name: r.cfg.Events.File}})
	r.dFiles = true
	r.commitLocked("rotation")
	r.mu.Unlock()
	r.m.rotations.Inc()
	r.log.Info("event file rotated", "to", name, "size", fi.Size())
	r.reopen(ctx, cur, warned)
}

func (r *Replicator) reopen(ctx context.Context, ef *evFile, warned map[string]bool) bool {
	if err := r.dv.StatsReopen(ctx); err != nil {
		if !warned["reopen "+ef.rec.Name] {
			r.log.Warn("doveadm stats reopen failed; retrying", "file", ef.rec.Name, "err", err)
			warned["reopen "+ef.rec.Name] = true
		}
		return false
	}
	delete(warned, "reopen "+ef.rec.Name)
	r.mu.Lock()
	ef.reopened = true
	r.mu.Unlock()
	return true
}

// retireRotated deletes each rotated file that no process holds open, after
// reading its last lines and committing them with the file's record gone. A
// file still held is checked again after a wait that doubles each time.
func (r *Replicator) retireRotated(ctx context.Context, warned map[string]bool) {
	r.mu.Lock()
	var rotated []*evFile
	for _, ef := range r.files {
		if ef.rotated {
			rotated = append(rotated, ef)
		}
	}
	r.mu.Unlock()
	for _, ef := range rotated {
		if !ef.reopened && !r.reopen(ctx, ef, warned) {
			continue
		}
		now := time.Now()
		if now.Before(ef.nextCheck) {
			continue
		}
		held, err := r.held(ef.rec.Name, ef.rec.Dev, ef.rec.Ino)
		if err != nil && !warned["held "+ef.rec.Name] {
			r.log.Warn("cannot tell whether a Dovecot process holds the rotated event file; keeping it", "file", ef.rec.Name, "err", err)
			warned["held "+ef.rec.Name] = true
		}
		if held || err != nil {
			if ef.every == 0 {
				ef.every = retireEvery
			} else {
				ef.every = min(2*ef.every, maxRetireEvery)
			}
			ef.nextCheck = now.Add(ef.every)
			continue
		}
		if !r.drain(ef, warned) {
			continue
		}
		r.mu.Lock()
		i := slices.Index(r.files, ef)
		if i < 0 {
			r.mu.Unlock()
			continue
		}
		r.files = slices.Delete(r.files, i, i+1)
		r.dFiles = true
		if !r.commitLocked("retire") {
			r.files = slices.Insert(r.files, i, ef)
			r.mu.Unlock()
			continue
		}
		r.mu.Unlock()
		_ = ef.f.Close()
		delete(warned, "held "+ef.rec.Name)
		// Only a file this replicator names is deleted: one that was replaced
		// outside it keeps the name it was given there.
		if filepath.Dir(ef.rec.Name) != filepath.Dir(r.cfg.Events.File) || rotatedSeq(r.cfg.Events.File, filepath.Base(ef.rec.Name)) < 0 {
			r.log.Info("rotated event file done; not deleting a file the replicator did not name", "file", ef.rec.Name, "offset", ef.rec.Offset)
			continue
		}
		if fi, err := os.Lstat(ef.rec.Name); err == nil {
			if d, i := fileID(fi); d != ef.rec.Dev || i != ef.rec.Ino || !sameBirth(ef.rec.Birth, pathBirth(ef.rec.Name)) {
				r.log.Warn("rotated event file done; not deleting it, its name now belongs to another file", "file", ef.rec.Name, "offset", ef.rec.Offset)
				continue
			}
		}
		if err := os.Remove(ef.rec.Name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			r.log.Error("deleting the rotated event file failed", "file", ef.rec.Name, "err", err)
		}
		r.log.Info("rotated event file done", "file", ef.rec.Name, "offset", ef.rec.Offset)
	}
}
