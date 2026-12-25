package replicate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/procfs"
	"golang.org/x/sys/unix"
)

const boolYes = "yes"

// fileRec is one event file in the state database: its name, its identity and the
// offset up to which its lines are applied. Birth is the file's birth time in
// nanoseconds where the file system reports one, which tells a new file that
// reused a deleted file's inode number from the old one.
type fileRec struct {
	Name   string `json:"name"`
	Dev    uint64 `json:"dev"`
	Ino    uint64 `json:"ino"`
	Birth  int64  `json:"birth,omitempty"`
	Offset int64  `json:"offset"`
}

// evFile is an event file being read. The newest one is at the configured path,
// and may not exist yet; the others were rotated away and are read until no
// process holds them open.
type evFile struct {
	rec     fileRec
	f       *os.File
	rotated bool
	// reopened is false while "doveadm stats reopen" has yet to succeed after
	// this file was renamed.
	reopened bool
	// While a rotated file stays held, the check waits every, doubling up to
	// maxRetireEvery, and runs next at nextCheck.
	every     time.Duration
	nextCheck time.Time
}

const readChunk = 1 << 20

// chunk is what one read of a file found.
type chunk struct {
	events  []evLine
	skipped int
	end     int64
}

// evLine is one event: its user, and the Sieve change it made, if any, with no
// side or number yet. doveadm is set for a doveadm Sieve command, and own when
// that command's event carries replicate.doveadm.own_field with the value yes.
// missing names the fields a ManageSieve event lacks for its command. start is
// the event's start_time, zero when it has none. ignore is set for a doveadm
// Sieve command that changes no script, which queues nothing.
type evLine struct {
	user    string
	sieve   *sieveMark
	doveadm bool
	own     bool
	missing []string
	start   time.Time
	ignore  bool
}

// readLines reads complete lines from f at off, with own the event field that
// marks the replicator's own doveadm commands, if any. A line longer than
// readChunk is skipped whole. It returns the offset after the last complete line.
func readLines(f *os.File, off int64, own string) (chunk, error) {
	c := chunk{end: off}
	buf := make([]byte, readChunk)
	n, err := f.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return c, err
	}
	buf = buf[:n]
	last := bytes.LastIndexByte(buf, '\n')
	if last < 0 {
		if n < readChunk {
			return c, nil
		}
		// One line fills the buffer: skip to its newline.
		pos := off + int64(n)
		for {
			m, err := f.ReadAt(buf[:cap(buf)], pos)
			if i := bytes.IndexByte(buf[:m], '\n'); i >= 0 {
				c.end = pos + int64(i) + 1
				c.skipped = 1
				return c, nil
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					return c, nil
				}
				return c, err
			}
			pos += int64(m)
		}
	}
	for line := range bytes.SplitSeq(buf[:last], []byte{'\n'}) {
		if e := parseEvent(line, own); e.user != "" {
			c.events = append(c.events, e)
		} else {
			c.skipped++
		}
	}
	c.end = off + int64(last) + 1
	return c, nil
}

// parseEvent reads fields.user of one exported event line, "" when the line does
// not parse or names no user, and its start_time. A ManageSieve command and a
// doveadm sieve command, named by its reason_code, count as Sieve changes.
// ManageSieve names the command in cmd_name and the scripts in script_name, or in
// old_script_name and new_script_name for RENAMESCRIPT; a SETACTIVE that
// deactivates names no script. A ManageSieve event that does not name one of the
// four commands that change scripts with that command's name fields gives a mark
// that allows nothing. doveadm names only the command; one that changes no
// script gives no mark and queues nothing. With own set, a doveadm Sieve command
// whose event has the field own with the value yes is the replicator's own.
func parseEvent(line []byte, own string) evLine {
	var ev struct {
		Event     string          `json:"event"`
		StartTime json.RawMessage `json:"start_time"`
		Fields    struct {
			User          string          `json:"user"`
			ReasonCode    json.RawMessage `json:"reason_code"`
			CmdName       json.RawMessage `json:"cmd_name"`
			ScriptName    json.RawMessage `json:"script_name"`
			OldScriptName json.RawMessage `json:"old_script_name"`
			NewScriptName json.RawMessage `json:"new_script_name"`
		} `json:"fields"`
	}
	if json.Unmarshal(line, &ev) != nil {
		return evLine{}
	}
	e := evLine{user: ev.Fields.User}
	var start string
	if json.Unmarshal(ev.StartTime, &start) == nil {
		if t, err := time.Parse(time.RFC3339Nano, start); err == nil {
			e.start = t
		}
	}
	f := ev.Fields
	switch ev.Event {
	case "managesieve_command_finished":
		m := &sieveMark{Kind: markNone}
		name := fieldStrings(f.ScriptName)[0]
		switch fieldStrings(f.CmdName)[0] {
		case "":
			e.missing = []string{"cmd_name"}
		case "PUTSCRIPT":
			if name == "" {
				e.missing = []string{"script_name"}
				break
			}
			m.Kind, m.Name = markPut, name
		case "DELETESCRIPT":
			if name == "" {
				e.missing = []string{"script_name"}
				break
			}
			m.Kind, m.Name = markDelete, name
		case "RENAMESCRIPT":
			old, nn := fieldStrings(f.OldScriptName)[0], fieldStrings(f.NewScriptName)[0]
			if old == "" {
				e.missing = append(e.missing, "old_script_name")
			}
			if nn == "" {
				e.missing = append(e.missing, "new_script_name")
			}
			if old != "" && nn != "" {
				m.Kind, m.Name, m.NewName = markRename, old, nn
			}
		case "SETACTIVE":
			m.Kind, m.Name = markActivate, name
		}
		e.sieve = m
	case "mail_user_session_finished":
		unknown, other := false, false
		for _, c := range fieldStrings(f.ReasonCode) {
			cmd, ok := strings.CutPrefix(c, "doveadm:cmd_sieve_")
			if !ok {
				other = true
				continue
			}
			m := &sieveMark{}
			switch cmd {
			case "put":
				m.Kind = markPut
			case opDelete:
				m.Kind = markDelete
			case opRename:
				m.Kind = markRename
			case opActivate, opDeactivate:
				m.Kind = markActivate
			default:
				unknown = true
				continue
			}
			e.sieve, e.doveadm = m, true
		}
		e.ignore = unknown && e.sieve == nil && !other
		if e.doveadm && own != "" {
			var all struct {
				Fields map[string]json.RawMessage `json:"fields"`
			}
			if json.Unmarshal(line, &all) == nil {
				e.own = fieldStrings(all.Fields[own])[0] == boolYes
			}
		}
	}
	return e
}

// fieldStrings reads an exported field that is a string or a list of strings.
// It always returns at least one element, "" for a field that is missing.
func fieldStrings(raw json.RawMessage) []string {
	var list []string
	if json.Unmarshal(raw, &list) == nil && len(list) > 0 {
		return list
	}
	var one string
	_ = json.Unmarshal(raw, &one)
	return []string{one}
}

// birthOf is a file's birth time in nanoseconds, from statx, or 0 where the file
// system reports none.
func birthOf(dirfd int, path string, flags int) int64 {
	var st unix.Statx_t
	if err := unix.Statx(dirfd, path, flags|unix.AT_STATX_SYNC_AS_STAT, unix.STATX_BTIME, &st); err != nil || st.Mask&unix.STATX_BTIME == 0 {
		return 0
	}
	return st.Btime.Sec*1e9 + int64(st.Btime.Nsec)
}

func pathBirth(path string) int64 { return birthOf(unix.AT_FDCWD, path, 0) }

func openBirth(f *os.File) int64 {
	var b int64
	if c, err := f.SyscallConn(); err == nil {
		_ = c.Control(func(fd uintptr) { b = birthOf(int(fd), "", unix.AT_EMPTY_PATH) })
	}
	return b
}

// sameBirth says whether two birth times can belong to one file: they match, or
// one is unknown.
func sameBirth(a, b int64) bool { return a == 0 || b == 0 || a == b }

func fileID(fi fs.FileInfo) (dev, ino uint64) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Dev, st.Ino
	}
	return 0, 0
}

// rotatedSeq is n for a file named base.n, or -1.
func rotatedSeq(base, name string) int {
	rest, ok := strings.CutPrefix(name, filepath.Base(base)+".")
	if !ok || rest == "" {
		return -1
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 || strconv.Itoa(n) != rest {
		return -1
	}
	return n
}

// openEvents matches the saved records to the files on disk by device and inode,
// so a rename the database never saw still resumes at the saved offset. A rotated
// file with no record is read from the start, and so is a new file at base.
func openEvents(base string, recs []fileRec) ([]*evFile, int, []string, error) {
	var files []*evFile
	var seq int
	var notes []string
	type onDisk struct {
		name  string
		size  int64
		birth int64
	}
	byID := map[[2]uint64]onDisk{}
	byIno := map[uint64][]onDisk{}
	idOf := map[string][2]uint64{}
	birthOfName := map[string]int64{}
	var rotated []string
	add := func(name string) error {
		fi, err := os.Stat(name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		dev, ino := fileID(fi)
		d := onDisk{name, fi.Size(), pathBirth(name)}
		byID[[2]uint64{dev, ino}] = d
		byIno[ino] = append(byIno[ino], d)
		idOf[name] = [2]uint64{dev, ino}
		birthOfName[name] = d.birth
		return nil
	}
	if err := add(base); err != nil {
		return nil, 0, nil, err
	}
	ents, err := os.ReadDir(filepath.Dir(base))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil, err
	}
	for _, e := range ents {
		if n := rotatedSeq(base, e.Name()); n >= 0 {
			seq = max(seq, n)
			name := filepath.Join(filepath.Dir(base), e.Name())
			if err := add(name); err != nil {
				return nil, 0, nil, err
			}
			if _, ok := idOf[name]; ok {
				rotated = append(rotated, name)
			}
		}
	}
	used := map[string]*evFile{}
	var unmatched []fileRec
	take := func(r fileRec, d onDisk) {
		off := r.Offset
		if d.size < off {
			notes = append(notes, fmt.Sprintf("event file %s is shorter than its saved offset %d; reading it from the start", d.name, off))
			off = 0
		}
		id := idOf[d.name]
		used[d.name] = &evFile{rec: fileRec{Name: d.name, Dev: id[0], Ino: id[1], Birth: d.birth, Offset: off}, rotated: d.name != base, reopened: true}
	}
	for _, r := range recs {
		if n := rotatedSeq(base, filepath.Base(r.Name)); n >= 0 {
			seq = max(seq, n)
		}
		if r.Ino == 0 && r.Dev == 0 {
			continue
		}
		d, ok := byID[[2]uint64{r.Dev, r.Ino}]
		switch {
		case ok && !sameBirth(r.Birth, d.birth):
			notes = append(notes, fmt.Sprintf("event file %s has the inode of %s, saved with offset %d, but another birth time; it is a new file, read from the start", d.name, r.Name, r.Offset))
		case ok && used[d.name] == nil:
			take(r, d)
		default:
			unmatched = append(unmatched, r)
		}
	}
	// The device number of a file system can change across a reboot. A record
	// that no file matches by device and inode takes the one file left in the
	// directory with its inode.
	for _, r := range unmatched {
		var free []onDisk
		for _, d := range byIno[r.Ino] {
			if used[d.name] == nil && sameBirth(r.Birth, d.birth) {
				free = append(free, d)
			}
		}
		if len(free) != 1 {
			notes = append(notes, fmt.Sprintf("event file %s with saved offset %d matches no file here; a file without a record is read from the start", r.Name, r.Offset))
			continue
		}
		notes = append(notes, fmt.Sprintf("event file %s matched %s by inode on another device number; resuming at offset %d", r.Name, free[0].name, r.Offset))
		take(r, free[0])
	}
	for _, name := range rotated {
		if used[name] == nil {
			id := idOf[name]
			used[name] = &evFile{rec: fileRec{Name: name, Dev: id[0], Ino: id[1], Birth: birthOfName[name]}, rotated: true, reopened: true}
			notes = append(notes, fmt.Sprintf("event file %s has no saved offset; reading it from the start", name))
		}
	}
	cur := used[base]
	if cur == nil {
		cur = &evFile{rec: fileRec{Name: base}}
	}
	for _, ef := range used {
		if ef != cur {
			files = append(files, ef)
		}
	}
	slices.SortFunc(files, func(a, b *evFile) int {
		return rotatedSeq(base, filepath.Base(a.rec.Name)) - rotatedSeq(base, filepath.Base(b.rec.Name))
	})
	if _, ok := idOf[base]; !ok && len(files) > 0 {
		// The newest rename may have come without its reopen.
		files[len(files)-1].reopened = false
	}
	files = append(files, cur)
	for _, ef := range files {
		if ef.rec.Ino == 0 && ef.rec.Dev == 0 {
			continue
		}
		f, err := os.Open(ef.rec.Name)
		if err == nil {
			var fi fs.FileInfo
			if fi, err = f.Stat(); err == nil {
				if d, i := fileID(fi); d != ef.rec.Dev || i != ef.rec.Ino {
					err = fmt.Errorf("event file %s changed while opening it", ef.rec.Name)
				}
			}
			if err != nil {
				_ = f.Close()
			}
		}
		if err != nil {
			closeAll(files)
			return nil, 0, nil, err
		}
		ef.f = f
	}
	return files, seq + 1, notes, nil
}

func closeAll(files []*evFile) {
	for _, ef := range files {
		if ef.f != nil {
			_ = ef.f.Close()
		}
	}
}

// masterRunning checks that the Dovecot master whose PID master.pid in baseDir
// holds is a process in procDir, so the process table the open-file check reads
// is Dovecot's.
func masterRunning(procDir, baseDir string) error {
	data, err := os.ReadFile(filepath.Clean(filepath.Join(baseDir, "master.pid")))
	if err != nil {
		return fmt.Errorf("the Dovecot master's PID: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return fmt.Errorf("%s holds no PID", filepath.Join(baseDir, "master.pid"))
	}
	comm, err := func() (string, error) {
		pfs, perr := procfs.NewFS(procDir)
		if perr != nil {
			return "", perr
		}
		p, perr := pfs.Proc(pid)
		if perr != nil {
			return "", perr
		}
		return p.Comm()
	}()
	if err != nil {
		return fmt.Errorf("the Dovecot master, PID %d, is not in %s: %w", pid, procDir, err)
	}
	if comm != "dovecot" {
		return fmt.Errorf("PID %d in %s is %q, not the Dovecot master", pid, procDir, comm)
	}
	return nil
}

// heldOpen reports whether any process but this one has the file dev/ino open,
// by reading /proc/<pid>/fd. A process whose descriptors it cannot read counts as
// holding it, and the error names that process.
func heldOpen(procDir, name string, dev, ino uint64) (bool, error) {
	self := os.Getpid()
	pfs, err := procfs.NewFS(procDir)
	if err != nil {
		return true, err
	}
	procs, err := pfs.AllProcs()
	if err != nil {
		return true, err
	}
	base := filepath.Base(strings.TrimSuffix(name, " (deleted)"))
	for _, proc := range procs {
		pid := proc.PID
		if pid == self {
			continue
		}
		dir := filepath.Join(procDir, strconv.Itoa(pid), "fd")
		fds, err := proc.FileDescriptors()
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
				continue
			}
			return true, fmt.Errorf("pid %d: %w", pid, err)
		}
		for _, fd := range fds {
			p := filepath.Join(dir, strconv.FormatUint(uint64(fd), 10))
			target, err := os.Readlink(p)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
					continue
				}
				return true, fmt.Errorf("pid %d: %w", pid, err)
			}
			// Only a link that names the file is stat'ed, so no descriptor on a
			// stalled network file system is touched.
			target = strings.TrimSuffix(target, " (deleted)")
			if filepath.Base(target) != base {
				continue
			}
			fi, err := os.Stat(p)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
					continue
				}
				return true, fmt.Errorf("pid %d: %w", pid, err)
			}
			if d, i := fileID(fi); d == dev && i == ino {
				return true, nil
			}
		}
	}
	return false, nil
}
