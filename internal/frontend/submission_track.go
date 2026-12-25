package frontend

import (
	"strconv"
	"strings"
)

// smtpTrack follows a spliced SMTP session far enough to know when no command waits
// for its reply, which is when a drain may send its 421.
type smtpTrack struct {
	// pending are the commands sent and not yet answered, oldest first: "cmd", "data"
	// for a DATA command, and "end" for a message after its 354.
	pending []string
	// head is the start of the server's line; partial is a server line in progress.
	head    []byte
	partial bool
	// cline is the start of the client's line, inData a message after 354, and
	// bdat the chunk bytes the client still sends.
	cline     []byte
	clinePart bool
	inData    bool
	dot       *dotScan
	bdat      int64
}

func newSMTPTracker() *tracker { return &tracker{smtp: &smtpTrack{}, lineStart: true} }

func (t *smtpTrack) safe() bool {
	return !t.partial && len(t.pending) == 0 && !t.clinePart && !t.inData && t.bdat == 0
}

func (t *smtpTrack) server(b []byte) {
	for _, c := range b {
		t.partial = true
		if c != '\n' {
			if len(t.head) < 4 {
				t.head = append(t.head, c)
			}
			continue
		}
		h := strings.TrimSuffix(string(t.head), "\r")
		t.head, t.partial = t.head[:0], false
		if len(h) < 3 || len(h) == 4 && h[3] == '-' {
			continue
		}
		code, err := strconv.Atoi(h[:3])
		if err != nil || len(t.pending) == 0 {
			continue
		}
		kind := t.pending[0]
		t.pending = t.pending[1:]
		if kind == "data" && code == 354 {
			t.inData, t.dot = true, newDotScan()
			t.pending = append([]string{"end"}, t.pending...)
		}
	}
}

func (t *smtpTrack) client(b []byte) {
	for len(b) > 0 {
		if t.inData {
			b = b[t.dot.feed(b):]
			if t.dot.done {
				t.inData = false
			}
			continue
		}
		if t.bdat > 0 {
			k := min(int64(len(b)), t.bdat)
			t.bdat -= k
			b = b[k:]
			continue
		}
		c := b[0]
		b = b[1:]
		if c != '\n' {
			t.clinePart = true
			if len(t.cline) < 64 {
				t.cline = append(t.cline, c)
			}
			continue
		}
		line := strings.TrimSuffix(string(t.cline), "\r")
		t.cline, t.clinePart = t.cline[:0], false
		verb, arg, _ := strings.Cut(line, " ")
		switch asciiUpper(verb) {
		case kwDATA:
			t.pending = append(t.pending, "data")
		case kwBDAT:
			n, _, _ := strings.Cut(arg, " ")
			size, err := strconv.ParseInt(n, 10, 64)
			if err == nil && size > 0 {
				t.bdat = size
			}
			t.pending = append(t.pending, "cmd")
		default:
			t.pending = append(t.pending, "cmd")
		}
	}
}
