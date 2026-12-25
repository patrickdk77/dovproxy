package frontend

// dotScan follows the end of an SMTP DATA message as Dovecot's smtp-server reads it,
// with i_stream_create_dot(ISTREAM_DOT_NO_TRIM | ISTREAM_DOT_STRICT_EOT): only CR LF
// "." CR LF ends it, or "." CR LF as its first line, and only a dot after CR LF is
// dropped. size is the length of what that stream returns, which is the size the
// submission service checks against submission_max_mail_size. decode also returns
// those bytes.
type dotScan struct {
	st   int
	noCR bool
	noLF bool
	size uint64
	done bool
	keep bool
	out  []byte
}

const (
	dotNone = iota
	dotCR
	dotCRLF
	dotCRLFDot
	dotCRLFDotCR
)

func newDotScan() *dotScan { return &dotScan{st: dotCRLF, noCR: true, noLF: true} }

func (d *dotScan) emit(c byte) {
	d.size++
	if d.keep {
		d.out = append(d.out, c)
	}
}

// flush is flush_dot_state: the CR and LF the state held back become data.
func (d *dotScan) flush() {
	if !d.noCR {
		d.emit('\r')
	}
	if d.noLF {
		d.noLF = false
	} else if d.st > dotCR {
		d.emit('\n')
	}
	if d.st != dotCRLFDotCR {
		d.st = dotNone
	} else {
		d.st = dotCR
	}
}

// feed takes the client's bytes and returns how many belong to the message, the
// terminator included; after the end it takes none.
func (d *dotScan) feed(b []byte) int {
	for i, c := range b {
		if d.done {
			return i
		}
		switch d.st {
		case dotCR:
			if c == '\n' {
				d.st = dotCRLF
				continue
			}
			d.flush()
		case dotCRLF:
			if c == '.' {
				d.st = dotCRLFDot
				continue
			}
			d.flush()
		case dotCRLFDot:
			if c == '\r' {
				d.st = dotCRLFDotCR
				continue
			}
			d.flush()
		case dotCRLFDotCR:
			if c == '\n' {
				d.st = dotCRLF
				d.flush()
				d.done = true
				continue
			}
			d.flush()
		}
		if d.st == dotNone {
			if c == '\r' {
				d.st, d.noCR = dotCR, false
			} else {
				d.emit(c)
			}
		}
	}
	return len(b)
}

// decode is feed that also returns the bytes the dot stream gives for b.
func (d *dotScan) decode(b []byte) (int, []byte) {
	d.keep, d.out = true, d.out[:0]
	n := d.feed(b)
	return n, d.out
}

// dotEncoder is o_stream_create_dot(output, FALSE), which smtp-client sends DATA
// through: a dot that starts a line gets another, a bare LF becomes CR LF, and a dot
// after a bare CR gets an LF and another dot.
type dotEncoder struct{ st int }

const (
	encInit = iota
	encNone
	encCR
	encCRLF
)

func (e *dotEncoder) encode(dst, b []byte) []byte {
	for _, c := range b {
		switch e.st {
		case encNone:
			switch c {
			case '\n':
				e.st = encCRLF
				dst = append(dst, '\r', '\n')
				continue
			case '\r':
				e.st = encCR
			}
		case encCR:
			switch c {
			case '\r':
			case '\n':
				e.st = encCRLF
			case '.':
				e.st = encNone
				dst = append(dst, '\n', '.', '.')
				continue
			default:
				e.st = encNone
			}
		default:
			switch c {
			case '\r':
				e.st = encCR
			case '\n':
				e.st = encCRLF
				dst = append(dst, '\r', '\n')
				continue
			case '.':
				e.st = encNone
				dst = append(dst, '.', '.')
				continue
			default:
				e.st = encNone
			}
		}
		dst = append(dst, c)
	}
	return dst
}

// end is o_stream_dot_finish: the "." line, after a CR LF of its own unless the data
// ended with one.
func (e *dotEncoder) end() []byte {
	if e.st == encCRLF {
		return []byte(".\r\n")
	}
	return []byte("\r\n.\r\n")
}
