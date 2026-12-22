package frontend

import "net"

// IOSTREAM_MULTIPLEX_CHANNEL_SWITCH_PREFIX, and the stream format's header.
const muxPrefix = "\x03\xfe"

var muxHeader = []byte("\xff\xff\xff\xff\xff\x00\x02" + muxPrefix)

// muxConn is the multiplex ostream of client_multiplex_output_start, in its stream
// format: everything goes out on channel 0, the one the stream starts on.
type muxConn struct {
	net.Conn
	started bool
}

func (m *muxConn) Write(b []byte) (int, error) {
	var out []byte
	if !m.started {
		out = append(out, muxHeader...)
	}
	out = append(out, muxEscape(b)...)
	if _, err := m.Conn.Write(out); err != nil {
		return 0, err
	}
	m.started = true
	return len(b), nil
}

// muxEscape follows o_stream_multiplex_send_stream: the prefix's first byte is escaped
// where the prefix appears, and at the end of a write.
func muxEscape(data []byte) []byte {
	var out []byte
	for len(data) > 0 {
		skip := 1
		if len(data) >= 2 && string(data[:2]) == muxPrefix || len(data) == 1 && data[0] == muxPrefix[0] {
			out = append(out, muxPrefix+"\x01"...)
			data = data[1:]
			skip = 0
		}
		for skip < len(data) {
			i := -1
			for j := skip; j < len(data); j++ {
				if data[j] == muxPrefix[0] {
					i = j
					break
				}
			}
			if i < 0 {
				skip = len(data)
				break
			}
			skip = i
			if skip+1 == len(data) || data[skip+1] == muxPrefix[1] {
				break
			}
			skip++
		}
		out = append(out, data[:skip]...)
		data = data[skip:]
	}
	return out
}
