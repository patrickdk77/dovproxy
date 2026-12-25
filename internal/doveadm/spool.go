package doveadm

import (
	"bytes"
	"log/slog"
	"os"
)

// spoolMem is IOSTREAM_TEMP_MAX_BUF_SIZE_DEFAULT, how much the iostream_temp that the
// doveadm server builds an HTTP answer in keeps in memory.
var spoolMem = 128 << 10

// spool holds a response, or a fan-out's rows, until it is sent: in memory up to
// spoolMem bytes, then in a temporary file with no name, as iostream_temp does. As
// o_stream_temp_move_to_fd, it tries the file once; when it cannot make or fill the
// file, it logs why and keeps everything in memory.
type spool struct {
	log   *slog.Logger
	mem   []byte
	f     *os.File
	tried bool
	size  int64
}

func (s *spool) Write(p []byte) (int, error) {
	if s.f == nil && len(s.mem)+len(p) > spoolMem && !s.tried {
		s.tried = true
		if err := s.toFile(); err != nil && s.log != nil {
			s.log.Error("doveadm: keeping an answer in memory: " + err.Error())
		}
	}
	if s.f == nil {
		s.mem = append(s.mem, p...)
		s.size += int64(len(p))
		return len(p), nil
	}
	n, err := s.f.Write(p)
	s.size += int64(n)
	return n, err
}

func (s *spool) toFile() error {
	f, err := os.CreateTemp("", "dovproxy-doveadm-")
	if err != nil {
		return err
	}
	if err := os.Remove(f.Name()); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(s.mem); err != nil {
		_ = f.Close()
		return err
	}
	s.f, s.mem = f, nil
	return nil
}

func (s *spool) ReadAt(p []byte, off int64) (int, error) {
	if s.f != nil {
		return s.f.ReadAt(p, off)
	}
	return bytes.NewReader(s.mem).ReadAt(p, off)
}

func (s *spool) Size() int64 { return s.size }

func (s *spool) Close() error {
	if s.f != nil {
		return s.f.Close()
	}
	return nil
}
