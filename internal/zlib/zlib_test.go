package zlib

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strings"
	"testing"
)

func le16(n int) []byte {
	if n < 0 || n > math.MaxUint16 {
		panic(fmt.Sprintf("%d does not fit in 16 bits", n))
	}
	return binary.LittleEndian.AppendUint16(nil, uint16(n))
}

func randN(t *testing.T, n int) int {
	t.Helper()
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		t.Fatal(err)
	}
	return int(v.Int64())
}

// zlib inflates what compress/flate writes at every level, given in pieces of any size,
// and reports a boundary where a sync flush ended the input.
func TestInflate(t *testing.T) {
	text := []byte(strings.Repeat("* 1 FETCH (UID 7 FLAGS (\\Seen) BODY[] {12}\r\nhello world!)\r\n", 400))
	noise := make([]byte, 50000)
	if _, err := rand.Read(noise); err != nil {
		t.Fatal(err)
	}
	for _, level := range []int{flate.NoCompression, flate.BestSpeed, flate.DefaultCompression, flate.BestCompression, flate.HuffmanOnly} {
		var comp bytes.Buffer
		zw, _ := flate.NewWriter(&comp, level)
		var plain []byte
		var flushes []int
		for i := 0; i < 40; i++ {
			src := text
			if i%3 == 1 {
				src = noise
			}
			chunk := src[:1+randN(t, len(src)-1)]
			if _, err := zw.Write(chunk); err != nil {
				t.Fatal(err)
			}
			plain = append(plain, chunk...)
			if i%2 == 0 {
				if err := zw.Flush(); err != nil {
					t.Fatal(err)
				}
				flushes = append(flushes, comp.Len())
			}
		}
		if err := zw.Flush(); err != nil {
			t.Fatal(err)
		}
		flushes = append(flushes, comp.Len())
		data := comp.Bytes()
		z, err := NewInflater()
		if err != nil {
			t.Fatal(err)
		}
		var got []byte
		for pos := 0; pos < len(data); {
			end := min(len(data), pos+1+randN(t, 3000))
			for _, f := range flushes {
				if f > pos && f < end {
					end = f
				}
			}
			at, err := z.Write(data[pos:end], func(p []byte) { got = append(got, p...) })
			if err != nil {
				t.Fatalf("level %d: %v", level, err)
			}
			atFlush := false
			for _, f := range flushes {
				atFlush = atFlush || f == end
			}
			if atFlush && !at {
				t.Errorf("level %d: no boundary at the sync flush ending at %d", level, end)
			}
			pos = end
		}
		z.Close()
		if !bytes.Equal(got, plain) {
			t.Errorf("level %d: inflated %d bytes, want %d", level, len(got), len(plain))
		}
	}
}

// Inside a block, inside the empty stored block of a sync flush and after an invalid
// block there is no boundary. Output larger than zlib's buffer comes out whole.
func TestInflateNoBoundary(t *testing.T) {
	var comp bytes.Buffer
	zw, _ := flate.NewWriter(&comp, flate.DefaultCompression)
	text := strings.Repeat("a line of text\r\n", 20000)
	if _, err := io.WriteString(zw, text); err != nil {
		t.Fatal(err)
	}
	if err := zw.Flush(); err != nil {
		t.Fatal(err)
	}
	data := comp.Bytes()
	z, err := NewInflater()
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	var got []byte
	out := func(p []byte) { got = append(got, p...) }
	if at, err := z.Write(data[:len(data)-4], out); at || err != nil {
		t.Errorf("before the empty stored block: %v %v", at, err)
	}
	if got := string(got); got != text {
		t.Errorf("inflated %d bytes, want %d", len(got), len(text))
	}
	if at, err := z.Write(data[len(data)-4:len(data)-2], out); at || err != nil {
		t.Errorf("inside the empty stored block: %v %v", at, err)
	}
	if at, err := z.Write(data[len(data)-2:], out); !at || err != nil {
		t.Errorf("after the sync flush: %v %v", at, err)
	}
	if at, err := z.Write([]byte{0xff, 0xff, 0xff}, out); at || err == nil {
		t.Errorf("after an invalid block: %v %v", at, err)
	}
	if at, err := z.Write(data, out); at || err == nil {
		t.Errorf("after the error: %v %v", at, err)
	}
}

// A final block ends the stream: no boundary after it.
func TestInflateFinalBlock(t *testing.T) {
	var comp bytes.Buffer
	zw, _ := flate.NewWriter(&comp, flate.BestSpeed)
	if _, err := io.WriteString(zw, "* BYE\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	z, err := NewInflater()
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	var got []byte
	at, err := z.Write(comp.Bytes(), func(p []byte) { got = append(got, p...) })
	if at || !errors.Is(err, ErrEnd) || string(got) != "* BYE\r\n" {
		t.Errorf("%v %v %q", at, err, got)
	}
}

// Zlib writes the drain BYE's stored block with the same bytes the hand-built
// header gave: 00, LEN and NLEN little-endian, then the line, and an inflater reads the
// line back from it.
func TestStoredBlock(t *testing.T) {
	for _, line := range []string{"* BYE Server shutting down.\r\n", "-ERR [SYS/TEMP] Server shutting down.\r\n",
		strings.Repeat("x", 300) + "\r\n", strings.Repeat("y", 65535)} {
		got, err := StoredBlock([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		n := len(line)
		want := append([]byte{0}, le16(n)...)
		want = append(want, le16(n^math.MaxUint16)...)
		want = append(want, line...)
		if !bytes.Equal(got, want) {
			t.Errorf("%d bytes: got % x..., want % x...", n, got[:min(len(got), 8)], want[:8])
		}
		back := make([]byte, n)
		if _, err := io.ReadFull(flate.NewReader(bytes.NewReader(got)), back); err != nil || string(back) != line {
			t.Errorf("%d bytes: inflated %q, %v", n, back[:min(n, 40)], err)
		}
	}
}
