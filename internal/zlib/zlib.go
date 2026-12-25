// Package zlib inflates a raw deflate stream (RFC 1951) with the system's zlib and
// reports where the stream stands between blocks, and writes a stored block with it.
package zlib

/*
#cgo LDFLAGS: -lz
#include <stdlib.h>
#include <zlib.h>

static z_stream *dp_inflate_new(void)
{
	z_stream *zs = calloc(1, sizeof(*zs));

	if (zs == NULL)
		return NULL;
	if (inflateInit2(zs, -15) != Z_OK) {
		free(zs);
		return NULL;
	}
	return zs;
}

static int dp_inflate(z_stream *zs, unsigned char *in, unsigned int inlen, unsigned char *out,
		      unsigned int outlen, unsigned int *used, unsigned int *made, int *data_type)
{
	int ret;

	zs->next_in = in;
	zs->avail_in = inlen;
	zs->next_out = out;
	zs->avail_out = outlen;
	ret = inflate(zs, Z_BLOCK);
	*used = inlen - zs->avail_in;
	*made = outlen - zs->avail_out;
	*data_type = zs->data_type;
	zs->next_in = Z_NULL;
	zs->avail_in = 0;
	zs->next_out = Z_NULL;
	zs->avail_out = 0;
	return ret;
}

static void dp_inflate_free(z_stream *zs)
{
	inflateEnd(zs);
	free(zs);
}

static unsigned char *dp_stored_block(unsigned char *in, unsigned int inlen, unsigned int *outlen)
{
	z_stream zs = { 0 };
	unsigned char *out;
	unsigned long bound;
	int ret;

	if (deflateInit2(&zs, Z_NO_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK)
		return NULL;
	bound = deflateBound(&zs, inlen);
	out = malloc(bound);
	if (out == NULL) {
		deflateEnd(&zs);
		return NULL;
	}
	zs.next_in = in;
	zs.avail_in = inlen;
	zs.next_out = out;
	zs.avail_out = bound;
	ret = deflate(&zs, Z_BLOCK);
	*outlen = bound - zs.avail_out;
	deflateEnd(&zs);
	if (ret != Z_OK || zs.avail_in != 0) {
		free(out);
		return NULL;
	}
	return out;
}
*/
import "C"

import (
	"bytes"
	"errors"
	"math"
	"unsafe"
)

// Inflater runs zlib's inflate on a raw deflate stream given to it in pieces.
type Inflater struct {
	zs       *C.z_stream
	out      []byte
	err      error
	boundary bool
}

// ErrEnd is a stream that ended with its final block.
var ErrEnd = errors.New("deflate stream ended")

var errDeflate = errors.New("zlib: deflate failed")

const outSize = 32 * 1024

// NewInflater is inflateInit2 with -15 window bits: raw deflate, as RFC 4978 has it.
func NewInflater() (*Inflater, error) {
	zs := C.dp_inflate_new()
	if zs == nil {
		return nil, errors.New("zlib: inflateInit2 failed")
	}
	return &Inflater{zs: zs, out: make([]byte, outSize), boundary: true}, nil
}

// Write inflates p and gives each piece of output to emit. boundary reports whether
// zlib has stopped at the end of a block with no bits of the last byte left over, so
// that a stored block can follow. After an error, or once the final block has ended,
// Write does nothing and returns that error.
func (z *Inflater) Write(p []byte, emit func([]byte)) (boundary bool, err error) {
	if z.err != nil {
		return false, z.err
	}
	if len(p) == 0 {
		return z.boundary, nil
	}
	for {
		var in *C.uchar
		if len(p) > 0 {
			in = (*C.uchar)(unsafe.Pointer(&p[0]))
		}
		var used, made C.uint
		var dt C.int
		r := C.dp_inflate(z.zs, in, C.uint(min(len(p), math.MaxUint32)), (*C.uchar)(unsafe.Pointer(&z.out[0])), outSize, &used, &made, &dt)
		p = p[used:]
		if made > 0 {
			emit(z.out[:made])
		}
		// data_type: 128 is a stop right after the end of a block, 64 the final block,
		// and the low 3 bits are the bits of the last byte zlib has not used.
		switch {
		case r == C.Z_STREAM_END || dt&(128|64) == 128|64:
			z.err = ErrEnd
		case r != C.Z_OK && r != C.Z_BUF_ERROR:
			z.err = errors.New("zlib: invalid deflate stream")
		}
		if z.err != nil {
			z.boundary = false
			return false, z.err
		}
		z.boundary = dt&128 != 0 && dt&7 == 0
		// With Z_BLOCK zlib returns at each block's end and when its output is full.
		if len(p) == 0 && (z.boundary || int(made) < len(z.out)) || used == 0 && made == 0 {
			return z.boundary && len(p) == 0, nil
		}
	}
}

// StoredBlock is p as one stored deflate block that is not the final one, as zlib's
// deflate writes it at Z_NO_COMPRESSION with -15 window bits and Z_BLOCK at the start
// of a raw stream.
func StoredBlock(p []byte) ([]byte, error) {
	inLen := len(p)
	if inLen > math.MaxUint32 {
		return nil, errDeflate
	}
	var in *C.uchar
	if inLen > 0 {
		in = (*C.uchar)(unsafe.Pointer(&p[0]))
	}
	cInLen := C.uint(inLen)
	var n C.uint
	out := C.dp_stored_block(in, cInLen, &n)
	if out == nil {
		return nil, errDeflate
	}
	defer C.free(unsafe.Pointer(out))
	return bytes.Clone(unsafe.Slice((*byte)(unsafe.Pointer(out)), n)), nil
}

// Close frees zlib's state.
func (z *Inflater) Close() {
	if z.zs != nil {
		C.dp_inflate_free(z.zs)
		z.zs = nil
	}
}
