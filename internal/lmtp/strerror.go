package lmtp

/*
#include <stdio.h>
#include <string.h>

static void dp_strerror(int errnum, char *buf, size_t len)
{
	snprintf(buf, len, "%s", strerror(errnum));
}
*/
import "C"

import (
	"errors"
	"syscall"
	"unsafe"
)

// strerror is the C library's text for the errno of a socket error, which Dovecot
// writes with %m, or Go's text for an error without one.
func strerror(err error) string {
	var en syscall.Errno
	if !errors.As(err, &en) {
		return err.Error()
	}
	var buf [256]C.char
	C.dp_strerror(C.int(en), &buf[0], C.size_t(len(buf)))
	return C.GoString((*C.char)(unsafe.Pointer(&buf[0])))
}
