package ossl

// #include "ossl.h"
import "C"

import "runtime"

// KeyUpdate sends a TLS 1.3 KeyUpdate that asks the server to update its keys
// too: Output then holds the message.
func (c *Client) KeyUpdate() error {
	cerr := new(*C.char)
	r := C.dp_client_key_update(c.p, cerr)
	runtime.KeepAlive(c)
	switch r {
	case 0:
		return nil
	case -1:
		return cError(*cerr)
	}
	return errNoMem
}
