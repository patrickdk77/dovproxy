package doveadm

/*
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <sys/socket.h>

static int dp_link_local6(const char *host)
{
	struct in6_addr a6;

	return inet_pton(AF_INET6, host, &a6) > 0 &&
		(IN6_IS_ADDR_LINKLOCAL(&a6) || IN6_IS_ADDR_MC_LINKLOCAL(&a6));
}

static int dp_numeric_host_family(const char *host)
{
	struct addrinfo hints = { .ai_flags = AI_NUMERICHOST };
	struct addrinfo *res = NULL;
	int family = 0;

	if (getaddrinfo(host, NULL, &hints, &res) == 0 && res != NULL)
		family = res->ai_family;
	if (res != NULL)
		freeaddrinfo(res);
	return family;
}
*/
import "C"

import (
	"strconv"
	"strings"
	"unsafe"
)

// netMask is whether who_parse_masks (src/doveadm/doveadm-who.c) takes mask as a
// network rather than a user: a mask that is not all digits and that net_parse_range
// takes, an address or an address, "/" and a prefix length.
func netMask(mask string) bool {
	if mask != "" && strings.Trim(mask, "0123456789") == "" {
		return false
	}
	addr, bits, prefix := strings.Cut(mask, "/")
	limit := addrBits(addr)
	if limit == 0 {
		return false
	}
	if !prefix {
		return true
	}
	n, err := strconv.ParseUint(bits, 10, 32)
	return err == nil && n <= limit
}

// addrBits is the IPADDR_BITS of the address net_addr2ip reads addr as: 32 for IPv4, 128
// for IPv6, and 0 when it reads none. It takes four decimal numbers below 256 with dots
// between them, as net_addr2ip_inet4_fast does, and otherwise what the C library's
// getaddrinfo takes with AI_NUMERICHOST, an IPv6 address in brackets included. A scope
// after '%' that is empty or not a number is an interface name, which musl's
// getaddrinfo looks up after a link-local unicast or multicast address and never after
// any other address. Linux takes alternative interface names that it refuses as
// interface names, the empty one included, so such an address counts as one without a
// look at the local interfaces, unless it is 255 bytes or longer, which musl takes as no
// address at all.
func addrBits(addr string) uint64 {
	if parts := strings.Split(addr, "."); len(parts) == 4 {
		ok := true
		for _, p := range parts {
			if n, err := strconv.ParseUint(p, 10, 32); err != nil || n >= 256 {
				ok = false
			}
		}
		if ok {
			return 32
		}
	}
	if strings.Contains(addr, ":") && strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		addr = addr[1 : len(addr)-1]
	}
	if host, scope, ok := strings.Cut(addr, "%"); ok && (scope == "" || strings.Trim(scope, "0123456789") != "") {
		if len(addr) >= 255 {
			return 0
		}
		ch := C.CString(host)
		defer C.free(unsafe.Pointer(ch))
		if C.dp_link_local6(ch) != 0 {
			return 128
		}
		return 0
	}
	cs := C.CString(addr)
	defer C.free(unsafe.Pointer(cs))
	switch C.dp_numeric_host_family(cs) {
	case C.AF_INET:
		return 32
	case C.AF_INET6:
		return 128
	}
	return 0
}
