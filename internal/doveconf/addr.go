package doveconf

/*
#include <netdb.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static int dp_numeric_host(const char *name, int *family, unsigned char *addr, unsigned int *scope)
{
	struct addrinfo hints, *res = NULL;
	int ret;

	memset(&hints, 0, sizeof(hints));
	hints.ai_flags = AI_NUMERICHOST;
	ret = getaddrinfo(name, NULL, &hints, &res);
	if (ret != 0)
		return ret;
	*family = 0;
	if (res->ai_family == AF_INET) {
		memcpy(addr, &((struct sockaddr_in *)res->ai_addr)->sin_addr, 4);
		*family = 4;
	} else if (res->ai_family == AF_INET6) {
		memcpy(addr, &((struct sockaddr_in6 *)res->ai_addr)->sin6_addr, 16);
		*scope = ((struct sockaddr_in6 *)res->ai_addr)->sin6_scope_id;
		*family = 6;
	}
	freeaddrinfo(res);
	return 0;
}

static int dp_ip2addr(int family, const unsigned char *addr, unsigned int scope, char *out, unsigned int outlen)
{
	struct sockaddr_in sin;
	struct sockaddr_in6 sin6;

	if (family == 4) {
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		memcpy(&sin.sin_addr, addr, 4);
		return getnameinfo((struct sockaddr *)&sin, sizeof(sin), out, outlen, NULL, 0, NI_NUMERICHOST);
	}
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_family = AF_INET6;
	memcpy(&sin6.sin6_addr, addr, 16);
	sin6.sin6_scope_id = scope;
	return getnameinfo((struct sockaddr *)&sin6, sizeof(sin6), out, outlen, NULL, 0, NI_NUMERICHOST);
}
*/
import "C"

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unsafe"
)

// NetAddr2IP follows net_addr2ip in Dovecot 2.4.5: net_addr2ip_inet4_fast's four
// decimal octets, or else libc's getaddrinfo with AI_NUMERICHOST on the address,
// without brackets around an IPv6 one. sin_get_ip takes the first result; an
// IPv4-mapped address stays IPv6, and the zone of the result is the scope id in
// decimal.
func NetAddr2IP(a string) (netip.Addr, bool) {
	var oct [4]byte
	rest := a
	for i := 0; ; i++ {
		v, r, ok := parseUintPrefix(rest)
		if !ok || v >= 256 {
			break
		}
		oct[i] = byte(v)
		if i == 3 {
			if r == "" {
				return netip.AddrFrom4(oct), true
			}
			break
		}
		if !strings.HasPrefix(r, ".") {
			break
		}
		rest = r[1:]
	}
	if strings.Contains(a, ":") && strings.HasPrefix(a, "[") && strings.HasSuffix(a, "]") {
		a = a[1 : len(a)-1]
	}
	return numericHost(a)
}

// numericHost is getaddrinfo with AI_NUMERICHOST and no family, the first result as
// sin_get_ip reads it.
func numericHost(name string) (netip.Addr, bool) {
	if strings.IndexByte(name, 0) >= 0 {
		return netip.Addr{}, false
	}
	cn := C.CString(name)
	defer C.free(unsafe.Pointer(cn))
	var family C.int
	var addr [16]byte
	var scope C.uint
	if C.dp_numeric_host(cn, &family, (*C.uchar)(unsafe.Pointer(&addr[0])), &scope) != 0 {
		return netip.Addr{}, false
	}
	switch family {
	case 4:
		return netip.AddrFrom4([4]byte(addr[:4])), true
	case 6:
		ip := netip.AddrFrom16(addr)
		if scope != 0 {
			ip = ip.WithZone(strconv.FormatUint(uint64(scope), 10))
		}
		return ip, true
	}
	return netip.Addr{}, false
}

// ScopeZone gives a socket address's zone, an interface name in Go, as the scope id
// Dovecot keeps.
func ScopeZone(ip netip.Addr) netip.Addr {
	if ip.Zone() == "" {
		return ip
	}
	if _, err := strconv.ParseUint(ip.Zone(), 10, 32); err == nil {
		return ip
	}
	if ifc, err := net.InterfaceByName(ip.Zone()); err == nil {
		return ip.WithZone(strconv.Itoa(ifc.Index))
	}
	return ip.WithZone("")
}

// IPString is net_ip2addr: libc's getnameinfo with NI_NUMERICHOST into a buffer of
// MAX_IP_LEN + 1 bytes, with the zone as the scope id. A zone that names an interface
// counts as its index.
func IPString(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	var scope uint64
	if z := ip.Zone(); z != "" {
		if id, err := strconv.ParseUint(z, 10, 32); err == nil {
			scope = id
		} else if ifc, err := net.InterfaceByName(z); err == nil && ifc.Index >= 0 {
			scope = uint64(ifc.Index)
		}
	}
	family, addr := 6, ip.As16()
	if ip.Is4() {
		family = 4
		a4 := ip.As4()
		copy(addr[:], a4[:])
	}
	var buf [C.INET6_ADDRSTRLEN + 1]C.char
	if C.dp_ip2addr(C.int(family), (*C.uchar)(unsafe.Pointer(&addr[0])), C.uint(scope), &buf[0], C.uint(len(buf))) != 0 {
		return ""
	}
	return C.GoString(&buf[0])
}

// Network is a network entry or a local or remote block name: net_parse_range's
// address and bits, with the scope the address may carry.
type Network struct {
	Prefix netip.Prefix
	Scope  string
}

func (n Network) String() string {
	if n.Scope == "" {
		return n.Prefix.String()
	}
	return n.Prefix.Addr().WithZone(n.Scope).String() + "/" + strconv.Itoa(n.Prefix.Bits())
}

// Contains is net_is_in_network: an IPv4-mapped address is compared as IPv4, the
// network is taken as written, and a scope on the network must equal the address's.
func (n Network) Contains(ip netip.Addr) bool {
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if !ip.IsValid() || !n.Prefix.IsValid() || ip.Is4() != n.Prefix.Addr().Is4() {
		return false
	}
	if n.Scope != "" && ip.Zone() != n.Scope {
		return false
	}
	return n.Prefix.Contains(ip.WithZone(""))
}

// ParseNetRange follows net_parse_range: net_addr2ip, then str_to_uint bits.
func ParseNetRange(s string) (Network, bool) {
	addr, bits, hasBits := strings.Cut(s, "/")
	ip, ok := NetAddr2IP(addr)
	if !ok {
		return Network{}, false
	}
	n := ip.BitLen()
	if hasBits {
		v, rest, ok := parseUintPrefix(bits)
		if !ok || rest != "" || v > 128 || int(v) > ip.BitLen() {
			return Network{}, false
		}
		n = int(v)
	}
	return Network{Prefix: netip.PrefixFrom(ip.WithZone(""), n).Masked(), Scope: ip.Zone()}, true
}

// TrustedNetworks follows client_is_trusted and master_service_haproxy_conn_is_trusted:
// each entry goes through net_parse_range, and the loop stops at the first one it
// refuses, an empty one included. ok is false when an entry stopped it, and bad is
// that entry.
func TrustedNetworks(entries []string) (nets []Network, bad string, ok bool) {
	for _, e := range entries {
		p, valid := ParseNetRange(e)
		if !valid {
			return nets, e, false
		}
		nets = append(nets, p)
	}
	return nets, "", true
}

func ContainsIP(nets []Network, ip netip.Addr) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
