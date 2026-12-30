package frontend

import (
	"crypto/md5" //nolint:gosec // ssl_ja3_hash is an MD5 hash
	"crypto/tls"
	"encoding/hex"
	"strings"

	"dovproxy/internal/doveconf"
)

// ja3Hash is what sasl_proxy_auth_request_info_fill sends as ssl_ja3_hash.
func ja3Hash(s string) string {
	h := md5.Sum([]byte(s)) //nolint:gosec // ssl_ja3_hash is an MD5 hash
	return hex.EncodeToString(h[:])
}

// The login binaries' application_protocols.
var appProtocols = map[string]string{protoIMAP: "imap", protoPOP3: "pop3", protoSieve: "managesieve", protoSubmission: "submission"}

// alpnSelect follows openssl_iostream_alpn_select: the client's first ten names, each cut
// at a NUL and lowercased, against the login binary's protocol. Go only echoes a name
// the client sent, so a match keeps the client's spelling. OpenSSL already refused a
// client whose names do not match.
func alpnSelect(client []string, proto string) []string {
	for i, c := range client {
		if i == 10 {
			break
		}
		n, _, _ := strings.Cut(c, "\x00")
		if doveconf.ASCIILower(n) == proto {
			return []string{c}
		}
	}
	return nil
}

// tlsVersionName is SSL_get_version.
func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLSv1"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	}
	return "unknown"
}
