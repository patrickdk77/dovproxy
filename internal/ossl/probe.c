/* OpenSSL's answer to a client's first bytes, as the image's login process gets it:
   an SSL made on the context before SNI, with the client hello callback of Dovecot
   2.4.5's iostream-openssl-context.c, run on the bytes up to the point where
   OpenSSL has built its ServerHello and starts on its Certificate. */

#define _GNU_SOURCE
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/ssl.h>
#include "ossl.h"

typedef int (*sec_cb)(const SSL *s, const SSL_CTX *ctx, int op, int bits, int nid,
		      void *other, void *ex);

struct dp_probe {
	SSL *ssl;
	BIO *wbio;
	/* 0: the client hello callback has not run, 1: it waits for dp_probe_answer,
	   2: answered, 3: done with the first ClientHello; 4 and 5 are 1 and 2 for the
	   second ClientHello after a HelloRetryRequest */
	int stage;
	int has_host;
	char *host;
	char *ja3;
	struct dp_ctx *sni;
	int alert;
	int accepted;
	sec_cb orig;
	unsigned char proto[256];
	size_t proto_len;
	/* the key_share group of OpenSSL's first ServerHello or HelloRetryRequest */
	unsigned int group;
	/* the certificate OpenSSL chose, from SSL_get_certificate at the stop */
	X509 *leaf;
	char *reason;
};

static int dp_probe_idx = -1;

char *dp_openssl_error(void);

struct buf {
	char *s;
	size_t len, size;
	int oom;
};

static void buf_add(struct buf *b, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

static void buf_add(struct buf *b, const char *fmt, ...)
{
	va_list ap;
	char tmp[32];
	int n;

	va_start(ap, fmt);
	n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
	va_end(ap);
	if (b->oom || n < 0)
		return;
	if (n >= (int)sizeof(tmp))
		n = sizeof(tmp) - 1;
	if (b->len + n + 1 > b->size) {
		size_t size = (b->size + n + 1) * 2;
		char *s = realloc(b->s, size);

		if (s == NULL) {
			b->oom = 1;
			return;
		}
		b->s = s;
		b->size = size;
	}
	memcpy(b->s + b->len, tmp, n + 1);
	b->len += n;
}

/* ssl_ja3_grease */
static int ja3_greased(int id)
{
	return (id & 0x0f0f) == 0x0a0a && (id >> 8) == (id & 0xff);
}

static const int ja3_nid_list[] = {
	NID_sect163k1, NID_sect163r1, NID_sect163r2, NID_sect193r1, NID_sect193r2,
	NID_sect233k1, NID_sect233r1, NID_sect239k1, NID_sect283k1, NID_sect283r1,
	NID_sect409k1, NID_sect409r1, NID_sect571k1, NID_sect571r1, NID_secp160k1,
	NID_secp160r1, NID_secp160r2, NID_secp192k1, NID_X9_62_prime192v1, NID_secp224k1,
	NID_secp224r1, NID_secp256k1, NID_X9_62_prime256v1, NID_secp384r1, NID_secp521r1,
	NID_brainpoolP256r1, NID_brainpoolP384r1, NID_brainpoolP512r1, NID_X25519, NID_X448,
};

/* ssl_ja3_nid_to_cid, which Dovecot calls with the raw group ID */
static int ja3_nid_to_cid(int nid)
{
	size_t i;

	for (i = 0; i < sizeof(ja3_nid_list) / sizeof(ja3_nid_list[0]); i++)
		if (nid == ja3_nid_list[i])
			return (int)i + 1;
	if (nid == NID_ffdhe2048)
		return 0x100;
	if (nid == NID_ffdhe3072)
		return 0x101;
	if (nid == NID_ffdhe4096)
		return 0x102;
	if (nid == NID_ffdhe6144)
		return 0x103;
	if (nid == NID_ffdhe8192)
		return 0x104;
	return nid;
}

static unsigned int be16(const unsigned char *p)
{
	return (unsigned int)p[0] << 8 | p[1];
}

/* extract_server_name: the name as the C string Dovecot makes of it, or NULL. */
static char *extract_server_name(const unsigned char *ext, size_t extlen, int *oom)
{
	unsigned char namelen;
	char *name;

	if (extlen < 2 + 2 + 2)
		return NULL;
	if (be16(ext) + 2U != extlen)
		return NULL;
	ext += 2;
	extlen -= 2;
	if (ext[0] != TLSEXT_NAMETYPE_host_name || ext[1] != 0)
		return NULL;
	ext += 2;
	extlen -= 2;
	namelen = ext[0];
	if (namelen > extlen - 1)
		return NULL;
	name = strndup((const char *)ext + 1, namelen);
	if (name == NULL)
		*oom = 1;
	return name;
}

/* ssl_clienthello_callback up to ssl_servername_process, which waits for Go's answer.
   It runs again for the second ClientHello after a HelloRetryRequest. */
static int hello_fields(SSL *ssl, struct dp_probe *p)
{
	struct buf ja3 = { 0 };
	const unsigned char *ciphers = NULL, *ext = NULL;
	size_t nciphers, i, extlen;
	int *exts = NULL, first;
	size_t nexts = 0;

	buf_add(&ja3, "%d,", SSL_version(ssl) - 1);
	nciphers = SSL_client_hello_get0_ciphers(ssl, &ciphers);
	for (i = 0; i + 1 < nciphers; i += 2) {
		if (i > 0)
			buf_add(&ja3, "-");
		buf_add(&ja3, "%u", be16(&ciphers[i]));
	}
	buf_add(&ja3, ",");
	if (SSL_client_hello_get1_extensions_present(ssl, &exts, &nexts) == 1) {
		first = 1;
		for (i = 0; i < nexts; i++) {
			if (ja3_greased(exts[i]))
				continue;
			if (!first)
				buf_add(&ja3, "-");
			first = 0;
			buf_add(&ja3, "%d", exts[i]);
		}
		OPENSSL_free(exts);
	}
	buf_add(&ja3, ",");
	if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_supported_groups, &ext, &extlen) == 1 &&
	    extlen > 0 && extlen >= 2 && be16(ext) + 2U == extlen) {
		first = 1;
		for (i = 2; i + 1 < extlen; i += 2) {
			unsigned int group = be16(&ext[i]);

			if (ja3_greased(group))
				continue;
			if (!first)
				buf_add(&ja3, "-");
			first = 0;
			buf_add(&ja3, "%u", (unsigned int)ja3_nid_to_cid(group));
		}
	}
	buf_add(&ja3, ",");
	ext = NULL;
	if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_ec_point_formats, &ext, &extlen) == 1 &&
	    extlen > 0 && extlen == ext[0] + 1U) {
		for (i = 1; i < extlen; i++) {
			if (i > 1)
				buf_add(&ja3, "-");
			buf_add(&ja3, "%u", ext[i]);
		}
	}
	if (ja3.oom) {
		free(ja3.s);
		return -1;
	}
	free(p->ja3);
	p->ja3 = ja3.s != NULL ? ja3.s : strdup("");
	free(p->host);
	p->host = NULL;
	p->has_host = 0;
	if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_server_name, &ext, &extlen) == 1 &&
	    extlen > 0) {
		int oom = 0;

		p->host = extract_server_name(ext, extlen, &oom);
		if (oom)
			return -1;
		p->has_host = p->host != NULL;
	}
	return 0;
}

/* OpenSSL checks the leaf key against the security level as it writes the Certificate
   message, the first step after the ServerHello that can fail the handshake. */
static int probe_security_cb(const SSL *s, const SSL_CTX *ctx, int op, int bits, int nid,
			     void *other, void *ex)
{
	struct dp_probe *p = SSL_get_ex_data(s, dp_probe_idx);

	if (op == SSL_SECOP_EE_KEY && SSL_get_state(s) == TLS_ST_SW_CERT) {
		X509 *leaf = SSL_get_certificate(s);

		if (leaf != NULL && X509_up_ref(leaf)) {
			X509_free(p->leaf);
			p->leaf = leaf;
		}
		p->accepted = 1;
		return 0;
	}
	return p->orig(s, ctx, op, bits, nid, other, ex);
}

static int probe_hello_cb(SSL *ssl, int *al, void *arg)
{
	struct dp_probe *p = SSL_get_ex_data(ssl, dp_probe_idx);

	(void)arg;
	if (p == NULL)
		return SSL_CLIENT_HELLO_SUCCESS;
	if (p->stage == 0 || p->stage == 3) {
		/* Dovecot's t_strdup_until aborts the process when it cannot allocate. */
		if (hello_fields(ssl, p) < 0) {
			*al = SSL_AD_INTERNAL_ERROR;
			return SSL_CLIENT_HELLO_ERROR;
		}
		p->stage++;
	}
	if (p->stage == 1 || p->stage == 4)
		return SSL_CLIENT_HELLO_RETRY;
	if (p->alert != 0) {
		*al = p->alert;
		return SSL_CLIENT_HELLO_ERROR;
	}
	if (p->stage == 2) {
		/* openssl_iostream_change_context; client_sni_callback returns at once on
		   the second ClientHello and changes nothing. */
		if (p->sni != NULL && SSL_get_SSL_CTX(ssl) != p->sni->ssl_ctx &&
		    SSL_set_SSL_CTX(ssl, p->sni->ssl_ctx) == NULL) {
			*al = SSL_AD_INTERNAL_ERROR;
			return SSL_CLIENT_HELLO_ERROR;
		}
		p->orig = SSL_get_security_callback(ssl);
		SSL_set_security_callback(ssl, probe_security_cb);
		p->stage = 3;
	}
	return SSL_CLIENT_HELLO_SUCCESS;
}

/* Notes the group of the key_share extension in the first ServerHello OpenSSL writes,
   a HelloRetryRequest included: the extension starts with the group in both. */
static void probe_msg_cb(int write_p, int version, int content_type, const void *buf,
			 size_t len, SSL *ssl, void *arg)
{
	struct dp_probe *p = arg;
	const unsigned char *m = buf;
	size_t off, end;

	(void)version;
	(void)ssl;
	if (!write_p || content_type != SSL3_RT_HANDSHAKE || p->group != 0 || len < 4 ||
	    m[0] != SSL3_MT_SERVER_HELLO)
		return;
	/* legacy_version, random, legacy_session_id, cipher_suite, compression_method */
	off = 4 + 2 + 32;
	if (len < off + 1)
		return;
	off += 1 + m[off] + 2 + 1;
	if (len < off + 2)
		return;
	end = off + 2 + be16(m + off);
	off += 2;
	if (end > len)
		return;
	while (off + 4 <= end) {
		unsigned int type = be16(m + off);
		size_t n = be16(m + off + 2);

		off += 4;
		if (n > end - off)
			return;
		if (type == TLSEXT_TYPE_key_share && n >= 2) {
			p->group = be16(m + off);
			return;
		}
		off += n;
	}
}

/* openssl_iostream_alpn_select with the login binary's protocol */
static int probe_alpn_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
			 const unsigned char *in, unsigned int inlen, void *arg)
{
	struct dp_probe *p = SSL_get_ex_data(ssl, dp_probe_idx);
	const unsigned char *end = in + inlen, *names[10];
	size_t lens[10], count = 0, i, j;

	(void)arg;
	if (p == NULL || p->proto_len == 0)
		return SSL_TLSEXT_ERR_NOACK;
	while (in < end && count < 10) {
		unsigned char len = *in;

		if (in + len > end)
			return SSL_TLSEXT_ERR_ALERT_FATAL;
		in++;
		names[count] = in;
		lens[count] = strnlen((const char *)in, len);
		count++;
		in += len;
	}
	for (i = 0; i < count; i++) {
		if (lens[i] != p->proto_len)
			continue;
		for (j = 0; j < lens[i]; j++) {
			unsigned char c = names[i][j];

			if (c >= 'A' && c <= 'Z')
				c += 'a' - 'A';
			if (c != p->proto[j])
				break;
		}
		if (j == lens[i]) {
			*out = p->proto;
			*outlen = (unsigned char)p->proto_len;
			return SSL_TLSEXT_ERR_OK;
		}
	}
	return SSL_TLSEXT_ERR_ALERT_FATAL;
}

/* ssl_iostream_context_set registers both callbacks on every server context. */
void dp_probe_ctx_setup(SSL_CTX *ssl_ctx)
{
	SSL_CTX_set_client_hello_cb(ssl_ctx, probe_hello_cb, NULL);
	SSL_CTX_set_alpn_select_cb(ssl_ctx, probe_alpn_cb, NULL);
}

int dp_probe_init(void)
{
	if (dp_probe_idx < 0)
		dp_probe_idx = SSL_get_ex_new_index(0, "dovproxy probe", NULL, NULL, NULL);
	return dp_probe_idx >= 0;
}

void dp_probe_free(struct dp_probe *p)
{
	if (p == NULL)
		return;
	SSL_free(p->ssl);
	X509_free(p->leaf);
	free(p->host);
	free(p->ja3);
	free(p->reason);
	free(p);
}

/* openssl_iostream_create and openssl_iostream_set on the context before SNI, with
   memory BIOs in place of the BIO pair. */
struct dp_probe *dp_probe_new(struct dp_ctx *pre, const char *proto)
{
	struct dp_probe *p;
	BIO *rbio, *wbio;

	ERR_clear_error();
	if (dp_probe_idx < 0 || strlen(proto) >= sizeof(p->proto))
		return NULL;
	p = calloc(1, sizeof(*p));
	if (p == NULL)
		return NULL;
	p->proto_len = strlen(proto);
	memcpy(p->proto, proto, p->proto_len);
	p->ssl = SSL_new(pre->ssl_ctx);
	rbio = BIO_new(BIO_s_mem());
	wbio = BIO_new(BIO_s_mem());
	if (p->ssl == NULL || rbio == NULL || wbio == NULL ||
	    !SSL_set_ex_data(p->ssl, dp_probe_idx, p)) {
		BIO_free(rbio);
		BIO_free(wbio);
		dp_probe_free(p);
		ERR_clear_error();
		return NULL;
	}
	SSL_set_bio(p->ssl, rbio, wbio);
	p->wbio = wbio;
	if (pre->verify_remote_cert)
		SSL_set_verify(p->ssl, SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE, NULL);
	SSL_set_msg_callback(p->ssl, probe_msg_cb);
	SSL_set_msg_callback_arg(p->ssl, p);
	SSL_set_accept_state(p->ssl);
	ERR_clear_error();
	return p;
}

/* After a failed SSL_accept, Dovecot's SSL ostream flush runs SSL_accept once more and
   openssl_iostream_shutdown runs SSL_shutdown, then writes what OpenSSL wrote. A record
   too long for the read buffer that the first call left unread gets internal_error from
   the second call. */
static void dovecot_after_failure(SSL *ssl)
{
	int i, ret;

	(void)SSL_accept(ssl);
	for (i = 0; i < 2; i++) {
		ret = SSL_shutdown(ssl);
		if (ret == 1)
			break;
		if (ret == 0)
			continue;
		ret = SSL_get_error(ssl, ret);
		if (ret != SSL_ERROR_WANT_READ && ret != SSL_ERROR_WANT_WRITE &&
		    ret != SSL_ERROR_WANT_ASYNC)
			break;
	}
}

/* openssl_iostream_handle_error's text for a failed SSL_accept, with the error queue
   as openssl_iostream_error joins it. */
static void probe_reason(struct dp_probe *p, int err)
{
	char *e = NULL, *r = NULL;
	int n = 0;

	if (err == SSL_ERROR_SYSCALL && ERR_peek_error() == 0)
		r = strdup("SSL_accept() syscall failed: Disconnected");
	else if ((e = dp_openssl_error()) == NULL)
		r = NULL;
	else if (err == SSL_ERROR_SYSCALL)
		n = asprintf(&r, "SSL_accept() syscall failed: %s", e);
	else if (err == SSL_ERROR_SSL)
		n = asprintf(&r, "SSL_accept() failed: %s", e);
	else
		n = asprintf(&r, "SSL_accept() failed: unknown failure %d (%s)", err, e);
	if (e != NULL && n < 0)
		r = NULL;
	free(e);
	free(p->reason);
	p->reason = r;
}

/* Adds n bytes of client input and runs SSL_accept. */
int dp_probe_feed(struct dp_probe *p, const unsigned char *in, int n)
{
	int r, ret, err;
	char *out;

	ERR_clear_error();
	if (n > 0 && BIO_write(SSL_get_rbio(p->ssl), in, n) != n) {
		ERR_clear_error();
		return -1;
	}
	r = SSL_accept(p->ssl);
	if (p->accepted) {
		ret = DP_PROBE_ACCEPT;
	} else if (r > 0) {
		ret = DP_PROBE_ACCEPT;
	} else {
		switch (err = SSL_get_error(p->ssl, r)) {
		case SSL_ERROR_WANT_CLIENT_HELLO_CB:
			ret = DP_PROBE_NAME;
			break;
		case SSL_ERROR_WANT_READ:
			if (BIO_get_mem_data(p->wbio, &out) <= 0 || out[0] != SSL3_RT_HANDSHAKE) {
				ret = DP_PROBE_MORE;
			} else if (SSL_version(p->ssl) == TLS1_3_VERSION) {
				/* A HelloRetryRequest: crypto/tls sends its own, and OpenSSL
				   waits for the second ClientHello. */
				(void)BIO_reset(p->wbio);
				ret = DP_PROBE_RETRY;
			} else {
				/* A TLS 1.2 flight without a Certificate. */
				ret = DP_PROBE_ACCEPT;
			}
			break;
		default:
			probe_reason(p, err);
			dovecot_after_failure(p->ssl);
			ret = DP_PROBE_REFUSE;
			break;
		}
	}
	ERR_clear_error();
	return ret;
}

int dp_probe_host(struct dp_probe *p, const char **host)
{
	*host = p->host;
	return p->has_host;
}

const char *dp_probe_ja3(struct dp_probe *p)
{
	return p->ja3 != NULL ? p->ja3 : "";
}

/* Go's answer to the client hello callback: the SNI context, or an alert. */
void dp_probe_answer(struct dp_probe *p, struct dp_ctx *sni, int alert)
{
	p->sni = sni;
	p->alert = alert;
	p->stage++;
}

long dp_probe_output(struct dp_probe *p, char **out)
{
	return BIO_get_mem_data(p->wbio, out);
}

unsigned int dp_probe_group(struct dp_probe *p)
{
	return p->group;
}

/* The TLS 1.3 suite OpenSSL chose, 0 when it chose TLS 1.3 and no suite, -1 when it
   chose an older version or none yet. */
int dp_probe_suite13(struct dp_probe *p)
{
	const SSL_CIPHER *c;

	if (SSL_version(p->ssl) != TLS1_3_VERSION)
		return -1;
	c = SSL_get_pending_cipher(p->ssl);
	if (c == NULL)
		c = SSL_get_current_cipher(p->ssl);
	return c != NULL ? SSL_CIPHER_get_protocol_id(c) : 0;
}

const char *dp_probe_reason(struct dp_probe *p)
{
	return p->reason != NULL ? p->reason : "";
}

/* The DER of the certificate OpenSSL chose, or -1 when it chose none or the encoding
   fails. */
int dp_probe_leaf(struct dp_probe *p, unsigned char **der)
{
	int n;

	*der = NULL;
	if (p->leaf == NULL)
		return -1;
	n = i2d_X509(p->leaf, der);
	ERR_clear_error();
	return n > 0 ? n : -1;
}
