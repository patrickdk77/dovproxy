/* Reading a loaded context back for Go's handshake, checking client certificates
   the way OpenSSL 3.5.10 and Dovecot 2.4.5 check them, and the client handshake
   dsync makes to a doveadm listener, on memory BIOs. */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include "ossl.h"

char *dp_openssl_error(void);

static int der_of_cert(X509 *x, unsigned char **out, int *len)
{
	*out = NULL;
	*len = i2d_X509(x, out);
	return *len > 0 ? 0 : -1;
}

/* ssl_add_cert_chain for a slot without a chain of its own: the chain
   X509_verify_cert builds from the context's store with the current time,
   whatever its result, and whether ssl_security_cert_chain finds a CA key below
   the security level. OpenSSL builds it at each handshake, since the issuer it
   picks among the store's candidates depends on the time. Returns NULL when an
   allocation fails. */
static STACK_OF(X509) *auto_chain(SSL_CTX *ssl_ctx, X509 *leaf, int *bad_r)
{
	X509_STORE_CTX *xs = X509_STORE_CTX_new();
	STACK_OF(X509) *chain;
	int (*cb)(const SSL *, const SSL_CTX *, int, int, int, void *, void *);
	int i;

	*bad_r = 0;
	if (xs == NULL || !X509_STORE_CTX_init(xs, SSL_CTX_get_cert_store(ssl_ctx), leaf, NULL)) {
		X509_STORE_CTX_free(xs);
		return NULL;
	}
	(void)X509_verify_cert(xs);
	ERR_clear_error();
	chain = X509_STORE_CTX_get1_chain(xs);
	X509_STORE_CTX_free(xs);
	if (chain == NULL)
		return NULL;
	/* ssl_security_cert_key for SSL_SECOP_CA_KEY, as ssl_ctx_security calls the
	   context's callback */
	cb = SSL_CTX_get_security_callback(ssl_ctx);
	for (i = 1; i < sk_X509_num(chain); i++) {
		X509 *x = sk_X509_value(chain, i);
		EVP_PKEY *pkey = X509_get0_pubkey(x);
		int bits = pkey != NULL ? EVP_PKEY_get_security_bits(pkey) : -1;

		if (!cb(NULL, ssl_ctx, SSL_SECOP_CA_KEY, bits, 0, x,
			SSL_CTX_get0_security_ex_data(ssl_ctx)))
			*bad_r = 1;
	}
	return chain;
}

/* Each slot that OpenSSL can serve: ssl_cert_set_current visits the ones with
   both a certificate and a key. Returns -1 when an allocation or an encoding
   fails. */
int dp_ctx_slots(struct dp_ctx *ctx, struct dp_slot **slots_r)
{
	struct dp_slot *slots = NULL, *grown;
	int n = 0, ok;

	*slots_r = NULL;
	ERR_clear_error();
	for (ok = SSL_CTX_set_current_cert(ctx->ssl_ctx, SSL_CERT_SET_FIRST); ok;
	     ok = SSL_CTX_set_current_cert(ctx->ssl_ctx, SSL_CERT_SET_NEXT)) {
		X509 *leaf = SSL_CTX_get0_certificate(ctx->ssl_ctx);
		EVP_PKEY *key = SSL_CTX_get0_privatekey(ctx->ssl_ctx);
		STACK_OF(X509) *chain = NULL;
		struct dp_slot *s;
		BIO *bio;
		BUF_MEM *mem;
		int i;

		STACK_OF(X509) *extra = NULL;
		int from_store;

		SSL_CTX_get0_chain_certs(ctx->ssl_ctx, &chain);
		SSL_CTX_get_extra_chain_certs_only(ctx->ssl_ctx, &extra);
		from_store = chain == NULL && extra == NULL &&
			(SSL_CTX_get_mode(ctx->ssl_ctx) & SSL_MODE_NO_AUTO_CHAIN) == 0;
		grown = realloc(slots, (n + 1) * sizeof(*slots));
		if (grown == NULL)
			goto fail;
		slots = grown;
		s = &slots[n++];
		memset(s, 0, sizeof(*s));
		if (from_store) {
			if (!X509_up_ref(leaf))
				goto fail;
			s->leaf = leaf;
		}
		bio = BIO_new(BIO_s_mem());
		if (bio == NULL || i2d_PKCS8PrivateKey_bio(bio, key, NULL, NULL, 0, NULL, NULL) != 1) {
			BIO_free(bio);
			goto fail;
		}
		BIO_get_mem_ptr(bio, &mem);
		s->key = malloc(mem->length + 1);
		if (s->key == NULL) {
			BIO_free(bio);
			goto fail;
		}
		memcpy(s->key, mem->data, mem->length);
		s->key_len = (int)mem->length;
		BIO_free(bio);
		s->ncerts = 1 + (chain != NULL ? sk_X509_num(chain) : 0);
		s->certs = calloc(s->ncerts, sizeof(*s->certs));
		s->cert_lens = calloc(s->ncerts, sizeof(*s->cert_lens));
		if (s->certs == NULL || s->cert_lens == NULL ||
		    der_of_cert(leaf, &s->certs[0], &s->cert_lens[0]) < 0)
			goto fail;
		for (i = 1; i < s->ncerts; i++) {
			if (der_of_cert(sk_X509_value(chain, i - 1), &s->certs[i], &s->cert_lens[i]) < 0)
				goto fail;
		}
	}
	SSL_CTX_set_current_cert(ctx->ssl_ctx, SSL_CERT_SET_FIRST);
	ERR_clear_error();
	*slots_r = slots;
	return n;
fail:
	SSL_CTX_set_current_cert(ctx->ssl_ctx, SSL_CERT_SET_FIRST);
	ERR_clear_error();
	dp_slots_free(slots, n);
	return -1;
}

void dp_slots_free(struct dp_slot *slots, int n)
{
	int i, j;

	for (i = 0; i < n; i++) {
		free(slots[i].key);
		for (j = 0; slots[i].certs != NULL && j < slots[i].ncerts; j++)
			OPENSSL_free(slots[i].certs[j]);
		free(slots[i].certs);
		free(slots[i].cert_lens);
		X509_free(slots[i].leaf);
	}
	free(slots);
}

/* The chain a handshake that serves leaf sends, leaf first, built from the
   context's store now. It reads the context and never writes it. Returns the
   number of certificates, or -1 when an allocation or an encoding fails. */
int dp_ctx_chain(struct dp_ctx *ctx, X509 *leaf, unsigned char ***certs_r, int **lens_r, int *bad_r)
{
	STACK_OF(X509) *chain;
	int i, n;

	*certs_r = NULL;
	*lens_r = NULL;
	ERR_clear_error();
	chain = auto_chain(ctx->ssl_ctx, leaf, bad_r);
	n = chain != NULL ? sk_X509_num(chain) : 0;
	if (n < 1) {
		sk_X509_pop_free(chain, X509_free);
		ERR_clear_error();
		return -1;
	}
	*certs_r = calloc(n, sizeof(**certs_r));
	*lens_r = calloc(n, sizeof(**lens_r));
	for (i = 0; *certs_r != NULL && *lens_r != NULL && i < n; i++) {
		if (der_of_cert(sk_X509_value(chain, i), &(*certs_r)[i], &(*lens_r)[i]) < 0)
			break;
	}
	sk_X509_pop_free(chain, X509_free);
	ERR_clear_error();
	if (i < n) {
		dp_bufs_free(*certs_r, *lens_r, *certs_r != NULL ? n : 0);
		*certs_r = NULL;
		*lens_r = NULL;
		return -1;
	}
	return n;
}

/* The client CA list a CertificateRequest carries: SSL_get_client_CA_list on a
   server SSL falls back to its current SSL_CTX's list. Returns -1 when an
   allocation or an encoding fails. */
int dp_ctx_ca_names(struct dp_ctx *ctx, unsigned char ***names_r, int **lens_r)
{
	STACK_OF(X509_NAME) *names = SSL_CTX_get_client_CA_list(ctx->ssl_ctx);
	int i, n = sk_X509_NAME_num(names);

	*names_r = NULL;
	*lens_r = NULL;
	if (n <= 0)
		return 0;
	*names_r = calloc(n, sizeof(**names_r));
	*lens_r = calloc(n, sizeof(**lens_r));
	if (*names_r == NULL || *lens_r == NULL) {
		dp_bufs_free(*names_r, *lens_r, 0);
		*names_r = NULL;
		*lens_r = NULL;
		return -1;
	}
	for (i = 0; i < n; i++) {
		(*lens_r)[i] = i2d_X509_NAME(sk_X509_NAME_value(names, i), &(*names_r)[i]);
		if ((*lens_r)[i] <= 0) {
			dp_bufs_free(*names_r, *lens_r, n);
			*names_r = NULL;
			*lens_r = NULL;
			ERR_clear_error();
			return -1;
		}
	}
	return n;
}

void dp_bufs_free(unsigned char **bufs, int *lens, int n)
{
	int i;

	for (i = 0; i < n; i++)
		OPENSSL_free(bufs[i]);
	free(bufs);
	free(lens);
}

typedef int (*sec_cb)(const SSL *s, const SSL_CTX *ctx, int op, int bits, int nid,
		      void *other, void *ex);

static int security(SSL *ssl, int op, int bits, int nid, void *other)
{
	sec_cb cb = SSL_get_security_callback(ssl);

	return cb(ssl, NULL, op, bits, nid, other, SSL_get0_security_ex_data(ssl));
}

/* An SSL the way a Dovecot login process has it after the client hello callback:
   SSL_new on the context before SNI, then SSL_set_SSL_CTX for the SNI name. */
static SSL *sni_ssl(struct dp_ctx *pre, struct dp_ctx *sni)
{
	SSL *ssl = SSL_new(pre->ssl_ctx);

	if (ssl == NULL)
		return NULL;
	if (sni != pre && SSL_set_SSL_CTX(ssl, sni->ssl_ctx) == NULL) {
		SSL_free(ssl);
		return NULL;
	}
	return ssl;
}

int dp_params_get(struct dp_ctx *pre, struct dp_ctx *sni, struct dp_params *p)
{
	static const int versions[] = { TLS1_VERSION, TLS1_1_VERSION, TLS1_2_VERSION, TLS1_3_VERSION };
	static const uint64_t no_version[] = { SSL_OP_NO_TLSv1, SSL_OP_NO_TLSv1_1, SSL_OP_NO_TLSv1_2, SSL_OP_NO_TLSv1_3 };
	STACK_OF(SSL_CIPHER) *ciphers;
	SSL *ssl;
	int i, minv, maxv;

	memset(p, 0, sizeof(*p));
	ERR_clear_error();
	ssl = sni_ssl(pre, sni);
	if (ssl == NULL) {
		ERR_clear_error();
		return -1;
	}
	p->level = SSL_get_security_level(ssl);
	p->options = SSL_get_options(ssl);
	p->suiteb = (SSL_set_cert_flags(ssl, 0) & SSL_CERT_FLAG_SUITEB_128_LOS) != 0;
	p->verify_mode = pre->verify_remote_cert;
	minv = SSL_get_min_proto_version(ssl);
	maxv = SSL_get_max_proto_version(ssl);
	for (i = 0; i < 4; i++) {
		int v = versions[i];

		if ((minv != 0 && v < minv) || (maxv != 0 && v > maxv) ||
		    (p->options & no_version[i]) != 0 ||
		    !security(ssl, SSL_SECOP_VERSION, 0, v, NULL))
			continue;
		if (p->min_version == 0)
			p->min_version = v;
		p->max_version = v;
	}
	p->tickets_allowed = (p->options & SSL_OP_NO_TICKET) == 0 &&
		security(ssl, SSL_SECOP_TICKET, 0, 0, NULL);
	p->compression_usable = (p->options & SSL_OP_NO_COMPRESSION) == 0 &&
		sk_SSL_COMP_num(SSL_COMP_get_compression_methods()) > 0 &&
		security(ssl, SSL_SECOP_COMPRESSION, 0, 0, NULL);
	ciphers = SSL_get_ciphers(ssl);
	for (i = 0; i < sk_SSL_CIPHER_num(ciphers) && p->nsuites < 512; i++) {
		const SSL_CIPHER *c = sk_SSL_CIPHER_value(ciphers, i);

		/* ssl3_choose_cipher's SSL_SECOP_CIPHER_SHARED check */
		if (!security(ssl, SSL_SECOP_CIPHER_SHARED, SSL_CIPHER_get_bits(c, NULL), 0, (void *)c))
			continue;
		p->suites[p->nsuites++] = SSL_CIPHER_get_protocol_id(c);
	}
	SSL_free(ssl);
	ERR_clear_error();
	return 0;
}

/* The groups a context made with curve_list offers at a security level, in its
   order: a client context with the same list writes them into its ClientHello's
   supported_groups, after tls_valid_group and the SSL_SECOP_CURVE_SUPPORTED check, and
   a server SSL that reads that ClientHello keeps them for SSL_get0_iana_groups. */
int dp_groups(const char *curve_list, int level, uint16_t *out, int max, char **error_r)
{
	SSL_CTX *c, *sc = NULL;
	SSL *s = NULL, *srv = NULL;
	BIO *rb, *wb, *srb, *swb;
	unsigned char *data;
	uint16_t *groups;
	long len;
	int i, n = -1;

	*error_r = NULL;
	ERR_clear_error();
	c = SSL_CTX_new(TLS_client_method());
	if (c == NULL)
		goto fail;
	SSL_CTX_set_security_level(c, level);
	if (curve_list[0] != '\0' && SSL_CTX_set1_curves_list(c, curve_list) == 0)
		goto fail;
	s = SSL_new(c);
	rb = BIO_new(BIO_s_mem());
	wb = BIO_new(BIO_s_mem());
	if (s == NULL || rb == NULL || wb == NULL) {
		BIO_free(rb);
		BIO_free(wb);
		goto fail;
	}
	SSL_set_bio(s, rb, wb);
	SSL_set_connect_state(s);
	if (SSL_get_error(s, SSL_do_handshake(s)) != SSL_ERROR_WANT_READ) {
		/* No ClientHello: OpenSSL found no group it may offer. */
		n = 0;
		goto done;
	}
	len = BIO_get_mem_data(wb, (char **)&data);
	sc = SSL_CTX_new(TLS_server_method());
	srv = sc != NULL ? SSL_new(sc) : NULL;
	srb = BIO_new(BIO_s_mem());
	swb = BIO_new(BIO_s_mem());
	if (srv == NULL || srb == NULL || swb == NULL) {
		BIO_free(srb);
		BIO_free(swb);
		goto fail;
	}
	SSL_set_bio(srv, srb, swb);
	SSL_set_accept_state(srv);
	if (BIO_write(srb, data, (int)len) != len)
		goto fail;
	/* tls_parse_ctos_supported_groups keeps the list before the handshake fails for
	   want of a certificate. */
	(void)SSL_accept(srv);
	n = SSL_get0_iana_groups(srv, &groups);
	if (n < 0)
		n = 0;
	if (n > max)
		n = max;
	for (i = 0; i < n; i++)
		out[i] = groups[i];
	goto done;
fail:
	*error_r = dp_openssl_error();
done:
	SSL_free(srv);
	SSL_CTX_free(sc);
	SSL_free(s);
	SSL_CTX_free(c);
	ERR_clear_error();
	return n;
}

static SSL *cipher_ssl;

/* Name and bits of a cipher suite, for openssl_iostream_get_security_string. */
int dp_cipher_info(uint16_t id, char *name, int name_size, int *bits, int *alg_bits)
{
	unsigned char b[2] = { id >> 8, id & 0xff };
	const SSL_CIPHER *c;

	if (cipher_ssl == NULL)
		return -1;
	c = SSL_CIPHER_find(cipher_ssl, b);
	ERR_clear_error();
	if (c == NULL)
		return -1;
	snprintf(name, name_size, "%s", SSL_CIPHER_get_name(c));
	*bits = SSL_CIPHER_get_bits(c, alg_bits);
	return 0;
}

static int dp_ssl_idx = -1;

struct verify_state {
	int allow_invalid_cert;
	struct dp_verify *out;
};

/* openssl_iostream_verify_client_cert */
static int verify_client_cert(int preverify_ok, X509_STORE_CTX *ctx)
{
	int ssl_extidx = SSL_get_ex_data_X509_STORE_CTX_idx();
	SSL *ssl;
	struct verify_state *st;
	char certname[1024];
	X509_NAME *subject;

	ssl = X509_STORE_CTX_get_ex_data(ctx, ssl_extidx);
	st = SSL_get_ex_data(ssl, dp_ssl_idx);
	st->out->received = 1;

	subject = X509_get_subject_name(X509_STORE_CTX_get_current_cert(ctx));
	if (subject == NULL ||
	    X509_NAME_oneline(subject, certname, sizeof(certname)) == NULL)
		certname[0] = '\0';
	else
		certname[sizeof(certname) - 1] = '\0';
	if (preverify_ok == 0) {
		free(st->out->error);
		if (asprintf(&st->out->error, "Received invalid SSL certificate: %s: %s (check %s)",
			     X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx)), certname,
			     "ssl_server_ca_file setting?") < 0) {
			st->out->error = NULL;
			st->out->oom = 1;
		}
		st->out->broken = 1;
		if (!st->allow_invalid_cert)
			return 0;
	}
	return 1;
}

/* openssl_iostream_get_peer_username */
static char *peer_username(X509 *x509, int nid, int *oom)
{
	char *name;
	int len;

	len = X509_NAME_get_text_by_NID(X509_get_subject_name(x509), nid, NULL, 0);
	if (len < 0)
		return NULL;
	name = calloc(1, len + 1);
	if (name == NULL) {
		*oom = 1;
		return NULL;
	}
	if (X509_NAME_get_text_by_NID(X509_get_subject_name(x509), nid, name, len + 1) < 0 ||
	    strlen(name) != (size_t)len) {
		free(name);
		return NULL;
	}
	return name;
}

/* openssl_iostream_get_peer_cert_fingerprint, with the two digests as bytes */
static int peer_cert_fingerprint(X509 *cert, const EVP_MD *md, struct dp_verify *out)
{
	unsigned int fp_len = EVP_MAX_MD_SIZE;
	unsigned char result[EVP_MAX_MD_SIZE];
	BIO *bio, *hash;
	EVP_PKEY *pubkey;
	int ret;

	if (md == NULL) {
		out->fp_error = strdup("No hash algorithm configured");
		out->oom = out->fp_error == NULL;
		return -1;
	}
	if (X509_digest(cert, md, out->cert_fp, &fp_len) == 0) {
		out->fp_error = dp_openssl_error();
		out->oom = out->fp_error == NULL;
		return -1;
	}
	out->cert_fp_len = (int)fp_len;

	fp_len = EVP_MAX_MD_SIZE;
	memset(result, 0, EVP_MAX_MD_SIZE);
	bio = BIO_new(BIO_s_null());
	hash = BIO_new(BIO_f_md());
	if (bio == NULL || hash == NULL) {
		BIO_free(bio);
		BIO_free(hash);
		out->cert_fp_len = 0;
		out->oom = 1;
		return -1;
	}
	BIO_set_md(hash, md);
	bio = BIO_push(hash, bio);
	pubkey = X509_get0_pubkey(cert);
	ret = i2d_PUBKEY_bio(bio, pubkey);
	if (ret == 1) {
		int got = BIO_gets(hash, (void *)result, EVP_MAX_MD_SIZE);

		if (got < 0) {
			out->fp_error = dp_openssl_error();
			out->oom = out->fp_error == NULL;
			ret = 0;
		} else {
			fp_len = got;
		}
	} else {
		out->fp_error = dp_openssl_error();
		out->oom = out->fp_error == NULL;
	}
	BIO_free_all(bio);
	if (ret == 0) {
		out->cert_fp_len = 0;
		return -1;
	}
	memcpy(out->pubkey_fp, result, fp_len);
	out->pubkey_fp_len = (int)fp_len;
	return 1;
}

/* The client side of tls_process_client_certificate and ssl_verify_internal for a
   server, with the verify mode and callback openssl_iostream_set gives the SSL, then
   the certificate fields the login process asks for. Returns -1 where OpenSSL fails
   the handshake, and -2 when an allocation fails. */
int dp_verify_client(struct dp_ctx *pre, struct dp_ctx *sni, const unsigned char *const *ders,
		     const int *lens, int n, int want_fp, struct dp_verify *out)
{
	STACK_OF(X509) *sk = NULL;
	X509_STORE *verify_store = NULL;
	X509_STORE_CTX *ctx = NULL;
	X509_VERIFY_PARAM *param;
	struct verify_state st;
	SSL *ssl = NULL;
	X509 *x;
	int i, ret = -1;

	memset(out, 0, sizeof(*out));
	ERR_clear_error();
	if (dp_ssl_idx < 0)
		return -1;
	/* Without SSL_VERIFY_PEER the server asks for no certificate. */
	if (!pre->verify_remote_cert)
		return 0;
	ret = -2;
	ssl = sni_ssl(pre, sni);
	if (ssl == NULL)
		goto end;
	SSL_set_verify(ssl, SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE, verify_client_cert);
	st.allow_invalid_cert = pre->allow_invalid_cert;
	st.out = out;
	if (!SSL_set_ex_data(ssl, dp_ssl_idx, &st))
		goto end;

	if ((sk = sk_X509_new_null()) == NULL)
		goto end;
	for (i = 0; i < n; i++) {
		const unsigned char *p = ders[i];

		x = X509_new_ex(NULL, NULL);
		if (x == NULL)
			goto end;
		if (d2i_X509(&x, &p, lens[i]) == NULL) {
			X509_free(x);
			ret = -1;
			goto end;
		}
		if (p != ders[i] + lens[i]) {
			X509_free(x);
			ret = -1;
			goto end;
		}
		if (!sk_X509_push(sk, x)) {
			X509_free(x);
			goto end;
		}
	}
	if (sk_X509_num(sk) <= 0) {
		ret = 0;
		goto end;
	}

	SSL_get0_verify_cert_store(ssl, &verify_store);
	if (verify_store == NULL)
		verify_store = SSL_CTX_get_cert_store(SSL_get_SSL_CTX(ssl));
	ctx = X509_STORE_CTX_new_ex(NULL, NULL);
	if (ctx == NULL)
		goto end;
	ret = -1;
	x = sk_X509_value(sk, 0);
	if (!X509_STORE_CTX_init(ctx, verify_store, x, sk))
		goto end;
	param = X509_STORE_CTX_get0_param(ctx);
	X509_VERIFY_PARAM_set_auth_level(param, SSL_get_security_level(ssl));
	X509_STORE_CTX_set_flags(ctx, SSL_set_cert_flags(ssl, 0) & SSL_CERT_FLAG_SUITEB_128_LOS);
	if (!X509_STORE_CTX_set_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx(), ssl))
		goto end;
	X509_STORE_CTX_set_default(ctx, "ssl_client");
	X509_VERIFY_PARAM_set1(param, SSL_get0_param(ssl));
	if (SSL_get_verify_callback(ssl) != NULL)
		X509_STORE_CTX_set_verify_cb(ctx, SSL_get_verify_callback(ssl));
	i = X509_verify_cert(ctx);
	if (i <= 0)
		goto end;
	if (X509_get0_pubkey(x) == NULL)
		goto end;

	/* openssl_iostream_get_cert_validity and get_peer_username */
	if (out->received && !out->broken)
		out->username = peer_username(x, sni->username_nid, &out->oom);
	if (want_fp)
		out->fp_ret = peer_cert_fingerprint(x, sni->pcert_fp_algo, out);
	ret = out->oom ? -2 : 0;
end:
	X509_STORE_CTX_free(ctx);
	sk_X509_pop_free(sk, X509_free);
	SSL_free(ssl);
	ERR_clear_error();
	return ret;
}

void dp_verify_clear(struct dp_verify *v)
{
	free(v->error);
	free(v->username);
	free(v->fp_error);
	memset(v, 0, sizeof(*v));
}

struct server_verify_state {
	int received, broken;
	char *error;
	int oom;
};

/* openssl_iostream_verify_client_cert on a client SSL with allow_invalid_cert
   off, as ssl_client_require_valid_cert = yes leaves it */
static int verify_server_cert(int preverify_ok, X509_STORE_CTX *ctx)
{
	int ssl_extidx = SSL_get_ex_data_X509_STORE_CTX_idx();
	SSL *ssl;
	struct server_verify_state *st;
	char certname[1024];
	X509_NAME *subject;

	ssl = X509_STORE_CTX_get_ex_data(ctx, ssl_extidx);
	st = SSL_get_ex_data(ssl, dp_ssl_idx);
	st->received = 1;

	subject = X509_get_subject_name(X509_STORE_CTX_get_current_cert(ctx));
	if (subject == NULL ||
	    X509_NAME_oneline(subject, certname, sizeof(certname)) == NULL)
		certname[0] = '\0';
	else
		certname[sizeof(certname) - 1] = '\0';
	if (preverify_ok == 0) {
		free(st->error);
		if (asprintf(&st->error, "Received invalid SSL certificate: %s: %s (check %s)",
			     X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx)), certname,
			     "ssl_client_ca_* settings?") < 0) {
			st->error = NULL;
			st->oom = 1;
		}
		st->broken = 1;
		return 0;
	}
	return 1;
}

struct dp_client {
	SSL *ssl;
	BIO *rbio, *wbio;
	int verify;
	char *host;
	struct server_verify_state st;
};

/* openssl_iostream_create for a client SSL, with openssl_iostream_set's verify
   mode and callback when the context verifies the server, over two memory BIOs
   whose bytes the caller moves to and from the socket. Returns NULL with *error_r
   set, which is NULL when an allocation failed. */
struct dp_client *dp_client_new(SSL_CTX *ssl_ctx, const char *host, int verify, char **error_r)
{
	struct dp_client *c;

	*error_r = NULL;
	ERR_clear_error();
	if (dp_ssl_idx < 0)
		return NULL;
	c = calloc(1, sizeof(*c));
	if (c == NULL)
		return NULL;
	c->verify = verify;
	c->host = strdup(host);
	c->ssl = SSL_new(ssl_ctx);
	if (c->host == NULL || c->ssl == NULL) {
		if (c->ssl == NULL) {
			char *e = dp_openssl_error();
			if (e != NULL && asprintf(error_r, "SSL_new() failed: %s", e) < 0)
				*error_r = NULL;
			free(e);
		}
		dp_client_free(c);
		return NULL;
	}
	c->rbio = BIO_new(BIO_s_mem());
	c->wbio = BIO_new(BIO_s_mem());
	if (c->rbio == NULL || c->wbio == NULL) {
		BIO_free(c->rbio);
		BIO_free(c->wbio);
		c->rbio = c->wbio = NULL;
		dp_client_free(c);
		return NULL;
	}
	SSL_set_bio(c->ssl, c->rbio, c->wbio);
	if (!SSL_set_ex_data(c->ssl, dp_ssl_idx, &c->st)) {
		dp_client_free(c);
		return NULL;
	}
	(void)SSL_set_tlsext_host_name(c->ssl, host);
	if (verify)
		SSL_set_verify(c->ssl, SSL_VERIFY_NONE, verify_server_cert);
	SSL_set_connect_state(c->ssl);
	ERR_clear_error();
	return c;
}

void dp_client_free(struct dp_client *c)
{
	if (c == NULL)
		return;
	SSL_free(c->ssl);
	free(c->st.error);
	free(c->host);
	free(c);
}

/* Bytes the socket read. Returns -1 when an allocation failed. */
int dp_client_feed(struct dp_client *c, const unsigned char *in, int n)
{
	int ret = BIO_write(c->rbio, in, n) == n ? 0 : -1;

	ERR_clear_error();
	return ret;
}

int dp_client_pending(struct dp_client *c)
{
	return (int)BIO_ctrl_pending(c->wbio);
}

/* Takes up to n of the bytes the client wrote for the socket. */
int dp_client_take(struct dp_client *c, unsigned char *out, int n)
{
	int ret = BIO_read(c->wbio, out, n);

	ERR_clear_error();
	return ret < 0 ? 0 : ret;
}

/* openssl_iostream_handle_error's text for a failed call of func_name. */
static char *client_error(struct dp_client *c, int ret, const char *func_name)
{
	char *e = NULL, *out = NULL;
	int r, kind = SSL_get_error(c->ssl, ret);

	switch (kind) {
	case SSL_ERROR_SYSCALL:
		if (ERR_peek_error() != 0) {
			e = dp_openssl_error();
			r = e == NULL ? -1 : asprintf(&out, "%s syscall failed: %s", func_name, e);
		} else {
			out = strdup("Disconnected");
			r = out == NULL ? -1 : 0;
		}
		break;
	case SSL_ERROR_ZERO_RETURN:
		out = strdup("SSL connection closed during handshake");
		r = out == NULL ? -1 : 0;
		break;
	case SSL_ERROR_SSL:
		e = dp_openssl_error();
		r = e == NULL ? -1 : asprintf(&out, "%s failed: %s", func_name, e);
		break;
	default:
		e = dp_openssl_error();
		r = e == NULL ? -1 : asprintf(&out, "%s failed: unknown failure %d (%s)", func_name,
					      kind, e);
		break;
	}
	free(e);
	if (r < 0)
		out = NULL;
	if (out != NULL && c->st.error != NULL) {
		e = out;
		if (kind == SSL_ERROR_ZERO_RETURN)
			out = strdup(c->st.error);
		else if (asprintf(&out, "%s+%s", e, c->st.error) < 0)
			out = NULL;
		free(e);
	}
	ERR_clear_error();
	return out;
}

/* openssl_iostream_handshake for a client with no handshake callback: SSL_connect
   once, then, when it finished and the context verifies the server, the certificate
   checks of the verify callback and of ssl_iostream_check_cert_validity with
   openssl_cert_match_name against the host. Returns 1 when done, 0 when it wants
   more bytes, -1 with *error_r set to what Dovecot logs, and -2 when an allocation
   failed. */
int dp_client_handshake(struct dp_client *c, char **error_r)
{
	X509 *cert;
	char *peername = NULL;
	int ret, check_res;

	*error_r = NULL;
	ERR_clear_error();
	ret = SSL_connect(c->ssl);
	if (ret <= 0) {
		if (SSL_get_error(c->ssl, ret) == SSL_ERROR_WANT_READ) {
			ERR_clear_error();
			return 0;
		}
		*error_r = client_error(c, ret, "SSL_connect()");
		return *error_r == NULL ? -2 : -1;
	}
	ERR_clear_error();
	if (c->st.oom)
		return -2;
	if (!c->verify)
		return 1;
	if (c->st.broken) {
		*error_r = c->st.error != NULL ? strdup(c->st.error) : strdup("Received invalid SSL certificate");
		return *error_r == NULL ? -2 : -1;
	}
	if (!c->st.received) {
		*error_r = strdup("SSL certificate not received");
		return *error_r == NULL ? -2 : -1;
	}
	cert = SSL_get1_peer_certificate(c->ssl);
	if (cert == NULL) {
		*error_r = strdup("SSL certificate not received");
		return *error_r == NULL ? -2 : -1;
	}
	if ((check_res = X509_check_host(cert, c->host, strlen(c->host),
					 X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, &peername)) == 1) {
		OPENSSL_free(peername);
		ret = 1;
	} else if (check_res == 0 && (check_res = X509_check_ip_asc(cert, c->host, 0)) == 1) {
		ret = 1;
	} else {
		if (asprintf(error_r, "SSL certificate doesn't match expected host name %s: %s", c->host,
			     check_res == 0 ? "did not match to any IP or DNS fields" : "Malformed input") < 0)
			*error_r = NULL;
		ret = *error_r == NULL ? -2 : -1;
	}
	X509_free(cert);
	ERR_clear_error();
	return ret;
}

/* SSL_write after the handshake: the bytes written, 0 when it wants more bytes
   from the socket, -1 with *error_r set, -2 when an allocation failed. */
int dp_client_write(struct dp_client *c, const unsigned char *data, int n, char **error_r)
{
	int ret;

	*error_r = NULL;
	ERR_clear_error();
	ret = SSL_write(c->ssl, data, n);
	if (ret > 0) {
		ERR_clear_error();
		return ret;
	}
	if (SSL_get_error(c->ssl, ret) == SSL_ERROR_WANT_READ) {
		ERR_clear_error();
		return 0;
	}
	*error_r = client_error(c, ret, "SSL_write()");
	return *error_r == NULL ? -2 : -1;
}

/* SSL_read: the bytes read, 0 when it wants more bytes from the socket, -3 when
   the server closed the session, -1 with *error_r set, -2 when an allocation
   failed. */
int dp_client_read(struct dp_client *c, unsigned char *buf, int n, char **error_r)
{
	int ret, err;

	*error_r = NULL;
	ERR_clear_error();
	ret = SSL_read(c->ssl, buf, n);
	if (ret > 0) {
		ERR_clear_error();
		return ret;
	}
	err = SSL_get_error(c->ssl, ret);
	if (err == SSL_ERROR_WANT_READ) {
		ERR_clear_error();
		return 0;
	}
	if (err == SSL_ERROR_ZERO_RETURN) {
		ERR_clear_error();
		return -3;
	}
	*error_r = client_error(c, ret, "SSL_read()");
	return *error_r == NULL ? -2 : -1;
}

/* Starts SSL_shutdown, whose close_notify the caller sends. */
void dp_client_shutdown(struct dp_client *c)
{
	(void)SSL_shutdown(c->ssl);
	ERR_clear_error();
}

/* SSL_key_update asking the server to update its keys too, written at once by
   SSL_do_handshake. Returns 0, -1 with *error_r set, -2 when an allocation failed. */
int dp_client_key_update(struct dp_client *c, char **error_r)
{
	int ret;

	*error_r = NULL;
	ERR_clear_error();
	if (SSL_key_update(c->ssl, SSL_KEY_UPDATE_REQUESTED) != 1) {
		*error_r = client_error(c, 0, "SSL_key_update()");
		return *error_r == NULL ? -2 : -1;
	}
	ret = SSL_do_handshake(c->ssl);
	if (ret != 1) {
		*error_r = client_error(c, ret, "SSL_do_handshake()");
		return *error_r == NULL ? -2 : -1;
	}
	ERR_clear_error();
	return 0;
}

int dp_use_init(void)
{
	SSL_CTX *all;

	if (dp_ssl_idx < 0)
		dp_ssl_idx = SSL_get_ex_new_index(0, "dovproxy", NULL, NULL, NULL);
	if (cipher_ssl == NULL && (all = SSL_CTX_new(TLS_server_method())) != NULL) {
		cipher_ssl = SSL_new(all);
		SSL_CTX_free(all);
	}
	ERR_clear_error();
	return dp_ssl_idx >= 0 && cipher_ssl != NULL;
}

/* After a failed dp_client_handshake: whether SSL_connect finished and the
   certificate checks failed, the INVALID_CERT and NAME_MISMATCH states of a Dovecot
   client. */
int dp_client_cert_refused(struct dp_client *c)
{
	return SSL_is_init_finished(c->ssl) && !c->st.oom;
}
