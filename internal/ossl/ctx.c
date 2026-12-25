/* The server TLS context as Dovecot 2.4.5 builds it in src/lib-ssl-iostream
   (iostream-openssl-context.c, iostream-openssl-common.c), with the same OpenSSL
   calls in the same order. ssl_ctx_use_certificate_chain's SSL_CTX_set_current_cert
   call is left out, as in the image's build: configure never defines
   HAVE_SSL_CTX_SET_CURRENT_CERT. */

#define _GNU_SOURCE
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include "ossl.h"

int dp_use_init(void);

/* An error string an allocation failed to make. */
#define OOM(s) ((s) != NULL ? (s) : "out of memory")

static char *dp_printf(const char *fmt, ...)
{
	va_list ap;
	char *s = NULL;

	va_start(ap, fmt);
	if (vasprintf(&s, fmt, ap) < 0)
		s = NULL;
	va_end(ap);
	return s;
}

/* ssl_err2str */
static char *ssl_err2str(unsigned long err, const char *data, int flags)
{
	char buf[256];

	memset(buf, 0, sizeof(buf));
	ERR_error_string_n(err, buf, sizeof(buf) - 1);
	if ((flags & ERR_TXT_STRING) != 0)
		return dp_printf("%s: %s", buf, data);
	return strdup(buf);
}

/* openssl_iostream_error */
char *dp_openssl_error(void)
{
	char *errstr = NULL, *final_error, *e, *t;
	unsigned long err;
	const char *data;
	int flags;

	while ((err = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
		if (ERR_peek_error() == 0)
			break;
		e = ssl_err2str(err, data, flags);
		if (errstr == NULL) {
			errstr = e;
		} else {
			t = dp_printf("%s, %s", errstr, OOM(e));
			free(errstr);
			free(e);
			errstr = t;
		}
	}
	if (err == 0)
		final_error = strdup("Unknown error");
	else
		final_error = ssl_err2str(err, data, flags);
	if (errstr == NULL)
		return final_error;
	t = dp_printf("%s, %s", errstr, OOM(final_error));
	free(errstr);
	free(final_error);
	return t;
}

/* openssl_iostream_key_load_error */
static char *key_load_error(void)
{
	unsigned long err = ERR_peek_error();

	if (ERR_GET_LIB(err) == ERR_LIB_X509 &&
	    ERR_GET_REASON(err) == X509_R_KEY_VALUES_MISMATCH)
		return strdup("Key file is for a different certificate file");
	return dp_openssl_error();
}

/* openssl_iostream_use_certificate_error */
static char *use_certificate_error(const char *cert)
{
	unsigned long err;

	if (cert[0] == '\0')
		return strdup("The certificate is empty");
	err = ERR_peek_error();
	if (ERR_GET_LIB(err) != ERR_LIB_PEM ||
	    ERR_GET_REASON(err) != PEM_R_NO_START_LINE)
		return dp_openssl_error();
	if (strstr(cert, "PRIVATE KEY---") != NULL)
		return strdup("The file contains a private key "
			      "(you've mixed ssl_server_cert_file and ssl_server_key_file settings)");
	return strdup("There is no valid PEM certificate.");
}

/* protocol_versions and openssl_min_protocol_to_options */
static const struct {
	const char *name;
	int version;
} protocol_versions[] = {
	{ "ANY", TLS_ANY_VERSION },
	{ SSL_TXT_TLSV1, TLS1_VERSION },
	{ SSL_TXT_TLSV1_1, TLS1_1_VERSION },
	{ SSL_TXT_TLSV1_2, TLS1_2_VERSION },
	{ "TLSv1.3", TLS1_3_VERSION },
	/* Dovecot builds lib-ssl-iostream with -DOPENSSL_API_COMPAT=30000 and
	   -DOPENSSL_NO_DEPRECATED, so tls1.h leaves TLS_MAX_VERSION undefined and
	   iostream-openssl-common.c falls back to 0: no minimum. */
	{ "LATEST", 0 },
};

static int min_protocol_to_version(const char *min_protocol, int *version_r)
{
	size_t i;

	for (i = 0; i < sizeof(protocol_versions) / sizeof(protocol_versions[0]); i++) {
		if (strcasecmp(protocol_versions[i].name, min_protocol) == 0) {
			*version_r = protocol_versions[i].version;
			return 0;
		}
	}
	return -1;
}

struct password_context {
	const char *password;
	char *error;
};

/* pem_password_callback */
static int pem_password_callback(char *buf, int size, int rwflag, void *userdata)
{
	struct password_context *ctx = userdata;
	size_t len;

	(void)rwflag;
	if (ctx->password == NULL) {
		ctx->error = strdup("SSL private key file is password protected, "
				    "but password isn't given");
		return 0;
	}
	len = strlen(ctx->password);
	if (len >= (size_t)size) {
		ctx->error = strdup("SSL private key password is too long");
		return 0;
	}
	memcpy(buf, ctx->password, len + 1);
	return (int)len;
}

/* openssl_iostream_load_key; password_name is the key password's setting */
static int load_key(const char *content, const char *password, const char *set_name,
		    const char *password_name, EVP_PKEY **pkey_r, char **error_r)
{
	struct password_context ctx;
	EVP_PKEY *pkey;
	BIO *bio;

	bio = BIO_new_mem_buf(content, strlen(content));
	if (bio == NULL) {
		char *e = dp_openssl_error();
		*error_r = dp_printf("BIO_new_mem_buf() failed: %s", OOM(e));
		free(e);
		return -1;
	}
	ctx.password = password;
	ctx.error = NULL;
	pkey = PEM_read_bio_PrivateKey(bio, NULL, pem_password_callback, &ctx);
	if (pkey == NULL && ctx.error == NULL) {
		char *e = dp_openssl_error();
		if (ctx.password != NULL)
			ctx.error = dp_printf("Couldn't parse private SSL key (%s setting) "
					      "(maybe %s is wrong?): %s", set_name, password_name, OOM(e));
		else
			ctx.error = dp_printf("Couldn't parse private SSL key (%s setting): %s", set_name, OOM(e));
		free(e);
	}
	BIO_free(bio);
	*pkey_r = pkey;
	*error_r = ctx.error;
	if (pkey != NULL && ctx.error != NULL) {
		free(ctx.error);
		*error_r = NULL;
	}
	return pkey == NULL ? -1 : 0;
}

/* ssl_iostream_ctx_use_key */
static int use_key(SSL_CTX *ssl_ctx, const char *set_name, const char *content,
		   const char *password, const char *password_name, char **error_r)
{
	EVP_PKEY *pkey;
	int ret = 0;

	if (load_key(content, password, set_name, password_name, &pkey, error_r) < 0)
		return -1;
	if (SSL_CTX_use_PrivateKey(ssl_ctx, pkey) == 0) {
		char *e = key_load_error();
		*error_r = dp_printf("Can't load SSL private key (%s setting): %s", set_name, OOM(e));
		free(e);
		ret = -1;
	}
	EVP_PKEY_free(pkey);
	return ret;
}

/* ssl_iostream_ctx_use_dh with openssl_iostream_load_dh */
static int use_dh(struct dp_ctx *ctx, const char *content, char **error_r)
{
	EVP_PKEY *pkey = NULL;
	BIO *bio;

	if (*content == '\0')
		return 0;
	bio = BIO_new_mem_buf(content, strlen(content));
	if (bio == NULL) {
		char *e = dp_openssl_error();
		*error_r = dp_printf("BIO_new_mem_buf() failed: %s", OOM(e));
		free(e);
		return -1;
	}
	if ((pkey = PEM_read_bio_Parameters(bio, &pkey)) == NULL) {
		char *e = dp_openssl_error();
		*error_r = dp_printf("Couldn't parse DH parameters: %s", OOM(e));
		free(e);
	}
	BIO_free(bio);
	if (pkey == NULL)
		return -1;
	if (SSL_CTX_set0_tmp_dh_pkey(ctx->ssl_ctx, pkey) == 0) {
		char *e = key_load_error();
		*error_r = dp_printf("Can't load DH parameters (ssl_server_dh_file setting): %s", OOM(e));
		free(e);
		EVP_PKEY_free(pkey);
		return -1;
	}
	return 0;
}

/* ssl_ctx_use_certificate_chain */
static int use_certificate_chain(SSL_CTX *ctx, const char *cert)
{
	BIO *in;
	X509 *x;
	int ret = 0;

	in = BIO_new_mem_buf(cert, strlen(cert));
	if (in == NULL)
		return 0;

	x = PEM_read_bio_X509(in, NULL, NULL, NULL);
	if (x == NULL)
		goto end;

	ret = SSL_CTX_use_certificate(ctx, x);
	if (ERR_peek_error() != 0)
		ret = 0;

	if (ret != 0) {
		X509 *ca;
		int r;
		unsigned long err;

		SSL_CTX_select_current_cert(ctx, x);
		while ((ca = PEM_read_bio_X509(in, NULL, NULL, NULL)) != NULL) {
			r = SSL_CTX_add0_chain_cert(ctx, ca);
			if (r == 0) {
				X509_free(ca);
				ret = 0;
				goto end;
			}
		}
		err = ERR_peek_last_error();
		if (ERR_GET_LIB(err) == ERR_LIB_PEM && ERR_GET_REASON(err) == PEM_R_NO_START_LINE)
			ERR_clear_error();
		else
			ret = 0;
	}

end:
	if (x != NULL)
		X509_free(x);
	BIO_free(in);
	return ret;
}

/* load_ca */
static int load_ca(X509_STORE *store, const char *ca, STACK_OF(X509_NAME) **xnames_r)
{
	STACK_OF(X509_INFO) *inf;
	STACK_OF(X509_NAME) *xnames;
	X509_INFO *itmp;
	X509_NAME *xname;
	BIO *bio;
	int i;

	bio = BIO_new_mem_buf(ca, strlen(ca));
	if (bio == NULL)
		return -1;
	inf = PEM_X509_INFO_read_bio(bio, NULL, NULL, NULL);
	BIO_free(bio);

	if (inf == NULL)
		return -1;

	xnames = sk_X509_NAME_new_null();
	if (xnames == NULL) {
		sk_X509_INFO_pop_free(inf, X509_INFO_free);
		return -1;
	}
	for (i = 0; i < sk_X509_INFO_num(inf); i++) {
		itmp = sk_X509_INFO_value(inf, i);
		if (itmp->x509 != NULL) {
			X509_STORE_add_cert(store, itmp->x509);
			xname = X509_get_subject_name(itmp->x509);
			if (xname != NULL)
				xname = X509_NAME_dup(xname);
			if (xname != NULL)
				sk_X509_NAME_push(xnames, xname);
		}
		if (itmp->crl != NULL)
			X509_STORE_add_crl(store, itmp->crl);
	}
	sk_X509_INFO_pop_free(inf, X509_INFO_free);
	*xnames_r = xnames;
	return 0;
}

/* ssl_iostream_ctx_verify_remote_cert */
static void verify_remote_cert(struct dp_ctx *ctx, const struct dp_settings *set,
			       STACK_OF(X509_NAME) *ca_names)
{
	if (!set->skip_crl_check) {
		X509_STORE *store;

		store = SSL_CTX_get_cert_store(ctx->ssl_ctx);
		X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK |
				     X509_V_FLAG_CRL_CHECK_ALL);
	}
	SSL_CTX_set_client_CA_list(ctx->ssl_ctx, ca_names);
}

/* ssl_iostream_context_load_ca, for a server context */
static int context_load_ca(struct dp_ctx *ctx, const struct dp_settings *set, char **error_r)
{
	X509_STORE *store;
	STACK_OF(X509_NAME) *xnames = NULL;
	int have_ca = 0;

	if (set->ca[0] != '\0') {
		store = SSL_CTX_get_cert_store(ctx->ssl_ctx);
		if (load_ca(store, set->ca, &xnames) < 0) {
			char *e = dp_openssl_error();
			*error_r = dp_printf("Couldn't parse ssl_server_ca_file: %s", OOM(e));
			free(e);
			return -1;
		}
		verify_remote_cert(ctx, set, xnames);
		have_ca = 1;
	}
	if (!have_ca && !set->allow_invalid_cert) {
		*error_r = strdup("Can't verify remote client certs without CA (ssl_server_ca_file setting)");
		return -1;
	}
	return 0;
}

/* ssl_proxy_ctx_set_crypto_params: OpenSSL 3 has no SSL_CTX_set_tmp_dh_callback macro,
   so Dovecot's #ifdef leaves the callback out. */
static void set_crypto_params(SSL_CTX *ssl_ctx)
{
	SSL_CTX_set_options(ssl_ctx, SSL_OP_SINGLE_ECDH_USE);
	SSL_CTX_set_options(ssl_ctx, SSL_OP_SINGLE_DH_USE);
}

/* dovecot_openssl_common_global_set_engine's load of ssl_crypto_device, which
   openssl_iostream_global_init runs once per process. Returns the provider, or
   NULL when it did not load. */
OSSL_PROVIDER *dp_provider_load(const char *name)
{
	OSSL_PROVIDER *prov = OSSL_PROVIDER_try_load(NULL, name, 1);

	ERR_clear_error();
	return prov;
}

int dp_provider_available(const char *name)
{
	int ret = OSSL_PROVIDER_available(NULL, name);

	ERR_clear_error();
	return ret;
}

/* openssl_iostream_context_init_client with ssl_iostream_context_init_common,
   ssl_iostream_context_set and ssl_iostream_context_load_ca for a client, as dsync's
   connection to a doveadm listener makes the context, ALPN "doveadm" included. The
   settings are those ssl_client_settings_to_iostream_set gives: no CRL check, and
   the CAs load only with verify_remote_cert. Returns NULL with *error_r set, which
   is NULL when an allocation failed. */
SSL_CTX *dp_client_ctx_new(const struct dp_client_settings *set, char **error_r)
{
	static const unsigned char alpn[] = "\x07" "doveadm";
	unsigned long ssl_ops = SSL_OP_NO_SSLv2 |
		(SSL_OP_ALL & ~SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS);
	SSL_CTX *ssl_ctx;
	X509_STORE *store;
	STACK_OF(X509_NAME) *xnames = NULL;
	int have_ca = 0;

	*error_r = NULL;
	ERR_clear_error();
	ssl_ctx = SSL_CTX_new(TLS_client_method());
	if (ssl_ctx == NULL) {
		char *e = dp_openssl_error();
		*error_r = dp_printf("SSL_CTX_new() failed: %s", OOM(e));
		free(e);
		return NULL;
	}
	SSL_CTX_set_mode(ssl_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE);

	if (!set->compression)
		ssl_ops |= SSL_OP_NO_COMPRESSION;
	else
		SSL_CTX_clear_options(ssl_ctx, SSL_OP_NO_COMPRESSION);
	if (!set->tickets)
		ssl_ops |= SSL_OP_NO_TICKET;
	SSL_CTX_set_options(ssl_ctx, ssl_ops);
	SSL_CTX_set_mode(ssl_ctx, SSL_MODE_RELEASE_BUFFERS);
	SSL_CTX_set_mode(ssl_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE);
	SSL_CTX_set_mode(ssl_ctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
	if (set->cert_hash_algo[0] != '\0' && EVP_get_digestbyname(set->cert_hash_algo) == NULL) {
		*error_r = dp_printf("Unsupported hash algorithm '%s' "
				     "(ssl_peer_certificate_fingerprint_hash setting)",
				     set->cert_hash_algo);
		goto fail;
	}
	set_crypto_params(ssl_ctx);

	if (set->cipher_list[0] != '\0' &&
	    SSL_CTX_set_cipher_list(ssl_ctx, set->cipher_list) == 0) {
		char *e = dp_openssl_error();
		*error_r = dp_printf("Can't set cipher list to '%s' (ssl_cipher_list setting): %s",
				     set->cipher_list, OOM(e));
		free(e);
		goto fail;
	}
	if (strlen(set->curve_list) > 0 &&
	    SSL_CTX_set1_curves_list(ssl_ctx, set->curve_list) == 0) {
		char *e = dp_openssl_error();
		*error_r = dp_printf("Can't set curve list to '%s' (ssl_curve_list setting): %s",
				     set->curve_list, OOM(e));
		free(e);
		goto fail;
	}
	if (set->ciphersuites[0] != '\0' &&
	    SSL_CTX_set_ciphersuites(ssl_ctx, set->ciphersuites) == 0) {
		char *e = dp_openssl_error();
		*error_r = dp_printf("Can't set ciphersuites to '%s' (ssl_cipher_suites setting): %s",
				     set->ciphersuites, OOM(e));
		free(e);
		goto fail;
	}
	if (set->min_protocol[0] != '\0') {
		int min_protocol;

		if (min_protocol_to_version(set->min_protocol, &min_protocol) < 0) {
			*error_r = dp_printf("Can't set minimum protocol to '%s' "
					     "(ssl_min_protocol setting): Unknown value",
					     set->min_protocol);
			goto fail;
		}
		SSL_CTX_set_min_proto_version(ssl_ctx, min_protocol);
	}
	/* A client can do without a certificate. */
	if (set->cert[0] != '\0' && use_certificate_chain(ssl_ctx, set->cert) == 0) {
		char *e = use_certificate_error(set->cert);
		*error_r = dp_printf("Can't load SSL certificate (ssl_client_cert_file setting): %s", OOM(e));
		free(e);
		goto fail;
	}
	if (set->key[0] != '\0' &&
	    use_key(ssl_ctx, "ssl_client_key_file", set->key, set->key_password,
		    "ssl_client_key_password", error_r) < 0)
		goto fail;

	if (set->verify_remote_cert) {
		if (set->ca[0] != '\0') {
			store = SSL_CTX_get_cert_store(ssl_ctx);
			if (load_ca(store, set->ca, &xnames) < 0) {
				char *e = dp_openssl_error();
				*error_r = dp_printf("Couldn't parse ssl_client_ca_file: %s", OOM(e));
				free(e);
				goto fail;
			}
			SSL_CTX_set_client_CA_list(ssl_ctx, xnames);
			have_ca = 1;
		}
		if (set->ca_dir[0] != '\0') {
			if (SSL_CTX_load_verify_locations(ssl_ctx, NULL, set->ca_dir) == 0) {
				char *e = dp_openssl_error();
				*error_r = dp_printf("Can't load CA certs from directory %s "
						     "(ssl_client_ca_dir setting): %s", set->ca_dir, OOM(e));
				free(e);
				goto fail;
			}
			have_ca = 1;
		}
		if (!have_ca && SSL_CTX_set_default_verify_paths(ssl_ctx) != 1) {
			char *e = dp_openssl_error();
			*error_r = dp_printf("Can't load default CA locations: %s "
					     "(ssl_client_ca_* settings missing)", OOM(e));
			free(e);
			goto fail;
		}
	}
	if (!set->no_alpn)
		(void)SSL_CTX_set_alpn_protos(ssl_ctx, alpn, sizeof(alpn) - 1);
	ERR_clear_error();
	return ssl_ctx;
fail:
	SSL_CTX_free(ssl_ctx);
	ERR_clear_error();
	return NULL;
}

/* ssl_iostream_context_set, for a server context */
static int context_set(struct dp_ctx *ctx, const struct dp_settings *set, char **error_r)
{
	ctx->verify_remote_cert = set->verify_remote_cert;
	ctx->allow_invalid_cert = set->allow_invalid_cert;

	if (set->cipher_list[0] != '\0' &&
	    SSL_CTX_set_cipher_list(ctx->ssl_ctx, set->cipher_list) == 0) {
		char *e = dp_openssl_error();
		*error_r = dp_printf("Can't set cipher list to '%s' (ssl_cipher_list setting): %s",
				     set->cipher_list, OOM(e));
		free(e);
		return -1;
	}
	if (strlen(set->curve_list) > 0 &&
	    SSL_CTX_set1_curves_list(ctx->ssl_ctx, set->curve_list) == 0) {
		char *e = dp_openssl_error();
		*error_r = dp_printf("Can't set curve list to '%s' (ssl_curve_list setting): %s",
				     set->curve_list, OOM(e));
		free(e);
		return -1;
	}
	if (set->ciphersuites[0] != '\0' &&
	    SSL_CTX_set_ciphersuites(ctx->ssl_ctx, set->ciphersuites) == 0) {
		char *e = dp_openssl_error();
		*error_r = dp_printf("Can't set ciphersuites to '%s' (ssl_cipher_suites setting): %s",
				     set->ciphersuites, OOM(e));
		free(e);
		return -1;
	}
	if (set->prefer_server_ciphers)
		SSL_CTX_set_options(ctx->ssl_ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
	if (set->min_protocol[0] != '\0') {
		int min_protocol;

		if (min_protocol_to_version(set->min_protocol, &min_protocol) < 0) {
			*error_r = dp_printf("Can't set minimum protocol to '%s' "
					     "(ssl_min_protocol setting): Unknown value",
					     set->min_protocol);
			return -1;
		}
		SSL_CTX_set_min_proto_version(ctx->ssl_ctx, min_protocol);
	}

	if (use_certificate_chain(ctx->ssl_ctx, set->cert) == 0) {
		char *e = use_certificate_error(set->cert);
		*error_r = dp_printf("Can't load SSL certificate (ssl_server_cert_file setting): %s", OOM(e));
		free(e);
		return -1;
	}
	if (set->key[0] != '\0') {
		if (use_key(ctx->ssl_ctx, "ssl_server_key_file", set->key, set->key_password,
			    "ssl_server_key_password", error_r) < 0)
			return -1;
	}
	if (set->alt_cert[0] != '\0' &&
	    use_certificate_chain(ctx->ssl_ctx, set->alt_cert) == 0) {
		char *e = use_certificate_error(set->alt_cert);
		*error_r = dp_printf("Can't load alternative SSL certificate "
				     "(ssl_server_alt_cert_file setting): %s", OOM(e));
		free(e);
		return -1;
	}
	if (set->alt_key[0] != '\0') {
		if (use_key(ctx->ssl_ctx, "ssl_server_alt_key_file", set->alt_key, set->alt_key_password,
			    "ssl_server_key_password", error_r) < 0)
			return -1;
	}

	if (set->dh[0] != '\0') {
		if (use_dh(ctx, set->dh, error_r) < 0)
			return -1;
	}

	if (set->verify_remote_cert) {
		if (context_load_ca(ctx, set, error_r) < 0)
			return -1;
	}

	if (set->cert_username_field != NULL) {
		ctx->username_nid = OBJ_txt2nid(set->cert_username_field);
		if (ctx->username_nid == NID_undef) {
			*error_r = dp_printf("Invalid ssl_server_cert_username_field: %s",
					     set->cert_username_field);
			return -1;
		}
	}
	return 0;
}

/* ssl_iostream_context_init_common */
static int context_init_common(struct dp_ctx *ctx, const struct dp_settings *set, char **error_r)
{
	unsigned long ssl_ops = SSL_OP_NO_SSLv2 |
		(SSL_OP_ALL & ~SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS);

	if (!set->compression)
		ssl_ops |= SSL_OP_NO_COMPRESSION;
	else
		SSL_CTX_clear_options(ctx->ssl_ctx, SSL_OP_NO_COMPRESSION);
	if (!set->tickets)
		ssl_ops |= SSL_OP_NO_TICKET;
	SSL_CTX_set_options(ctx->ssl_ctx, ssl_ops);
	SSL_CTX_set_mode(ctx->ssl_ctx, SSL_MODE_RELEASE_BUFFERS);
	SSL_CTX_set_mode(ctx->ssl_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE);
	SSL_CTX_set_mode(ctx->ssl_ctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
	if (set->cert_hash_algo[0] != '\0') {
		ctx->pcert_fp_algo = EVP_get_digestbyname(set->cert_hash_algo);
		if (ctx->pcert_fp_algo == NULL) {
			*error_r = dp_printf("Unsupported hash algorithm '%s' "
					     "(ssl_peer_certificate_fingerprint_hash setting)",
					     set->cert_hash_algo);
			return -1;
		}
	}
	set_crypto_params(ctx->ssl_ctx);
	return context_set(ctx, set, error_r);
}

void dp_ctx_free(struct dp_ctx *ctx)
{
	if (ctx == NULL)
		return;
	SSL_CTX_free(ctx->ssl_ctx);
	free(ctx);
}

/* openssl_iostream_context_init_server. The error queue is per thread, and a Go
   call may land on any thread, so each call starts with an empty queue. */
struct dp_ctx *dp_ctx_new(const struct dp_settings *set, char **error_r)
{
	struct dp_ctx *ctx;
	SSL_CTX *ssl_ctx;

	*error_r = NULL;
	ERR_clear_error();
	if ((ssl_ctx = SSL_CTX_new(TLS_server_method())) == NULL) {
		char *e = dp_openssl_error();
		*error_r = dp_printf("SSL_CTX_new() failed: %s", OOM(e));
		free(e);
		return NULL;
	}
	ctx = calloc(1, sizeof(*ctx));
	if (ctx == NULL) {
		SSL_CTX_free(ssl_ctx);
		*error_r = strdup("out of memory");
		return NULL;
	}
	ctx->ssl_ctx = ssl_ctx;
	if (context_init_common(ctx, set, error_r) < 0) {
		if (*error_r == NULL)
			*error_r = strdup("Unknown error");
		dp_ctx_free(ctx);
		ERR_clear_error();
		return NULL;
	}
	dp_probe_ctx_setup(ctx->ssl_ctx);
	ERR_clear_error();
	return ctx;
}

/* openssl_iostream_global_init without ssl_crypto_device, which the caller refuses. */
int dp_init(void)
{
	return OPENSSL_init_ssl(OPENSSL_INIT_NO_ATEXIT, NULL) && dp_use_init() && dp_probe_init();
}

int dp_version_matches(void)
{
	return OPENSSL_version_major() == OPENSSL_VERSION_MAJOR &&
		OPENSSL_version_minor() == OPENSSL_VERSION_MINOR;
}

const char *dp_version(void)
{
	return OpenSSL_version(OPENSSL_VERSION);
}
