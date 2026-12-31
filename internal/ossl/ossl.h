#ifndef DOVPROXY_OSSL_H
#define DOVPROXY_OSSL_H

#include <stdint.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

/* The server part of Dovecot 2.4.5's struct ssl_iostream_settings. File settings
   hold their content, "" when unset. */
struct dp_settings {
	const char *min_protocol;
	const char *cipher_list;
	const char *ciphersuites;
	const char *curve_list;
	int compression;
	int tickets;
	const char *cert_hash_algo;
	const char *cert, *key, *key_password;
	const char *alt_cert, *alt_key, *alt_key_password;
	const char *dh;
	const char *ca;
	int prefer_server_ciphers;
	int verify_remote_cert;
	int allow_invalid_cert;
	int skip_crl_check;
	const char *cert_username_field;
};

/* The server part of Dovecot's struct ssl_iostream_context. */
struct dp_ctx {
	SSL_CTX *ssl_ctx;
	int verify_remote_cert;
	int allow_invalid_cert;
	int username_nid;
	const EVP_MD *pcert_fp_algo;
};

struct dp_slot {
	unsigned char *key; /* unencrypted PKCS#8 */
	int key_len;
	int ncerts; /* leaf first, then the chain */
	unsigned char **certs;
	int *cert_lens;
	X509 *leaf; /* up-ref'd when the chain comes from the store at each handshake */
};

/* What a handshake on an SSL made from pre and switched to sni would use. */
struct dp_params {
	int level;
	uint64_t options;
	int min_version, max_version;
	int tickets_allowed;
	int compression_usable;
	int suiteb;
	int verify_mode;
	int nsuites;
	uint16_t suites[512];
};

struct dp_verify {
	int received, broken;
	char *error;
	char *username;
	int fp_ret;
	unsigned char cert_fp[EVP_MAX_MD_SIZE], pubkey_fp[EVP_MAX_MD_SIZE];
	int cert_fp_len, pubkey_fp_len;
	char *fp_error;
	int oom;
};

int dp_init(void);
int dp_version_matches(void);
const char *dp_version(void);
struct dp_ctx *dp_ctx_new(const struct dp_settings *set, char **error_r);
void dp_ctx_free(struct dp_ctx *ctx);
int dp_ctx_slots(struct dp_ctx *ctx, struct dp_slot **slots_r);
void dp_slots_free(struct dp_slot *slots, int n);
int dp_ctx_chain(struct dp_ctx *ctx, X509 *leaf, unsigned char ***certs_r, int **lens_r, int *bad_r);
int dp_ctx_ca_names(struct dp_ctx *ctx, unsigned char ***names_r, int **lens_r);
void dp_bufs_free(unsigned char **bufs, int *lens, int n);
int dp_params_get(struct dp_ctx *pre, struct dp_ctx *sni, struct dp_params *p);
int dp_groups(const char *curve_list, int level, uint16_t *out, int max, char **error_r);
int dp_verify_client(struct dp_ctx *pre, struct dp_ctx *sni, const unsigned char *const *ders,
		     const int *lens, int n, int want_fp, struct dp_verify *out);
void dp_verify_clear(struct dp_verify *v);
/* The client part of Dovecot 2.4.5's struct ssl_iostream_settings, as
   ssl_client_settings_to_iostream_set fills it. File settings hold their content,
   "" when unset. */
struct dp_client_settings {
	int verify_remote_cert;
	const char *ca, *ca_dir;
	const char *cert, *key, *key_password;
	const char *min_protocol, *cipher_list, *ciphersuites, *curve_list, *cert_hash_algo;
	int compression, tickets;
	int no_alpn;
};

struct dp_client;
SSL_CTX *dp_client_ctx_new(const struct dp_client_settings *set, char **error_r);
struct dp_client *dp_client_new(SSL_CTX *ssl_ctx, const char *host, int verify, char **error_r);
void dp_client_free(struct dp_client *c);
int dp_client_feed(struct dp_client *c, const unsigned char *in, int n);
int dp_client_pending(struct dp_client *c);
int dp_client_take(struct dp_client *c, unsigned char *out, int n);
int dp_client_handshake(struct dp_client *c, char **error_r);
int dp_client_write(struct dp_client *c, const unsigned char *data, int n, char **error_r);
int dp_client_read(struct dp_client *c, unsigned char *buf, int n, char **error_r);
void dp_client_shutdown(struct dp_client *c);
int dp_client_key_update(struct dp_client *c, char **error_r);
OSSL_PROVIDER *dp_provider_load(const char *name);
int dp_provider_available(const char *name);
int dp_cipher_info(uint16_t id, char *name, int name_size, int *bits, int *alg_bits);

enum { DP_PROBE_MORE, DP_PROBE_NAME, DP_PROBE_ACCEPT, DP_PROBE_REFUSE, DP_PROBE_RETRY };
struct dp_probe;
int dp_probe_init(void);
void dp_probe_ctx_setup(SSL_CTX *ssl_ctx);
struct dp_probe *dp_probe_new(struct dp_ctx *pre, const char *proto);
void dp_probe_free(struct dp_probe *p);
int dp_probe_feed(struct dp_probe *p, const unsigned char *in, int n);
int dp_probe_host(struct dp_probe *p, const char **host);
const char *dp_probe_ja3(struct dp_probe *p);
void dp_probe_answer(struct dp_probe *p, struct dp_ctx *sni, int alert);
long dp_probe_output(struct dp_probe *p, char **out);
unsigned int dp_probe_group(struct dp_probe *p);
int dp_probe_suite13(struct dp_probe *p);
const char *dp_probe_reason(struct dp_probe *p);
int dp_probe_leaf(struct dp_probe *p, unsigned char **der);

#endif
