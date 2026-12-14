/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Huawei Technologies Co., Ltd. */

/* OpenSSL 1.1.1 API smoke test. Run with OPENSSL_ENGINES pointing at the 920Lite build. */
#include <openssl/engine.h>
#include <openssl/err.h>
#include <openssl/hmac.h>
#include <openssl/modes.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "line %d failed: %s\n", __LINE__, #expr); \
		ERR_print_errors_fp(stderr); \
		exit(1); \
	} \
} while (0)

/* RFC 8998 Appendix A.1 cross-checks the SM4-GCM reference calculation. */
static const unsigned char gcm_rfc_key[] =
    "\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10";
static const unsigned char gcm_rfc_nonce[] = "\x00\x00\x12\x34\x56\x78\x00\x00\x00\x00\xab\xcd";
static const unsigned char gcm_rfc_aad[] = "\xfe\xed\xfa\xce\xde\xad\xbe\xef\xfe\xed"
                                       "\xfa\xce\xde\xad\xbe\xef\xab\xad\xda\xd2";
static const unsigned char gcm_rfc_plain[] = "\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb"
                                         "\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd"
                                         "\xee\xee\xee\xee\xee\xee\xee\xee\xff\xff\xff\xff\xff\xff\xff\xff"
                                         "\xee\xee\xee\xee\xee\xee\xee\xee\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa";
static const unsigned char gcm_rfc_result[] =
    "\x17\xf3\x99\xf0\x8c\x67\xd5\xee\x19\xd0\xdc\x99\x69\xc4\xbb\x7d"
    "\x5f\xd4\x6f\xd3\x75\x64\x89\x06\x91\x57\xb2\x82\xbb\x20\x07\x35"
    "\xd8\x27\x10\xca\x5c\x22\xf0\xcc\xfa\x7c\xbf\x93\xd4\x96\xac\x15"
    "\xa5\x68\x34\xcb\xcf\x98\xc3\x97\xb4\x02\x4a\x26\x91\x23\x3b\x8d"
    "\x83\xde\x35\x41\xe4\xc2\xb5\x81\x77\xe0\x65\xa9\xbf\x7b\x62\xec";

static void test_gcm(ENGINE *e, const EVP_CIPHER *cipher, int split)
{
	unsigned char key[32] = {0}, data[80], tag[16];
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int n, m, ok, i;

	memcpy(key, gcm_rfc_key, 16);
	memcpy(data, gcm_rfc_plain, 64);
	CHECK(ctx && EVP_EncryptInit_ex(ctx, cipher, e, NULL, NULL));
	CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL));
	CHECK(EVP_EncryptInit_ex(ctx, NULL, NULL, key, gcm_rfc_nonce));
	CHECK(EVP_EncryptUpdate(ctx, NULL, &n, gcm_rfc_aad, 7));
	CHECK(EVP_EncryptUpdate(ctx, NULL, &n, gcm_rfc_aad + 7, 13));
	CHECK(EVP_EncryptUpdate(ctx, data, &n, data, split) && n == split);
	if (split < 64)
		CHECK(EVP_EncryptUpdate(ctx, data + n, &m, data + n, 64 - n) && m == 64 - n);
	CHECK(EVP_EncryptFinal_ex(ctx, data + 64, &n) && n == 0);
	CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag));
	if (EVP_CIPHER_nid(cipher) == OBJ_sn2nid("SM4-GCM")) {
		CHECK(!memcmp(data, gcm_rfc_result, 64));
		CHECK(!memcmp(tag, gcm_rfc_result + 64, 16));
	}
	/* Set the tag both before the first payload and after the last Update. */
	for (i = 0; i < 4; i++) {
		unsigned char plain[80];
		int late = i & 1;

		if (i == 2)
			tag[0] ^= 1;
		CHECK(EVP_DecryptInit_ex(ctx, cipher, e, key, gcm_rfc_nonce));
		CHECK(EVP_DecryptUpdate(ctx, NULL, &n, gcm_rfc_aad, 20));
		if (!late)
			CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag));
		ok = EVP_DecryptUpdate(ctx, plain, &n, data, split);
		if (ok && split < 64) {
			CHECK(n == split);
			ok = EVP_DecryptUpdate(ctx, plain + n, &m, data + n, 64 - n);
			if (ok)
				n += m;
		}
		if (late)
			CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag));
		ok = ok && n == 64 && EVP_DecryptFinal_ex(ctx, plain + n, &m);
		CHECK(ok == (i < 2));
		if (ok)
			CHECK(!memcmp(plain, gcm_rfc_plain, 64));
	}
	CHECK(EVP_EncryptInit_ex(ctx, cipher, e, key, gcm_rfc_nonce));
	CHECK(EVP_EncryptFinal_ex(ctx, data, &n) && !n);
	CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 12, tag));
	CHECK(EVP_DecryptInit_ex(ctx, cipher, e, NULL, NULL));
	CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 12, tag));
	CHECK(EVP_DecryptInit_ex(ctx, NULL, NULL, key, gcm_rfc_nonce));
	CHECK(EVP_DecryptFinal_ex(ctx, data, &n) && !n);
	EVP_CIPHER_CTX_free(ctx);
}

/* Exercise the five UADK stream layouts, cross-block Updates, late truncated
 * tags, empty AAD and messages larger than a single queue buffer. */
static const struct stream_case {
	int aad, tag, parts[6];
} streams[] = {
	{32, 16, {1024, 1024, 1024, 1024}},
	{32, 16, {1024, 1024, 1024, 1024, 1}},
	{16, 16, {33}},
	{64, 16, {16, 16}},
	{32, 16, {2048, 2032, 17}},
	{20, 12, {1, 2, 9, 5, 47}},
	{0, 8, {1, 15, 17}},
	{16, 16, {3, 256 * 1024 + 23, 256 * 1024, 7}},
};

static void reference_block(const unsigned char *in, unsigned char *out, const void *key)
{
	int n;

	CHECK(EVP_EncryptUpdate((EVP_CIPHER_CTX *)key, out, &n, in, 16) && n == 16);
}

static const EVP_CIPHER *reference_ecb(const EVP_CIPHER *cipher)
{
	switch (EVP_CIPHER_nid(cipher)) {
	case NID_aes_128_gcm:
		return EVP_aes_128_ecb();
	case NID_aes_192_gcm:
		return EVP_aes_192_ecb();
	case NID_aes_256_gcm:
		return EVP_aes_256_ecb();
	default:
		CHECK(EVP_CIPHER_nid(cipher) == OBJ_sn2nid("SM4-GCM"));
		return EVP_sm4_ecb();
	}
}

static void test_gcm_stream(ENGINE *e, const EVP_CIPHER *cipher, const struct stream_case *t)
{
	unsigned char key[32] = {3}, iv[12] = {4}, aad[64] = {7}, tag[16], actual[16];
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	EVP_CIPHER_CTX *block = EVP_CIPHER_CTX_new();
	GCM128_CONTEXT *ref;
	unsigned char *plain, *encrypted, *buf;
	int i, len = 0, n, off, trial;

	iv[1] = (unsigned char)(t - streams);
	for (i = 0; t->parts[i]; i++)
		len += t->parts[i];
	plain = OPENSSL_malloc(len);
	encrypted = OPENSSL_malloc(len);
	buf = OPENSSL_malloc(len + 16);
	CHECK(plain && encrypted && buf && ctx && block);
	for (i = 0; i < len; i++)
		plain[i] = (unsigned char)(i * 37 + 9);

	/* Independent, single-pass reference, including for SM4-GCM. */
	CHECK(EVP_EncryptInit_ex(block, reference_ecb(cipher), NULL, key, NULL));
	CHECK(EVP_CIPHER_CTX_set_padding(block, 0));
	ref = CRYPTO_gcm128_new(block, reference_block);
	CHECK(ref);
	CRYPTO_gcm128_setiv(ref, iv, sizeof(iv));
	CHECK(!CRYPTO_gcm128_aad(ref, aad, t->aad));
	CHECK(!CRYPTO_gcm128_encrypt(ref, plain, encrypted, len));
	CRYPTO_gcm128_tag(ref, tag, t->tag);
	CRYPTO_gcm128_release(ref);
	EVP_CIPHER_CTX_free(block);

	/* Reuse the EVP context after an invalid or absent tag, then accept a valid one. */
	for (trial = 0; trial < 4; trial++) {
		int enc = trial == 0;

		CHECK(EVP_CipherInit_ex(ctx, cipher, e, key, iv, enc));
		if (t->aad) {
			CHECK(EVP_CipherUpdate(ctx, NULL, &n, aad, 3));
			CHECK(EVP_CipherUpdate(ctx, NULL, &n, aad + 3, t->aad - 3));
		}
		memcpy(buf, enc ? plain : encrypted, len);
		for (i = 0, off = 0; t->parts[i]; i++) {
			CHECK(EVP_CipherUpdate(ctx, buf + off, &n, buf + off, t->parts[i]));
			CHECK(n == t->parts[i] && !memcmp(buf + off, (enc ? encrypted : plain) + off, n));
			off += n;
		}
		if (!enc && trial != 2) {
			memcpy(actual, tag, t->tag);
			if (trial == 1)
				actual[t->tag - 1] ^= 1;
			CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, t->tag, actual));
		}
		if (trial == 1 || trial == 2) {
			CHECK(EVP_CipherFinal_ex(ctx, buf + off, &n) == 0);
			continue;
		}
		CHECK(EVP_CipherFinal_ex(ctx, buf + off, &n) && !n);
		if (enc) {
			CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, t->tag, actual));
			CHECK(!memcmp(actual, tag, t->tag));
		}
	}
	OPENSSL_free(plain);
	OPENSSL_free(encrypted);
	OPENSSL_free(buf);
	EVP_CIPHER_CTX_free(ctx);
}

static void test_cipher(ENGINE *e, const EVP_CIPHER *cipher)
{
	unsigned char key[32] = {1}, iv[16] = {2}, data[8224] = {3}, ref[8224];
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int first = EVP_CIPHER_mode(cipher) == EVP_CIPH_OFB_MODE ? 4099 : 4096;
	int n, m, enc;

	CHECK(ctx && EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv));
	CHECK(EVP_CIPHER_CTX_set_padding(ctx, 0));
	CHECK(EVP_EncryptUpdate(ctx, ref, &n, data, 8192) && n == 8192);
	for (enc = 1; enc >= 0; enc--) {
		CHECK(EVP_CipherInit_ex(ctx, cipher, e, key, iv, enc));
		CHECK(EVP_CIPHER_CTX_set_padding(ctx, 0));
		CHECK(EVP_CipherUpdate(ctx, data, &n, data, first) && n == first);
		CHECK(EVP_CipherUpdate(ctx, data + n, &m, data + n, 8192 - first) && n + m == 8192);
		CHECK(EVP_CipherFinal_ex(ctx, data + 8192, &n) && !n);
		if (enc)
			CHECK(!memcmp(ref, data, 8192));
		else {
			memset(ref, 0, sizeof(ref));
			ref[0] = 3;
			CHECK(!memcmp(ref, data, 8192));
		}
	}
	EVP_CIPHER_CTX_free(ctx);
}

static void test_digest(ENGINE *e, size_t len)
{
	static const unsigned char msg[524305] = {1, 2, 3};
	static const unsigned char key[] = "test key";
	const EVP_MD *md[] = {EVP_sm3(), EVP_sha256()};
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	EVP_PKEY *pkey = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, key, sizeof(key) - 1);
	unsigned char ref[EVP_MAX_MD_SIZE], result[EVP_MAX_MD_SIZE];
	size_t size = 0;
	unsigned int n, m;
	int i;

	CHECK(ctx && pkey);
	for (i = 0; i < 2; i++) {
		CHECK(EVP_Digest(msg, len, ref, &n, md[i], NULL));
		CHECK(EVP_Digest(msg, len, result, &m, md[i], e));
		CHECK(n == m && !memcmp(result, ref, n));
	}
	CHECK(HMAC(EVP_sm3(), key, sizeof(key) - 1, msg, len, ref, &n));
	CHECK(EVP_DigestSignInit(ctx, NULL, EVP_sm3(), e, pkey));
	CHECK(EVP_DigestSign(ctx, NULL, &size, msg, len) && size == n);
	CHECK(EVP_DigestSign(ctx, result, &size, msg, len));
	CHECK(size == n && !memcmp(result, ref, n));
	EVP_MD_CTX_free(ctx);
	EVP_PKEY_free(pkey);
}

static void test_ecdsa(ENGINE *e, int curve)
{
	EC_KEY *key = EC_KEY_new_by_curve_name(curve);
	unsigned char dgst[66] = {1, 2, 3}, sig[160];
	unsigned int len;

	CHECK(key && EC_KEY_generate_key(key));
	CHECK(EC_KEY_set_method(key, ENGINE_get_EC(e)));
	CHECK(ECDSA_sign(0, dgst, sizeof(dgst), sig, &len, key));
	CHECK(ECDSA_verify(0, dgst, sizeof(dgst), sig, len, key) == 1);
	CHECK(EC_KEY_set_method(key, EC_KEY_OpenSSL()));
	CHECK(ECDSA_verify(0, dgst, sizeof(dgst), sig, len, key) == 1);
	dgst[0] ^= 1;
	CHECK(EC_KEY_set_method(key, ENGINE_get_EC(e)));
	CHECK(ECDSA_verify(0, dgst, sizeof(dgst), sig, len, key) == 0);
	EC_KEY_free(key);
}

static void test_pkey(ENGINE *e, int curve)
{
	EC_KEY *key = EC_KEY_new_by_curve_name(curve);
	EVP_PKEY *pkey = EVP_PKEY_new();
	EVP_PKEY_CTX *ctx;
	unsigned char digest[32] = {1}, sig[160];
	const EVP_MD *md = curve == NID_sm2 ? EVP_sm3() : EVP_sha256();
	size_t len;

	CHECK(key && EC_KEY_generate_key(key));
	CHECK(pkey && EVP_PKEY_set1_EC_KEY(pkey, key));
	if (curve == NID_sm2)
		CHECK(EVP_PKEY_set_alias_type(pkey, EVP_PKEY_SM2));
	ctx = EVP_PKEY_CTX_new(pkey, e);
	CHECK(ctx && EVP_PKEY_sign_init(ctx) > 0);
	CHECK(EVP_PKEY_CTX_set_signature_md(ctx, md) > 0);
	CHECK(EVP_PKEY_sign(ctx, NULL, &len, digest, sizeof(digest)) > 0 && len <= sizeof(sig));
	CHECK(EVP_PKEY_sign(ctx, sig, &len, digest, sizeof(digest)) > 0);
	CHECK(EVP_PKEY_verify_init(ctx) > 0);
	CHECK(EVP_PKEY_CTX_set_signature_md(ctx, md) > 0);
	CHECK(EVP_PKEY_verify(ctx, sig, len, digest, sizeof(digest)) == 1);
	digest[0] ^= 2;
	CHECK(EVP_PKEY_verify(ctx, sig, len, digest, sizeof(digest)) == 0);
	if (curve == NID_sm2) {
		unsigned char plain[64];
		size_t size;

		CHECK(EVP_PKEY_encrypt_init(ctx) > 0);
		CHECK(EVP_PKEY_encrypt(ctx, NULL, &len, digest, sizeof(digest)) > 0 && len <= sizeof(sig));
		CHECK(EVP_PKEY_encrypt(ctx, sig, &len, digest, sizeof(digest)) > 0);
		CHECK(EVP_PKEY_decrypt_init(ctx) > 0);
		CHECK(EVP_PKEY_decrypt(ctx, NULL, &size, sig, len) > 0 && size <= sizeof(plain));
		CHECK(EVP_PKEY_decrypt(ctx, plain, &size, sig, len) > 0);
		CHECK(size == sizeof(digest) && !memcmp(digest, plain, size));
	}
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(pkey);
	EC_KEY_free(key);
}

static void test_rsa(ENGINE *e)
{
	RSA *rsa = RSA_new();
	BIGNUM *exponent = BN_new();
	unsigned char digest[32] = {1}, sig[256];
	unsigned int len;

	CHECK(rsa && exponent && BN_set_word(exponent, RSA_F4));
	CHECK(RSA_generate_key_ex(rsa, 2048, exponent, NULL));
	CHECK(RSA_set_method(rsa, ENGINE_get_RSA(e)));
	CHECK(RSA_sign(NID_sha256, digest, sizeof(digest), sig, &len, rsa));
	CHECK(RSA_verify(NID_sha256, digest, sizeof(digest), sig, len, rsa));
	RSA_free(rsa);
	BN_free(exponent);
}

int main(void)
{
	ENGINE *e;
	const EVP_CIPHER *sm4;
	const int *nids;
	int i, count;

	ENGINE_load_dynamic();
	e = ENGINE_by_id("kae");
	CHECK(e && ENGINE_init(e));
	sm4 = EVP_get_cipherbyname("SM4-GCM");
	CHECK(sm4 && ENGINE_get_RSA(e) && !ENGINE_get_DH(e));
	CHECK(ENGINE_get_pkey_meth(e, EVP_PKEY_SM2) && ENGINE_get_pkey_meth(e, EVP_PKEY_HMAC));
	CHECK(ENGINE_get_digests(e)(e, NULL, &nids, 0) == 2);
	count = ENGINE_get_ciphers(e)(e, NULL, &nids, 0);
	CHECK(count == 12);
	for (i = 0; i < count; i++) {
		const EVP_CIPHER *cipher = EVP_get_cipherbynid(nids[i]);
		CHECK(cipher && ENGINE_get_cipher(e, nids[i]));
		if (EVP_CIPHER_mode(cipher) == EVP_CIPH_GCM_MODE) {
			test_gcm(e, cipher, 64);
			test_gcm(e, cipher, 17);
			for (size_t j = 0; j < sizeof(streams) / sizeof(streams[0]); j++)
				test_gcm_stream(e, cipher, &streams[j]);
		} else {
			CHECK(EVP_CIPHER_mode(cipher) == EVP_CIPH_CBC_MODE ||
			      EVP_CIPHER_mode(cipher) == EVP_CIPH_OFB_MODE);
			test_cipher(e, cipher);
		}
	}
	test_gcm(NULL, sm4, 64);
	test_digest(e, 0);
	test_digest(e, 3);
	test_digest(e, 4097);
	test_digest(e, 524305);
	test_rsa(e);
	test_pkey(e, NID_sm2);
	test_pkey(e, NID_X9_62_prime256v1);
	if (ENGINE_get_EC(e)) {
		test_ecdsa(e, NID_X9_62_prime256v1);
		test_ecdsa(e, NID_secp384r1);
		test_ecdsa(e, NID_secp521r1);
		test_ecdsa(e, NID_secp256k1);
	} else {
		puts("SKIP ECDSA (no queue)");
	}
	ENGINE_finish(e);
	ENGINE_free(e);
	puts("920Lite OpenSSL API checks passed");
	return 0;
}
