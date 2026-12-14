/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Huawei Technologies Co., Ltd. */

/*
 * Kunpeng v1, OpenSSL 1.1.1. Run from KAEOpensslEngine after building --enable-kae.
 * Each process binds the engine once. Only this test overrides device discovery
 * and the two digest calls needed for fault injection.
 *
 * export OPENSSL_ENGINES="$PWD/src/.libs" OPENSSL_CONF=/dev/null
 * cc -std=gnu11 -rdynamic -Isrc test/v1/engine_regression.c -L"$OPENSSL_ENGINES" \
 *    -Wl,-rpath,"$OPENSSL_ENGINES" -l:kae.so -lcrypto -lwd -pthread -o kae-v1-test
 * for t in soft eio busy delayed stalled stream; do ./kae-v1-test "$t" || exit 1; done
 * 920lite builds this separately with "PLATFORM=920lite sh test/func_test/build.sh board".
 */
#ifdef KAE_920LITE
#include <dlfcn.h>
#include <limits.h>
#endif
#include <stdatomic.h>
#include <unistd.h>
#include <openssl/err.h>
#include "v1/alg/digests/sec_digests.h"
#include "v1/async/async_task_queue.h"

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "line %d failed: %s\n", __LINE__, #expr); \
		ERR_print_errors_fp(stderr); \
		_Exit(1); \
	} \
} while (0)

static int no_devices;
#ifdef KAE_920LITE
static int device_queries;
#endif
static int submit_error;
static int submissions;
static atomic_uint polls;
static int stalled;

int wd_get_nosva_dev_num(const char *alg)
{
#ifdef KAE_920LITE
	device_queries++;
#endif
	return no_devices ? 0 : wd_get_available_dev_num(alg);
}

int wcrypto_do_digest(void *ctx, struct wcrypto_digest_op_data *op, void *tag)
{
	(void)ctx;
	(void)op;
	(void)tag;
	submissions++;
	return submit_error;
}

/* This queue has no real DMA request. Exercise the engine's registered poll callback. */
int wcrypto_digest_poll(struct wd_queue *q, unsigned int num)
{
	(void)q;
	(void)num;
	usleep(1000);
	return atomic_fetch_add(&polls, 1) >= 9 && !stalled;
}

static void test_soft(ENGINE *e)
{
#ifdef KAE_920LITE
	const int *nids = NULL;
	const int ciphers[] = {NID_aes_128_cbc, NID_aes_192_cbc, NID_aes_256_cbc,
		NID_aes_128_ofb128, NID_aes_192_ofb128, NID_aes_256_ofb128,
		NID_aes_128_gcm, NID_aes_192_gcm, NID_aes_256_gcm,
		NID_sm4_cbc, NID_sm4_ofb128, OBJ_sn2nid("SM4-GCM")};

	CHECK(device_queries > 0 && !ENGINE_get_EC(e) && ENGINE_get_RSA(e));
	CHECK(ENGINE_get_ciphers(e) && ENGINE_get_ciphers(e)(e, NULL, &nids, 0) == 12);
	for (size_t i = 0; i < sizeof(ciphers) / sizeof(ciphers[0]); i++)
		CHECK(ciphers[i] != NID_undef && ENGINE_get_cipher(e, ciphers[i]));
	CHECK(ENGINE_get_digests(e) && ENGINE_get_digests(e)(e, NULL, &nids, 0) == 2);
	CHECK(ENGINE_get_digest(e, NID_sm3) && ENGINE_get_digest(e, NID_sha256));
	CHECK(ENGINE_get_pkey_meths(e) && ENGINE_get_pkey_meths(e)(e, NULL, &nids, 0) == 4);
	CHECK(ENGINE_get_pkey_meth(e, EVP_PKEY_RSA) && ENGINE_get_pkey_meth(e, EVP_PKEY_SM2));
	CHECK(ENGINE_get_pkey_meth(e, EVP_PKEY_HMAC) && ENGINE_get_pkey_meth(e, EVP_PKEY_EC));
	CHECK(!ENGINE_get_digest(e, NID_md5) && !ENGINE_get_cipher(e, NID_aes_128_ctr));
	CHECK(!ENGINE_get_pkey_meth(e, EVP_PKEY_DH) && !ENGINE_get_pkey_meth(e, EVP_PKEY_DHX));
	ERR_clear_error();
#else
	EVP_MD_CTX *md = EVP_MD_CTX_new();
	EVP_CIPHER_CTX *cipher = EVP_CIPHER_CTX_new();
	int sha256, ccm;

	CHECK(md && cipher);
	sha256 = EVP_DigestInit_ex(md, EVP_sha256(), e);
	ccm = EVP_EncryptInit_ex(cipher, EVP_aes_128_ccm(), e, NULL, NULL);
	CHECK(sha256 && ccm);
	EVP_CIPHER_CTX_free(cipher);
	EVP_MD_CTX_free(md);
#endif
}

static void test_stream(ENGINE *e, const EVP_CIPHER *cipher, int encrypt)
{
	/* Cross the software threshold in both directions, including in-place decryption. */
	static const int chunks[] = {192, 192, 1, 500, 193, 17, 231, 1};
	unsigned char key[16] = {1}, iv[16] = {2};
	unsigned char buf[2048], ref[sizeof(buf)];
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int len = 0, pos = 0, n;
	size_t i;

	for (i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++)
		len += chunks[i];
	CHECK(ctx && len <= (int)sizeof(buf));
	for (int j = 0; j < len; j++)
		buf[j] = (unsigned char)j;
	CHECK(EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, encrypt));
	CHECK(EVP_CipherUpdate(ctx, ref, &n, buf, len) && n == len);
	CHECK(EVP_CipherFinal_ex(ctx, ref + len, &n) && !n);
	CHECK(EVP_CipherInit_ex(ctx, cipher, e, key, iv, encrypt));
	for (i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
		CHECK(EVP_CipherUpdate(ctx, buf + pos, &n, buf + pos, chunks[i]));
		CHECK(n == chunks[i] && !memcmp(buf + pos, ref + pos, n));
		pos += n;
	}
	CHECK(EVP_CipherFinal_ex(ctx, buf + len, &n) && !n);
	EVP_CIPHER_CTX_free(ctx);
}

static void test_copy(ENGINE *e, const EVP_MD *md)
{
	static unsigned char data[INPUT_CACHE_SIZE + 2];
	EVP_MD_CTX *ctx[2] = {EVP_MD_CTX_new(), EVP_MD_CTX_new()};
	sec_digest_priv_t *src, *dst;
	unsigned char digest[EVP_MAX_MD_SIZE], ref[EVP_MAX_MD_SIZE];
	unsigned int len, ref_len;
	int i;

	submissions = 0;
	CHECK(ctx[0] && ctx[1] && EVP_DigestInit_ex(ctx[0], md, e));
	CHECK(EVP_DigestUpdate(ctx[0], data, sizeof(data) - 1));
	CHECK(submit_error == -WD_EBUSY ? submissions > 1 : submissions == 1);
	CHECK(EVP_MD_CTX_copy_ex(ctx[1], ctx[0]));
	src = EVP_MD_CTX_md_data(ctx[0]);
	dst = EVP_MD_CTX_md_data(ctx[1]);
	CHECK(src->soft_ctx && dst->soft_ctx && src->soft_ctx != dst->soft_ctx);
	CHECK(!dst->e_digest_ctx && !dst->last_update_buff);

	/* Finalize and release the copy first, then keep using the original. */
	for (i = 1; i >= 0; i--) {
		data[sizeof(data) - 1] = 'a' + i;
		CHECK(EVP_DigestUpdate(ctx[i], data + sizeof(data) - 1, 1));
		CHECK(EVP_DigestFinal_ex(ctx[i], digest, &len));
		CHECK(EVP_Digest(data, sizeof(data), ref, &ref_len, md, NULL));
		CHECK(len == ref_len && !memcmp(digest, ref, len));
		EVP_MD_CTX_free(ctx[i]);
	}
}

static void start_poll(op_done_t *done)
{
	static KAE_QUEUE_DATA_NODE_S node;
	static digest_engine_ctx_t ctx = {.q_node = &node};

#ifdef KAE_920LITE
	/* Use the exact module already loaded by ENGINE_by_id, without a
	 * dependency on a versioned libtool soname in the deployment directory. */
	char path[PATH_MAX];
	const char *dir = getenv("OPENSSL_ENGINES");
	int length;
	void *module;
	__typeof__(&async_add_poll_task_v1) add_task;

	CHECK(dir && *dir);
	length = snprintf(path, sizeof(path), "%s/kae.so", dir);
	CHECK(length > 0 && (size_t)length < sizeof(path));
	module = dlopen(path, RTLD_NOW | RTLD_NOLOAD);
	CHECK(module);
	add_task = dlsym(module, "async_add_poll_task_v1");
	CHECK(add_task && add_task(&ctx, done, ASYNC_TASK_WD_DIGEST));
	dlclose(module);
#else
	CHECK(async_add_poll_task_v1(&ctx, done, ASYNC_TASK_WD_DIGEST));
#endif
	while (atomic_load(&polls) < 10)
		usleep(1000);
}

int main(int argc, char **argv)
{
	ENGINE *e;
	op_done_t done = {0};
	int delayed;

	CHECK(argc == 2);
	alarm(10);
	no_devices = !strcmp(argv[1], "soft");
	stalled = !strcmp(argv[1], "stalled");
	delayed = !strcmp(argv[1], "delayed");
	ENGINE_load_dynamic();
	e = ENGINE_by_id("kae");
	CHECK(e && ENGINE_init(e));
#ifdef KAE_920LITE
	CHECK(!ENGINE_get_DH(e) && OBJ_sn2nid("SM4-GCM") != NID_undef &&
	      ENGINE_get_pkey_meth(e, EVP_PKEY_HMAC));
#endif
	if (stalled || delayed) {
		start_poll(&done);
	} else if (no_devices) {
		test_soft(e);
	} else if (!strcmp(argv[1], "stream")) {
		for (int enc = 0; enc <= 1; enc++) {
#ifdef KAE_920LITE
			test_stream(e, EVP_aes_128_ofb(), enc);
			test_stream(e, EVP_sm4_ofb(), enc);
#else
			test_stream(e, EVP_aes_128_cfb(), enc);
			test_stream(e, EVP_sm4_cfb(), enc);
			test_stream(e, EVP_aes_128_ctr(), enc);
			test_stream(e, EVP_sm4_ctr(), enc);
#endif
		}
	} else {
		CHECK(!strcmp(argv[1], "eio") || !strcmp(argv[1], "busy"));
		submit_error = !strcmp(argv[1], "busy") ? -WD_EBUSY : -WD_EIO;
		test_copy(e, EVP_sm3());
#ifdef KAE_920LITE
		test_copy(e, EVP_sha256());
#else
		test_copy(e, EVP_md5());
#endif
	}
	ENGINE_finish(e);
	ENGINE_free(e);
	OPENSSL_cleanup();
	if (stalled)
		CHECK(!done.flag);
	if (delayed)
		CHECK(done.flag && done.verifyRst == 1);
	printf("PASS %s\n", argv[1]);
	return 0;
}
