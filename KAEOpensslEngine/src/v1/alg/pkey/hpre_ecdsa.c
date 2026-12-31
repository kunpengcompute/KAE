/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Huawei Technologies Co., Ltd. */

#include <openssl/engine.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include "hpre_sm2.h"
#include "../../async/async_task_queue.h"

static EC_KEY_METHOD *ecdsa_method;
static EVP_PKEY_METHOD *ecdsa_pkey_method;
KAE_QUEUE_POOL_HEAD_S *g_ecdsa_pool;

static int curve_bits(const EC_GROUP *group)
{
	if (!group)
		return 0;

	switch (EC_GROUP_get_curve_name(group)) {
	case NID_X9_62_prime256v1:
		return 256;
	case NID_secp384r1:
		return 384;
	case NID_secp521r1:
		return 521;
	default:
		return 0;
	}
}

/* UADK v1 has no P-256/P-384 IDs. Supply the actual group for all three curves. */
static void *ecdsa_session(hpre_ecc_engine_ctx_t *engine, const EC_GROUP *group, int bits)
{
	struct wcrypto_ecc_curve curve = {0};
	struct wd_dtb *params[] = {&curve.p, &curve.a, &curve.b, &curve.n, &curve.g.x, &curve.g.y};
	unsigned char values[6][SM2_MAX_KEY_BYTES];
	BIGNUM *bn[6] = {0};
	BN_CTX *ctx = BN_CTX_new();
	void *session = NULL;
	int i;

	if (!ctx)
		return NULL;
	BN_CTX_start(ctx);
	for (i = 0; i < 6; i++)
		if (!(bn[i] = BN_CTX_get(ctx)))
			goto done;
	if (!EC_GROUP_get_curve(group, bn[0], bn[1], bn[2], ctx) ||
	    !EC_GROUP_get_order(group, bn[3], ctx) ||
	    !EC_POINT_get_affine_coordinates(group, EC_GROUP_get0_generator(group), bn[4], bn[5], ctx))
		goto done;

	for (i = 0; i < 6; i++) {
		if (BN_num_bytes(bn[i]) > BITS_TO_BYTES(bits))
			goto done;
		params[i]->data = (char *)values[i];
		params[i]->bsize = BITS_TO_BYTES(bits);
		params[i]->dsize = BN_bn2bin(bn[i], values[i]);
	}

	engine->setup.cv.type = WCRYPTO_CV_CFG_PARAM;
	engine->setup.cv.cfg.pparam = &curve;
	engine->setup.key_bits = bits;
	engine->setup.rand.usr = (void *)EC_GROUP_get0_order(group);
	session = wcrypto_create_ecc_ctx(engine->qlist->kae_wd_queue, &engine->setup);
	engine->setup.cv.cfg.pparam = NULL;
done:
	BN_CTX_end(ctx);
	BN_CTX_free(ctx);
	return session;
}

static int ecdsa_open(hpre_ecc_engine_ctx_t *engine, EC_KEY *key, const unsigned char *dgst,
		      int len, struct wd_dtb *digest)
{
	const EC_GROUP *group = EC_KEY_get0_group(key);
	int bits = curve_bits(group);
	int width = BITS_TO_BYTES(bits);
	unsigned char *out = (unsigned char *)digest->data;
	KAE_QUEUE_DATA_NODE_S *node;
	int i;

	if (!bits || !dgst || len <= 0 || EC_GROUP_order_bits(group) != bits)
		return 0;

	/* ECDSA uses the leftmost order_bits, including a seven-bit shift for P-521. */
	digest->dsize = len < width ? len : width;
	memcpy(out, dgst, digest->dsize);
	if (bits == 521 && len >= width) {
		for (i = width - 1; i > 0; i--)
			out[i] = (out[i] >> 7) | (out[i - 1] << 1);
		out[0] >>= 7;
	}

	node = kae_get_node_from_pool(g_ecdsa_pool);
	if (!node)
		return 0;
	hpre_ecc_init(engine, node);
	engine->submit = wcrypto_do_ecdsa;
	engine->poll = wcrypto_ecdsa_poll;
	engine->wd_ctx = ecdsa_session(engine, group, bits);
	if (!engine->wd_ctx) {
		kae_put_node_to_pool(g_ecdsa_pool, node);
		return 0;
	}
	return 1;
}

static void ecdsa_close(hpre_ecc_engine_ctx_t *engine, struct wcrypto_ecc_op_data *op)
{
	if (op->in)
		wcrypto_del_ecc_in(engine->wd_ctx, op->in);
	if (op->out)
		wcrypto_del_ecc_out(engine->wd_ctx, op->out);
	wcrypto_del_ecc_ctx(engine->wd_ctx);
	kae_put_node_to_pool(g_ecdsa_pool, engine->qlist);
}

static int scalar_valid(const BIGNUM *value, const BIGNUM *order)
{
	return value && !BN_is_negative(value) && !BN_is_zero(value) && BN_cmp(value, order) < 0;
}

static ECDSA_SIG *ecdsa_sign(const unsigned char *dgst, int len, const BIGNUM *kinv,
			     const BIGNUM *pre_r, EC_KEY *key)
{
	ECDSA_SIG *(*sw)(const unsigned char *, int, const BIGNUM *, const BIGNUM *, EC_KEY *);
	struct wcrypto_ecc_op_data op = {.op_type = WCRYPTO_ECDSA_SIGN};
	hpre_ecc_engine_ctx_t engine = {0};
	char buf[SM2_MAX_KEY_BYTES];
	struct wd_dtb digest = {.data = buf, .bsize = sizeof(buf)};
	struct wd_dtb *r = NULL, *s = NULL;
	BIGNUM *br = NULL, *bs = NULL;
	const BIGNUM *order;
	ECDSA_SIG *sig = NULL;

	if (kinv || pre_r || !ecdsa_open(&engine, key, dgst, len, &digest))
		goto fallback;
	if (!hpre_ecc_set_private_key(engine.wd_ctx, key))
		goto done;
	op.in = wcrypto_new_ecdsa_sign_in(engine.wd_ctx, &digest, NULL);
	op.out = wcrypto_new_ecdsa_sign_out(engine.wd_ctx);
	if (!op.in || !op.out || !hpre_ecc_crypto(&op, &engine))
		goto done;

	wcrypto_get_ecdsa_sign_out_params(op.out, &r, &s);
	if (!r || !s || !r->data || !s->data || !r->dsize || !s->dsize ||
	    r->dsize > r->bsize || s->dsize > s->bsize ||
	    r->dsize > sizeof(buf) || s->dsize > sizeof(buf))
		goto done;
	br = BN_bin2bn((unsigned char *)r->data, r->dsize, NULL);
	bs = BN_bin2bn((unsigned char *)s->data, s->dsize, NULL);
	order = EC_GROUP_get0_order(EC_KEY_get0_group(key));
	if (scalar_valid(br, order) && scalar_valid(bs, order)) {
		sig = ECDSA_SIG_new();
		if (sig && ECDSA_SIG_set0(sig, br, bs)) {
			br = bs = NULL;
		} else {
			ECDSA_SIG_free(sig);
			sig = NULL;
		}
	}
done:
	BN_free(br);
	BN_free(bs);
	ecdsa_close(&engine, &op);
	if (sig)
		return sig;
fallback:
	EC_KEY_METHOD_get_sign(EC_KEY_OpenSSL(), NULL, NULL, &sw);
	return sw(dgst, len, kinv, pre_r, key);
}

static int ecdsa_verify(const unsigned char *dgst, int len, const ECDSA_SIG *sig, EC_KEY *key)
{
	int (*sw)(const unsigned char *, int, const ECDSA_SIG *, EC_KEY *);
	struct wcrypto_ecc_op_data op = {.op_type = WCRYPTO_ECDSA_VERIFY};
	hpre_ecc_engine_ctx_t engine = {0};
	char buf[3][SM2_MAX_KEY_BYTES];
	struct wd_dtb digest = {.data = buf[0], .bsize = sizeof(buf[0])};
	struct wd_dtb r = {.data = buf[1], .bsize = sizeof(buf[1])};
	struct wd_dtb s = {.data = buf[2], .bsize = sizeof(buf[2])};
	const BIGNUM *br, *bs, *order;
	int ret = -1;

	if (!sig || !ecdsa_open(&engine, key, dgst, len, &digest))
		goto fallback;
	order = EC_GROUP_get0_order(EC_KEY_get0_group(key));
	ECDSA_SIG_get0(sig, &br, &bs);
	if (!scalar_valid(br, order) || !scalar_valid(bs, order)) {
		ret = 0;
		goto done;
	}
	if (!hpre_ecc_set_public_key(engine.wd_ctx, key))
		goto done;
	r.dsize = BN_bn2bin(br, (unsigned char *)r.data);
	s.dsize = BN_bn2bin(bs, (unsigned char *)s.data);
	op.in = wcrypto_new_ecdsa_verf_in(engine.wd_ctx, &digest, &r, &s);
	if (op.in && hpre_ecc_crypto(&op, &engine))
		ret = 1;
	else if (op.status == WD_VERIFY_ERR)
		ret = 0;
done:
	ecdsa_close(&engine, &op);
	if (ret >= 0)
		return ret;
fallback:
	EC_KEY_METHOD_get_verify(EC_KEY_OpenSSL(), NULL, &sw);
	return sw(dgst, len, sig, key);
}

/* An explicit EVP engine can be used with a key loaded before ENGINE_init.
 * Keep the caller's EC_KEY and its method intact in that case. */
static EC_KEY *ecdsa_key(EVP_PKEY_CTX *ctx, size_t len)
{
	EVP_PKEY *pkey = EVP_PKEY_CTX_get0_pkey(ctx);
	EC_KEY *key = pkey ? EVP_PKEY_get0_EC_KEY(pkey) : NULL;
	const EVP_MD *md = NULL;
	EC_KEY *copy;

	if (!key || len > INT_MAX || EVP_PKEY_CTX_get_signature_md(ctx, &md) <= 0 ||
	    (md && len != (size_t)EVP_MD_size(md)))
		return NULL;
	if (EC_KEY_get_method(key) == ecdsa_method)
		return EC_KEY_up_ref(key) ? key : NULL;
	copy = EC_KEY_dup(key);
	if (copy && !EC_KEY_set_method(copy, ecdsa_method)) {
		EC_KEY_free(copy);
		return NULL;
	}
	return copy;
}

static int ecdsa_pkey_sign(EVP_PKEY_CTX *ctx, unsigned char *sig, size_t *siglen,
			   const unsigned char *dgst, size_t len)
{
	EC_KEY *key = ecdsa_key(ctx, len);
	unsigned int size;
	int ret = 1;

	if (!key)
		return 0;
	size = ECDSA_size(key);
	if (sig)
		ret = *siglen >= size && ECDSA_sign(0, dgst, len, sig, &size, key);
	if (ret)
		*siglen = size;
	EC_KEY_free(key);
	return ret;
}

static int ecdsa_pkey_verify(EVP_PKEY_CTX *ctx, const unsigned char *sig, size_t siglen,
			     const unsigned char *dgst, size_t len)
{
	EC_KEY *key = ecdsa_key(ctx, len);
	int ret;

	if (!key)
		return -1;
	ret = siglen <= INT_MAX ? ECDSA_verify(0, dgst, len, sig, siglen, key) : 0;
	EC_KEY_free(key);
	return ret;
}

EVP_PKEY_METHOD *hpre_ecdsa_pkey_meth(void)
{
	if (!ecdsa_pkey_method)
		return (EVP_PKEY_METHOD *)EVP_PKEY_meth_find(EVP_PKEY_EC);
	return ecdsa_pkey_method;
}

void hpre_ecdsa_free_pool(void)
{
	kae_queue_pool_destroy(g_ecdsa_pool, NULL);
	g_ecdsa_pool = NULL;
}

int hpre_ecdsa_init_pool(void)
{
	hpre_ecdsa_free_pool();
	g_ecdsa_pool = kae_init_queue_pool(WCRYPTO_ECDSA);
	return g_ecdsa_pool != NULL;
}

void hpre_destroy_ecdsa(void)
{
	/* OpenSSL releases the registered EVP_PKEY_METHOD on engine destruction. */
	ecdsa_pkey_method = NULL;
	EC_KEY_METHOD_free(ecdsa_method);
	ecdsa_method = NULL;
}

int hpre_bind_ecdsa(ENGINE *engine)
{
	const EC_KEY_METHOD *sw = EC_KEY_OpenSSL();
	const EVP_PKEY_METHOD *pkey = EVP_PKEY_meth_find(EVP_PKEY_EC);
	int (*sign)(int, const unsigned char *, int, unsigned char *, unsigned int *,
		    const BIGNUM *, const BIGNUM *, EC_KEY *);
	int (*setup)(EC_KEY *, BN_CTX *, BIGNUM **, BIGNUM **);
	int (*verify)(int, const unsigned char *, int, const unsigned char *, int, EC_KEY *);

	/* Keep OpenSSL's DER handling, key generation, and ECDH implementation. */
	ecdsa_method = EC_KEY_METHOD_new(sw);
	ecdsa_pkey_method = EVP_PKEY_meth_new(EVP_PKEY_EC, EVP_PKEY_FLAG_AUTOARGLEN);
	if (!ecdsa_method || !pkey || !ecdsa_pkey_method || !hpre_ecdsa_init_pool())
		goto fail;
	EVP_PKEY_meth_copy(ecdsa_pkey_method, pkey);
	EVP_PKEY_meth_set_sign(ecdsa_pkey_method, NULL, ecdsa_pkey_sign);
	EVP_PKEY_meth_set_verify(ecdsa_pkey_method, NULL, ecdsa_pkey_verify);
	EC_KEY_METHOD_get_sign(sw, &sign, &setup, NULL);
	EC_KEY_METHOD_get_verify(sw, &verify, NULL);
	EC_KEY_METHOD_set_sign(ecdsa_method, sign, setup, ecdsa_sign);
	EC_KEY_METHOD_set_verify(ecdsa_method, verify, ecdsa_verify);
	if (!ENGINE_set_EC(engine, ecdsa_method))
		goto fail;
	async_register_poll_fn_v1(ASYNC_TASK_WD_ECC, hpre_ecc_poll);
	return 1;
fail:
	EVP_PKEY_meth_free(ecdsa_pkey_method);
	hpre_destroy_ecdsa();
	hpre_ecdsa_free_pool();
	return 0;
}
