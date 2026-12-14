/*
 * Copyright (c) 2026 Huawei Technologies Co., Ltd.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <arpa/inet.h>
#include <openssl/modes.h>
#include <openssl/evp.h>
#include <uadk/v1/wd_bmm.h>
#include "sec_ciphers_aead.h"
#include "sec_ciphers_wd.h"
#include "../../utils/engine_check.h"
#include "../../utils/engine_types.h"
#include "../../../utils/engine_log.h"
#include "../../async/async_event.h"
#include "../../async/async_task_queue.h"

#define GCM_IV_LEN 12
#define GCM_TAG_LEN 16
#define GCM_BLOCK_LEN 16
#define GCM_MIN_HW_TAG 8
#define GCM_MAX_BYTES ((UINT64_C(1) << 36) - 32)
#define GCM_CAPACITY (SEC_CIPHER_INPUT_SIZE + 2 * GCM_TAG_LEN)
#ifdef KAE_920LITE
/* Use a conservative POE transfer size without shrinking the DMA buffers. */
#define GCM_REQUEST_MAX_BYTES 2048U
#else
#define GCM_REQUEST_MAX_BYTES SEC_CIPHER_INPUT_SIZE
#endif
#define GCM_FLAGS (EVP_CIPH_GCM_MODE | EVP_CIPH_CUSTOM_IV | EVP_CIPH_FLAG_AEAD_CIPHER | \
		   EVP_CIPH_FLAG_CUSTOM_CIPHER | EVP_CIPH_ALWAYS_CALL_INIT | \
		   EVP_CIPH_CTRL_INIT | EVP_CIPH_CUSTOM_COPY)

struct aead_engine_ctx {
	KAE_QUEUE_DATA_NODE_S *node;
	struct wcrypto_aead_op_data op;
	void *wd_ctx;
	unsigned int used;
};

struct gcm_ctx {
	struct aead_engine_ctx *engine;
	GCM128_CONTEXT *sw;
	EVP_CIPHER_CTX *ecb;
	unsigned char key[32], iv[GCM_IV_LEN], tag[GCM_TAG_LEN];
	unsigned char tail_out[GCM_BLOCK_LEN];
	unsigned int keylen, taglen, aadlen;
	uint64_t datalen;
	bool sm4, encrypt, iv_set, finished, block_error;
};

KAE_QUEUE_POOL_HEAD_S *g_sec_aeads_qnode_pool;
static bool sm4_gcm_enabled = true;

void sec_sm4_gcm_set_enabled(int enabled)
{
	sm4_gcm_enabled = enabled != 0;
}

void wd_aead_free_engine_ctx(void *engine_ctx)
{
	struct aead_engine_ctx *engine = engine_ctx;
	void *pool;

	if (!engine)
		return;
	pool = engine->node->kae_queue_mem_pool;
	if (engine->op.in)
		kae_wd_free_blk(pool, engine->op.in);
	if (engine->op.out)
		kae_wd_free_blk(pool, engine->op.out);
	if (engine->op.iv)
		kae_wd_free_blk(pool, engine->op.iv);
	OPENSSL_free(engine);
}

static void sec_aead_cb(const void *msg, void *tag)
{
	const struct wcrypto_aead_msg *result = msg;
	struct aead_engine_ctx *engine = tag;

	if (!result || !engine)
		return;
	engine->op.status = result->result;
	if (result->out != engine->op.out ||
	    (engine->op.state != WCRYPTO_AEAD_MSG_FIRST && result->out_bytes != engine->op.out_bytes))
		engine->op.status = WD_IN_EPARA;
}

static struct aead_engine_ctx *gcm_acquire(struct gcm_ctx *priv)
{
	struct wcrypto_aead_ctx_setup setup = {
		.calg = priv->sm4 ? WCRYPTO_CIPHER_SM4 : WCRYPTO_CIPHER_AES,
		.cmode = WCRYPTO_CIPHER_GCM, .cb = sec_aead_cb,
		.br = {.alloc = kae_wd_alloc_blk, .free = kae_wd_free_blk,
		       .get_bufsize = wd_blksize,
		       .iova_map = kae_dma_map, .iova_unmap = kae_dma_unmap}
	};
	KAE_QUEUE_DATA_NODE_S *node = kae_get_node_from_pool(g_sec_aeads_qnode_pool);
	struct aead_engine_ctx *engine;

	if (!node)
		return NULL;
	setup.br.usr = node->kae_queue_mem_pool;
	engine = node->engine_ctx;
	if (!engine) {
		engine = OPENSSL_zalloc(sizeof(*engine));
		if (!engine)
			goto fail;
		engine->node = node;
		engine->op.in = kae_wd_alloc_blk(setup.br.usr, GCM_CAPACITY);
		engine->op.out = kae_wd_alloc_blk(setup.br.usr, GCM_CAPACITY);
		engine->op.iv = kae_wd_alloc_blk(setup.br.usr, 16);
		if (!engine->op.in || !engine->op.out || !engine->op.iv) {
			wd_aead_free_engine_ctx(engine);
			goto fail;
		}
		node->engine_ctx = engine;
	}
	engine->wd_ctx = wcrypto_create_aead_ctx(node->kae_wd_queue, &setup);
	if (!engine->wd_ctx)
		goto fail;
	if (wcrypto_set_aead_ckey(engine->wd_ctx, priv->key, priv->keylen)) {
		wcrypto_del_aead_ctx(engine->wd_ctx);
		engine->wd_ctx = NULL;
		goto fail;
	}
	memset(engine->op.iv, 0, 16);
	memcpy(engine->op.iv, priv->iv, GCM_IV_LEN);
	engine->used = 0;
	return engine;
fail:
	kae_put_node_to_pool(g_sec_aeads_qnode_pool, node);
	return NULL;
}

static void gcm_release(struct gcm_ctx *priv)
{
	struct aead_engine_ctx *engine = priv->engine;

	if (!engine)
		return;
	wcrypto_del_aead_ctx(engine->wd_ctx);
	engine->wd_ctx = NULL;
	/* The same DMA buffers serve every slice, regardless of the stream length. */
	OPENSSL_cleanse(engine->op.in, engine->used + GCM_TAG_LEN);
	OPENSSL_cleanse(engine->op.out, engine->used + GCM_TAG_LEN);
	OPENSSL_cleanse(priv->tail_out, sizeof(priv->tail_out));
	kae_put_node_to_pool(g_sec_aeads_qnode_pool, engine->node);
	priv->engine = NULL;
}

int sec_aead_engine_ctx_poll(void *engine_ctx)
{
	struct aead_engine_ctx *ctx = engine_ctx;

	return wcrypto_aead_poll(ctx->node->kae_wd_queue, 1);
}

static int gcm_submit(struct aead_engine_ctx *engine)
{
	op_done_t done;
	int ret, tries = 0;
	bool async;
	void *out = engine->op.out;
	unsigned int expected = engine->op.out_bytes;

	async_init_op_done_v1(&done);
	async = done.job && kae_is_async_enabled() && async_setup_async_event_notification_v1(0);
	/* v1 can advance the byte count before sending a MIDDLE or END request. */
	do {
		ret = wcrypto_do_aead(engine->wd_ctx, &engine->op, async ? engine : NULL);
	} while (ret == -WD_EBUSY && ++tries < 5 &&
		 (engine->op.state == WCRYPTO_AEAD_MSG_BLOCK || engine->op.state == WCRYPTO_AEAD_MSG_FIRST));
	if (ret && engine->op.status == INT_MIN)
		engine->op.status = ret;

	if (!ret && async) {
		if (async_add_poll_task_v1(engine, &done, ASYNC_TASK_WD_AEAD)) {
			do {
				ret = async_pause_job_v1(done.job, ASYNC_STATUS_OK);
			} while (!done.flag || ASYNC_CHK_JOB_RESUMED_UNEXPECTEDLY(ret));
			ret = done.verifyRst;
		} else {
			/* A submitted request owns its DMA buffers until completion. */
			do {
				ret = sec_aead_engine_ctx_poll(engine);
			} while (!ret);
		}
		ret = ret > 0 ? 0 : -WD_EINVAL;
	}
	if (async && ret)
		async_clear_async_event_notification_v1();
	async_cleanup_op_done_v1(&done);
	/* Synchronous completion also writes back the output address and size.
	 * FIRST only uses the output as scratch space. */
	if (engine->op.out != out) {
		engine->op.out = out;
		engine->op.status = WD_IN_EPARA;
		return 0;
	}
	return !ret && engine->op.status == WD_SUCCESS &&
	       (engine->op.state == WCRYPTO_AEAD_MSG_FIRST || engine->op.out_bytes == expected);
}

/* OpenSSL's generic GCM uses the same ECB primitive as the software reference.
 * Neither ECB method is registered by the 920Lite engine. */
static void gcm_block(const unsigned char *in, unsigned char *out, const void *key)
{
	struct gcm_ctx *priv = (struct gcm_ctx *)key;
	int len;

	if (!EVP_EncryptUpdate(priv->ecb, out, &len, in, 16) || len != 16)
		priv->block_error = true;
}

static int gcm_sw_update(struct gcm_ctx *priv, unsigned char *out, const unsigned char *in, size_t len)
{
	int ret;

	if (!out)
		ret = CRYPTO_gcm128_aad(priv->sw, in, len);
	else if (priv->encrypt)
		ret = CRYPTO_gcm128_encrypt(priv->sw, in, out, len);
	else
		ret = CRYPTO_gcm128_decrypt(priv->sw, in, out, len);
	return !ret && !priv->block_error;
}

static int gcm_init_ecb(struct gcm_ctx *priv)
{
	const EVP_CIPHER *block;

	if (priv->ecb)
		return !priv->block_error;
	if (priv->sm4)
#ifdef KAE_GMSSL
		block = EVP_sms4_ecb();
#else
		block = EVP_sm4_ecb();
#endif
	else if (priv->keylen == 16)
		block = EVP_aes_128_ecb();
	else if (priv->keylen == 24)
		block = EVP_aes_192_ecb();
	else
		block = EVP_aes_256_ecb();
	priv->ecb = EVP_CIPHER_CTX_new();
	if (!priv->ecb || !EVP_EncryptInit_ex(priv->ecb, block, NULL, priv->key, NULL) ||
	    !EVP_CIPHER_CTX_set_padding(priv->ecb, 0))
		return 0;
	return 1;
}

/* Only enter this path before submitting any payload. A failed stream must
 * never be silently restarted or authenticated against just the last slice. */
static int gcm_use_software(struct gcm_ctx *priv)
{
	if (priv->datalen || !gcm_init_ecb(priv))
		return 0;
	priv->sw = CRYPTO_gcm128_new(priv, gcm_block);
	if (!priv->sw)
		return 0;
	CRYPTO_gcm128_setiv(priv->sw, priv->iv, sizeof(priv->iv));
	if (priv->aadlen && !gcm_sw_update(priv, NULL, priv->engine->op.in, priv->aadlen))
		return 0;
	gcm_release(priv);
	return !priv->block_error;
}

static void gcm_reset(struct gcm_ctx *priv)
{
	gcm_release(priv);
	if (priv->sw)
		CRYPTO_gcm128_release(priv->sw);
	EVP_CIPHER_CTX_free(priv->ecb);
	priv->sw = NULL;
	priv->ecb = NULL;
	priv->aadlen = priv->datalen = priv->taglen = 0;
	priv->finished = priv->block_error = false;
}

static int sec_gcm_init(EVP_CIPHER_CTX *ctx, const unsigned char *key,
			const unsigned char *iv, int enc)
{
	struct gcm_ctx *priv = EVP_CIPHER_CTX_get_cipher_data(ctx);

	/* EVP can reuse this engine's context for the same NID. Reset the
	 * previous message, but keep a tag set between the two Init calls. */
	if (priv->sw || priv->engine || priv->finished || (!key && !iv))
		gcm_reset(priv);
	priv->encrypt = enc;
	if (!key && !iv) {
		priv->iv_set = false;
		return 1;
	}
	switch (EVP_CIPHER_CTX_nid(ctx)) {
	case NID_aes_128_gcm:
	case NID_aes_192_gcm:
	case NID_aes_256_gcm:
		priv->sm4 = false;
		break;
	default:
		priv->sm4 = true;
	}
	if (key) {
		priv->keylen = EVP_CIPHER_CTX_key_length(ctx);
		if (priv->keylen > sizeof(priv->key))
			return 0;
		memcpy(priv->key, key, priv->keylen);
	}
	if (iv) {
		memcpy(priv->iv, iv, sizeof(priv->iv));
		priv->iv_set = true;
	}
	return 1;
}

static int sec_gcm_cleanup(EVP_CIPHER_CTX *ctx)
{
	struct gcm_ctx *priv = EVP_CIPHER_CTX_get_cipher_data(ctx);

	gcm_reset(priv);
	OPENSSL_cleanse(priv, sizeof(*priv));
	return 1;
}

static int sec_gcm_ctrl(EVP_CIPHER_CTX *ctx, int type, int arg, void *ptr)
{
	struct gcm_ctx *priv = EVP_CIPHER_CTX_get_cipher_data(ctx);

	switch (type) {
	case EVP_CTRL_INIT:
		return 1;
	case EVP_CTRL_COPY:
		/* EVP has shallow-copied the pointers. Do not share queue ownership. */
		if (priv->engine || priv->sw || priv->ecb) {
			memset(EVP_CIPHER_CTX_get_cipher_data(ptr), 0, sizeof(*priv));
			return 0;
		}
		return 1;
#ifdef EVP_CTRL_GET_IVLEN
	case EVP_CTRL_GET_IVLEN:
		*(int *)ptr = GCM_IV_LEN;
		return 1;
#endif
	case EVP_CTRL_GCM_SET_IVLEN:
		return arg == GCM_IV_LEN;
	case EVP_CTRL_GCM_GET_TAG:
		if (!priv->encrypt || !priv->finished || !ptr || arg <= 0 || arg > GCM_TAG_LEN)
			return 0;
		memcpy(ptr, priv->tag, arg);
		return 1;
	case EVP_CTRL_GCM_SET_TAG:
		if (EVP_CIPHER_CTX_encrypting(ctx) || priv->finished || !ptr || arg <= 0 || arg > GCM_TAG_LEN)
			return 0;
		if (priv->engine && priv->datalen && arg < GCM_MIN_HW_TAG) {
			priv->taglen = 0;
			return 0;
		}
		priv->taglen = arg;
		memcpy(priv->tag, ptr, arg);
		return 1;
	default:
		return -1;
	}
}

/* The v1 stream keeps the counter and GHASH accumulator in one AEAD session.
 * FIRST takes AAD only. END takes the original AAD length, not an AAD prefix. */
static int gcm_request(struct gcm_ctx *priv, enum wcrypto_aead_msg_state state,
		       unsigned int bytes, unsigned int assoc)
{
	struct aead_engine_ctx *engine = priv->engine;
	struct wcrypto_aead_op_data *op = &engine->op;
	bool last = state == WCRYPTO_AEAD_MSG_END || state == WCRYPTO_AEAD_MSG_BLOCK;
	unsigned int prefix = state == WCRYPTO_AEAD_MSG_FIRST || state == WCRYPTO_AEAD_MSG_BLOCK ? assoc : 0;
	unsigned int auth = last && !priv->encrypt ? priv->taglen : GCM_TAG_LEN;

	op->status = INT_MIN;
	if (prefix + bytes > engine->used)
		engine->used = prefix + bytes;
	/* Keep all 128 bits of the running MAC until the actual tag size is known. */
	if ((state == WCRYPTO_AEAD_MSG_FIRST || state == WCRYPTO_AEAD_MSG_BLOCK || auth != GCM_TAG_LEN) &&
	    wcrypto_aead_setauthsize(engine->wd_ctx, auth))
		return 0;
	if (last && !priv->encrypt)
		memcpy((unsigned char *)op->in + prefix + bytes, priv->tag, auth);
	op->state = state;
	op->op_type = priv->encrypt ? WCRYPTO_CIPHER_ENCRYPTION_DIGEST : WCRYPTO_CIPHER_DECRYPTION_DIGEST;
	op->iv_bytes = GCM_IV_LEN;
	op->assoc_size = assoc;
	op->in_bytes = bytes;
	op->out_bytes = prefix + bytes;
	if (priv->encrypt && state != WCRYPTO_AEAD_MSG_MIDDLE)
		op->out_bytes += auth;
	op->out_buf_bytes = GCM_CAPACITY;
	return gcm_submit(engine);
}

static int gcm_first(struct gcm_ctx *priv)
{
	unsigned int assoc = priv->aadlen;

	/* v1 BD3 rejects an empty FIRST. A zero block preserves the initial
	 * GHASH state. Keep priv->aadlen unchanged for END. */
	if (!assoc) {
		memset(priv->engine->op.in, 0, GCM_BLOCK_LEN);
		assoc = GCM_BLOCK_LEN;
	}
	return gcm_request(priv, WCRYPTO_AEAD_MSG_FIRST, 0, assoc);
}

/* EVP must return even a partial block immediately. Obtain E_K(counter)
 * with a single CBC block and zero IV, using the existing v1 cipher queue.
 * The original bytes stay in the AEAD input until MIDDLE or END. */
static int gcm_tail_mask(struct gcm_ctx *priv)
{
	unsigned char counter[GCM_BLOCK_LEN], zero[GCM_BLOCK_LEN] = {0};
	/* For a 96-bit IV, J0 ends in 1 and the first payload counter ends in 2. */
	uint32_t index = htonl((uint32_t)(priv->datalen / GCM_BLOCK_LEN + 2));
	cipher_priv_ctx_t cipher = {
		.encrypt = OPENSSL_ENCRYPTION,
		.c_alg = priv->sm4 ? WCRYPTO_CIPHER_SM4 : WCRYPTO_CIPHER_AES,
		.c_mode = WCRYPTO_CIPHER_CBC, .key = priv->key, .key_len = priv->keylen,
		.iv = zero, .iv_len = sizeof(zero),
		.in = counter, .out = priv->tail_out, .do_cipher_len = sizeof(counter)
	};
	cipher_engine_ctx_t *engine;
	int ok;

	memcpy(counter, priv->iv, GCM_IV_LEN);
	memcpy(counter + GCM_IV_LEN, &index, sizeof(index));
	engine = wd_ciphers_get_engine_ctx(&cipher);
	if (engine) {
		wd_ciphers_set_input_data(engine);
		ok = wd_ciphers_do_crypto_impl(engine) == KAE_SUCCESS &&
		     engine->op_data.out_bytes == GCM_BLOCK_LEN;
		if (ok)
			wd_ciphers_get_output_data(engine);
		OPENSSL_cleanse(engine->op_data.out, GCM_BLOCK_LEN);
		wd_ciphers_put_engine_ctx(engine);
		if (ok)
			return 1;
	}

	/* An independent cipher queue may be unavailable. Only the single
	 * counter block needs a software primitive, not the AEAD stream. */
	if (!gcm_init_ecb(priv))
		return 0;
	gcm_block(counter, priv->tail_out, priv);
	return !priv->block_error;
}

static int gcm_update(struct gcm_ctx *priv, unsigned char *out, const unsigned char *in, size_t len)
{
	unsigned char *src = priv->engine->op.in;
	unsigned char *dst = priv->engine->op.out;
	unsigned int pending = priv->datalen % GCM_BLOCK_LEN;
	unsigned int bytes, take, i;

	while (pending + len >= GCM_BLOCK_LEN) {
		bytes = pending + len > GCM_REQUEST_MAX_BYTES ? GCM_REQUEST_MAX_BYTES : pending + len;
		bytes -= bytes % GCM_BLOCK_LEN;
		take = bytes - pending;
		memcpy(src + pending, in, take);
		if (!gcm_request(priv, WCRYPTO_AEAD_MSG_MIDDLE, bytes, 0) ||
		    (pending && CRYPTO_memcmp(priv->tail_out, dst, pending)))
			return 0;

		memcpy(out, dst + pending, take);
		priv->datalen += take;
		pending = 0;
		in += take;
		out += take;
		len -= take;
	}
	if (!len)
		return 1;

	if (!pending && !gcm_tail_mask(priv))
		return 0;
	/* Preserve the input before writing in place. tail_out holds the emitted
	 * prefix followed by the remaining keystream until this block is complete. */
	memcpy(src + pending, in, len);
	for (i = 0; i < len; i++) {
		priv->tail_out[pending + i] ^= src[pending + i];
		out[i] = priv->tail_out[pending + i];
	}
	priv->datalen += len;
	return 1;
}

static int gcm_final(struct gcm_ctx *priv)
{
	unsigned int tail = priv->datalen % GCM_BLOCK_LEN;
	unsigned char *dst = priv->engine->op.out;

	if (priv->datalen) {
		if (!gcm_request(priv, WCRYPTO_AEAD_MSG_END, tail, priv->aadlen) ||
		    (tail && CRYPTO_memcmp(priv->tail_out, dst, tail)))
			return 0;
		dst += tail;
	} else {
		/* Empty messages and AAD-only messages need no stream. */
		if (!gcm_request(priv, WCRYPTO_AEAD_MSG_BLOCK, 0, priv->aadlen))
			return 0;
		dst += priv->aadlen;
	}
	if (priv->encrypt)
		memcpy(priv->tag, dst, GCM_TAG_LEN);
	return 1;
}

static int sec_gcm_cipher(EVP_CIPHER_CTX *ctx, unsigned char *out, const unsigned char *in, size_t len)
{
	struct gcm_ctx *priv = EVP_CIPHER_CTX_get_cipher_data(ctx);

	if (!priv->iv_set || !priv->keylen || priv->finished || len > INT_MAX)
		return -1;
	if (in && !len)
		return 0;
	if (!in && !priv->encrypt && !priv->taglen)
		goto fail;
	if (in && out && len > GCM_MAX_BYTES - priv->datalen)
		goto fail;
	if (!priv->engine && !priv->sw && (!priv->sm4 || sm4_gcm_enabled))
		priv->engine = gcm_acquire(priv);

	if (in && !out && priv->engine) {
		if (priv->datalen)
			goto fail;
		/* FIRST and BLOCK carry all AAD in one request. Leave room for the tag. */
		if (len <= UINT16_MAX - priv->aadlen &&
		    priv->aadlen + len + GCM_TAG_LEN <= GCM_REQUEST_MAX_BYTES) {
			memcpy((unsigned char *)priv->engine->op.in + priv->aadlen, in, len);
			priv->aadlen += len;
			priv->engine->used = priv->aadlen;
			return len;
		}
		if (!gcm_use_software(priv))
			goto fail;
	}

	if (!priv->sw && !priv->datalen) {
		bool use_hw = priv->engine && (!priv->taglen || priv->taglen >= GCM_MIN_HW_TAG);

		if (use_hw && in)
			use_hw = gcm_first(priv);
		if (!use_hw && !gcm_use_software(priv))
			goto fail;
	}
	if (in) {
		if (priv->sw) {
			if (!gcm_sw_update(priv, out, in, len))
				goto fail;
		} else if (!gcm_update(priv, out, in, len)) {
			goto fail;
		}
		return len;
	}

	if (priv->sw) {
		if (priv->encrypt)
			CRYPTO_gcm128_tag(priv->sw, priv->tag, GCM_TAG_LEN);
		else if (CRYPTO_gcm128_finish(priv->sw, priv->tag, priv->taglen))
			goto fail;
		if (priv->block_error)
			goto fail;
	} else if (!gcm_final(priv)) {
		goto fail;
	}
	gcm_release(priv);
	priv->finished = true;
	priv->iv_set = false;
	return 0;
fail:
	gcm_reset(priv);
	priv->iv_set = false;
	return -1;
}

EVP_CIPHER *sec_ciphers_set_gcm_method(int nid, int keylen)
{
	EVP_CIPHER *cipher = EVP_CIPHER_meth_new(nid, 1, keylen);

	if (!cipher || !EVP_CIPHER_meth_set_iv_length(cipher, GCM_IV_LEN) ||
	    !EVP_CIPHER_meth_set_flags(cipher, GCM_FLAGS) ||
	    !EVP_CIPHER_meth_set_impl_ctx_size(cipher, sizeof(struct gcm_ctx)) ||
	    !EVP_CIPHER_meth_set_init(cipher, sec_gcm_init) ||
	    !EVP_CIPHER_meth_set_do_cipher(cipher, sec_gcm_cipher) ||
	    !EVP_CIPHER_meth_set_cleanup(cipher, sec_gcm_cleanup) ||
	    !EVP_CIPHER_meth_set_ctrl(cipher, sec_gcm_ctrl)) {
		EVP_CIPHER_meth_free(cipher);
		return NULL;
	}
	return cipher;
}

KAE_QUEUE_POOL_HEAD_S *wd_aead_get_qnode_pool(void)
{
	return g_sec_aeads_qnode_pool;
}

int wd_aead_init_qnode_pool(void)
{
	wd_aead_uninit_qnode_pool();
	g_sec_aeads_qnode_pool = kae_init_queue_pool(WCRYPTO_AEAD);
	return g_sec_aeads_qnode_pool ? KAE_SUCCESS : KAE_FAIL;
}

void wd_aead_uninit_qnode_pool(void)
{
	kae_queue_pool_destroy(g_sec_aeads_qnode_pool, wd_aead_free_engine_ctx);
	g_sec_aeads_qnode_pool = NULL;
}
