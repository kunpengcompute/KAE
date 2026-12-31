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

#include "sec_ciphers.h"
#include "sec_ciphers_soft.h"
#include "sec_ciphers_utils.h"
#include "sec_ciphers_wd.h"
#include "sec_ciphers_aead.h"

#include "../../utils/engine_check.h"
#include "../../utils/engine_types.h"
#include "../../../utils/engine_log.h"
#include "../../../utils/engine_utils.h"
#include "../../async/async_callback.h"
#include "../../async/async_event.h"
#include "../../async/async_task_queue.h"

#ifdef KAE_ASM
#include "asm/ce_sm4.h"
#endif

struct cipher_info {
	int nid;
	int blocksize;
	int keylen;
	int ivlen;
	int flags;
	int is_enabled;
	EVP_CIPHER *cipher;
};
typedef struct cipher_info cipher_info_t;

static cipher_info_t g_sec_ciphers_info[] = {
#ifdef KAE_920LITE
	/* Resolve this entry's dynamic NID before publishing the table to OpenSSL. */
	[0] = {NID_undef, 1, 16, 12, EVP_CIPH_GCM_MODE, 1, NULL},
#else
	{NID_aes_128_ecb, 16, 16, 0, EVP_CIPH_ECB_MODE, 1, NULL},
	{NID_aes_192_ecb, 16, 24, 0, EVP_CIPH_ECB_MODE, 1, NULL},
	{NID_aes_256_ecb, 16, 32, 0, EVP_CIPH_ECB_MODE, 1, NULL},
#endif
	{NID_aes_128_cbc, 16, 16, 16, EVP_CIPH_CBC_MODE, 1, NULL},
	{NID_aes_192_cbc, 16, 24, 16, EVP_CIPH_CBC_MODE, 1, NULL},
	{NID_aes_256_cbc, 16, 32, 16, EVP_CIPH_CBC_MODE, 1, NULL},
#ifndef KAE_920LITE
	{NID_aes_128_ctr, 1, 16, 16, EVP_CIPH_CTR_MODE, 1, NULL},
	{NID_aes_192_ctr, 1, 24, 16, EVP_CIPH_CTR_MODE, 1, NULL},
	{NID_aes_256_ctr, 1, 32, 16, EVP_CIPH_CTR_MODE, 1, NULL},
	{NID_aes_128_xts, 1, 32, 16, EVP_CIPH_XTS_MODE | EVP_CIPH_CUSTOM_IV, 1, NULL},
	{NID_aes_256_xts, 1, 64, 16, EVP_CIPH_XTS_MODE | EVP_CIPH_CUSTOM_IV, 1, NULL},
#endif
	{NID_aes_128_gcm, 16, 16, 12, EVP_CIPH_GCM_MODE, 0, NULL},
	{NID_aes_192_gcm, 16, 24, 12, EVP_CIPH_GCM_MODE, 0, NULL},
	{NID_aes_256_gcm, 16, 32, 12, EVP_CIPH_GCM_MODE, 0, NULL},
	{NID_aes_128_ofb128, 1, 16, 16, EVP_CIPH_OFB_MODE, 1, NULL},
	{NID_aes_192_ofb128, 1, 24, 16, EVP_CIPH_OFB_MODE, 1, NULL},
	{NID_aes_256_ofb128, 1, 32, 16, EVP_CIPH_OFB_MODE, 1, NULL},
#ifndef KAE_920LITE
	{NID_aes_128_cfb128, 1, 16, 16, EVP_CIPH_CFB_MODE, 1, NULL},
	{NID_aes_192_cfb128, 1, 24, 16, EVP_CIPH_CFB_MODE, 1, NULL},
	{NID_aes_256_cfb128, 1, 32, 16, EVP_CIPH_CFB_MODE, 1, NULL},
#endif
#ifdef KAE_GMSSL
    {NID_sms4_ctr, 1, 16, 16, EVP_CIPH_CTR_MODE, 1, NULL},
    {NID_sms4_cbc, 16, 16, 16, EVP_CIPH_CBC_MODE | EVP_CIPH_FLAG_DEFAULT_ASN1, 1, NULL},
    {NID_sms4_ofb128, 1, 16, 16, EVP_CIPH_OFB_MODE, 1, NULL},
    {NID_sms4_ecb, 16, 16, 0, EVP_CIPH_ECB_MODE, 1, NULL},
	{NID_sms4_gcm, 1, 16, 12, EVP_CIPH_GCM_MODE, 1, NULL}, // gmssl-gcm是软优化，参数调用
#else
#ifndef KAE_920LITE
	{NID_sm4_ctr, 1, 16, 16, EVP_CIPH_CTR_MODE, 1, NULL},
#endif
	{NID_sm4_cbc, 16, 16, 16, EVP_CIPH_CBC_MODE | EVP_CIPH_FLAG_DEFAULT_ASN1, 1, NULL},
	{NID_sm4_ofb128, 1, 16, 16, EVP_CIPH_OFB_MODE, 1, NULL},
#ifndef KAE_920LITE
	{NID_sm4_cfb128, 1, 16, 16, EVP_CIPH_CFB_MODE, 1, NULL},
	{NID_sm4_ecb, 16, 16, 0, EVP_CIPH_ECB_MODE, 1, NULL},
#endif
#endif
};

#define CIPHERS_COUNT (BLOCKSIZES_OF(g_sec_ciphers_info))

#ifdef KAE_920LITE
static cipher_info_t *const sm4_gcm = &g_sec_ciphers_info[0];
static int sm4_gcm_registered;

static int sec_register_sm4_gcm(void)
{
	cipher_info_t *info = sm4_gcm;

	info->nid = OBJ_sn2nid("SM4-GCM");
	if (info->nid == NID_undef)
		info->nid = OBJ_create("1.2.156.10197.1.104.8", "SM4-GCM", "sm4-gcm");
	if (info->nid == NID_undef)
		return 0;
	if (!info->cipher)
		info->cipher = sec_ciphers_set_gcm_method(info->nid, info->keylen);
	if (!info->cipher)
		return 0;
	if (!EVP_get_cipherbyname("SM4-GCM")) {
		if (!EVP_add_cipher(info->cipher))
			return 0;
		sm4_gcm_registered = 1;
	}
	return 1;
}
#endif

static int g_known_cipher_nids[CIPHERS_COUNT];
static pthread_once_t cipher_nids_once = PTHREAD_ONCE_INIT;

static void sec_init_cipher_nids(void)
{
	unsigned int i;

	for (i = 0; i < CIPHERS_COUNT; i++)
		g_known_cipher_nids[i] = g_sec_ciphers_info[i].nid;
}

#define SEC_CIPHERS_RETURN_FAIL_IF(cond, mesg, ret) \
	do { \
		if (unlikely(cond)) { \
			US_ERR(mesg); \
				return (ret); \
		} \
	} while (0)

#define SEC_CIPHERS_GOTO_FAIL_IF(cond, mesg, tag) \
	do { \
		if (unlikely(cond)) { \
			US_ERR(mesg); \
				goto tag; \
		} \
	} while (0)

static int sec_ciphers_init(EVP_CIPHER_CTX *ctx, const unsigned char *key, const unsigned char *iv, int encrypt);
static int sec_ciphers_do_cipher(EVP_CIPHER_CTX *ctx, unsigned char *out, const unsigned char *in, size_t inl);
static int sec_ciphers_cleanup(EVP_CIPHER_CTX *ctx);
static int sec_ciphers_priv_ctx_cleanup(EVP_CIPHER_CTX *ctx);
static int sec_ciphers_is_check_valid(EVP_CIPHER_CTX *ctx, cipher_priv_ctx_t *priv_ctx);
static int sec_ciphers_async_do_crypto(cipher_engine_ctx_t *e_cipher_ctx, op_done_t *op_done);

void sec_ciphers_set_enabled(int nid, int enabled)
{
	unsigned int i = 0;

#ifdef KAE_920LITE
	/* SM4-GCM has its own software fallback, including direct lookup by name. */
	if (nid == sm4_gcm->nid) {
		sec_sm4_gcm_set_enabled(enabled);
		return;
	}
#endif
	for (i = 0; i < CIPHERS_COUNT; i++) {
		if (g_sec_ciphers_info[i].nid == nid)
			g_sec_ciphers_info[i].is_enabled = enabled;
	}
}

static int sec_ciphers_sync_do_crypto(EVP_CIPHER_CTX *ctx, cipher_engine_ctx_t *e_cipher_ctx,
		cipher_priv_ctx_t *priv_ctx);

static int sec_ciphers_init_priv_ctx(cipher_priv_ctx_t *priv_ctx, EVP_CIPHER_CTX *ctx,
		const unsigned char *key, const unsigned char *iv)
{
	int nid = 0;
	int ret = KAE_FAIL;

	SEC_CIPHERS_RETURN_FAIL_IF(ctx == NULL || priv_ctx == NULL, "null ctx or priv ctx", KAE_FAIL);

	// init encrypt of private ctx
	if (priv_ctx->e_cipher_ctx) {
		wd_ciphers_put_engine_ctx(priv_ctx->e_cipher_ctx);
		priv_ctx->e_cipher_ctx = NULL;
	}
	priv_ctx->encrypt = EVP_CIPHER_CTX_encrypting(ctx);
	// init offset of private ctx
	priv_ctx->offset = 0;
	// init key of private ctx
	if (priv_ctx->key == NULL) {
		priv_ctx->key = (uint8_t *)kae_malloc(EVP_CIPHER_CTX_key_length(ctx));
		SEC_CIPHERS_GOTO_FAIL_IF(priv_ctx->key == NULL, "malloc key failed", ERR);
	}

	kae_memcpy(priv_ctx->key, key, EVP_CIPHER_CTX_key_length(ctx));
	priv_ctx->key_len = EVP_CIPHER_CTX_key_length(ctx);

	// init iv of private ctx
	if (priv_ctx->iv == NULL) {
		priv_ctx->iv = (uint8_t *)kae_malloc(EVP_CIPHER_CTX_iv_length(ctx));
		SEC_CIPHERS_GOTO_FAIL_IF(priv_ctx->iv == NULL, "malloc iv failed.", ERR);
	}
	if (iv != NULL)
		kae_memcpy(priv_ctx->iv, iv, EVP_CIPHER_CTX_iv_length(ctx));
	else
		kae_memcpy(priv_ctx->iv, EVP_CIPHER_CTX_iv_noconst(ctx), EVP_CIPHER_CTX_iv_length(ctx));

	priv_ctx->iv_len = EVP_CIPHER_CTX_iv_length(ctx);

	if (priv_ctx->next_iv == NULL) {
		priv_ctx->next_iv = (uint8_t *)kae_malloc(priv_ctx->iv_len);
		SEC_CIPHERS_GOTO_FAIL_IF(priv_ctx->next_iv == NULL, "malloc next iv failed.", ERR);
	}

	// init cipher mode and alg of private ctx
	nid = EVP_CIPHER_CTX_nid(ctx);
	priv_ctx->c_mode = sec_ciphers_get_cipher_mode(nid);
	priv_ctx->c_alg = sec_ciphers_get_cipher_alg(nid);
	SEC_CIPHERS_GOTO_FAIL_IF(priv_ctx->c_mode == NO_C_MODE || priv_ctx->c_alg == NO_C_ALG,
			"unsupport the cipher nid", ERR);

	if (priv_ctx->ecb_encryto == NULL && priv_ctx->c_mode == XTS) {
		// set XTS PARAM
		priv_ctx->ecb_encryto = (xts_ecb_data *)kae_malloc(sizeof(xts_ecb_data));
		SEC_CIPHERS_GOTO_FAIL_IF(priv_ctx->ecb_encryto == NULL, "malloc ecb ctx", ERR);

		priv_ctx->ecb_encryto->ecb_ctx = EVP_CIPHER_CTX_new();
		priv_ctx->ecb_encryto->key2_len = priv_ctx->key_len >> 1;
		priv_ctx->ecb_encryto->key2 = (uint8_t *)kae_malloc(priv_ctx->key_len >> 1);
		priv_ctx->ecb_encryto->encryto_iv = (uint8_t *)kae_malloc(priv_ctx->iv_len);
		priv_ctx->ecb_encryto->iv_out = (uint8_t *)kae_malloc(priv_ctx->iv_len);
		if (priv_ctx->ecb_encryto->ecb_ctx == NULL
				|| priv_ctx->ecb_encryto->key2 == NULL
				|| priv_ctx->ecb_encryto->encryto_iv == NULL
				|| priv_ctx->ecb_encryto->iv_out == NULL) {
			if (priv_ctx->ecb_encryto->ecb_ctx != NULL) {
				EVP_CIPHER_CTX_free(priv_ctx->ecb_encryto->ecb_ctx);
				priv_ctx->ecb_encryto->ecb_ctx = NULL;
			}

			kae_free(priv_ctx->ecb_encryto->key2);
			kae_free(priv_ctx->ecb_encryto->encryto_iv);
			kae_free(priv_ctx->ecb_encryto->iv_out);
			kae_free(priv_ctx->ecb_encryto);
			goto ERR;
		}

		if (priv_ctx->ecb_encryto->key2_len == 32) { // 256-xts key2len is 32
			priv_ctx->ecb_encryto->cipher_type = EVP_aes_256_ecb();
		} else {
			priv_ctx->ecb_encryto->cipher_type = EVP_aes_128_ecb();
		}
		priv_ctx->ecb_encryto->countNum = 0;
		kae_memcpy(priv_ctx->ecb_encryto->key2,
				priv_ctx->key + priv_ctx->ecb_encryto->key2_len,
				priv_ctx->ecb_encryto->key2_len);
	}

#ifndef OPENSSL_ENABLE_KAE_SMALL_PACKKET_CIPHER_OFFLOADS
	ret = sec_ciphers_sw_impl_init(ctx, key, iv, priv_ctx->encrypt);
	SEC_CIPHERS_GOTO_FAIL_IF(ret != KAE_SUCCESS, "kae sw iml init failed", ERR);

	priv_ctx->switch_threshold =
		(size_t)sec_ciphers_sw_get_threshold(EVP_CIPHER_CTX_nid(ctx));
#endif

	return KAE_SUCCESS;

ERR:
	US_ERR("sec_ciphers_sec_state_init failed. ctx=%p", ctx);
	(void)sec_ciphers_priv_ctx_cleanup(ctx);
	return KAE_FAIL;
}

static int sec_ciphers_init(EVP_CIPHER_CTX *ctx, const unsigned char *key,
		const unsigned char *iv, int encrypt)
{
	cipher_priv_ctx_t *priv_ctx = NULL;

	if (unlikely((ctx == NULL) || (key == NULL))) {
		US_ERR("ctx or key is NULL.");
		return OPENSSL_FAIL;
	}

	if (encrypt != EVP_CIPHER_CTX_encrypting(ctx)) {
		US_ERR("encrypt different, ctx=%p", ctx);
		return OPENSSL_FAIL;
	}

	priv_ctx = (cipher_priv_ctx_t *)EVP_CIPHER_CTX_get_cipher_data(ctx);
	if (unlikely(priv_ctx == NULL)) {
		US_ERR("sec private ctx is NULL");
		return OPENSSL_FAIL;
	}

	if (sec_ciphers_init_priv_ctx(priv_ctx, ctx, key, iv) != KAE_SUCCESS) {
		US_ERR("init failed. ctx=%p", ctx);
		return OPENSSL_FAIL;
	}
	US_DEBUG("init success, ctx=%p", ctx);
#ifdef KAE_DEBUG_KEY_ENABLE
	dump_data("key", priv_ctx->key, priv_ctx->key_len);
	dump_data("iv", priv_ctx->iv, priv_ctx->iv_len);
#endif
	return OPENSSL_SUCCESS;
}

static void sec_ciphers_update_priv_ctx(cipher_priv_ctx_t *priv_ctx)
{
	uint32_t do_cipher_len = priv_ctx->do_cipher_len;
	uint32_t increase_counter = 0;

	if (do_cipher_len == 0)
		return;

	struct wcrypto_cipher_op_data *op = &priv_ctx->e_cipher_ctx->op_data;

	priv_ctx->in += priv_ctx->do_cipher_len;
	priv_ctx->out += priv_ctx->do_cipher_len;
	priv_ctx->left_len -= priv_ctx->do_cipher_len;

	switch (priv_ctx->c_mode) {
	case ECB:
		break;
	case CFB:
	case CBC:
		/* For in-place decryption the original ciphertext is still in DMA. */
		if (priv_ctx->encrypt == OPENSSL_ENCRYPTION)
			kae_memcpy(priv_ctx->iv, priv_ctx->out - IV_SIZE, IV_SIZE);
		else
			kae_memcpy(priv_ctx->iv, (uint8_t *)op->in + op->in_bytes - IV_SIZE, IV_SIZE);
		break;
	case CTR:
		increase_counter = (do_cipher_len + priv_ctx->offset) >> 4; // right shift 4
		sec_ciphers_ctr_iv_inc(priv_ctx->iv, increase_counter);
		priv_ctx->offset = (priv_ctx->offset + (do_cipher_len & 0xf)) % 16; // hardware need 16-byte alignment
		break;
	case XTS:
		if (priv_ctx->c_alg == AES) {
			priv_ctx->ecb_encryto->countNum = (priv_ctx->do_cipher_len + priv_ctx->offset) >> 4; // right shift 4
			sec_ciphers_xts_iv_inc(priv_ctx);
			priv_ctx->offset = (priv_ctx->offset + (do_cipher_len & 0xf)) % 16; // hardware need 16-byte alignment
		}
		break;
	case OFB:
		/* DMA retains the input even when EVP updates the buffer in place. */
		for (unsigned int i = 0; i < 16; i++) {
			unsigned int pos = op->in_bytes - 16 + i;

			priv_ctx->iv[i] = ((uint8_t *)op->in)[pos] ^ ((uint8_t *)op->out)[pos];
		}
		priv_ctx->offset = do_cipher_len % 16;
		break;
	default:
		US_WARN("mode=%d don't support.", priv_ctx->c_mode);
		break;
	}

	US_DEBUG("update priv_ctx success.");
}

static int sec_ciphers_before_dociphers_cb(cipher_priv_ctx_t *priv_ctx)
{
	if (priv_ctx->c_mode == XTS && priv_ctx->c_alg == AES) {
		sec_ciphers_ecb_encryt(priv_ctx->ecb_encryto,
				priv_ctx->ecb_encryto->encryto_iv,
				priv_ctx->iv, priv_ctx->iv_len);
	}

	return KAE_SUCCESS;
}

static int sec_ciphers_after_dociphers_cb(EVP_CIPHER_CTX *ctx)
{
	// sync priv ctx to next cipher, in case next cipher may be soft cipher
	return sec_ciphers_sw_hw_ctx_sync(ctx, SEC_CIHPER_SYNC_H2S);
}

/*
 * |<--16*n bytes--> |<----16*n bytes------->|<--16*n bytes--->|
 * |-----------------|<--offset----->|<----->|-----------------|
 * |<--first cipher----------------->|<---next cipher--------->|
 *
 *
 * to make 16*n align to next cipher data copy to hardware addr should start at
 * hardware_addr+offset and get out put at hardware_addr+offset
 *
 * |<----16*n bytes------>|<--16*n bytes--->|
 * |<--offset----->|------------------------+
 *             hardware_addr         |<---next cipher-------->|
 *
 */
static int sec_ciphers_do_crypto(EVP_CIPHER_CTX *ctx, cipher_priv_ctx_t *priv_ctx)
{
	int ret = KAE_FAIL;

	// add async parm
	int job_ret;
	op_done_t op_done;

	SEC_CIPHERS_RETURN_FAIL_IF(priv_ctx == NULL, "priv_ctx is NULL.", KAE_FAIL);
	cipher_engine_ctx_t *e_cipher_ctx = priv_ctx->e_cipher_ctx;

	SEC_CIPHERS_RETURN_FAIL_IF(e_cipher_ctx == NULL, "e_cipher_ctx is NULL", KAE_FAIL);

	SEC_CIPHERS_RETURN_FAIL_IF(priv_ctx->inl <= 0, "in length less than or equal to zero.", KAE_FAIL);
	// packageSize>input_cache_size
	if (priv_ctx->left_len > SEC_CIPHER_INPUT_SIZE - priv_ctx->offset) {
		ret = sec_ciphers_sync_do_crypto(ctx, e_cipher_ctx, priv_ctx);
		if (ret != 0) {
			US_ERR("sec sync crypto fail");
			return ret;
		}
		return KAE_SUCCESS;
	}

	// async
	async_init_op_done_v1(&op_done);

	if (op_done.job != NULL && kae_is_async_enabled()) {
		if (async_setup_async_event_notification_v1(0) == 0) {
			US_ERR("sec async event notifying failed");
			async_cleanup_op_done_v1(&op_done);
			return KAE_FAIL;
		}
	} else {
		US_DEBUG("NO ASYNC Job or async disable, back to SYNC!");
		async_cleanup_op_done_v1(&op_done);
		return sec_ciphers_sync_do_crypto(ctx, e_cipher_ctx, priv_ctx);
	}

	if (sec_ciphers_async_do_crypto(e_cipher_ctx, &op_done) == KAE_FAIL)
		goto err;

	do {
		job_ret = async_pause_job_v1(op_done.job, ASYNC_STATUS_OK);
		if ((job_ret == 0)) {
			US_DEBUG("- pthread_yidle -");
			kae_pthread_yield();
		}
	} while (!op_done.flag || ASYNC_CHK_JOB_RESUMED_UNEXPECTEDLY(job_ret));

	if (op_done.verifyRst <= 0 || e_cipher_ctx->op_data.status != WD_SUCCESS) {
		US_ERR("verify result failed with %d", op_done.verifyRst);
		async_cleanup_op_done_v1(&op_done);
		return KAE_FAIL;
	}

	async_cleanup_op_done_v1(&op_done);

	US_DEBUG(" Cipher Async Job Finish! priv_ctx = %p\n", priv_ctx);

	// after cipher cycle should update: in, out, iv, key, length.
	sec_ciphers_update_priv_ctx(priv_ctx);
	(void)sec_ciphers_after_dociphers_cb(ctx);

	return KAE_SUCCESS;
err:
	US_ERR("async job err");
	(void)async_clear_async_event_notification_v1();
	async_cleanup_op_done_v1(&op_done);
	return KAE_FAIL;
}

static int sec_ciphers_sync_do_crypto(EVP_CIPHER_CTX *ctx, cipher_engine_ctx_t *e_cipher_ctx,
		cipher_priv_ctx_t *priv_ctx)
{
	int ret = KAE_FAIL;
	int leftlen = priv_ctx->left_len;

	while (leftlen != 0) {
		priv_ctx->do_cipher_len = wd_ciphers_get_do_cipher_len(priv_ctx->offset, leftlen);

		(void)sec_ciphers_before_dociphers_cb(e_cipher_ctx->priv_ctx);

		wd_ciphers_set_input_data(e_cipher_ctx);

		ret = wd_ciphers_do_crypto_impl(e_cipher_ctx);
		if (ret != KAE_SUCCESS)
			return ret;

		wd_ciphers_get_output_data(e_cipher_ctx);

		// after cipher cycle should update: in, out, iv, key, length.
		sec_ciphers_update_priv_ctx(priv_ctx);

		(void)sec_ciphers_after_dociphers_cb(ctx);

		leftlen -= priv_ctx->do_cipher_len;
	}

	US_DEBUG("sec state update success.");

	return KAE_SUCCESS;
}

static int sec_ciphers_async_do_crypto(cipher_engine_ctx_t *e_cipher_ctx, op_done_t *op_done)
{
	int ret = 0;
	int cnt = 0;
	cipher_priv_ctx_t *priv_ctx = e_cipher_ctx->priv_ctx;
	enum task_type_wd type = ASYNC_TASK_WD_CIPHER;
	void *tag = e_cipher_ctx;

	priv_ctx->do_cipher_len = wd_ciphers_get_do_cipher_len(priv_ctx->offset, priv_ctx->left_len);

	(void)sec_ciphers_before_dociphers_cb(e_cipher_ctx->priv_ctx);

	wd_ciphers_set_input_data(e_cipher_ctx);

	do {
		if (cnt > MAX_SEND_TRY_CNTS)
			break;

		ret = wcrypto_do_cipher(e_cipher_ctx->wd_ctx, &e_cipher_ctx->op_data, tag);
		if (ret == -WD_EBUSY) {
			if ((async_wake_job_v1(op_done->job, ASYNC_STATUS_EAGAIN) == 0 ||
						async_pause_job_v1(op_done->job, ASYNC_STATUS_EAGAIN) == 0)) {
				US_ERR("sec wake job or sec pause job fail!\n");
				return KAE_FAIL;
			}
			cnt++;
		}
	} while (ret == -WD_EBUSY);

	if (ret != WD_SUCCESS) {
		US_ERR("sec async wcryto do cipher failed");
		return KAE_FAIL;
	}

	if (async_add_poll_task_v1(e_cipher_ctx, op_done, type) == 0) {
		US_ERR("sec add task failed ");
		return KAE_FAIL;
	}

	return KAE_SUCCESS;
}

static int sec_ciphers_is_check_valid(EVP_CIPHER_CTX *ctx, cipher_priv_ctx_t *priv_ctx)
{
	/* OpenSSL consumes any unused bytes of the last OFB keystream block. */
	if (priv_ctx->c_mode == OFB && priv_ctx->offset)
		return KAE_FAIL;
	if (priv_ctx->switch_threshold > (size_t)priv_ctx->inl) {
		US_WARN_LIMIT("small packet cipher offload, switch to soft cipher, inl %d", (int)priv_ctx->inl);
		return KAE_FAIL;
	}

	if (sec_ciphers_is_iv_may_overflow(ctx, priv_ctx)) {
		US_WARN("sec do cipher, the iv will overflow");
		return KAE_FAIL;
	}

	return KAE_SUCCESS;
}

static int sec_ciphers_do_cipher(EVP_CIPHER_CTX *ctx, unsigned char *out, const unsigned char *in, size_t inl)
{
	int ret = KAE_FAIL;
	int num = 0;
	uint32_t tail = 0;
	cipher_priv_ctx_t *priv_ctx = NULL;

	SEC_CIPHERS_RETURN_FAIL_IF(ctx == NULL, "ctx is NULL", OPENSSL_FAIL);
	SEC_CIPHERS_RETURN_FAIL_IF(in == NULL, "in is NULL", OPENSSL_FAIL);
	SEC_CIPHERS_RETURN_FAIL_IF(out == NULL, "out is NULL", OPENSSL_FAIL);
	priv_ctx = (cipher_priv_ctx_t *)EVP_CIPHER_CTX_get_cipher_data(ctx);
	SEC_CIPHERS_RETURN_FAIL_IF(priv_ctx == NULL, "ctx cipher data is NULL.", OPENSSL_FAIL);
	priv_ctx->inl = inl;
	priv_ctx->in = in;
	priv_ctx->out = out;
	priv_ctx->left_len = inl;

	num = EVP_CIPHER_CTX_num(ctx);

	ret = sec_ciphers_is_check_valid(ctx, priv_ctx);
	if (ret != KAE_SUCCESS) {
		US_WARN_LIMIT("sec cipher check invalid, switch to soft cipher");
		goto do_soft_cipher;
	}

	if (priv_ctx->e_cipher_ctx == NULL) {
		priv_ctx->e_cipher_ctx = wd_ciphers_get_engine_ctx(priv_ctx);
		if (priv_ctx->e_cipher_ctx == NULL) {
			US_WARN("failed to get engine ctx, switch to soft cipher");
			goto do_soft_cipher;
		}
	}

	/* EVP keeps partial CFB feedback and unused CTR keystream bytes. Finish
	 * that block in software and pass only whole blocks to the device. */
	if (priv_ctx->c_mode == CFB || priv_ctx->c_mode == CTR) {
		uint32_t head = priv_ctx->offset ? IV_SIZE - priv_ctx->offset : 0;

		if (inl < head + IV_SIZE)
			goto do_soft_cipher;
		if (head) {
			priv_ctx->left_len = head;
			if (sec_ciphers_software_encrypt(ctx, priv_ctx) != KAE_SUCCESS)
				return OPENSSL_FAIL;
			priv_ctx->in += head;
			priv_ctx->out += head;
			priv_ctx->left_len = inl - head;
		}
		tail = priv_ctx->left_len % IV_SIZE;
		priv_ctx->left_len -= tail;
	}

	ret = sec_ciphers_do_crypto(ctx, priv_ctx);
	priv_ctx->left_len += tail;
	if (ret != KAE_SUCCESS) {
		US_WARN("sec cipher do ciphers failed, switch to soft cipher");
		goto do_soft_cipher;
	}
	if (tail)
		return sec_ciphers_software_encrypt(ctx, priv_ctx) == KAE_SUCCESS;

	US_DEBUG("do cipher success. ctx=%p, ctx->num=%d, inl=%d", ctx, num, (int)inl);

	return OPENSSL_SUCCESS;

do_soft_cipher:
	if (priv_ctx->e_cipher_ctx != NULL) {
		wd_ciphers_put_engine_ctx(priv_ctx->e_cipher_ctx);
		priv_ctx->e_cipher_ctx = NULL;
	}

	if (sec_ciphers_software_encrypt(ctx, priv_ctx) != KAE_SUCCESS) {
		US_WARN("sec cipher do soft ciphers failed");
		return OPENSSL_FAIL;
	}

	return OPENSSL_SUCCESS;
}

static int sec_ciphers_priv_ctx_cleanup(EVP_CIPHER_CTX *ctx)
{
	cipher_priv_ctx_t *priv_ctx = NULL;

	priv_ctx = (cipher_priv_ctx_t *)EVP_CIPHER_CTX_get_cipher_data(ctx);
	if (unlikely(priv_ctx == NULL)) {
		US_WARN("ctx cipher data is NULL.");
		return KAE_FAIL;
	}

	kae_free(priv_ctx->iv);
	if (priv_ctx->key) {
		OPENSSL_cleanse(priv_ctx->key, priv_ctx->key_len);
		kae_free(priv_ctx->key);
	}
	kae_free(priv_ctx->next_iv);
	if (priv_ctx->ecb_encryto) {
		if (priv_ctx->ecb_encryto->ecb_ctx != NULL) {
			EVP_CIPHER_CTX_free(priv_ctx->ecb_encryto->ecb_ctx);
			priv_ctx->ecb_encryto->ecb_ctx = NULL;
		}

		if (priv_ctx->ecb_encryto->key2) {
			OPENSSL_cleanse(priv_ctx->ecb_encryto->key2,
					priv_ctx->ecb_encryto->key2_len);
			kae_free(priv_ctx->ecb_encryto->key2);
		}
		kae_free(priv_ctx->ecb_encryto->encryto_iv);
		kae_free(priv_ctx->ecb_encryto->iv_out);
		kae_free(priv_ctx->ecb_encryto);
	}

	(void)wd_ciphers_put_engine_ctx(priv_ctx->e_cipher_ctx);
	priv_ctx->e_cipher_ctx = NULL;

	return KAE_SUCCESS;
}

static int sec_ciphers_cleanup(EVP_CIPHER_CTX *ctx)
{
	if (unlikely(ctx == NULL)) {
		US_WARN("ctx is NULL");
		return OPENSSL_FAIL;
	}

	int ret = sec_ciphers_sw_impl_cleanup(ctx);

	if (ret != KAE_SUCCESS)
		US_ERR("Cipher soft impl cleanup failed. ctx=%p", ctx);

	ret = sec_ciphers_priv_ctx_cleanup(ctx);
	if (ret != KAE_SUCCESS)
		return OPENSSL_FAIL;

	US_DEBUG("Cleanup success, ctx=%p", ctx);

	return OPENSSL_SUCCESS;
}

#ifdef KAE_GMSSL
EVP_CIPHER *get_EVP_sm4_gcm(void);
static EVP_CIPHER *sec_ciphers_set_sw_cipher_method(cipher_info_t cipherinfo)
{
	if (cipherinfo.nid == NID_sms4_gcm) {
		EVP_CIPHER *sw_cipher = get_EVP_sm4_gcm();
		return EVP_CIPHER_meth_dup(sw_cipher);
	} else {
		return NULL;
	}
}
#endif

static EVP_CIPHER *sec_ciphers_set_cipher_method(cipher_info_t cipherinfo)
{
	int ret = 1;
	EVP_CIPHER *cipher = EVP_CIPHER_meth_new(cipherinfo.nid, cipherinfo.blocksize, cipherinfo.keylen);

	if (cipher == NULL)
		return NULL;

	ret &= EVP_CIPHER_meth_set_iv_length(cipher, cipherinfo.ivlen);
	ret &= EVP_CIPHER_meth_set_flags(cipher, cipherinfo.flags);
	ret &= EVP_CIPHER_meth_set_init(cipher, sec_ciphers_init);
	ret &= EVP_CIPHER_meth_set_do_cipher(cipher, sec_ciphers_do_cipher);
	ret &= EVP_CIPHER_meth_set_set_asn1_params(cipher, EVP_CIPHER_set_asn1_iv);
	ret &= EVP_CIPHER_meth_set_get_asn1_params(cipher, EVP_CIPHER_get_asn1_iv);
	ret &= EVP_CIPHER_meth_set_cleanup(cipher, sec_ciphers_cleanup);
	ret &= EVP_CIPHER_meth_set_impl_ctx_size(cipher, sizeof(cipher_priv_ctx_t));
	if (ret == 0) {
		US_WARN("Failed to set cipher methods for nid %d\n", cipherinfo.nid);
		return NULL;
	} else {
		return cipher;
	}
}

#ifdef KAE_ASM
static EVP_CIPHER *sec_ciphers_set_ce_sm4_cipher_method(cipher_info_t cipherinfo)
{
	int ret = 1;
	EVP_CIPHER *cipher = EVP_CIPHER_meth_new(cipherinfo.nid, cipherinfo.blocksize, cipherinfo.keylen);

	if (cipher == NULL)
		return NULL;
	ret &= EVP_CIPHER_meth_set_iv_length(cipher, cipherinfo.ivlen);
	ret &= EVP_CIPHER_meth_set_flags(cipher, cipherinfo.flags);
	ret &= EVP_CIPHER_meth_set_init(cipher, sm4_init_key);
	ret &= EVP_CIPHER_meth_set_do_cipher(cipher, ossl_do_sm4_cipher_armv8);
	ret &= EVP_CIPHER_meth_set_set_asn1_params(cipher, EVP_CIPHER_set_asn1_iv);
	ret &= EVP_CIPHER_meth_set_get_asn1_params(cipher, EVP_CIPHER_get_asn1_iv);
	ret &= EVP_CIPHER_meth_set_cleanup(cipher, NULL);
	ret &= EVP_CIPHER_meth_set_impl_ctx_size(cipher, sizeof(EVP_SM4_KEY));
	if (ret == 0) {
		US_WARN("Failed to set cipher methods for nid %d\n", cipherinfo.nid);
		return NULL;
	} else {
		return cipher;
	}
	
}
#endif

static EVP_CIPHER * sec_cipher_create_ciphers(int index)
{
	EVP_CIPHER *cipher = NULL;

	switch (g_sec_ciphers_info[index].nid) {
		case NID_aes_128_gcm:
		case NID_aes_192_gcm:
		case NID_aes_256_gcm:
			cipher = sec_ciphers_set_gcm_method(g_sec_ciphers_info[index].nid,
							   g_sec_ciphers_info[index].keylen);
			break;
		case NID_aes_128_cbc:
		case NID_aes_192_cbc:
		case NID_aes_256_cbc:
		case NID_aes_128_ctr:
		case NID_aes_192_ctr:
		case NID_aes_256_ctr:
		case NID_aes_128_ecb:
		case NID_aes_192_ecb:
		case NID_aes_256_ecb:
		case NID_aes_128_xts:
		case NID_aes_256_xts:
		case NID_aes_128_ofb128:
		case NID_aes_192_ofb128:
		case NID_aes_256_ofb128:
		case NID_aes_128_cfb128:
		case NID_aes_192_cfb128:
		case NID_aes_256_cfb128:
			cipher = sec_ciphers_set_cipher_method(g_sec_ciphers_info[index]);
			break;
#ifdef KAE_GMSSL
		case NID_sms4_ctr:
		case NID_sms4_cbc: 
		case NID_sms4_ofb128:
		case NID_sms4_ecb:
			cipher = sec_ciphers_set_cipher_method(g_sec_ciphers_info[index]);
			break;
		case NID_sms4_gcm: 
			cipher = sec_ciphers_set_sw_cipher_method(g_sec_ciphers_info[index]);
			break;
#else
		case NID_sm4_cbc:
		case NID_sm4_ecb:
		case NID_sm4_ofb128:
		case NID_sm4_cfb128:
		case NID_sm4_ctr:
#ifdef KAE_ASM
			cipher = sec_ciphers_set_ce_sm4_cipher_method(g_sec_ciphers_info[index]);
			break;
#else
			cipher = sec_ciphers_set_cipher_method(g_sec_ciphers_info[index]);
			break;
#endif

#endif
		default:
			break;
	}
	return cipher;
}

void sec_create_ciphers(void)
{
	unsigned int i = 0;

	for (i = 0; i < CIPHERS_COUNT; i++) {
		if (g_sec_ciphers_info[i].cipher == NULL)
			g_sec_ciphers_info[i].cipher = sec_cipher_create_ciphers(i);
	}
}

static EVP_CIPHER *get_ciphers_default_method(int nid)
{
	EVP_CIPHER *cipher = NULL;

	switch (nid) {
#ifdef KAE_GMSSL
	case NID_sms4_ctr:
		cipher = (EVP_CIPHER *)EVP_sms4_ctr();
		break;
	case NID_sms4_cbc:
		cipher = (EVP_CIPHER *)EVP_sms4_cbc();
		break;
	case NID_sms4_ofb128:
		cipher = (EVP_CIPHER *)EVP_sms4_ofb();
		break;
	case NID_sms4_ecb:
		cipher = (EVP_CIPHER *)EVP_sms4_ecb();
		break;
	case NID_sms4_gcm:
		cipher = (EVP_CIPHER *)EVP_sms4_gcm();
		break;
	default:
		US_WARN("nid = %d not support.", nid);
		break;
#else
	case NID_sm4_ctr:
		cipher = (EVP_CIPHER *)EVP_sm4_ctr();
		break;
	case NID_sm4_cbc:
		cipher = (EVP_CIPHER *)EVP_sm4_cbc();
		break;
	case NID_sm4_ofb128:
		cipher = (EVP_CIPHER *)EVP_sm4_ofb();
		break;
	case NID_sm4_ecb:
		cipher = (EVP_CIPHER *)EVP_sm4_ecb();
		break;
	case NID_aes_128_gcm:
		cipher = (EVP_CIPHER *)EVP_aes_128_gcm();
		break;
	case NID_aes_192_gcm:
		cipher = (EVP_CIPHER *)EVP_aes_192_gcm();
		break;
	case NID_aes_256_gcm:
		cipher = (EVP_CIPHER *)EVP_aes_256_gcm();
		break;
	default:
		US_WARN("nid = %d not support.", nid);
		break;
#endif
	}
	return cipher;
}

int sec_engine_ciphers(ENGINE *e, const EVP_CIPHER **cipher, const int **nids, int nid)
{
	UNUSED(e);
	unsigned int i = 0;

	if (unlikely((nids == NULL) && ((cipher == NULL) || (nid < 0)))) {
		US_WARN("Invalid input param.");
		if (cipher != NULL)
			*cipher = NULL;
		return OPENSSL_FAIL;
	}

	/* No specific cipher => return a list of supported nids ... */
	if (cipher == NULL) {
		pthread_once(&cipher_nids_once, sec_init_cipher_nids);
		if (nids != NULL)
			*nids = g_known_cipher_nids;
		return BLOCKSIZES_OF(g_sec_ciphers_info);
	}

	for (i = 0; i < CIPHERS_COUNT; i++) {
		if (g_sec_ciphers_info[i].nid == nid) {
			if (g_sec_ciphers_info[i].cipher == NULL)
				sec_create_ciphers();
			/*SM4 is disabled*/
			*cipher = g_sec_ciphers_info[i].is_enabled ? g_sec_ciphers_info[i].cipher : get_ciphers_default_method(nid);
			return OPENSSL_SUCCESS;
		}
	}

	US_WARN("nid = %d not support.", nid);
	*cipher = NULL;

	return OPENSSL_FAIL;
}

int sec_engine_soft_ciphers(ENGINE *e, const EVP_CIPHER **cipher, const int **nids, int nid)
{
	
	UNUSED(e);

	if (unlikely((nids == NULL) && ((cipher == NULL) || (nid < 0)))) {
		US_WARN("Invalid input param.");
		if (cipher != NULL)
			*cipher = NULL;
		return OPENSSL_FAIL;
	}

	/* No specific cipher => return a list of supported nids ... */
	if (cipher == NULL) {
		pthread_once(&cipher_nids_once, sec_init_cipher_nids);
		if (nids != NULL)
			*nids = g_known_cipher_nids;
		return BLOCKSIZES_OF(g_sec_ciphers_info);
	}

#ifdef KAE_920LITE
	for (unsigned int i = 0; i < CIPHERS_COUNT; i++) {
		if (g_sec_ciphers_info[i].nid == nid) {
			*cipher = EVP_get_cipherbynid(nid);
			return *cipher != NULL;
		}
	}
	*cipher = NULL;
	return OPENSSL_FAIL;
#else
	*cipher = EVP_get_cipherbynid(nid);
	return *cipher != NULL;
#endif
}

void sec_ciphers_free_ciphers(void)
{
	unsigned int i = 0;

#ifdef KAE_920LITE
	if (sm4_gcm_registered) {
		OBJ_NAME_remove("SM4-GCM", OBJ_NAME_TYPE_CIPHER_METH);
		sm4_gcm_registered = 0;
	}
#endif
	for (i = 0; i < CIPHERS_COUNT; i++) {
		if (g_sec_ciphers_info[i].cipher != NULL) {
			EVP_CIPHER_meth_free(g_sec_ciphers_info[i].cipher);
			g_sec_ciphers_info[i].cipher = NULL;
		}
	}
}

void sec_ciphers_cb(const void *msg, void *tag)
{
	if (!msg || !tag) {
		US_ERR("sec cb params err!\n");
		return;
	}
	struct wcrypto_cipher_msg *message = (struct wcrypto_cipher_msg *)msg;
	cipher_engine_ctx_t *eng_ctx = (cipher_engine_ctx_t *)tag;

	eng_ctx->op_data.status = message->result;
	if (message->out != eng_ctx->op_data.out || message->out_bytes != eng_ctx->op_data.out_bytes)
		eng_ctx->op_data.status = WD_IN_EPARA;
	if (eng_ctx->op_data.status == WD_SUCCESS)
		wd_ciphers_get_output_data(eng_ctx);
}

int sec_cipher_engine_ctx_poll(void *engine_ctx)
{
	cipher_engine_ctx_t *ctx = engine_ctx;

	return wcrypto_cipher_poll(ctx->q_node->kae_wd_queue, 1);
}

int cipher_module_init(void)
{
#ifdef KAE_920LITE
	int aead = wd_get_nosva_dev_num("aead") > 0;

	if (!sec_register_sm4_gcm())
		return 0;
	sec_ciphers_set_enabled(NID_aes_128_gcm, aead);
	sec_ciphers_set_enabled(NID_aes_192_gcm, aead);
	sec_ciphers_set_enabled(NID_aes_256_gcm, aead);
#endif
	wd_ciphers_init_qnode_pool();
	wd_aead_init_qnode_pool();

	sec_create_ciphers();

	// reg async interface here
	async_register_poll_fn_v1(ASYNC_TASK_WD_CIPHER, sec_cipher_engine_ctx_poll);
	async_register_poll_fn_v1(ASYNC_TASK_WD_AEAD, sec_aead_engine_ctx_poll);

	return 1;
}
