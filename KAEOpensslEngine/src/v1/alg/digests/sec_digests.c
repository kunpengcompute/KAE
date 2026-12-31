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

#include <openssl/engine.h>
#include <openssl/md5.h>
#include <openssl/sha.h>
#include <openssl/evp.h>

#include "sec_digests.h"
#include "sec_digests_soft.h"
#include "sec_digests_wd.h"

#include "../../utils/engine_check.h"
#include "../../../utils/engine_utils.h"
#include "../../utils/engine_types.h"
#include "../../../utils/engine_log.h"
#include "../../async/async_callback.h"
#include "../../async/async_event.h"
#include "../../async/async_task_queue.h"

#define DIGEST_SM3_SMALL_PACKET_OFFLOAD_THRESHOLD_DEFAULT (512)
#define DIGEST_MD5_SMALL_PACKET_OFFLOAD_THRESHOLD_DEFAULT (8 * 1024)
#define DIGEST_SHA256_SMALL_PACKET_OFFLOAD_THRESHOLD_DEFAULT (512)

#ifdef KAE_920LITE
#define SEC_DIGEST_NID NID_sha256
static EVP_PKEY_METHOD *hmac_method;
static _Thread_local bool hmac_initializing;
static int (*hmac_sw_ctrl)(EVP_PKEY_CTX *, int, int, void *);
static int (*hmac_sw_signctx_init)(EVP_PKEY_CTX *, EVP_MD_CTX *);
static EVP_PKEY_METHOD *sec_create_hmac_method(void);
#else
#define SEC_DIGEST_NID NID_md5
#endif

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#ifndef EVP_MD_CTX_md_data(ctx)
#define EVP_MD_CTX_md_data(ctx) EVP_MD_CTX_get0_md_data(ctx)
#endif
#endif

struct digest_info {
	int nid;
	int is_enabled;
	EVP_MD *digest;
};

static struct digest_threshold_table g_digest_pkt_threshold_table[] = {
	{ NID_sm3, DIGEST_SM3_SMALL_PACKET_OFFLOAD_THRESHOLD_DEFAULT },
	{ NID_sha256, DIGEST_SHA256_SMALL_PACKET_OFFLOAD_THRESHOLD_DEFAULT },
	{ NID_md5, DIGEST_MD5_SMALL_PACKET_OFFLOAD_THRESHOLD_DEFAULT },
};

static struct digest_info g_sec_digests_info[] = {
	{ NID_sm3, 1, NULL },
	{ SEC_DIGEST_NID, 1, NULL },
};

#define DIGESTS_COUNT (BLOCKSIZES_OF(g_sec_digests_info))
static int g_known_digest_nids[DIGESTS_COUNT] = {
	NID_sm3,
	SEC_DIGEST_NID,
};

#define SEC_DIGESTS_RETURN_FAIL_IF(cond, mesg, ret) \
	do {				\
		if (unlikely(cond)) {	\
			US_ERR(mesg);	\
			return (ret);	\
		}			\
	} while (0)

static int sec_digests_init(EVP_MD_CTX *ctx);
static int sec_digests_update(EVP_MD_CTX *ctx, const void *data, size_t data_len);
static int sec_digests_final(EVP_MD_CTX *ctx, unsigned char *digest);
static int sec_digests_cleanup(EVP_MD_CTX *ctx);
static int sec_digests_dowork(sec_digest_priv_t *md_ctx);
static int sec_digests_sync_dowork(sec_digest_priv_t *md_ctx);
static int sec_digests_async_dowork(sec_digest_priv_t *md_ctx, op_done_t *op_done);
static uint32_t sec_digests_sw_get_threshold(int nid);

void sec_digests_set_enabled(int nid, int enabled)
{
	unsigned int i = 0;

	for (i = 0; i < DIGESTS_COUNT; i++) {
		if (g_sec_digests_info[i].nid == nid)
			g_sec_digests_info[i].is_enabled = enabled;
	}
}
static uint32_t sec_digests_sw_get_threshold(int nid)
{
	int threshold_table_sz = BLOCKSIZES_OF(g_digest_pkt_threshold_table);
	int i = 0;

	do {
		if (g_digest_pkt_threshold_table[i].nid == nid)
			return g_digest_pkt_threshold_table[i].threshold;
	} while (++i < threshold_table_sz);

	US_ERR("nid %d not found in digest threshold table", nid);
	return UINT_MAX;
}

static void sec_digests_get_alg(sec_digest_priv_t *md_ctx)
{
	switch (md_ctx->e_nid) {
	case NID_sm3:
		md_ctx->d_alg = WCRYPTO_SM3;
		md_ctx->out_len = SM3_LEN;
		break;
	case NID_sha256:
		md_ctx->d_alg = WCRYPTO_SHA256;
		md_ctx->out_len = SHA256_DIGEST_LENGTH;
		break;
	case NID_md5:
		md_ctx->d_alg = WCRYPTO_MD5;
		md_ctx->out_len = MD5_HASH_LEN;
		break;
	default:
		US_WARN("nid=%d don't support by sec engine.", md_ctx->e_nid);
		break;
	}
}

int sec_digests_init(EVP_MD_CTX *ctx)
{
    sec_digest_priv_t *md_ctx = NULL;
    if (unlikely(ctx == NULL)) {
        return OPENSSL_FAIL;
    }

    md_ctx = (sec_digest_priv_t *)EVP_MD_CTX_md_data(ctx);
    if (unlikely(md_ctx == NULL)) {
        return OPENSSL_FAIL;
    }
    if (md_ctx->e_digest_ctx) {
        (void)wd_digests_put_engine_ctx(md_ctx->e_digest_ctx);
		md_ctx->e_digest_ctx = NULL;
    }

    memset((void *)md_ctx, 0, sizeof(sec_digest_priv_t));
    int nid = EVP_MD_nid(EVP_MD_CTX_md(ctx));
    md_ctx->e_nid = nid;
    sec_digests_get_alg(md_ctx);
    md_ctx->state = SEC_DIGEST_INIT;
    return OPENSSL_SUCCESS;
}

static void sec_digests_set_msg_state(sec_digest_priv_t *md_ctx, bool is_end)
{
	if (unlikely(md_ctx->is_stream_copy)) {
		md_ctx->e_digest_ctx->op_data.has_next = is_end ? WCRYPTO_DIGEST_STREAM_END : WCRYPTO_DIGEST_STREAM_DOING;
		md_ctx->is_stream_copy = false;
	} else {
		md_ctx->e_digest_ctx->op_data.has_next = is_end ? WCRYPTO_DIGEST_END : WCRYPTO_DIGEST_DOING;
	}
}

static int sec_digests_update_inner(sec_digest_priv_t *md_ctx, size_t data_len, const void *data)
{
	int ret = OPENSSL_FAIL;
	size_t left_len = data_len;
	const unsigned char *tmpdata = (const unsigned char *)data;
    sec_digests_set_msg_state(md_ctx, false);

	while (md_ctx->last_update_bufflen + left_len > INPUT_CACHE_SIZE) {
		int copy_to_bufflen = INPUT_CACHE_SIZE - md_ctx->last_update_bufflen;

		kae_memcpy(md_ctx->last_update_buff + md_ctx->last_update_bufflen, tmpdata, copy_to_bufflen);
		md_ctx->last_update_bufflen = INPUT_CACHE_SIZE;
		left_len -= copy_to_bufflen;
		tmpdata  += copy_to_bufflen;

		if (md_ctx->state == SEC_DIGEST_INIT)
			md_ctx->state = SEC_DIGEST_FIRST_UPDATING;
		else if (md_ctx->state == SEC_DIGEST_FIRST_UPDATING)
			md_ctx->state = SEC_DIGEST_DOING;
		else
			(void)md_ctx->state;

		ret = sec_digests_sync_dowork(md_ctx);
		if (ret != KAE_SUCCESS) {
			US_WARN("do sec digest failed, switch to soft digest");
			goto do_soft_digest;
		}

		md_ctx->last_update_bufflen = 0;
		if (left_len <= INPUT_CACHE_SIZE) {
			md_ctx->last_update_bufflen = left_len;
			kae_memcpy(md_ctx->last_update_buff, tmpdata, md_ctx->last_update_bufflen);
			break;
		}
	}

	return OPENSSL_SUCCESS;

do_soft_digest:
	if (md_ctx->state == SEC_DIGEST_FIRST_UPDATING
			&& md_ctx->last_update_buff
			&& md_ctx->last_update_bufflen != 0) {
		if (sec_digests_soft_init(md_ctx) != OPENSSL_SUCCESS)
			return OPENSSL_FAIL;
		md_ctx->switch_flag = 1;
		ret = sec_digests_soft_update(md_ctx, md_ctx->last_update_buff,
				md_ctx->last_update_bufflen);
		ret &= sec_digests_soft_update(md_ctx, tmpdata, left_len);

		return ret;
	}

	US_ERR("do sec digest failed");
	return OPENSSL_FAIL;
}

static int sec_digests_update(EVP_MD_CTX *ctx, const void *data, 
                              size_t data_len)
{
    SEC_DIGESTS_RETURN_FAIL_IF(unlikely(!ctx || !data),   "ctx is NULL.", OPENSSL_FAIL);
    sec_digest_priv_t *md_ctx = (sec_digest_priv_t *)EVP_MD_CTX_md_data(ctx);
    SEC_DIGESTS_RETURN_FAIL_IF(unlikely(md_ctx == NULL),   "md_ctx is NULL.", OPENSSL_FAIL);
    if (md_ctx->e_digest_ctx == NULL && md_ctx->switch_flag != 1) {
        md_ctx->e_digest_ctx = wd_digests_get_engine_ctx(md_ctx);
        if (md_ctx->e_digest_ctx == NULL) {
            US_WARN("failed to get engine ctx");
            //如果硬件申请不行就走软算
            if (sec_digests_soft_init(md_ctx) != OPENSSL_SUCCESS) {
                US_ERR("do sec digest soft init failed");
                return OPENSSL_FAIL;
            }
            md_ctx->switch_flag = 1;
        }
    }
    
    if (md_ctx->switch_flag == 1) {
        return sec_digests_soft_update(md_ctx, data, data_len);
    }

    if (md_ctx->e_digest_ctx == NULL) {
        US_ERR("digest_ctx is null");
        return OPENSSL_FAIL;
    }
    digest_engine_ctx_t *e_digest_ctx = md_ctx->e_digest_ctx;
    if (md_ctx->last_update_buff == NULL) {
        md_ctx->last_update_buff = e_digest_ctx->op_data.in;
    }

    int nid = EVP_MD_nid(EVP_MD_CTX_md(ctx));
    md_ctx->e_nid = nid;
    md_ctx->total_data_len += data_len;
    sec_digests_get_alg(md_ctx);
    unsigned char digest[MAX_OUTLEN] = {0};
    md_ctx->out = digest;

    if (md_ctx->last_update_bufflen + data_len <= INPUT_CACHE_SIZE) {
        kae_memcpy(md_ctx->last_update_buff + md_ctx->last_update_bufflen, data, data_len);
        md_ctx->last_update_bufflen += data_len;
        return OPENSSL_SUCCESS;
    }

    return sec_digests_update_inner(md_ctx, data_len, data);
}

static int sec_digests_final(EVP_MD_CTX *ctx, unsigned char *digest)
{
    int ret = KAE_FAIL;

    SEC_DIGESTS_RETURN_FAIL_IF(!ctx || !digest, "ctx is NULL.", OPENSSL_FAIL);
    sec_digest_priv_t *md_ctx = (sec_digest_priv_t *)EVP_MD_CTX_md_data(ctx);
    SEC_DIGESTS_RETURN_FAIL_IF(unlikely(md_ctx == NULL), "md_ctx is NULL.", OPENSSL_FAIL);
    
    if (md_ctx->switch_flag == 1) {
        ret = sec_digests_soft_final(md_ctx, digest);
        sec_digests_soft_cleanup(md_ctx);
        goto end;
    }

    if (md_ctx->last_update_bufflen == 0) {
        US_WARN("no data input, swich to soft digest");
        goto do_soft_digest;
    }

    if (md_ctx->last_update_buff && md_ctx->last_update_bufflen != 0) {
        if (md_ctx->state == SEC_DIGEST_INIT 
                && md_ctx->last_update_bufflen < sec_digests_sw_get_threshold(md_ctx->e_nid)) {
            US_WARN_LIMIT("small package offload, switch to soft digest");
            goto do_soft_digest;
        }
        
        uint32_t tmp = md_ctx->state;
        md_ctx->state = SEC_DIGEST_FINAL;

        md_ctx->out = digest;
        sec_digests_set_msg_state(md_ctx, true);
        ret = sec_digests_dowork(md_ctx);
        if (ret != KAE_SUCCESS) {
            US_WARN("do sec digest failed, switch to soft digest");
            md_ctx->state = tmp;
            goto do_soft_digest;
        }
        ret = OPENSSL_SUCCESS;
    } 

    US_DEBUG("do digest success. ctx=%p", md_ctx);

end:
    return ret;

do_soft_digest:
    if (md_ctx->state == SEC_DIGEST_INIT) {
        ret = sec_digests_soft_work(md_ctx, md_ctx->last_update_bufflen, digest);
    } else {
        US_ERR("do sec digest failed");
        ret = OPENSSL_FAIL;
    }

    return ret;
}
static void sec_digests_update_md_ctx(sec_digest_priv_t *md_ctx)
{
	if (md_ctx->do_digest_len == 0)
		return;

	md_ctx->in += md_ctx->do_digest_len;
}

static int sec_digests_dowork(sec_digest_priv_t *md_ctx)
{
	int ret = KAE_FAIL;

	// add async parm
	int job_ret;
	op_done_t op_done;

	SEC_DIGESTS_RETURN_FAIL_IF(md_ctx->last_update_bufflen <= 0, "in length less than or equal to zero.", KAE_FAIL);
	// packageSize>input_cache_size
	if (md_ctx->last_update_bufflen > INPUT_CACHE_SIZE) {
		ret = sec_digests_sync_dowork(md_ctx);
		if (ret != 0) {
			US_ERR("sec digest sync fail");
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
		return sec_digests_sync_dowork(md_ctx);
	}

	if (sec_digests_async_dowork(md_ctx, &op_done) == KAE_FAIL)
		goto err;

	do {
		job_ret = async_pause_job_v1(op_done.job, ASYNC_STATUS_OK);
		if ((job_ret == 0)) {
			US_DEBUG("- pthread_yidle -");
			kae_pthread_yield();
		}
	} while (!op_done.flag || ASYNC_CHK_JOB_RESUMED_UNEXPECTEDLY(job_ret));

	if (op_done.verifyRst <= 0 || md_ctx->e_digest_ctx->op_data.status != WD_SUCCESS) {
		US_ERR("verify result failed with %d", op_done.verifyRst);
		async_cleanup_op_done_v1(&op_done);
		return KAE_FAIL;
	}

	async_cleanup_op_done_v1(&op_done);

	US_DEBUG(" Digest Async Job Finish! md_ctx = %p\n", md_ctx);
	return KAE_SUCCESS;
err:
	US_ERR("async job err");
	(void)async_clear_async_event_notification_v1();
	async_cleanup_op_done_v1(&op_done);
	return KAE_FAIL;
}

static int sec_digests_sync_dowork(sec_digest_priv_t *md_ctx)
{
	SEC_DIGESTS_RETURN_FAIL_IF(md_ctx == NULL,   "md_ctx is NULL.", KAE_FAIL);
	digest_engine_ctx_t *e_digest_ctx = md_ctx->e_digest_ctx;
	uint32_t leftlen = md_ctx->last_update_bufflen;
	int ret;

	md_ctx->in = md_ctx->last_update_buff;

	while (leftlen != 0) {
		md_ctx->do_digest_len = wd_digests_get_do_digest_len(e_digest_ctx, leftlen);

		wd_digests_set_input_data(e_digest_ctx);

		ret = wd_digests_doimpl(e_digest_ctx);
		if (ret != KAE_SUCCESS)
			return ret;

		wd_digests_get_output_data(e_digest_ctx);
		sec_digests_update_md_ctx(md_ctx);
		leftlen -= md_ctx->do_digest_len;
	}

	US_DEBUG("sec do digest success.");

	return KAE_SUCCESS;
}

static int sec_digests_async_dowork(sec_digest_priv_t *md_ctx, op_done_t *op_done)
{
	int ret = 0;
	int cnt = 0;
	enum task_type_wd type = ASYNC_TASK_WD_DIGEST;

    SEC_DIGESTS_RETURN_FAIL_IF(md_ctx == NULL, "md_ctx is NULL.", KAE_FAIL);
    digest_engine_ctx_t *e_digest_ctx = md_ctx->e_digest_ctx;

    SEC_DIGESTS_RETURN_FAIL_IF(e_digest_ctx == NULL, "e_digest_ctx is NULL", KAE_FAIL);
    void *tag = e_digest_ctx;
    uint32_t leftlen = md_ctx->last_update_bufflen;

    md_ctx->in = md_ctx->last_update_buff;
    md_ctx->do_digest_len = wd_digests_get_do_digest_len(e_digest_ctx, leftlen);
    wd_digests_set_input_data(e_digest_ctx);

	do {
		if (cnt > MAX_SEND_TRY_CNTS)
			break;
		ret = wcrypto_do_digest(e_digest_ctx->wd_ctx, &e_digest_ctx->op_data, tag);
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

	if (async_add_poll_task_v1(e_digest_ctx, op_done, type) == 0) {
		US_ERR("sec add task failed ");
		return KAE_FAIL;
	}

	return KAE_SUCCESS;
}

static int sec_digests_cleanup(EVP_MD_CTX *ctx)
{
    SEC_DIGESTS_RETURN_FAIL_IF(!ctx, "ctx is NULL.", OPENSSL_FAIL);
    sec_digest_priv_t *md_ctx = (sec_digest_priv_t *)EVP_MD_CTX_md_data(ctx);

	/* Prevent double-free after the copy is used */
	if (!md_ctx)
		return OPENSSL_SUCCESS;
    if (md_ctx->switch_flag == 1) {
        sec_digests_soft_cleanup(md_ctx);
    }
    if (md_ctx->e_digest_ctx != NULL) {
        (void)wd_digests_put_engine_ctx(md_ctx->e_digest_ctx);
        md_ctx->e_digest_ctx = NULL;
    }

    return OPENSSL_SUCCESS;
}

static int sec_digests_copy(EVP_MD_CTX *to, const EVP_MD_CTX *from)
{
	sec_digest_priv_t *to_ctx = (sec_digest_priv_t *)EVP_MD_CTX_md_data(to);
	sec_digest_priv_t *from_ctx = (sec_digest_priv_t *)EVP_MD_CTX_md_data(from);
	struct wcrypto_digest_op_data *tp;
	struct wcrypto_digest_op_data *fp;

	if (!to_ctx)
		return 1;
	if (!from_ctx) {
		US_ERR("priv get from digest ctx is NULL.\n");
		return OPENSSL_FAIL;
	}

	if (to_ctx->soft_ctx) {
		/* EVP copied the pointers. Only the source owns the failed hardware session. */
		to_ctx->e_digest_ctx = NULL;
		to_ctx->last_update_buff = NULL;
		to_ctx->last_update_bufflen = 0;
		to_ctx->in = NULL;
		to_ctx->out = NULL;
		return sec_digests_soft_copy(to, from);
	}

	if (to_ctx->e_digest_ctx) {
		to_ctx->e_digest_ctx = NULL;
		to_ctx->e_digest_ctx = wd_digests_get_engine_ctx(to_ctx);

		if (to_ctx->e_digest_ctx == NULL) {
			US_WARN("failed to get engine ctx");
			return OPENSSL_FAIL;
		}

		tp = &to_ctx->e_digest_ctx->op_data;
		fp = &from_ctx->e_digest_ctx->op_data;
		memcpy(tp->in, fp->in, from_ctx->last_update_bufflen);
		memcpy(tp->out, fp->out, fp->out_bytes);
		if (fp->iv_bytes)
			memcpy(tp->iv, fp->iv, fp->iv_bytes);
		tp->in_bytes = from_ctx->last_update_bufflen;
		tp->out_bytes = fp->out_bytes;
		tp->status = fp->status;
		tp->has_next = fp->has_next;
		tp->iv_bytes = fp->iv_bytes;

		to_ctx->last_update_buff = tp->in;

		if (to_ctx->state != SEC_DIGEST_INIT) {
			to_ctx->is_stream_copy = true;
			/* Length that the hardware has processed should be equal to
			 * total input data length minus software cache data length.
			 */

			to_ctx->long_data_len = to_ctx->total_data_len - to_ctx->last_update_bufflen;
			tp->priv = (void *)&to_ctx->long_data_len;
		}
	}

	return 1;
}

/**
 * desc:bind digest func as hardware function
 * @return
 */
static EVP_MD *sec_set_digests_methods(struct digest_info digestinfo)
{
#ifdef KAE_GMSSL
	const EVP_MD *default_digest = NULL;
#endif
	int md_size = 0;
	int blk_size = 0;
	int res = 1;

	if (digestinfo.digest == NULL) {
		switch (digestinfo.nid) {
#ifdef KAE_920LITE
		case NID_sha256:
			digestinfo.digest = EVP_MD_meth_new(NID_sha256, NID_sha256WithRSAEncryption);
			md_size = SHA256_DIGEST_LENGTH;
			blk_size = SHA256_CBLOCK;
			break;
#endif
		case NID_sm3:
#ifdef KAE_GMSSL		
			default_digest = EVP_sm3();
#else	
			digestinfo.digest = EVP_MD_meth_new(NID_sm3, NID_sm3WithRSAEncryption);
			md_size = SM3_DIGEST_LENGTH;
			blk_size = SM3_CBLOCK;
#endif
			break;
		case NID_md5:
#ifdef KAE_GMSSL
			default_digest = EVP_md5();
#else
			digestinfo.digest = EVP_MD_meth_new(NID_md5, NID_md5WithRSAEncryption);
			md_size = MD5_DIGEST_LENGTH;
			blk_size = MD5_CBLOCK;
#endif
			break;
		default:
			return NULL;
		}
	}

#ifdef KAE_GMSSL
	digestinfo.digest = (EVP_MD *)EVP_MD_meth_dup(default_digest);
	if (digestinfo.digest == NULL) {
		US_ERR("dup digest failed!");
		return NULL;
	}
	res &= EVP_MD_meth_set_init(digestinfo.digest, sec_digests_init);
	res &= EVP_MD_meth_set_update(digestinfo.digest, sec_digests_update);
	res &= EVP_MD_meth_set_final(digestinfo.digest, sec_digests_final);
	res &= EVP_MD_meth_set_cleanup(digestinfo.digest, sec_digests_cleanup);
	res &= EVP_MD_meth_set_copy(digestinfo.digest, sec_digests_copy);
	res &= EVP_MD_meth_set_app_datasize(digestinfo.digest, sizeof(sec_digest_priv_t));
#else	
	res &= EVP_MD_meth_set_result_size(digestinfo.digest, md_size);
    res &= EVP_MD_meth_set_input_blocksize(digestinfo.digest, blk_size);
	res &= EVP_MD_meth_set_app_datasize(digestinfo.digest, sizeof(EVP_MD *) + sizeof(sec_digest_priv_t));
    res &= EVP_MD_meth_set_flags(digestinfo.digest, 0);
	res &= EVP_MD_meth_set_init(digestinfo.digest, sec_digests_init);
	res &= EVP_MD_meth_set_update(digestinfo.digest, sec_digests_update);
	res &= EVP_MD_meth_set_final(digestinfo.digest, sec_digests_final);
	res &= EVP_MD_meth_set_cleanup(digestinfo.digest, sec_digests_cleanup);
	res &= EVP_MD_meth_set_copy(digestinfo.digest, sec_digests_copy);
#endif
	
	if (res != 1) {
		US_ERR("sec set digest methods failed!\n");
		return NULL;
	}

	return digestinfo.digest;
}

static void sec_create_digests(void)
{
	unsigned int i = 0;

	for (i = 0; i < DIGESTS_COUNT; i++) {
		if (g_sec_digests_info[i].digest == NULL)
			g_sec_digests_info[i].digest = sec_set_digests_methods(g_sec_digests_info[i]);
	}
}

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
static int sw_sm3_md_methods(EVP_MD *c)
{
    int res = 1;
    res &= EVP_MD_meth_set_result_size(c, 32);
    res &= EVP_MD_meth_set_input_blocksize(c, SM3_CBLOCK);
    res &= EVP_MD_meth_set_app_datasize(c, sizeof(EVP_MD *) + sizeof(sec_digest_priv_t));
    res &= EVP_MD_meth_set_flags(c, 0);
    res &= EVP_MD_meth_set_init(c, EVP_MD_meth_get_init(EVP_sm3()));
    res &= EVP_MD_meth_set_update(c, EVP_MD_meth_get_update(EVP_sm3()));
    res &= EVP_MD_meth_set_final(c, EVP_MD_meth_get_final(EVP_sm3()));
    return res;
}
#endif

/******************************************************************************
 * function:
 *         sec_engine_digests(ENGINE *e,
 *                     const EVP_digest **digest,
 *                     const int **nids,
 *                     int nid)
 *
 * @param e      [IN] - OpenSSL engine pointer
 * @param digest [IN] - digest structure pointer
 * @param nids   [IN] - digest function nids
 * @param nid    [IN] - digest operation id
 *
 * description:
 *   kae engine digest operations registrar
 ******************************************************************************/
int sec_engine_digests(ENGINE *e, const EVP_MD **digest, const int **nids, int nid)
{
	UNUSED(e);
	unsigned int i = 0;

	if ((nids == NULL) && ((digest == NULL) || (nid < 0))) {
		US_ERR("%s invalid input param.", __func__);
		if (digest != NULL)
			*digest = NULL;
		return OPENSSL_FAIL;
	}

	/* No specific digest => return a list of supported nids ... */
	if (digest == NULL) {
		if (nids != NULL)
			*nids = g_known_digest_nids;
		return BLOCKSIZES_OF(g_sec_digests_info);
	}

	for (i = 0; i < DIGESTS_COUNT; i++) {
		if (g_sec_digests_info[i].nid == nid) {
#ifdef KAE_920LITE
			if (hmac_initializing) {
				*digest = nid == NID_sm3 ? EVP_sm3() : EVP_sha256();
				return OPENSSL_SUCCESS;
			}
#endif
			if (g_sec_digests_info[i].digest == NULL)
				sec_create_digests();
			/*SM3 is disabled*/
            if (g_sec_digests_info[i].is_enabled) {
                *digest = g_sec_digests_info[i].digest;
            } else {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
                EVP_MD *tmp = EVP_MD_CTX_new();
                tmp = (EVP_MD *)EVP_MD_meth_dup(EVP_sm3());
                sw_sm3_md_methods(tmp);
                *digest = tmp;
#else
                *digest = EVP_sm3();
#endif
            }
            return OPENSSL_SUCCESS;
		}
	}

	US_WARN("nid = %d not support.", nid);
	*digest = NULL;

	return OPENSSL_FAIL;
}

int sec_engine_soft_digests(ENGINE *e, const EVP_MD **digest, const int **nids, int nid)
{
	UNUSED(e);

	if ((nids == NULL) && ((digest == NULL) || (nid < 0))) {
		US_ERR("%s invalid input param.", __func__);
		if (digest != NULL)
			*digest = NULL;
		return OPENSSL_FAIL;
	}

	/* No specific digest => return a list of supported nids ... */
	if (digest == NULL) {
		if (nids != NULL)
			*nids = g_known_digest_nids;
		return BLOCKSIZES_OF(g_sec_digests_info);
	}

#ifdef KAE_920LITE
    if (nid != NID_sm3 && nid != SEC_DIGEST_NID) {
        *digest = NULL;
        return OPENSSL_FAIL;
    }
#endif
    *digest = EVP_get_digestbynid(nid);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    if (nid == 1143 || nid == 40) {  //sm3 and md5
        EVP_MD *tmp = EVP_MD_CTX_new();
        tmp = (EVP_MD *)EVP_MD_meth_dup(EVP_sm3());
        sw_sm3_md_methods(tmp);
        *digest = tmp;
    }
#endif
    return *digest != NULL;
}

void sec_digests_free_methods(void)
{
	unsigned int i = 0;

#ifdef KAE_920LITE
	/* OpenSSL owns methods returned by the ENGINE pkey callback. */
	hmac_method = NULL;
#endif
	for (i = 0; i < DIGESTS_COUNT; i++) {
		if (g_sec_digests_info[i].digest != NULL) {
			EVP_MD_meth_free(g_sec_digests_info[i].digest);
			g_sec_digests_info[i].digest = NULL;
		}
	}
}

void sec_digests_cb(const void *msg, void *tag)
{
	if (!msg || !tag) {
		US_ERR("sec cb params err!\n");
		return;
	}
	struct wcrypto_digest_msg *message = (struct wcrypto_digest_msg *)msg;
	digest_engine_ctx_t *e_digest_ctx = (digest_engine_ctx_t *)tag;

	e_digest_ctx->op_data.status = message->result;
	if (message->result == WD_SUCCESS && message->out &&
	    message->out_bytes == e_digest_ctx->md_ctx->out_len)
		kae_memcpy(e_digest_ctx->md_ctx->out, message->out, message->out_bytes);
	else
		e_digest_ctx->op_data.status = WD_IN_EPARA;
}

int sec_digest_engine_ctx_poll(void *engine_ctx)
{
	digest_engine_ctx_t *ctx = engine_ctx;

	return wcrypto_digest_poll(ctx->q_node->kae_wd_queue, 1);
}

int digest_module_init(void)
{
	wd_digests_init_qnode_pool();
	sec_create_digests();
#ifdef KAE_920LITE
	if (!hmac_method)
		hmac_method = sec_create_hmac_method();
#endif
	// reg async interface here
	async_register_poll_fn_v1(ASYNC_TASK_WD_DIGEST, sec_digest_engine_ctx_poll);

	return 1;
}

#ifdef KAE_920LITE
/* Only a complete message can use a fresh keyed hardware session. */
static int sec_hmac_sm3(const unsigned char *key, size_t keylen, const unsigned char *data,
			size_t len, unsigned char *mac)
{
	sec_digest_priv_t md = {
		.e_nid = NID_sm3, .d_alg = WCRYPTO_SM3, .d_mode = WCRYPTO_DIGEST_HMAC,
		.out_len = SM3_DIGEST_LENGTH, .out = mac,
	};
	digest_engine_ctx_t *engine;
	int ret = KAE_FAIL;

	if (!keylen || keylen > SM3_CBLOCK || !g_sec_digests_info[0].is_enabled)
		return 0;
	engine = wd_digests_get_engine_ctx(&md);
	if (!engine)
		return 0;
	if (wcrypto_set_digest_key(engine->wd_ctx, (unsigned char *)key, keylen))
		goto done;
	md.last_update_buff = engine->op_data.in;
	while (len > INPUT_CACHE_SIZE) {
		memcpy(md.last_update_buff, data, INPUT_CACHE_SIZE);
		md.last_update_bufflen = INPUT_CACHE_SIZE;
		sec_digests_set_msg_state(&md, false);
		if (sec_digests_sync_dowork(&md) != KAE_SUCCESS)
			goto done;
		len -= INPUT_CACHE_SIZE;
		data += INPUT_CACHE_SIZE;
	}

	md.state = SEC_DIGEST_FINAL;
	sec_digests_set_msg_state(&md, true);
	if (len) {
		md.last_update_bufflen = len;
		memcpy(md.last_update_buff, data, len);
		ret = sec_digests_dowork(&md);
	} else {
		wd_digests_set_input_data(engine);
		ret = wd_digests_doimpl(engine);
		if (ret == KAE_SUCCESS)
			wd_digests_get_output_data(engine);
	}
done:
	wd_digests_put_engine_ctx(engine);
	return ret == KAE_SUCCESS;
}

/* OpenSSL passes the PKEY engine to its inner and outer HMAC digests.
 * Keep those on software so they never submit ordinary digest requests. */
static int sec_hmac_ctrl(EVP_PKEY_CTX *pctx, int type, int arg, void *ptr)
{
	bool saved = hmac_initializing;
	int ret;

	if (type != EVP_PKEY_CTRL_DIGESTINIT)
		return hmac_sw_ctrl(pctx, type, arg, ptr);
	hmac_initializing = true;
	ret = hmac_sw_ctrl(pctx, type, arg, ptr);
	hmac_initializing = saved;
	return ret;
}

/* OpenSSL 1.1.1's HMAC signctx_init installs its streaming Update callback.
 * Restore it before forwarding the first chunk, including on copied contexts. */
static int sec_hmac_first_update(EVP_MD_CTX *ctx, const void *data, size_t len)
{
	int (*update)(EVP_MD_CTX *, const void *, size_t);

	if (hmac_sw_signctx_init(EVP_MD_CTX_pkey_ctx(ctx), ctx) <= 0)
		return 0;
	update = EVP_MD_CTX_update_fn(ctx);
	if (!update || update == sec_hmac_first_update)
		return 0;
	return update(ctx, data, len);
}

static int sec_hmac_digest_init(EVP_PKEY_CTX *pctx, EVP_MD_CTX *ctx)
{
	UNUSED(pctx);
	/* The callback is a per-context marker until the first non-empty Update. */
	if (EVP_MD_CTX_type(ctx) == NID_sm3)
		EVP_MD_CTX_set_update_fn(ctx, sec_hmac_first_update);
	return 1;
}

static int sec_hmac_sign(EVP_MD_CTX *ctx, unsigned char *mac, size_t *maclen,
			 const unsigned char *data, size_t len)
{
	const EVP_MD *md = EVP_MD_CTX_md(ctx);
	EVP_PKEY *pkey = EVP_PKEY_CTX_get0_pkey(EVP_MD_CTX_pkey_ctx(ctx));
	const unsigned char *key;
	size_t keylen;
	unsigned int size;
	unsigned char result[SM3_DIGEST_LENGTH];

	if (!md || !pkey || !maclen || (!data && len) || EVP_MD_size(md) <= 0)
		return 0;
	size = EVP_MD_size(md);
	if (mac && *maclen < size)
		return 0;
	*maclen = size;
	if (!mac)
		return 1;
	key = EVP_PKEY_get0_hmac(pkey, &keylen);
	if (!key || keylen > INT_MAX)
		return 0;

	if (EVP_MD_CTX_update_fn(ctx) == sec_hmac_first_update && size == sizeof(result) &&
	    sec_hmac_sm3(key, keylen, data, len, result)) {
		/* Unless the caller requested finalisation, a later Update
		 * must include these bytes. The output may alias the input. */
		if (!EVP_MD_CTX_test_flags(ctx, EVP_MD_CTX_FLAG_FINALISE) &&
		    EVP_DigestSignUpdate(ctx, data, len) != 1)
			return 0;
		memcpy(mac, result, sizeof(result));
		return 1;
	}

	/* Append the tail exactly once, including on hardware failure. */
	return EVP_DigestSignUpdate(ctx, data, len) == 1 &&
	       EVP_DigestSignFinal(ctx, mac, maclen) == 1;
}

static EVP_PKEY_METHOD *sec_create_hmac_method(void)
{
	EVP_PKEY_METHOD *method;
	const EVP_PKEY_METHOD *sw;
	int (*ctrl_str)(EVP_PKEY_CTX *, const char *, const char *);

	sw = EVP_PKEY_meth_find(EVP_PKEY_HMAC);
	if (!sw)
		return NULL;
	EVP_PKEY_meth_get_ctrl(sw, &hmac_sw_ctrl, &ctrl_str);
	EVP_PKEY_meth_get_signctx(sw, &hmac_sw_signctx_init, NULL);
	if (!hmac_sw_ctrl || !hmac_sw_signctx_init)
		return NULL;
	method = EVP_PKEY_meth_new(EVP_PKEY_HMAC, 0);
	if (method) {
		EVP_PKEY_meth_copy(method, sw);
		EVP_PKEY_meth_set_ctrl(method, sec_hmac_ctrl, ctrl_str);
		EVP_PKEY_meth_set_digest_custom(method, sec_hmac_digest_init);
		EVP_PKEY_meth_set_digestsign(method, sec_hmac_sign);
	}
	return method;
}

EVP_PKEY_METHOD *sec_get_hmac_method(void)
{
	return hmac_method ? hmac_method : (EVP_PKEY_METHOD *)EVP_PKEY_meth_find(EVP_PKEY_HMAC);
}
#endif
